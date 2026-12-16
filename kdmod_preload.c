/*
 * kdmod_preload.c - Killdozer Simulator sideload shim.
 *
 * Usage: LD_PRELOAD=/path/to/libkdmod_preload.so KD_MOD_OVERLAY=/path/to/overlay.kdp \
 *          ./killdozer_simulator.x86_64
 *
 * Intercepts the game's fopen64()/open*() calls for killdozer_simulator.pck and
 * redirects them to a merged PCK built in the user cache from the user's
 * original PCK plus overlay.kdp. The original PCK is never modified.
 *
 * overlay.kdp layout (little-endian):
 *   0x00  8s  magic "KDGCOVL1"
 *   0x08  u32 version (1)
 *   0x0c  u32 prefix_len (0x64)
 *   0x10  u64 orig_size
 *   0x18  u32 orig_crc32 (zlib/CRC-32 of the original PCK)
 *   0x1c  u32 dir_len
 *   0x20  u64 file_base
 *   0x28  u64 append_offset (= orig_size - file_base)
 *   0x30  u32 tail_len
 *   0x34  u32 reserved
 *   0x38  u64 pack_id
 *   0x40  prefix_len bytes (header bytes 0..0x63 with updated file_count)
 *         dir_len bytes    (encrypted directory blob)
 *         tail_len bytes   (encrypted modified/new file blobs)
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <limits.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define OVERLAY_MAGIC "KDGCOVL1"
#define OVERLAY_HEADER_SIZE 64u
#define TARGET_PCK_BASENAME "killdozer_simulator.pck"

static char g_cache_path[PATH_MAX];
static int g_state = 0; /* 0 = unchecked, 1 = building, 2 = done */
static int g_ok = 0;

static void log_msg(const char *fmt, ...) {
    char b[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(b, sizeof(b), fmt, ap);
    va_end(ap);
    if (n > 0) {
        if (n >= (int)sizeof(b)) n = (int)sizeof(b) - 1;
        syscall(SYS_write, 2, b, (size_t)n);
    }
}

static int debug_on(void) {
    static int v = -1;
    if (v < 0) {
        const char *e = getenv("KD_MOD_DEBUG");
        v = (e && *e && strcmp(e, "0") != 0) ? 1 : 0;
    }
    return v;
}

static int raw_open(const char *path, int flags, mode_t mode) {
    return (int)syscall(SYS_openat, AT_FDCWD, path, flags, mode);
}
static long raw_close(int fd) {
    return syscall(SYS_close, fd);
}
static ssize_t raw_read(int fd, void *buf, size_t n) {
    return (ssize_t)syscall(SYS_read, fd, buf, n);
}
static ssize_t raw_write(int fd, const void *buf, size_t n) {
    return (ssize_t)syscall(SYS_write, fd, buf, n);
}

static int read_exact(int fd, void *buf, size_t n) {
    unsigned char *p = (unsigned char *)buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = raw_read(fd, p + got, n - got);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static int write_all(int fd, const void *buf, size_t n) {
    const unsigned char *p = (const unsigned char *)buf;
    size_t put = 0;
    while (put < n) {
        ssize_t w = raw_write(fd, p + put, n - put);
        if (w <= 0) return -1;
        put += (size_t)w;
    }
    return 0;
}

static int copy_bytes(int in_fd, int out_fd, uint64_t count) {
    unsigned char buf[1 << 20];
    uint64_t left = count;
    while (left > 0) {
        size_t want = left > sizeof(buf) ? sizeof(buf) : (size_t)left;
        ssize_t r = raw_read(in_fd, buf, want);
        if (r <= 0) return -1;
        if (write_all(out_fd, buf, (size_t)r) != 0) return -1;
        left -= (uint64_t)r;
    }
    return 0;
}

static int write_zeros(int fd, uint64_t count) {
    static const unsigned char zeros[65536];
    uint64_t left = count;
    while (left > 0) {
        size_t chunk = left > sizeof(zeros) ? sizeof(zeros) : (size_t)left;
        if (write_all(fd, zeros, chunk) != 0) return -1;
        left -= chunk;
    }
    return 0;
}

static uint32_t g_crc_table[256];
static int g_crc_init = 0;

static void crc_init(void) {
    if (g_crc_init) return;
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int k = 0; k < 8; k++) {
            c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        }
        g_crc_table[i] = c;
    }
    g_crc_init = 1;
}

static uint32_t crc_update(uint32_t crc, const unsigned char *data, size_t len) {
    crc = ~crc;
    for (size_t i = 0; i < len; i++) {
        crc = g_crc_table[(crc ^ data[i]) & 0xffu] ^ (crc >> 8);
    }
    return ~crc;
}

static int crc_file(const char *path, uint32_t *out_crc, uint64_t *out_size) {
    int fd = raw_open(path, O_RDONLY, 0);
    if (fd < 0) return -1;
    crc_init();
    uint32_t crc = 0;
    uint64_t size = 0;
    unsigned char buf[1 << 20];
    for (;;) {
        ssize_t r = raw_read(fd, buf, sizeof(buf));
        if (r < 0) { raw_close(fd); return -1; }
        if (r == 0) break;
        crc = crc_update(crc, buf, (size_t)r);
        size += (uint64_t)r;
    }
    raw_close(fd);
    *out_crc = crc;
    *out_size = size;
    return 0;
}

static uint32_t rd32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t rd64(const unsigned char *p) {
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

static int mkdir_p(const char *path) {
    char tmp[PATH_MAX];
    size_t n = strlen(path);
    if (n == 0 || n >= sizeof(tmp)) return -1;
    memcpy(tmp, path, n + 1);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            syscall(SYS_mkdir, tmp, 0755);
            *p = '/';
        }
    }
    if (syscall(SYS_mkdir, tmp, 0755) < 0) {
        struct stat st;
        if (syscall(SYS_stat, tmp, &st) < 0) return -1;
        if (!S_ISDIR(st.st_mode)) return -1;
    }
    return 0;
}

static int overlay_path(char *out, size_t cap) {
    const char *env = getenv("KD_MOD_OVERLAY");
    if (env && *env) {
        snprintf(out, cap, "%s", env);
        return 0;
    }
    Dl_info info;
    if (dladdr((void *)&overlay_path, &info) != 0 && info.dli_fname != NULL) {
        const char *slash = strrchr(info.dli_fname, '/');
        if (slash != NULL) {
            size_t dlen = (size_t)(slash - info.dli_fname);
            if (dlen + 1 + strlen("overlay.kdp") + 1 <= cap) {
                snprintf(out, cap, "%.*s/overlay.kdp", (int)dlen, info.dli_fname);
                return 0;
            }
        }
    }
    return -1;
}

static void cache_base(char *out, size_t cap) {
    const char *d = getenv("KD_MOD_CACHE_DIR");
    if (d && *d) {
        snprintf(out, cap, "%s", d);
        return;
    }
    const char *x = getenv("XDG_CACHE_HOME");
    if (x && *x) {
        snprintf(out, cap, "%s/killdozer-mods", x);
        return;
    }
    const char *h = getenv("HOME");
    if (h && *h) {
        snprintf(out, cap, "%s/.cache/killdozer-mods", h);
        return;
    }
    snprintf(out, cap, "/tmp/killdozer-mods");
}

static int ensure_cache(const char *orig_path) {
    if (g_state == 2) return g_ok;
    if (g_state == 1) return 0;
    g_state = 1;
    g_ok = 0;

    char ov_path[PATH_MAX];
    if (overlay_path(ov_path, sizeof(ov_path)) != 0) {
        log_msg("[kdmod] overlay.kdp not found; running without mod\n");
        g_state = 2;
        return 0;
    }
    int ofd = raw_open(ov_path, O_RDONLY, 0);
    if (ofd < 0) {
        log_msg("[kdmod] cannot open %s; running without mod\n", ov_path);
        g_state = 2;
        return 0;
    }
    off_t ov_file_size = (off_t)syscall(SYS_lseek, ofd, 0, SEEK_END);
    if (syscall(SYS_lseek, ofd, 0, SEEK_SET) < 0) {
        raw_close(ofd);
        g_state = 2;
        return 0;
    }
    unsigned char oh[OVERLAY_HEADER_SIZE];
    if (read_exact(ofd, oh, sizeof(oh)) != 0 || memcmp(oh, OVERLAY_MAGIC, 8) != 0) {
        log_msg("[kdmod] invalid overlay header in %s\n", ov_path);
        raw_close(ofd);
        g_state = 2;
        return 0;
    }
    uint32_t version = rd32(oh + 8);
    uint32_t prefix_len = rd32(oh + 12);
    uint64_t orig_size = rd64(oh + 16);
    uint32_t orig_crc = rd32(oh + 24);
    uint32_t dir_len = rd32(oh + 28);
    uint64_t file_base = rd64(oh + 32);
    uint64_t append_offset = rd64(oh + 40);
    uint32_t tail_len = rd32(oh + 48);
    uint64_t pack_id = rd64(oh + 56);
    if (version != 1 || prefix_len != 0x64u || dir_len == 0 || tail_len == 0 ||
        file_base < prefix_len + dir_len || orig_size <= file_base ||
        append_offset != orig_size - file_base ||
        (uint64_t)ov_file_size != OVERLAY_HEADER_SIZE + prefix_len + dir_len + tail_len) {
        log_msg("[kdmod] overlay header is out of range\n");
        raw_close(ofd);
        g_state = 2;
        return 0;
    }

    uint32_t crc = 0;
    uint64_t osize = 0;
    if (crc_file(orig_path, &crc, &osize) != 0) {
        log_msg("[kdmod] cannot read original PCK %s; running without mod\n", orig_path);
        raw_close(ofd);
        g_state = 2;
        return 0;
    }
    if (osize != orig_size || crc != orig_crc) {
        log_msg("[kdmod] original PCK mismatch (size %llu / crc %08x, expected %llu / %08x); running without mod\n",
                (unsigned long long)osize, crc, (unsigned long long)orig_size, orig_crc);
        raw_close(ofd);
        g_state = 2;
        return 0;
    }

    char base[PATH_MAX];
    cache_base(base, sizeof(base));
    if (mkdir_p(base) != 0) {
        log_msg("[kdmod] cannot create cache directory %s; running without mod\n", base);
        raw_close(ofd);
        g_state = 2;
        return 0;
    }
    snprintf(g_cache_path, sizeof(g_cache_path), "%s/merged-%08x-%016llx.pck", base, orig_crc, (unsigned long long)pack_id);
    uint64_t expect_size = orig_size + tail_len;

    int existing = raw_open(g_cache_path, O_RDONLY, 0);
    if (existing >= 0) {
        off_t sz = (off_t)syscall(SYS_lseek, existing, 0, SEEK_END);
        raw_close(existing);
        if ((uint64_t)sz == expect_size) {
            if (debug_on()) log_msg("[kdmod] using cached merged PCK %s\n", g_cache_path);
            raw_close(ofd);
            g_ok = 1;
            g_state = 2;
            return 1;
        }
    }

    char tmp_path[PATH_MAX + 32];
    int tmp_n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%d", g_cache_path, (int)getpid());
    if (tmp_n < 0 || (size_t)tmp_n >= sizeof(tmp_path)) {
        log_msg("[kdmod] cache path is too long; running without mod\n");
        raw_close(ofd);
        g_state = 2;
        return 0;
    }
    int tfd = raw_open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    int orig_fd = raw_open(orig_path, O_RDONLY, 0);
    if (tfd < 0 || orig_fd < 0) {
        log_msg("[kdmod] cannot create merged PCK in %s; running without mod\n", base);
        if (tfd >= 0) raw_close(tfd);
        if (orig_fd >= 0) raw_close(orig_fd);
        raw_close(ofd);
        syscall(SYS_unlink, tmp_path);
        g_state = 2;
        return 0;
    }

    int ok = 1;
    if (copy_bytes(ofd, tfd, prefix_len) != 0) ok = 0;
    if (ok && copy_bytes(ofd, tfd, dir_len) != 0) ok = 0;
    if (ok && write_zeros(tfd, file_base - prefix_len - dir_len) != 0) ok = 0;
    if (ok) {
        if (syscall(SYS_lseek, orig_fd, (off_t)file_base, SEEK_SET) < 0) ok = 0;
        else if (copy_bytes(orig_fd, tfd, orig_size - file_base) != 0) ok = 0;
    }
    if (ok && copy_bytes(ofd, tfd, tail_len) != 0) ok = 0;
    raw_close(orig_fd);
    raw_close(ofd);
    if (ok) {
        off_t end = (off_t)syscall(SYS_lseek, tfd, 0, SEEK_END);
        if ((uint64_t)end != expect_size) ok = 0;
    }
    raw_close(tfd);
    if (!ok) {
        syscall(SYS_unlink, tmp_path);
        log_msg("[kdmod] failed to build merged PCK; running without mod\n");
        g_state = 2;
        return 0;
    }
    if (syscall(SYS_rename, tmp_path, g_cache_path) < 0) {
        syscall(SYS_unlink, tmp_path);
        log_msg("[kdmod] cannot install merged PCK cache; running without mod\n");
        g_state = 2;
        return 0;
    }
    if (debug_on()) log_msg("[kdmod] sideload active: %s -> %s\n", orig_path, g_cache_path);
    g_ok = 1;
    g_state = 2;
    return 1;
}

static const char *redirect_path(const char *path) {
    if (path == NULL) return path;
    const char *base = strrchr(path, '/');
    base = (base != NULL) ? base + 1 : path;
    if (strcmp(base, TARGET_PCK_BASENAME) != 0) return path;
    if (!ensure_cache(path)) return path;
    return g_cache_path;
}

/* ---- libc interceptors ---- */

FILE *fopen64(const char *path, const char *mode) {
    static FILE *(*real_fn)(const char *, const char *) = NULL;
    if (real_fn == NULL) real_fn = (FILE *(*)(const char *, const char *))dlsym(RTLD_NEXT, "fopen64");
    return real_fn(redirect_path(path), mode);
}

FILE *fopen(const char *path, const char *mode) {
    static FILE *(*real_fn)(const char *, const char *) = NULL;
    if (real_fn == NULL) real_fn = (FILE *(*)(const char *, const char *))dlsym(RTLD_NEXT, "fopen");
    return real_fn(redirect_path(path), mode);
}

int open64(const char *path, int flags, ...) {
    static int (*real_fn)(const char *, int, ...) = NULL;
    if (real_fn == NULL) real_fn = (int (*)(const char *, int, ...))dlsym(RTLD_NEXT, "open64");
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, unsigned int);
        va_end(ap);
    }
    return real_fn(redirect_path(path), flags, mode);
}

int open(const char *path, int flags, ...) {
    static int (*real_fn)(const char *, int, ...) = NULL;
    if (real_fn == NULL) real_fn = (int (*)(const char *, int, ...))dlsym(RTLD_NEXT, "open");
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, unsigned int);
        va_end(ap);
    }
    return real_fn(redirect_path(path), flags, mode);
}

int openat64(int dirfd, const char *path, int flags, ...) {
    static int (*real_fn)(int, const char *, int, ...) = NULL;
    if (real_fn == NULL) real_fn = (int (*)(int, const char *, int, ...))dlsym(RTLD_NEXT, "openat64");
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, unsigned int);
        va_end(ap);
    }
    return real_fn(dirfd, redirect_path(path), flags, mode);
}

int openat(int dirfd, const char *path, int flags, ...) {
    static int (*real_fn)(int, const char *, int, ...) = NULL;
    if (real_fn == NULL) real_fn = (int (*)(int, const char *, int, ...))dlsym(RTLD_NEXT, "openat");
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, unsigned int);
        va_end(ap);
    }
    return real_fn(dirfd, redirect_path(path), flags, mode);
}
