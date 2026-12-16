#!/usr/bin/env python3
"""Killdozer Simulator generic multi-mod sideload manager and overlay composer.

This tool composes one or more *.kdp overlay mods onto the pristine game PCK
without modifying the installed game. It is standard-library only. On Linux it
launches through the native LD_PRELOAD shim; on Windows it builds a merged PCK
and runs the game from a hardlinked staging directory in the user cache.

Commands:
  launch    compose the enabled mods and launch the game through the shim
  compose   compose the enabled mods into a cached combined overlay
  list      show installed mods and the current load selection
  enable    add mods to mods.cfg
  disable   remove mods from mods.cfg
  order     set the exact mod load order in mods.cfg
  install   copy a .kdp overlay into mods/ and enable it if mods.cfg exists

Selection: if mods.cfg exists, it lists enabled mod ids in load order (blank
lines and # comments are ignored). Without mods.cfg, every mods/*.kdp is loaded
in filename order.

Merge rules (in order):
  * identical content: deduplicated
  * *.json files: recursive three-way JSON merge
  * UTF-8 text files: line-based three-way merge; simultaneous additions at the
    same insertion point are combined in mod load order, and GDScript
    `const/var X := [..]` list literals with additive changes are unioned
  * other overlapping changes: refused with a clear conflict error
"""
from __future__ import annotations

import argparse
import ast
import difflib
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import warnings
import zlib
from typing import Iterable

try:  # optional acceleration; pure-Python AES below is always available
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        _HAS_CRYPTOGRAPHY = True
except Exception:  # pragma: no cover - depends on environment
    Cipher = algorithms = modes = None
    _HAS_CRYPTOGRAPHY = False

# ---- Killdozer PCK/overlay format constants --------------------------------
DERIVED_KEY = bytes.fromhex(
    "ea183e08a9b8667d5407345b2475bcf9b2c0611b0a472cf22d7a9782ae676871"
)
HEADER_XOR_KEYS = [
    0xCD0ACEAF, 0x7D93A99A, 0xF3441D61, 0x6B2CD387,
    0x71F95A1C, 0x99B9533F, 0xCE361A5C, 0x31D42193,
]
PCK_MAGIC = 0xB05B8F50
OVERLAY_MAGIC = b"KDGCOVL1"
OVERLAY_VERSION = 1
OVERLAY_HEADER_FMT = "<8sIIQIIQQIIQ"
OVERLAY_HEADER_SIZE = struct.calcsize(OVERLAY_HEADER_FMT)  # 64
assert OVERLAY_HEADER_SIZE == 64

# ---------------------------------------------------------------------------
# AES-256 + CFB128 (matches the game PCK FAE format)
# ---------------------------------------------------------------------------

def _gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _rotl8(v: int, n: int) -> int:
    return ((v << n) | (v >> (8 - n))) & 0xFF


# Generate the AES S-box and inverse table from GF(2^8) inverses.
_SBOX = []
for _x in range(256):
    if _x == 0:
        _inv = 0
    else:
        _inv = next(_y for _y in range(1, 256) if _gmul(_x, _y) == 1)
    _SBOX.append(
        _inv ^ _rotl8(_inv, 1) ^ _rotl8(_inv, 2) ^ _rotl8(_inv, 3) ^ _rotl8(_inv, 4) ^ 0x63
    )
_SBOX = tuple(_SBOX)
_INV_SBOX = [0] * 256
for _i, _v in enumerate(_SBOX):
    _INV_SBOX[_v] = _i
_INV_SBOX = tuple(_INV_SBOX)
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)
_M2 = tuple(_gmul(2, x) for x in range(256))
_M3 = tuple(_gmul(3, x) for x in range(256))
_M9 = tuple(_gmul(9, x) for x in range(256))
_M11 = tuple(_gmul(11, x) for x in range(256))
_M13 = tuple(_gmul(13, x) for x in range(256))
_M14 = tuple(_gmul(14, x) for x in range(256))
_KEY_ROUNDS_CACHE: dict[bytes, list[list[int]]] = {}


def _key_expansion(key: bytes) -> list[list[int]]:
    cached = _KEY_ROUNDS_CACHE.get(key)
    if cached is not None:
        return cached
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24 or 32 bytes")
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[i:i + 4]) for i in range(0, len(key), 4)]
    for i in range(nk, 4 * (nr + 1)):
        temp = w[i - 1][:]
        if i % nk == 0:
            temp = temp[1:] + temp[:1]
            temp = [_SBOX[b] for b in temp]
            temp[0] ^= _RCON[i // nk - 1]
        elif nk > 6 and i % nk == 4:
            temp = [_SBOX[b] for b in temp]
        w.append([w[i - nk][j] ^ temp[j] for j in range(4)])
    rounds = []
    for r in range(nr + 1):
        rk = []
        for c in range(4):
            rk.extend(w[r * 4 + c])
        rounds.append(rk)
    _KEY_ROUNDS_CACHE[key] = rounds
    return rounds


def _shift_rows(s: list[int]) -> list[int]:
    return [s[4 * ((c + r) % 4) + r] for c in range(4) for r in range(4)]


def _inv_shift_rows(s: list[int]) -> list[int]:
    return [s[4 * ((c - r) % 4) + r] for c in range(4) for r in range(4)]


def _mix_columns(s: list[int]) -> list[int]:
    ns = [0] * 16
    for c in range(4):
        a0, a1, a2, a3 = s[4 * c:4 * c + 4]
        ns[4 * c + 0] = _M2[a0] ^ _M3[a1] ^ a2 ^ a3
        ns[4 * c + 1] = a0 ^ _M2[a1] ^ _M3[a2] ^ a3
        ns[4 * c + 2] = a0 ^ a1 ^ _M2[a2] ^ _M3[a3]
        ns[4 * c + 3] = _M3[a0] ^ a1 ^ a2 ^ _M2[a3]
    return ns


def _inv_mix_columns(s: list[int]) -> list[int]:
    ns = [0] * 16
    for c in range(4):
        a0, a1, a2, a3 = s[4 * c:4 * c + 4]
        ns[4 * c + 0] = _M14[a0] ^ _M11[a1] ^ _M13[a2] ^ _M9[a3]
        ns[4 * c + 1] = _M9[a0] ^ _M14[a1] ^ _M11[a2] ^ _M13[a3]
        ns[4 * c + 2] = _M13[a0] ^ _M9[a1] ^ _M14[a2] ^ _M11[a3]
        ns[4 * c + 3] = _M11[a0] ^ _M13[a1] ^ _M9[a2] ^ _M14[a3]
    return ns


def _aes_encrypt_block(rounds: list[list[int]], block: bytes) -> bytes:
    nr = len(rounds) - 1
    rk0 = rounds[0]
    s = [block[i] ^ rk0[i] for i in range(16)]
    sbox = _SBOX
    for rnd in range(1, nr):
        s = [sbox[x] for x in s]
        s = _shift_rows(s)
        s = _mix_columns(s)
        rk = rounds[rnd]
        s = [s[i] ^ rk[i] for i in range(16)]
    s = [sbox[x] for x in s]
    s = _shift_rows(s)
    rk = rounds[nr]
    return bytes(s[i] ^ rk[i] for i in range(16))


def _aes_decrypt_block(rounds: list[list[int]], block: bytes) -> bytes:
    nr = len(rounds) - 1
    rk_last = rounds[nr]
    s = [block[i] ^ rk_last[i] for i in range(16)]
    inv = _INV_SBOX
    for rnd in range(nr - 1, 0, -1):
        s = _inv_shift_rows(s)
        s = [inv[x] for x in s]
        rk = rounds[rnd]
        s = [s[i] ^ rk[i] for i in range(16)]
        s = _inv_mix_columns(s)
    s = _inv_shift_rows(s)
    s = [inv[x] for x in s]
    rk0 = rounds[0]
    return bytes(s[i] ^ rk0[i] for i in range(16))


def _aes_cfb_encrypt_pure(key: bytes, iv: bytes, data: bytes) -> bytes:
    rounds = _key_expansion(key)
    reg = bytes(iv)
    out = bytearray()
    for i in range(0, len(data), 16):
        ks = _aes_encrypt_block(rounds, reg)
        chunk = data[i:i + 16]
        ct = bytes(ks[j] ^ chunk[j] for j in range(len(chunk)))
        out.extend(ct)
        if len(chunk) < 16:
            break
        reg = ct
    return bytes(out)


def _aes_cfb_decrypt_pure(key: bytes, iv: bytes, data: bytes) -> bytes:
    rounds = _key_expansion(key)
    reg = bytes(iv)
    out = bytearray()
    for i in range(0, len(data), 16):
        ks = _aes_encrypt_block(rounds, reg)
        chunk = data[i:i + 16]
        pt = bytes(ks[j] ^ chunk[j] for j in range(len(chunk)))
        out.extend(pt)
        if len(chunk) < 16:
            break
        reg = chunk
    return bytes(out)


def aes_cfb_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if _HAS_CRYPTOGRAPHY:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            enc = Cipher(algorithms.AES(key), modes.CFB(iv)).encryptor()
            return enc.update(data) + enc.finalize()
    return _aes_cfb_encrypt_pure(key, iv, data)


def aes_cfb_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if _HAS_CRYPTOGRAPHY:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            dec = Cipher(algorithms.AES(key), modes.CFB(iv)).decryptor()
            return dec.update(data) + dec.finalize()
    return _aes_cfb_decrypt_pure(key, iv, data)


def fae_encrypt(key: bytes, pt: bytes) -> bytes:
    md5 = hashlib.md5(pt).digest()
    pad = (-len(pt)) % 16
    iv = os.urandom(16)
    ct = aes_cfb_encrypt(key, iv, pt + b"\x00" * pad)
    return md5 + struct.pack("<Q", len(pt)) + iv + ct


def fae_decrypt(key: bytes, blob: bytes) -> bytes:
    if len(blob) < 40:
        raise ValueError("truncated encrypted blob")
    md5 = blob[0:16]
    plen = struct.unpack_from("<Q", blob, 16)[0]
    iv = blob[24:40]
    pt = aes_cfb_decrypt(key, iv, blob[40:])[:plen]
    if hashlib.md5(pt).digest() != md5:
        raise ValueError("md5 mismatch in encrypted blob")
    return pt


# ---------------------------------------------------------------------------
# PCK / overlay parsing and writing
# ---------------------------------------------------------------------------

def _build_entries_plain(entries: Iterable[tuple[str, int, int, int, bytes]]) -> bytes:
    out = bytearray()
    for path, foff, size, flags, md5 in entries:
        pb = path.encode("utf-8")
        out += struct.pack("<I", len(pb)) + pb
        out += struct.pack("<QQ", foff, size)
        out += md5
        out += struct.pack("<I", flags)
    return bytes(out)


def _parse_entries_plain(dir_pt: bytes, file_count: int) -> list[tuple[str, int, int, int, bytes]]:
    entries = []
    off = 0
    for _ in range(file_count):
        if off + 4 > len(dir_pt):
            raise ValueError("truncated PCK directory")
        plen = struct.unpack_from("<I", dir_pt, off)[0]
        off += 4
        if off + plen + 36 > len(dir_pt):
            raise ValueError("truncated PCK directory entry")
        path = dir_pt[off:off + plen].decode("utf-8")
        off += plen
        foff, size = struct.unpack_from("<QQ", dir_pt, off)
        off += 16
        md5 = dir_pt[off:off + 16]
        off += 16
        flags = struct.unpack_from("<I", dir_pt, off)[0]
        off += 4
        entries.append((path, foff, size, flags, md5))
    if off != len(dir_pt):
        raise ValueError("PCK directory has trailing bytes")
    return entries


def _stored_blob_len(size: int, flags: int) -> int:
    if flags & 1:
        return 40 + ((size + 15) // 16) * 16
    return size


class PckReader:
    """Reads the pristine game PCK without loading the whole file into RAM."""

    def __init__(self, path: str):
        self.path = path
        self.size = os.path.getsize(path)
        with open(path, "rb") as f:
            prefix = f.read(0x64)
            if len(prefix) != 0x64:
                raise ValueError("file is too small to be a Killdozer PCK")
            magic = struct.unpack_from("<I", prefix, 0)[0]
            if magic != PCK_MAGIC:
                raise ValueError(f"unexpected PCK magic {magic:#x} in {path}")
            fields = [
                struct.unpack_from("<I", prefix, 4 + i * 4)[0] ^ HEADER_XOR_KEYS[i]
                for i in range(5)
            ]
            f64 = struct.unpack_from("<Q", prefix, 0x18)[0]
            file_base = f64 ^ ((HEADER_XOR_KEYS[6] << 32) | HEADER_XOR_KEYS[5])
            file_count = struct.unpack_from("<I", prefix, 0x60)[0] ^ HEADER_XOR_KEYS[7]
            dir_start = 0x64
            f.seek(dir_start)
            dir_hdr = f.read(40)
            if len(dir_hdr) != 40:
                raise ValueError("truncated PCK directory header")
            dir_len = struct.unpack_from("<Q", dir_hdr, 16)[0]
            dir_ct_len = ((dir_len + 15) // 16) * 16
            dir_ct = f.read(dir_ct_len)
            if len(dir_ct) != dir_ct_len:
                raise ValueError("truncated PCK directory")
        self.prefix = prefix
        self.fields = fields
        self.file_base = file_base
        self.file_count = file_count
        dir_pt = fae_decrypt(DERIVED_KEY, dir_hdr + dir_ct)
        self.entries = _parse_entries_plain(dir_pt, file_count)
        self.by_path = {e[0]: e for e in self.entries}

    def read_entry_content(self, entry: tuple[str, int, int, int, bytes]) -> bytes:
        path, foff, size, flags, md5 = entry
        slen = _stored_blob_len(size, flags)
        with open(self.path, "rb") as f:
            f.seek(self.file_base + foff)
            blob = f.read(slen)
        if len(blob) != slen:
            raise ValueError(f"truncated original PCK entry {path}")
        content = fae_decrypt(DERIVED_KEY, blob) if flags & 1 else blob
        if len(content) != size or hashlib.md5(content).digest() != md5:
            raise ValueError(f"corrupt original PCK entry {path}")
        return content


def compute_crc32_file(path: str) -> int:
    crc = 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            crc = zlib.crc32(chunk, crc)
    return crc & 0xFFFFFFFF


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def md5_file(path: str) -> str:
    h = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class Overlay:
    def __init__(self, path: str):
        self.path = path
        with open(path, "rb") as f:
            data = f.read()
        if len(data) < OVERLAY_HEADER_SIZE:
            raise ValueError(f"{path}: too small to be an overlay")
        (
            magic, version, prefix_len, orig_size, orig_crc32, dir_len,
            file_base, append_offset, tail_len, reserved, pack_id,
        ) = struct.unpack_from(OVERLAY_HEADER_FMT, data, 0)
        if magic != OVERLAY_MAGIC or version != OVERLAY_VERSION:
            raise ValueError(f"{path}: bad overlay header")
        if prefix_len != 0x64 or dir_len == 0 or tail_len == 0:
            raise ValueError(f"{path}: invalid overlay header ranges")
        if orig_size <= file_base or append_offset != orig_size - file_base:
            raise ValueError(f"{path}: invalid overlay offsets")
        expected_len = OVERLAY_HEADER_SIZE + prefix_len + dir_len + tail_len
        if len(data) != expected_len:
            raise ValueError(f"{path}: overlay file length mismatch")
        off = OVERLAY_HEADER_SIZE
        self.prefix = data[off:off + prefix_len]
        off += prefix_len
        self.dir_blob = data[off:off + dir_len]
        off += dir_len
        self.tail = data[off:off + tail_len]
        self.orig_size = orig_size
        self.orig_crc32 = orig_crc32
        self.file_base = file_base
        self.append_offset = append_offset
        self.tail_len = tail_len
        self.pack_id = pack_id
        dir_pt = fae_decrypt(DERIVED_KEY, self.dir_blob)
        file_count = struct.unpack_from("<I", self.prefix, 0x60)[0] ^ HEADER_XOR_KEYS[7]
        self.entries = _parse_entries_plain(dir_pt, file_count)
        self.by_path = {e[0]: e for e in self.entries}

    def read_appended_entry(self, entry: tuple[str, int, int, int, bytes]) -> bytes:
        path, foff, size, flags, md5 = entry
        if foff < self.append_offset:
            raise ValueError(f"{self.path}: entry {path} is not appended")
        rel = foff - self.append_offset
        slen = _stored_blob_len(size, flags)
        blob = self.tail[rel:rel + slen]
        if len(blob) != slen:
            raise ValueError(f"{self.path}: truncated tail entry {path}")
        content = fae_decrypt(DERIVED_KEY, blob) if flags & 1 else blob
        if len(content) != size or hashlib.md5(content).digest() != md5:
            raise ValueError(f"{self.path}: corrupt tail entry {path}")
        return content

    def changes(self, orig_reader: PckReader) -> dict[str, bytes]:
        """Return only the files this overlay modifies or adds."""
        out: dict[str, bytes] = {}
        orig_by_path = orig_reader.by_path
        for entry in self.entries:
            path, foff, size, flags, md5 = entry
            orig = orig_by_path.get(path)
            if orig is not None:
                # unchanged pass-through original entry
                if (size, md5) == (orig[2], orig[4]):
                    continue
            if foff < self.append_offset:
                if orig is None:
                    raise ValueError(f"{self.path}: new entry {path} has no appended blob")
                continue
            out[path] = self.read_appended_entry(entry)
        return out


def build_overlay_from_files(
    orig_reader: PckReader,
    orig_crc32: int,
    files: dict[str, bytes],
    out_path: str,
) -> dict:
    """Write a combined .kdp overlay for the given path->content changes."""
    orig_by_path = orig_reader.by_path
    append_offset = orig_reader.size - orig_reader.file_base
    tail = bytearray()
    changed: list[str] = []
    added: list[str] = []
    new_entries: list[tuple[str, int, int, int, bytes]] = []

    def append_blob(content: bytes) -> tuple[int, int, int, bytes]:
        blob = fae_encrypt(DERIVED_KEY, content)
        off = append_offset + len(tail)
        tail.extend(blob)
        return off, len(content), 1, hashlib.md5(content).digest()

    for entry in orig_reader.entries:
        path, foff, size, flags, md5 = entry
        content = files.get(path)
        if content is None:
            new_entries.append(entry)
            continue
        if len(content) == size and hashlib.md5(content).digest() == md5:
            new_entries.append(entry)
            continue
        noff, nsize, nflags, nmd5 = append_blob(content)
        new_entries.append((path, noff, nsize, nflags, nmd5))
        changed.append(path)

    for path in sorted(files):
        if path in orig_by_path:
            continue
        content = files[path]
        noff, nsize, nflags, nmd5 = append_blob(content)
        new_entries.append((path, noff, nsize, nflags, nmd5))
        added.append(path)

    dir_plain = _build_entries_plain(new_entries)
    dir_blob = fae_encrypt(DERIVED_KEY, dir_plain)
    if 0x64 + len(dir_blob) > orig_reader.file_base:
        raise ValueError("combined PCK directory does not fit in the header region")
    prefix = bytearray(orig_reader.prefix)
    struct.pack_into("<I", prefix, 0x60, len(new_entries) ^ HEADER_XOR_KEYS[7])
    pack_id = (
        ((zlib.crc32(dir_blob) & 0xFFFFFFFF) << 32)
        | (zlib.crc32(bytes(tail)) & 0xFFFFFFFF)
    ) or 1
    header = struct.pack(
        OVERLAY_HEADER_FMT,
        OVERLAY_MAGIC,
        OVERLAY_VERSION,
        len(prefix),
        orig_reader.size,
        orig_crc32,
        len(dir_blob),
        orig_reader.file_base,
        append_offset,
        len(tail),
        0,
        pack_id,
    )
    out_data = header + bytes(prefix) + dir_blob + bytes(tail)
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    tmp = f"{out_path}.tmp.{os.getpid()}"
    with open(tmp, "wb") as f:
        f.write(out_data)
    os.replace(tmp, out_path)

    # Verify all changed/added blobs round-trip from the written overlay.
    ov = Overlay(out_path)
    if len(ov.entries) != len(orig_reader.entries) + len(added):
        raise ValueError("combined overlay entry count mismatch")
    for path in changed + added:
        content = ov.read_appended_entry(ov.by_path[path])
        if content != files[path]:
            raise ValueError(f"combined overlay round-trip mismatch for {path}")
    return {
        "out_path": out_path,
        "orig_size": orig_reader.size,
        "orig_crc32": orig_crc32,
        "file_base": orig_reader.file_base,
        "append_offset": append_offset,
        "dir_len": len(dir_blob),
        "tail_len": len(tail),
        "pack_id": pack_id,
        "changed": changed,
        "added": added,
        "total_entries": len(new_entries),
        "overlay_size": len(out_data),
    }


# ---------------------------------------------------------------------------
# Three-way merge
# ---------------------------------------------------------------------------

class MergeConflict(Exception):
    pass


def _diff_hunks(base: list[str], other: list[str]) -> list[tuple[int, int, list[str]]]:
    sm = difflib.SequenceMatcher(None, base, other, autojunk=False)
    hunks = []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            continue
        hunks.append((i1, i2, other[j1:j2]))
    return hunks


def _split_nl(line: str) -> tuple[str, str]:
    core = line.rstrip("\r\n")
    return core, line[len(core):]


_GD_LIST_RE = re.compile(
    r"^(\s*(?:const|var)\s+[A-Za-z_]\w*\s*(?::\s*[^=\n]+?)?\s*:?=\s*\[)(.*)(\][ \t]*(?:#.*)?)$"
)


def _parse_gd_list(inner: str):
    try:
        val = ast.literal_eval("[" + inner + "]")
    except Exception:
        return None
    if not isinstance(val, list):
        return None
    if not all(isinstance(x, (str, int, float, bool, type(None))) for x in val):
        return None
    return val


def _gd_literal(x) -> str:
    if isinstance(x, bool):
        return "true" if x else "false"
    if isinstance(x, str):
        return json.dumps(x, ensure_ascii=False)
    if x is None:
        return "null"
    return repr(x)


def _resolve_line_conflict(
    base_lines: list[str],
    cur_lines: list[str],
    inc_lines: list[str],
) -> tuple[list[str], str] | None:
    """Resolve simple additive GDScript const/var list-literal conflicts."""
    if not (len(base_lines) == len(cur_lines) == len(inc_lines) == 1):
        return None
    b_core, _ = _split_nl(base_lines[0])
    c_core, c_nl = _split_nl(cur_lines[0])
    i_core, _ = _split_nl(inc_lines[0])
    mb = _GD_LIST_RE.match(b_core)
    mc = _GD_LIST_RE.match(c_core)
    mi = _GD_LIST_RE.match(i_core)
    if not (mb and mc and mi):
        return None
    if mb.group(1) != mc.group(1) or mc.group(1) != mi.group(1):
        return None
    if mc.group(3) != mi.group(3):
        return None
    b_list = _parse_gd_list(mb.group(2))
    c_list = _parse_gd_list(mc.group(2))
    i_list = _parse_gd_list(mi.group(2))
    if b_list is None or c_list is None or i_list is None:
        return None
    # Only merge purely additive edits (base elements retained by both sides).
    if not (set(b_list) <= set(c_list) and set(b_list) <= set(i_list)):
        return None
    merged = list(c_list)
    for elem in i_list:
        if elem not in merged:
            merged.append(elem)
    line = mc.group(1) + ", ".join(_gd_literal(e) for e in merged) + mc.group(3) + (c_nl or "\n")
    return [line], "gdscript list-union"


def merge_text3(
    base_b: bytes,
    cur_b: bytes,
    inc_b: bytes,
    path: str = "",
) -> tuple[bytes, list[str]]:
    """Line-based 3-way merge with additive same-point insertion handling.

    Returns (merged_bytes, rules_applied). Raises MergeConflict when both sides
    change the same base line(s) differently and no safe rule handles it.
    """
    if cur_b == inc_b:
        return cur_b, []
    if cur_b == base_b:
        return inc_b, []
    if inc_b == base_b:
        return cur_b, []
    try:
        base = base_b.decode("utf-8").splitlines(keepends=True)
        cur = cur_b.decode("utf-8").splitlines(keepends=True)
        inc = inc_b.decode("utf-8").splitlines(keepends=True)
    except UnicodeDecodeError as e:
        raise MergeConflict(f"{path}: overlapping binary/non-UTF-8 changes") from e

    a_hunks = _diff_hunks(base, cur)
    b_hunks = _diff_hunks(base, inc)
    rules: list[str] = []

    a_ins = [h for h in a_hunks if h[0] == h[1]]
    a_rep = [h for h in a_hunks if h[0] != h[1]]
    b_ins = [h for h in b_hunks if h[0] == h[1]]
    b_rep = [h for h in b_hunks if h[0] != h[1]]

    def overlap(s1: int, e1: int, s2: int, e2: int) -> bool:
        return max(s1, s2) < min(e1, e2)

    # Insertions strictly inside either side's replaced region are ambiguous.
    for s, e, _ in a_rep:
        for p, _pe, _lines in b_ins:
            if s < p < e:
                raise MergeConflict(
                    f"{path}: one mod inserts inside lines {s + 1}-{e} replaced by another mod"
                )
    for s, e, _ in b_rep:
        for p, _pe, _lines in a_ins:
            if s < p < e:
                raise MergeConflict(
                    f"{path}: one mod inserts inside lines {s + 1}-{e} replaced by another mod"
                )

    # Merge replacement hunks (resolving same-range single-line list literals).
    repls: list[tuple[int, int, list[str]]] = [tuple(h) for h in a_rep]
    for s, e, blines in b_rep:
        matched = None
        for idx, (rs, re_, rlines) in enumerate(repls):
            if overlap(s, e, rs, re_):
                matched = (idx, rs, re_, rlines)
                break
        if matched is None:
            repls.append((s, e, blines))
            continue
        idx, rs, re_, rlines = matched
        if rs == s and re_ == e:
            if rlines == blines:
                continue
            resolved = _resolve_line_conflict(base[rs:re_], rlines, blines)
            if resolved is None:
                raise MergeConflict(
                    f"{path}: conflicting edits to lines {s + 1}-{e}"
                )
            merged_lines, rule = resolved
            repls[idx] = (rs, re_, merged_lines)
            rules.append(rule)
            continue
        raise MergeConflict(
            f"{path}: overlapping edits to lines {max(s, rs) + 1}-{min(e, re_)}"
        )

    # Group same-point insertions; current/earlier mods first, then incoming.
    inserts: dict[int, list[list[str]]] = {}
    for s, _e, lines in a_ins + b_ins:
        bucket = inserts.setdefault(s, [])
        if lines not in bucket:
            bucket.append(lines)

    repl_by_start: dict[int, tuple[int, list[str]]] = {}
    for s, e, lines in repls:
        if s in repl_by_start:
            raise MergeConflict(f"{path}: multiple edits start at line {s + 1}")
        repl_by_start[s] = (e, lines)

    out: list[str] = []
    i = 0
    n = len(base)
    while i <= n:
        if i in inserts:
            for lines in inserts[i]:
                out.extend(lines)
        if i == n:
            break
        if i in repl_by_start:
            e, lines = repl_by_start[i]
            out.extend(lines)
            i = e
        else:
            out.append(base[i])
            i += 1
    return "".join(out).encode("utf-8"), rules


def merge_json3(base_obj, cur_obj, inc_obj, path: str):
    if cur_obj == inc_obj:
        return cur_obj
    if cur_obj == base_obj:
        return inc_obj
    if inc_obj == base_obj:
        return cur_obj
    if isinstance(base_obj, dict) and isinstance(cur_obj, dict) and isinstance(inc_obj, dict):
        out = {}
        keys: list[str] = []
        for d in (cur_obj, inc_obj, base_obj):
            for k in d:
                if k not in keys:
                    keys.append(k)
        for k in keys:
            in_b = k in base_obj
            in_c = k in cur_obj
            in_i = k in inc_obj
            if not in_c and not in_i:
                continue
            if not in_b:
                if in_c and not in_i:
                    out[k] = cur_obj[k]
                elif in_i and not in_c:
                    out[k] = inc_obj[k]
                elif cur_obj[k] == inc_obj[k]:
                    out[k] = cur_obj[k]
                else:
                    raise MergeConflict(f"{path}: both mods added differing key {k!r}")
                continue
            if not in_c or not in_i:
                other = inc_obj[k] if not in_c else cur_obj[k]
                if other == base_obj[k]:
                    continue  # accepted deletion
                raise MergeConflict(f"{path}: delete/modify conflict on key {k!r}")
            out[k] = merge_json3(base_obj[k], cur_obj[k], inc_obj[k], f"{path}:{k}")
        return out
    raise MergeConflict(f"{path}: conflicting JSON values")


# ---------------------------------------------------------------------------
# Composing mods
# ---------------------------------------------------------------------------

def compose_overlays(
    orig_reader: PckReader,
    orig_crc32: int,
    mods: list[tuple[str, str]],
    out_path: str,
) -> tuple[dict[str, bytes], dict]:
    """Merge mod overlays in load order and write a combined overlay.

    Returns (merged_files, report). Raises MergeConflict / ValueError on errors.
    """
    merged: dict[str, bytes] = {}
    owners: dict[str, list[str]] = {}
    rules: dict[str, list[str]] = {}
    original_cache: dict[str, bytes] = {}

    def original_content(path: str) -> bytes | None:
        entry = orig_reader.by_path.get(path)
        if entry is None:
            return None
        if path not in original_cache:
            original_cache[path] = orig_reader.read_entry_content(entry)
        return original_cache[path]

    for mod_name, mod_path in mods:
        ov = Overlay(mod_path)
        if ov.orig_size != orig_reader.size or ov.orig_crc32 != orig_crc32:
            raise ValueError(
                f"mod {mod_name} targets original PCK size/crc "
                f"{ov.orig_size}/{ov.orig_crc32:08x}, but installed PCK is "
                f"{orig_reader.size}/{orig_crc32:08x}"
            )
        changes = ov.changes(orig_reader)
        for path in sorted(changes):
            incoming = changes[path]
            if path not in merged:
                merged[path] = incoming
                owners[path] = [mod_name]
                continue
            current = merged[path]
            if current == incoming:
                if mod_name not in owners[path]:
                    owners[path].append(mod_name)
                continue
            base = original_content(path)
            if base is None:
                raise MergeConflict(
                    f"{path}: {owners[path]} and {mod_name} both create/modify a new file"
                )
            # JSON manifests get a structured three-way merge.
            if path.lower().endswith(".json"):
                try:
                    base_obj = json.loads(base.decode("utf-8"))
                    cur_obj = json.loads(current.decode("utf-8"))
                    inc_obj = json.loads(incoming.decode("utf-8"))
                except Exception:
                    pass
                else:
                    try:
                        result_obj = merge_json3(base_obj, cur_obj, inc_obj, path)
                    except MergeConflict as e:
                        raise MergeConflict(
                            f"{e} (mods: {', '.join(owners[path])} vs {mod_name})"
                        ) from e
                    merged[path] = (json.dumps(result_obj, indent=1, ensure_ascii=False) + "\n").encode("utf-8")
                    owners[path].append(mod_name)
                    if "json-merge" not in rules.get(path, []):
                        rules.setdefault(path, []).append("json-merge")
                    continue
            try:
                result, applied = merge_text3(base, current, incoming, path)
            except MergeConflict as e:
                raise MergeConflict(
                    f"{e} (mods: {', '.join(owners[path])} vs {mod_name})"
                ) from e
            merged[path] = result
            owners[path].append(mod_name)
            for rule in applied:
                if rule not in rules.setdefault(path, []):
                    rules[path].append(rule)

    info = build_overlay_from_files(orig_reader, orig_crc32, merged, out_path)
    report = {
        "mods": [{"name": n, "path": p, "sha256": sha256_file(p)} for n, p in mods],
        "orig_size": orig_reader.size,
        "orig_crc32": orig_crc32,
        "pack_id": info["pack_id"],
        "changed_files": sorted(merged),
        "changed_count": len(info["changed"]),
        "added_count": len(info["added"]),
        "total_entries": info["total_entries"],
        "overlay_size": info["overlay_size"],
        "owners": {k: v for k, v in sorted(owners.items())},
        "rules": {k: v for k, v in sorted(rules.items())},
    }
    return merged, report


# ---------------------------------------------------------------------------
# Selection / config / paths
# ---------------------------------------------------------------------------

def detect_root(script_file: str) -> str:
    d = os.path.dirname(os.path.abspath(script_file))
    if os.path.isdir(os.path.join(d, "mods")) or os.path.basename(d) != "tools":
        return d
    return os.path.dirname(d)


def default_cache_dir() -> str:
    for env in ("KD_MOD_CACHE_DIR", "KDMOD_CACHE_DIR"):
        v = os.environ.get(env)
        if v:
            return os.path.abspath(os.path.expanduser(v))
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.path.join(
            os.path.expanduser("~"), "AppData", "Local"
        )
        return os.path.join(os.path.abspath(base), "killdozer-mods")
    xdg = os.environ.get("XDG_CACHE_HOME")
    base = xdg if xdg else os.path.expanduser("~/.cache")
    return os.path.join(base, "killdozer-mods")


GAME_FOLDER_NAME = "KILLDOZER SIMULATOR"


def _steam_game_candidates(steam_root: str) -> list[str]:
    roots = [steam_root]
    vdf = os.path.join(steam_root, "steamapps", "libraryfolders.vdf")
    try:
        with open(vdf, "r", encoding="utf-8", errors="ignore") as f:
            text = f.read()
    except OSError:
        text = ""
    for m in re.finditer(r'"path"\s+"([^"]+)"', text):
        p = m.group(1).replace("\\\\", "\\")
        if p not in roots:
            roots.append(p)
    out: list[str] = []
    for root in roots:
        game = os.path.join(root, "steamapps", "common", GAME_FOLDER_NAME)
        if game not in out:
            out.append(game)
    return out


def _windows_game_dirs() -> list[str]:
    out: list[str] = []

    def add_all(dirs: list[str]) -> None:
        for d in dirs:
            if d not in out:
                out.append(d)

    try:
        import winreg  # type: ignore[import-not-found]
        views = [0]
        for name in ("KEY_WOW64_32KEY", "KEY_WOW64_64KEY"):
            val = getattr(winreg, name, 0)
            if val and val not in views:
                views.append(val)
        for view in views:
            try:
                with winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam", 0,
                    winreg.KEY_READ | view,
                ) as key:
                    steam_path = winreg.QueryValueEx(key, "SteamPath")[0]
                if steam_path:
                    add_all(_steam_game_candidates(os.path.normpath(steam_path)))
            except OSError:
                continue
    except ImportError:
        pass
    for key in ("ProgramFiles(x86)", "ProgramFiles"):
        base = os.environ.get(key)
        if base:
            add_all(_steam_game_candidates(os.path.join(base, "Steam")))
    return out


def default_game_dir() -> str:
    env = os.environ.get("KILLDOZER_GAME_DIR")
    if env:
        return os.path.abspath(os.path.expanduser(env))
    if os.name == "nt":
        candidates = _windows_game_dirs()
        for cand in candidates:
            if os.path.isdir(cand):
                return cand
        if candidates:
            return candidates[0]
        base = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        return os.path.join(base, "Steam", "steamapps", "common", GAME_FOLDER_NAME)
    return os.path.expanduser("~/.local/share/Steam/steamapps/common/KILLDOZER SIMULATOR")


def default_game_bin(game_dir: str) -> str:
    if os.name == "nt":
        preferred = os.path.join(game_dir, "killdozer_simulator.exe")
        if os.path.isfile(preferred):
            return preferred
        try:
            for fn in os.listdir(game_dir):
                low = fn.lower()
                if low.startswith("killdozer_simulator") and low.endswith(".exe"):
                    return os.path.join(game_dir, fn)
        except OSError:
            pass
        return preferred
    return os.path.join(game_dir, "killdozer_simulator.x86_64")


def take_steam_game_arg(game_args: list[str]) -> tuple[str | None, list[str]]:
    if game_args:
        first = str(game_args[0]).strip('"')
        base = os.path.basename(first).lower()
        if base.startswith("killdozer_simulator") and os.path.isfile(first):
            return os.path.abspath(first), game_args[1:]
    return None, game_args


def merged_pck_path(cache_dir: str, overlay: Overlay) -> str:
    return os.path.join(
        cache_dir, f"merged-{overlay.orig_crc32:08x}-{overlay.pack_id:016x}.pck"
    )


def _write_zeros(out, count: int) -> None:
    block = b"\0" * (1 << 20)
    while count > 0:
        n = min(count, len(block))
        out.write(block[:n])
        count -= n


def build_merged_pck(
    orig_pck: str,
    overlay_path: str,
    out_path: str,
    overlay: Overlay | None = None,
) -> str:
    ov = overlay if overlay is not None else Overlay(overlay_path)
    orig_size = os.path.getsize(orig_pck)
    if orig_size != ov.orig_size:
        raise ValueError(
            f"original PCK size mismatch ({orig_size} != {ov.orig_size})"
        )
    orig_crc = compute_crc32_file(orig_pck)
    if orig_crc != ov.orig_crc32:
        raise ValueError(
            f"original PCK CRC mismatch ({orig_crc:08x} != {ov.orig_crc32:08x})"
        )
    gap = ov.file_base - len(ov.prefix) - len(ov.dir_blob)
    if gap < 0:
        raise ValueError("overlay file_base is before directory end")
    expected_size = ov.orig_size + ov.tail_len
    out_abs = os.path.abspath(out_path)
    os.makedirs(os.path.dirname(out_abs), exist_ok=True)
    tmp = out_abs + f".tmp.{os.getpid()}"
    try:
        with open(tmp, "wb") as dst, open(orig_pck, "rb") as src:
            dst.write(ov.prefix)
            dst.write(ov.dir_blob)
            _write_zeros(dst, gap)
            src.seek(ov.file_base)
            left = orig_size - ov.file_base
            while left > 0:
                chunk = src.read(min(left, 1 << 20))
                if not chunk:
                    raise ValueError("original PCK ended early while building merged PCK")
                dst.write(chunk)
                left -= len(chunk)
            dst.write(ov.tail)
        if os.path.getsize(tmp) != expected_size:
            raise ValueError(
                f"merged PCK size mismatch ({os.path.getsize(tmp)} != {expected_size})"
            )
        os.replace(tmp, out_abs)
    except Exception:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass
        raise
    return out_abs


def _stage_dir_for(cache_dir: str, game_dir: str, overlay: Overlay) -> str:
    tag = hashlib.sha1(os.path.abspath(game_dir).lower().encode("utf-8")).hexdigest()[:8]
    return os.path.join(
        cache_dir,
        f"stage-{overlay.orig_crc32:08x}-{overlay.pack_id:016x}-{tag}",
    )


def _link_or_copy(src: str, dst: str) -> None:
    try:
        os.link(src, dst)
    except OSError:
        shutil.copy2(src, dst)


def _file_matches(src: str, dst: str) -> bool:
    try:
        if not os.path.isfile(dst):
            return False
        if os.path.samefile(src, dst):
            return True
        return (
            os.path.getsize(src) == os.path.getsize(dst)
            and os.path.getmtime(src) == os.path.getmtime(dst)
        )
    except OSError:
        return False


def _stage_game_dir(game_dir: str, stage_dir: str, merged_pck: str) -> None:
    os.makedirs(stage_dir, exist_ok=True)
    for root, _dirs, files in os.walk(game_dir):
        rel = os.path.relpath(root, game_dir)
        dst_root = stage_dir if rel == "." else os.path.join(stage_dir, rel)
        os.makedirs(dst_root, exist_ok=True)
        for fn in files:
            if rel == "." and fn.lower() == "killdozer_simulator.pck":
                continue
            src = os.path.join(root, fn)
            dst = os.path.join(dst_root, fn)
            if _file_matches(src, dst):
                continue
            if os.path.lexists(dst):
                try:
                    os.remove(dst)
                except OSError:
                    pass
            _link_or_copy(src, dst)
    pck_dst = os.path.join(stage_dir, "killdozer_simulator.pck")
    if os.path.lexists(pck_dst):
        try:
            if (
                os.path.samefile(merged_pck, pck_dst)
                and os.path.getsize(pck_dst) == os.path.getsize(merged_pck)
            ):
                return
        except OSError:
            pass
        try:
            os.remove(pck_dst)
        except OSError:
            pass
    _link_or_copy(merged_pck, pck_dst)


def _run_game(
    game_bin: str,
    game_args: list[str],
    env: dict[str, str],
    cwd: str | None = None,
) -> int:
    run_cwd = cwd or os.path.dirname(game_bin)
    if os.name == "nt":
        try:
            return subprocess.call([game_bin] + list(game_args), cwd=run_cwd, env=env)
        except OSError as e:
            raise SystemExit(f"[kdmod] failed to launch {game_bin}: {e}")
    os.chdir(run_cwd)
    os.execvpe(game_bin, [game_bin] + list(game_args), env)
    return 0


def mod_id_from_name(name: str) -> str:
    n = os.path.basename(name)
    if n.lower().endswith(".kdp"):
        n = n[:-4]
    return n


def list_installed_mods(mods_dir: str) -> list[tuple[str, str]]:
    if not os.path.isdir(mods_dir):
        return []
    out = []
    for fn in sorted(os.listdir(mods_dir)):
        if fn.startswith(".") or not fn.lower().endswith(".kdp"):
            continue
        p = os.path.join(mods_dir, fn)
        if os.path.isfile(p):
            out.append((fn[:-4], p))
    return out


def resolve_mod_path(name: str, mods_dir: str) -> str:
    # Explicit paths or paths relative to cwd are allowed.
    if os.path.isfile(name) and name.lower().endswith(".kdp"):
        return os.path.abspath(name)
    base = mod_id_from_name(name)
    p = os.path.join(mods_dir, base + ".kdp")
    if os.path.isfile(p):
        return os.path.abspath(p)
    raise SystemExit(f"[kdmod] mod not found: {name} (looked for {p})")


def current_selection(mods_dir: str, config_path: str) -> list[tuple[str, str]]:
    installed = list_installed_mods(mods_dir)
    if os.path.isfile(config_path):
        names = []
        with open(config_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                names.append(line)
        selected = []
        seen = set()
        for name in names:
            mid = mod_id_from_name(name)
            if mid in seen:
                raise SystemExit(f"[kdmod] duplicate mod in {config_path}: {mid}")
            seen.add(mid)
            selected.append((mid, resolve_mod_path(name, mods_dir)))
        return selected
    return installed


def write_config(config_path: str, names: list[str]) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(config_path)), exist_ok=True)
    lines = [
        "# Killdozer mod load order: one mod id (mods/<id>.kdp) per line.",
        "# Earlier lines load first; later mods merge on top in order.",
        "",
    ]
    lines.extend(names)
    tmp = config_path + f".tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(tmp, config_path)


# ---------------------------------------------------------------------------
# Cached composition
# ---------------------------------------------------------------------------

def compose_cached(
    mods: list[tuple[str, str]],
    orig_pck: str,
    cache_dir: str,
    force: bool = False,
) -> tuple[str, dict, bool]:
    if not os.path.isfile(orig_pck):
        raise SystemExit(f"[kdmod] original game PCK not found: {orig_pck}")
    orig_size = os.path.getsize(orig_pck)
    orig_crc = compute_crc32_file(orig_pck)
    key_src = {
        "orig_size": orig_size,
        "orig_crc32": orig_crc,
        "mods": [(n, sha256_file(p)) for n, p in mods],
    }
    key = hashlib.sha256(
        json.dumps(key_src, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:32]
    ov_dir = os.path.join(cache_dir, "overlays")
    out_path = os.path.join(ov_dir, key + ".kdp")
    meta_path = os.path.join(ov_dir, key + ".json")
    if not force and os.path.isfile(out_path) and os.path.isfile(meta_path):
        try:
            with open(meta_path, "r", encoding="utf-8") as f:
                report = json.load(f)
            if report.get("orig_crc32") == orig_crc and report.get("orig_size") == orig_size:
                report["cache_key"] = key
                return out_path, report, True
        except Exception:
            pass
    os.makedirs(ov_dir, exist_ok=True)
    reader = PckReader(orig_pck)
    _, report = compose_overlays(reader, orig_crc, mods, out_path)
    report["cache_key"] = key
    report["mods"] = [
        {"name": n, "path": os.path.basename(p), "sha256": sha256_file(p)}
        for n, p in mods
    ]
    report["combined_overlay"] = out_path
    tmp = meta_path + f".tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=1)
        f.write("\n")
    os.replace(tmp, meta_path)
    return out_path, report, False


def print_report(report: dict, cache_hit: bool, stream=None) -> None:
    stream = stream or sys.stderr
    names = [m["name"] for m in report.get("mods", [])]
    print(
        f"[kdmod] {'cached' if cache_hit else 'composed'} overlay for "
        f"{len(names)} mod(s): {', '.join(names)}",
        file=stream,
    )
    print(
        f"[kdmod] changed={report.get('changed_count', 0)} "
        f"added={report.get('added_count', 0)} entries={report.get('total_entries', 0)} "
        f"pack_id={report.get('pack_id', 0):016x}",
        file=stream,
    )
    for path, rules in report.get("rules", {}).items():
        who = ", ".join(report.get("owners", {}).get(path, []))
        print(f"[kdmod]   merged {path} ({', '.join(rules)}): {who}", file=stream)


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def cmd_list(args, root: str, mods_dir: str, config_path: str) -> int:
    installed = list_installed_mods(mods_dir)
    selected = current_selection(mods_dir, config_path)
    sel_ids = [mid for mid, _p in selected]
    print(f"mods dir: {mods_dir}")
    print(f"config:   {config_path}{'' if os.path.isfile(config_path) else ' (absent: all mods enabled in filename order)'}")
    if not installed:
        print("no .kdp mods installed")
        return 0
    for mid, path in installed:
        if mid in sel_ids:
            status = f"enabled #{sel_ids.index(mid) + 1}"
        else:
            status = "disabled"
        print(f"  {mid:24s} {status:14s} {os.path.getsize(path):>9d} bytes  {path}")
    return 0


def _installed_ids(mods_dir: str) -> set[str]:
    return {mid for mid, _p in list_installed_mods(mods_dir)}


def cmd_enable(args, root: str, mods_dir: str, config_path: str) -> int:
    if not os.path.isdir(mods_dir):
        os.makedirs(mods_dir, exist_ok=True)
    installed = _installed_ids(mods_dir)
    current = [mid for mid, _p in current_selection(mods_dir, config_path)]
    for raw in args.names:
        mid = mod_id_from_name(raw)
        if mid not in installed:
            raise SystemExit(f"[kdmod] no such installed mod: {mid} (expected {os.path.join(mods_dir, mid + '.kdp')})")
        if mid not in current:
            current.append(mid)
    write_config(config_path, current)
    print(f"[kdmod] enabled: {', '.join(current) if current else '(none)'}")
    return 0


def cmd_disable(args, root: str, mods_dir: str, config_path: str) -> int:
    current = [mid for mid, _p in current_selection(mods_dir, config_path)]
    for raw in args.names:
        mid = mod_id_from_name(raw)
        if mid in current:
            current.remove(mid)
        else:
            print(f"[kdmod] mod is not currently enabled: {mid}")
    write_config(config_path, current)
    print(f"[kdmod] enabled: {', '.join(current) if current else '(none)'}")
    return 0


def cmd_order(args, root: str, mods_dir: str, config_path: str) -> int:
    installed = _installed_ids(mods_dir)
    names = [mod_id_from_name(x) for x in args.names]
    for mid in names:
        if mid not in installed:
            raise SystemExit(f"[kdmod] no such installed mod: {mid}")
    if len(set(names)) != len(names):
        raise SystemExit("[kdmod] duplicate mod id in order")
    write_config(config_path, names)
    print(f"[kdmod] load order: {', '.join(names) if names else '(none)'}")
    return 0


def cmd_install(args, root: str, mods_dir: str, config_path: str) -> int:
    src = os.path.abspath(args.path)
    if not os.path.isfile(src):
        raise SystemExit(f"[kdmod] mod overlay not found: {src}")
    # Validate the overlay can be parsed before installing it.
    try:
        Overlay(src)
    except Exception as e:
        raise SystemExit(f"[kdmod] not a valid .kdp overlay: {e}")
    name = args.name or os.path.splitext(os.path.basename(src))[0]
    mid = mod_id_from_name(name)
    if not mid or mid in (".", "..") or "/" in mid or "\\" in mid:
        raise SystemExit(f"[kdmod] invalid mod name: {name}")
    os.makedirs(mods_dir, exist_ok=True)
    dst = os.path.join(mods_dir, mid + ".kdp")
    shutil.copy2(src, dst)
    if os.path.isfile(config_path):
        current = [m for m, _p in current_selection(mods_dir, config_path) if m != mid]
        current.append(mid)
        write_config(config_path, current)
    print(f"[kdmod] installed {mid} -> {dst}")
    return 0


def _orig_pck_for(args, game_dir: str) -> str:
    if args.orig_pck:
        return os.path.abspath(os.path.expanduser(args.orig_pck))
    env = os.environ.get("KD_MOD_ORIG_PCK")
    if env:
        return os.path.abspath(os.path.expanduser(env))
    return os.path.join(game_dir, "killdozer_simulator.pck")


def cmd_compose(args, root: str, mods_dir: str, config_path: str, cache_dir: str, game_dir: str) -> int:
    mods = current_selection(mods_dir, config_path)
    if not mods:
        raise SystemExit("[kdmod] no mods enabled")
    orig_pck = _orig_pck_for(args, game_dir)
    out_path, report, hit = compose_cached(mods, orig_pck, cache_dir, force=args.force)
    print_report(report, hit, sys.stdout)
    print(f"[kdmod] combined overlay: {out_path}")
    if args.out:
        dst = os.path.abspath(args.out)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(out_path, dst)
        print(f"[kdmod] wrote: {dst}")
    return 0


def cmd_launch(args, root: str, mods_dir: str, config_path: str, cache_dir: str, game_dir: str) -> int:
    game_args = list(args.game_args)
    steam_bin, game_args = take_steam_game_arg(game_args)
    game_bin = (
        steam_bin
        or args.game_bin
        or os.environ.get("KILLDOZER_BIN")
        or default_game_bin(game_dir)
    )
    game_bin = os.path.abspath(os.path.expanduser(str(game_bin).strip('"')))
    executable_ok = os.path.isfile(game_bin) and (
        os.name == "nt" or os.access(game_bin, os.X_OK)
    )
    if not executable_ok:
        raise SystemExit(
            f"[kdmod] game executable not found or not executable: {game_bin}\n"
            "Set KILLDOZER_GAME_DIR or KILLDOZER_BIN to your install."
        )
    game_dir = os.path.dirname(game_bin)
    mods = current_selection(mods_dir, config_path)
    env = os.environ.copy()
    if not mods:
        if args.verbose:
            print("[kdmod] no mods enabled; launching unmodified game", file=sys.stderr)
        return _run_game(game_bin, game_args, env)
    orig_pck = _orig_pck_for(args, game_dir)
    out_path, report, hit = compose_cached(mods, orig_pck, cache_dir, force=args.force)
    if args.verbose or os.environ.get("KDMOD_VERBOSE"):
        print_report(report, hit, sys.stderr)
    if os.name == "nt":
        try:
            ov = Overlay(out_path)
            merged = merged_pck_path(cache_dir, ov)
            expected = ov.orig_size + ov.tail_len
            if not (os.path.isfile(merged) and os.path.getsize(merged) == expected):
                build_merged_pck(orig_pck, out_path, merged, overlay=ov)
            stage_dir = _stage_dir_for(cache_dir, game_dir, ov)
            _stage_game_dir(game_dir, stage_dir, merged)
            stage_bin = os.path.join(stage_dir, os.path.basename(game_bin))
            if not os.path.isfile(stage_bin):
                raise ValueError(f"staged game executable missing: {stage_bin}")
            if args.verbose:
                print(f"[kdmod] Windows staged launch: {stage_bin}", file=sys.stderr)
            return _run_game(stage_bin, game_args, env, cwd=stage_dir)
        except Exception as e:
            print(f"[kdmod] {e}; launching unmodified game", file=sys.stderr)
            return _run_game(game_bin, game_args, env)
    lib = (
        args.loader_lib
        or os.environ.get("KDMOD_PRELOAD_LIB")
        or os.path.join(root, "libkdmod_preload.so")
    )
    lib = os.path.abspath(os.path.expanduser(lib))
    if not os.path.isfile(lib):
        raise SystemExit(
            f"[kdmod] preload shim not found: {lib}\n"
            "Build it or set KDMOD_PRELOAD_LIB."
        )
    old_preload = env.get("LD_PRELOAD", "")
    env["LD_PRELOAD"] = lib + (":" + old_preload if old_preload else "")
    env["KD_MOD_OVERLAY"] = out_path
    env["KD_MOD_CACHE_DIR"] = os.path.abspath(cache_dir)
    if args.verbose and "KD_MOD_DEBUG" not in env:
        env["KD_MOD_DEBUG"] = "1"
    return _run_game(game_bin, game_args, env)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="kdmod",
        description="Killdozer Simulator generic multi-mod sideload launcher/composer",
    )
    ap.add_argument("--root", default=None,
                    help="loader package/repo root (default: auto-detect)")
    ap.add_argument("--cache-dir", default=None,
                    help="composed overlay + merged PCK cache directory")
    ap.add_argument("--mods-dir", default=None,
                    help="directory containing <id>.kdp mod overlays")
    ap.add_argument("--config", default=None,
                    help="mod selection/order config (default: <root>/mods.cfg)")
    ap.add_argument("--orig-pck", default=None,
                    help="override path to the pristine game killdozer_simulator.pck")
    ap.add_argument("--game-dir", default=None,
                    help="override KILLDOZER SIMULATOR install directory")
    ap.add_argument("--verbose", "-v", action="store_true")
    sub = ap.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("launch", aliases=["run"], help="compose mods and launch the game")
    p_run.add_argument("--game-bin", default=None)
    p_run.add_argument("--loader-lib", default=None)
    p_run.add_argument("--force", action="store_true", help="ignore cached composed overlay")

    p_comp = sub.add_parser("compose", help="compose enabled mods into a combined overlay")
    p_comp.add_argument("--out", default=None, help="copy combined overlay to this path")
    p_comp.add_argument("--force", action="store_true", help="ignore cached composed overlay")

    sub.add_parser("list", aliases=["status"], help="list installed mods and selection")

    p_en = sub.add_parser("enable", help="enable mods (append to mods.cfg)")
    p_en.add_argument("names", nargs="+")
    p_dis = sub.add_parser("disable", help="disable mods in mods.cfg")
    p_dis.add_argument("names", nargs="+")
    p_ord = sub.add_parser("order", help="set exact mod load order in mods.cfg")
    p_ord.add_argument("names", nargs="*")
    p_inst = sub.add_parser("install", help="install a .kdp overlay into mods/")
    p_inst.add_argument("path")
    p_inst.add_argument("--name", default=None)
    return ap


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    game_args: list[str] = []
    if "--" in raw:
        idx = raw.index("--")
        game_args = raw[idx + 1:]
        raw = raw[:idx]
    ap = build_parser()
    args = ap.parse_args(raw)
    args.game_args = game_args

    root = os.path.abspath(os.path.expanduser(args.root)) if args.root else detect_root(__file__)
    mods_dir = os.path.abspath(os.path.expanduser(
        args.mods_dir or os.environ.get("KDMOD_MODS_DIR") or os.path.join(root, "mods")
    ))
    config_path = os.path.abspath(os.path.expanduser(
        args.config or os.environ.get("KDMOD_CONFIG") or os.path.join(root, "mods.cfg")
    ))
    cache_dir = os.path.abspath(os.path.expanduser(args.cache_dir)) if args.cache_dir else default_cache_dir()
    game_dir = os.path.abspath(os.path.expanduser(
        args.game_dir or os.environ.get("KILLDOZER_GAME_DIR") or default_game_dir()
    ))
    args.orig_pck = args.orig_pck or os.environ.get("KD_MOD_ORIG_PCK") or None

    cmd = args.command
    if cmd in ("launch", "run"):
        return cmd_launch(args, root, mods_dir, config_path, cache_dir, game_dir)
    if cmd == "compose":
        return cmd_compose(args, root, mods_dir, config_path, cache_dir, game_dir)
    if cmd in ("list", "status"):
        return cmd_list(args, root, mods_dir, config_path)
    if cmd == "enable":
        return cmd_enable(args, root, mods_dir, config_path)
    if cmd == "disable":
        return cmd_disable(args, root, mods_dir, config_path)
    if cmd == "order":
        return cmd_order(args, root, mods_dir, config_path)
    if cmd == "install":
        return cmd_install(args, root, mods_dir, config_path)
    ap.error("unknown command")


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except MergeConflict as e:
        print(f"[kdmod] merge conflict: {e}", file=sys.stderr)
        raise SystemExit(2)
    except ValueError as e:
        print(f"[kdmod] error: {e}", file=sys.stderr)
        raise SystemExit(2)
