# Killdozer Simulator Modloader (v1.1.0)

A generic, non-destructive multi-mod sideload manager and overlay composer for
**KILLDOZER SIMULATOR**. It loads one or more `.kdp` mod overlays at the same time
without modifying the installed game PCK, and merges overlapping mod changes with
3-way merges rather than silently overwriting them.

## ⚠️ Disclaimer

This project is **100% vibe coded** and **100% the product of AI use**. It is an
unofficial fan tool. No ownership is claimed over KILLDOZER SIMULATOR, its code,
assets or names; all rights remain with their respective owners. If you own the
game, you are welcome to use this tool for private play. No game code or game
asset files are redistributed here.

## What it provides

- **Multi-mod loading:** enabled `.kdp` overlays are applied in load order onto the
  pristine game PCK. Identical changes are deduplicated; overlapping changes are
  merged safely or refused with a clear conflict error naming the file and mods.
- **Selection and ordering:** if `mods.cfg` does not exist, every `mods/*.kdp` is
  loaded in filename order. `enable`, `disable`, and `order` write `mods.cfg`
  (one mod id per line, earlier = loaded first); `install` copies a `.kdp` into
  `mods/` and enables it when `mods.cfg` exists. Delete `mods.cfg` to return to
  auto-loading all installed mods.
- **Non-destructive loader:**
  - **Windows 11 x64:** `run.bat` launches `kdmod.py`, which builds a merged PCK
    in the user cache and runs the game from a staging directory containing
    hardlinks (or copies) of the game files plus that merged PCK. The installed
    game files, including `killdozer_simulator.pck`, are never modified. No
    compiler is required.
  - **Linux x86_64:** `run.sh` launches the game through a small `LD_PRELOAD`
    shim that intercepts the game's `fopen64`/`open*` calls for
    `killdozer_simulator.pck` and redirects them to the cached merged PCK.
  - Both paths validate the original PCK size and CRC32 and fall back to an
    unmodified launch if the installed game build does not match.
- **Mod manager and composer CLI:** `kdmod.py` supports `launch`/`run`, `compose`,
  `list`/`status`, `enable`, `disable`, `order`, and `install`.
- **No runtime dependencies beyond Python 3:** `kdmod.py` uses only the Python
  standard library. `cryptography` is used automatically if installed for faster
  AES-256-CFB, otherwise a bundled pure-Python AES fallback is used.

## How it works

`run.sh` (Linux) or `run.bat` (Windows) invokes `kdmod.py launch`, which composes
the enabled overlays into a cached combined overlay and launches the game.

- **Linux:** the preload shim builds a merged PCK under `~/.cache/killdozer-mods/`
  (or `$XDG_CACHE_HOME/killdozer-mods/`), redirects the game's PCK open to it, and
  leaves the installed PCK untouched. Composed overlays are stored in
  `overlays/` beside it.
- **Windows:** `kdmod.py` builds the merged PCK under
  `%LOCALAPPDATA%\killdozer-mods\` and creates a `stage-...` directory next to it
  containing the game files plus the merged `killdozer_simulator.pck`. The staged
  `killdozer_simulator.exe` is launched and the original install is left untouched.
  Hardlinks avoid duplicating the game files on the same drive; if hardlinks are
  unavailable, files are copied into the cache once and reused.

Overlay composition applies these rules in load order:

- Identical file changes are deduplicated.
- `*.json` files (such as `assets/sounds/sounds.json`) are merged recursively as
  three-way JSON objects; conflicting values are refused.
- UTF-8 text files get a line-based three-way merge. Simultaneous additions at the
  same insertion point are combined in mod load order, and additive GDScript
  `const`/`var NAME := [..]` list literals are unioned.
- Other overlapping edits are **refused with a merge-conflict error** rather than
  overwritten. Use `disable` or `order` to resolve a conflict, or fix the mods'
  shared patches.
- Every merge decision is recorded in the cache metadata JSON next to the composed
  overlay and can be shown with `python3 kdmod.py -v compose`.

Mods that only add new files never conflict. For new mods, prefer adding new
scripts/assets and using narrow, additive hooks in shared files over replacing
whole functions.

### Requirements and limitations

- Windows 11 x64 (Linux x86_64 also supported).
- Python 3 at launch to compose cached overlays and run the launcher.
- `gcc` is only needed on Linux to build the optional `LD_PRELOAD` shim; the
  Windows launcher is pure Python and needs no build step or compiler.
- Built for KILLDOZER SIMULATOR v1.0.54 (original `killdozer_simulator.pck`:
  117,550,768 bytes, MD5 `78ff335314dc93cb00323ec8cfc25a25`). If the game updates,
  the loader detects the changed PCK and launches the game unmodified; rebuild the
  mod overlays against the new PCK to update them.
- Not compatible with Steam Workshop: the game's Workshop integration only shares
  sandbox towns and buildings (`map.json`/`building.json`) and has no code or mod
  loader.

## Build

Windows 11 needs no build step; `kdmod.py` and `run.bat` run directly with
Python 3.

On Linux, compile the `LD_PRELOAD` shim:

```bash
./build.sh
```

This compiles `kdmod_preload.c` into `libkdmod_preload.so` in the repository root
using `gcc`. `kdmod.py` and `run.sh` are already executable Python/shell scripts.

## Install / run

### Windows 11

Install one or more `.kdp` overlays and launch through the modloader:

```bat
py kdmod.py install C:\path\to\crotchshot.kdp
run.bat
```

Or copy a mod overlay directly into `mods\` (`mods\` is created on demand and is
gitignored):

```bat
mkdir mods
copy C:\path\to\my-mod.kdp mods\my-mod.kdp
run.bat
```

For Steam, open **KILLDOZER SIMULATOR → Properties → General → Launch Options**
and enter the absolute path to `run.bat` in quotes, followed by `%command%`:

```text
"C:\full\path\to\killdozer_simulator_modloader\run.bat" %command%
```

### Linux

Build the shim, install one or more `.kdp` overlays, and launch through the
modloader:

```bash
./build.sh
python3 kdmod.py install /path/to/crotchshot.kdp
./run.sh
```

Or copy a mod overlay directly into `mods/` (`mods/` is created on demand and is
gitignored):

```bash
mkdir -p mods
cp /path/to/my-mod.kdp mods/my-mod.kdp
./run.sh
```

For Steam, open **KILLDOZER SIMULATOR → Properties → General → Launch Options**
and enter the absolute path to `run.sh` in quotes, followed by `%command%`:

```text
"/full/path/to/killdozer_simulator_modloader/run.sh" %command%
```

On first launch (or after changing the enabled mod set), the launcher composes a
combined overlay and builds a merged PCK (~118 MB) in the cache. Later launches
reuse the cache. On Windows, the launcher also creates the hardlinked staging
directory next to the merged PCK; no files are written into the installed game
folder.

### Managing mods

Run the manager from the repository root (use `py kdmod.py` on Windows):

```bash
python3 kdmod.py list                          # show installed mods and load order
python3 kdmod.py install /path/to/newmod.kdp   # copy into mods/ (enable if mods.cfg exists)
python3 kdmod.py enable crotchshot
python3 kdmod.py disable crotchshot
python3 kdmod.py order crotchshot my-mod       # exact load order
python3 kdmod.py compose --out /tmp/combined.kdp
python3 kdmod.py -v compose                    # show merge rules and details
```

`mods.cfg` is the modloader's selection/order config, not a mod's in-game options
file. See each mod's README for its gameplay configuration (such as XP toggles).

To add a mod, build a `.kdp` overlay with its repository's builder (for example
the [Crotch Shot mod](https://github.com/Grokent/killdozer_simulator_crotch_shot)),
then drop it into `mods/<id>.kdp` or use `python3 kdmod.py install`. There is no
repository-shipped mod bundled here; bring your own `.kdp` overlays.

### Environment variables

- `KILLDOZER_GAME_DIR=/path/to/KILLDOZER SIMULATOR` — override the default Steam
  install path (Windows discovers Steam libraries via the registry and standard
  Steam folders; Linux uses the standard Steam path by default).
- `KILLDOZER_BIN=/path/to/game-executable` — override the executable (defaults to
  `killdozer_simulator.exe` on Windows and `killdozer_simulator.x86_64` on Linux).
- `KD_MOD_CACHE_DIR=/path` (or `KDMOD_CACHE_DIR`) — override the cache directory
  (defaults to `%LOCALAPPDATA%\killdozer-mods` on Windows and
  `$XDG_CACHE_HOME/killdozer-mods` or `~/.cache/killdozer-mods` on Linux).
- `KDMOD_MODS_DIR=/path` — override the mods directory.
- `KDMOD_CONFIG=/path/mods.cfg` — override the selection config path.
- `KD_MOD_ORIG_PCK=/path/to/killdozer_simulator.pck` — override the pristine PCK
  used for composition (defaults to the installed game PCK).
- `KDMOD_PYTHON=/path/to/python.exe` — Windows only; force the Python executable
  used by `run.bat` (otherwise `py -3`, then `python`, is used).
- `KD_MOD_DEBUG=1` — print Linux shim loading messages to stderr.
- `KDMOD_VERBOSE=1` or `python3 kdmod.py -v ...` — print merge/composition
  details.
- `KDMOD_PRELOAD_LIB=/path/to/libkdmod_preload.so` — Linux only; override the shim
  path.

## Layout

- `kdmod.py` — standard-library Python mod manager, overlay parser/writer, 3-way
  composer, Windows staging launcher, and Linux launcher.
- `kdmod_preload.c` — Linux `LD_PRELOAD` sideload shim source.
- `build.sh` — compiles `kdmod_preload.c` into `libkdmod_preload.so` (Linux).
- `run.sh` — Linux standalone and Steam launch wrapper for `kdmod.py launch`.
- `run.bat` — Windows 11 standalone and Steam launch wrapper for `kdmod.py launch`.
- `.gitignore` — ignores compiled shim, installed mods, config, and Python
  bytecode.
- `.gitattributes` — keeps `run.bat` CRLF and shell scripts LF.
- `LICENSE` — MIT license.

## License and credits

The modloader's own code is MIT licensed (see `LICENSE`). KILLDOZER SIMULATOR and
all related trademarks, code, and assets belong to their respective owners. This
is an unofficial, fan-made, AI-generated tool with no affiliation with or
endorsement from the game's developers. No game code or game asset files are
bundled in this repository.

Repository: <https://github.com/Grokent/killdozer_simulator_modloader>
