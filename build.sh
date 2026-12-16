#!/usr/bin/env bash
# Build the generic Killdozer modloader LD_PRELOAD shim.
set -euo pipefail

ROOT="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
CC_BIN="${CC:-gcc}"

"$CC_BIN" -shared -fPIC -O2 -Wall -Wextra "$ROOT/kdmod_preload.c" \
  -o "$ROOT/libkdmod_preload.so" -ldl
chmod 755 "$ROOT/libkdmod_preload.so"
echo "[kdmod] built $ROOT/libkdmod_preload.so"
