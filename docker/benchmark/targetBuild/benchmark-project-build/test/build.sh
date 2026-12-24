#!/bin/bash
set -euo pipefail

CC_BIN="${CC:-clang}"
CXX_BIN="${CXX:-clang++}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SRC="$SCRIPT_DIR/test.c"

echo "[test-build] pwd=$(pwd)" >&2
echo "[test-build] source=$SRC" >&2
echo "[test-build] CC=$CC_BIN" >&2
echo "[test-build] CXX=$CXX_BIN" >&2
echo "[test-build] CFLAGS=${CFLAGS:-}" >&2
echo "[test-build] CXXFLAGS=${CXXFLAGS:-}" >&2
echo "[test-build] LDFLAGS=${LDFLAGS:-}" >&2

rm -f test test.o

read -r -a CFLAGS_ARRAY <<< "${CFLAGS:-}"
read -r -a LDFLAGS_ARRAY <<< "${LDFLAGS:-}"

####################################################################
# 1. Compile
####################################################################
echo "[test-build] compile command:" >&2

printf '  %q' "$CC_BIN" >&2
printf ' %q' "${CFLAGS_ARRAY[@]}" >&2
printf ' %q %q %q\n' -c "$SRC" -o test.o >&2

"$CC_BIN" \
    "${CFLAGS_ARRAY[@]}" \
    -c "$SRC" \
    -o test.o

if [ ! -f test.o ]; then
    echo "[test-build] ERROR: test.o was not created" >&2
    exit 1
fi

####################################################################
# 2. Final link
####################################################################
echo "[test-build] link command:" >&2

printf '  %q' "$CC_BIN" >&2
printf ' %q' "${CFLAGS_ARRAY[@]}" >&2
printf ' %q' test.o >&2
if [ "${#LDFLAGS_ARRAY[@]}" -gt 0 ]; then
    printf ' %q' "${LDFLAGS_ARRAY[@]}" >&2
fi
printf ' %q %q\n' -o test >&2

"$CC_BIN" \
    "${CFLAGS_ARRAY[@]}" \
    test.o \
    "${LDFLAGS_ARRAY[@]}" \
    -o test

if [ ! -x test ]; then
    echo "[test-build] ERROR: test binary was not created" >&2
    exit 1
fi

echo "[test-build] created $(pwd)/test" >&2