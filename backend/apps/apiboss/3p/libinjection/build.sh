#!/bin/bash
# Rebuilds libinjection.wasm from the upstream source. Needed only to upgrade libinjection.
# Needs git, and a clang and wasm-ld which support wasm32 - set CLANG and WASM_LD if they aren't on the PATH.
set -euo pipefail
VERSION=v4.0.3
COMMIT=40946c5c6a0800a6d6c77d829635e66a6353a934

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT

git clone -q --depth 1 --branch $VERSION https://github.com/libinjection/libinjection.git "$WORK/src" 2>/dev/null
if [ "$(git -C "$WORK/src" rev-parse HEAD)" != "$COMMIT" ]; then echo "$VERSION is not commit $COMMIT" >&2; exit 1; fi

mkdir "$WORK/include"
for header in assert ctype stdio stdlib string; do echo '#include "libc.h"' > "$WORK/include/$header.h"; done

"${CLANG:-clang}" --target=wasm32 -O2 -ffreestanding -fno-builtin -nostdlibinc -Wall -Werror \
    -I"$WORK/include" -I"$DIR" -I"$WORK/src/src" -c "$DIR/wasm.c" -o "$WORK/libinjection.o"
"${WASM_LD:-wasm-ld}" --no-entry --strip-all --fatal-warnings --export=__heap_base "$WORK/libinjection.o" -o "$DIR/libinjection.wasm"

cp "$WORK/src/COPYING" "$DIR/COPYING"
echo "Built $DIR/libinjection.wasm from libinjection $VERSION"
