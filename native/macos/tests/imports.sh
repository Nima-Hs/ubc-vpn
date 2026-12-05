#!/usr/bin/env bash
# Shows that check-imports.sh stops a library that imports a function newer
# than the oldest macOS, and passes one that does not.
#
#   native/macos/tests/imports.sh
#
# The library that must fail calls strchrnul, which macOS has only from 15.4,
# through a declaration of its own, as a configure test would: the compiler
# then has no availability to check and imports the function as an ordinary,
# strong symbol, which dyld cannot find on macOS 14.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
check=$here/../check-imports.sh
# shellcheck source=../versions.env
. "$here/../versions.env"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failed=0
fail() {
    echo "FAIL: $*" >&2
    failed=1
}

build() { # <name> <C source>
    mkdir -p "$work/$1"
    printf '%s\n' "$2" > "$work/$1/lib.c"
    xcrun clang -dynamiclib -mmacosx-version-min="$MACOS_MIN" -O2 \
        -install_name "@rpath/lib$1.1.dylib" \
        -o "$work/$1/lib$1.1.dylib" "$work/$1/lib.c"
}

build old '#include <string.h>
size_t old_length(const char *s) { return strlen(s); }'
build new 'char *strchrnul(const char *, int);
char *new_end(const char *s) { return strchrnul(s, 0); }'

# The library must really import strchrnul, strongly, or the test proves
# nothing.
if ! nm -m "$work/new/libnew.1.dylib" | grep -qE '^ *\(undefined\) external _strchrnul \(from libSystem\)$'; then
    nm -m "$work/new/libnew.1.dylib" >&2
    fail "the test library does not import strchrnul strongly"
fi

if bash "$check" "$MACOS_MIN" "$work/old/libold.1.dylib"; then
    echo "RAN: a library that imports only what macOS $MACOS_MIN has passes"
else
    fail "a library that imports only strlen was refused"
fi

if bash "$check" "$MACOS_MIN" "$work/new/libnew.1.dylib" 2> "$work/new/errors"; then
    fail "a library that imports strchrnul passed"
elif grep -q strchrnul "$work/new/errors"; then
    sed 's/^/    /' "$work/new/errors"
    echo "RAN: a library that imports strchrnul is refused, by name"
else
    cat "$work/new/errors" >&2
    fail "a library that imports strchrnul was refused, but not for strchrnul"
fi

# Both together: the new one still fails when it is not the only one.
if bash "$check" "$MACOS_MIN" "$work/old/libold.1.dylib" "$work/new/libnew.1.dylib" 2> /dev/null; then
    fail "two libraries, one of which imports strchrnul, passed"
else
    echo "RAN: one bad library among good ones is refused"
fi

[ "$failed" = 0 ]
echo "All passed."
