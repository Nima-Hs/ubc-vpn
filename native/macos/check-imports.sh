#!/usr/bin/env bash
# Fails unless every function and variable the given libraries import from
# macOS exists on the oldest macOS they support, by the SDK's own word.
#
#   native/macos/check-imports.sh <macos-version> <library>...
#
# A library that calls a function newer than <macos-version> fails to load
# there: dyld stops on the missing symbol. The compiler catches most such
# calls (build.sh sets -Werror=unguarded-availability-new), but not one made
# through a declaration of the library's own, such as the one a configure
# test or a replacement header writes. So this asks the compiler again, for
# each symbol the finished library imports: it compiles a reference to each,
# with the SDK's headers and the oldest version as the deployment target.
# The SDK marks each function and variable Apple added with the version it
# came in, and the compiler refuses one newer than the target. A symbol with
# no declaration in the headers below fails too, unless it is in the short
# list after them.
#
# Imports from the other libraries in the same folder are not checked here:
# bundle.sh checks those libraries themselves.
set -euo pipefail

[ $# -ge 2 ] || {
    echo "Usage: $0 <macos-version> <library>..." >&2
    exit 2
}
min=$1
shift

# Symbols that the compiler and its runtime use and no header declares, each
# in macOS long before 14: the stack protector, thread-local variables, the
# large-stack probe, C++ static destructors, and the _FORTIFY_SOURCE checked
# copies, which the headers reach through compiler builtins.
undeclared=" ___stack_chk_fail ___stack_chk_guard __tlv_bootstrap ___chkstk_darwin ___cxa_atexit
    ___memcpy_chk ___memmove_chk ___memset_chk ___strcpy_chk ___strncpy_chk ___strcat_chk
    ___strncat_chk ___stpcpy_chk ___sprintf_chk ___snprintf_chk ___vsprintf_chk
    ___vsnprintf_chk "
# One space between names, and around the list, so a name matches only whole.
undeclared=" $(echo $undeclared) "

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

: > "$work/imports"
for lib in "$@"; do
    dir=$(dirname "$lib")
    nm -m "$lib" > "$work/nm"
    # Every undefined symbol must be read: one in a form this does not know
    # stops the check instead of passing unchecked.
    while IFS= read -r line; do
        if [[ $line =~ ^\ *\(undefined\)\ (weak\ )?external\ ([^ ]+)\ \(from\ ([^\)]+)\)$ ]]; then
            symbol=${BASH_REMATCH[2]} from=${BASH_REMATCH[3]}
            if compgen -G "$dir/$from.*dylib" > /dev/null; then
                continue
            fi
            printf '%s %s %s\n' "${lib##*/}" "$symbol" "$from" >> "$work/imports"
        else
            echo "FAIL: ${lib##*/}: an undefined symbol this cannot read: $line" >&2
            exit 1
        fi
    done < <(grep '(undefined)' "$work/nm" || true)
done

count=$(wc -l < "$work/imports" | tr -d ' ')
[ "$count" -gt 0 ] || {
    echo "FAIL: the libraries import nothing from macOS, which cannot be right" >&2
    exit 1
}

{
    cat <<'EOF'
#define __STDC_WANT_LIB_EXT1__ 1
#include <arpa/inet.h>
#include <assert.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <iconv.h>
#include <langinfo.h>
#include <locale.h>
#include <math.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <pwd.h>
#include <runetype.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/random.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>
#include <wctype.h>
#include <xlocale.h>
#include <zlib.h>
#include <libxml/HTMLparser.h>
#include <libxml/HTMLtree.h>
#include <libxml/parser.h>
#include <libxml/tree.h>
#include <libxml/uri.h>
#include <libxml/xmlmemory.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

void ubc_vpn_imports(void);
void ubc_vpn_imports(void) {
    static const void *volatile sink;
EOF
    # The C name: the symbol without its leading underscore and without a
    # variant suffix such as $DARWIN_EXTSN, which names the same function.
    cut -d' ' -f2 "$work/imports" | sort -u | while IFS= read -r symbol; do
        case $undeclared in *" $symbol "*) continue ;; esac
        name=${symbol#_}
        name=${name%%\$*}
        printf '    sink = (const void *)&%s;\n' "$name"
    done | sort -u
    echo '}'
} > "$work/imports.c"

sdk=$(xcrun --show-sdk-path)
if ! xcrun clang -fsyntax-only -x c -std=c11 -mmacosx-version-min="$min" \
    -Werror=unguarded-availability -Werror=unguarded-availability-new \
    -Werror=implicit-function-declaration -ferror-limit=0 \
    -I"$sdk/usr/include/libxml2" "$work/imports.c" 2> "$work/errors"; then
    grep -E 'error:' "$work/errors" | sed 's/^[^:]*:[0-9]*:[0-9]*: //' | sort -u >&2
    echo "FAIL: the libraries import the symbols above, which macOS $min does not have or the SDK does not declare." >&2
    echo "Which library imports them:" >&2
    sed -n "s/^[^']*error: [^']*'\([A-Za-z0-9_]*\)'.*/\1/p" "$work/errors" | sort -u | while IFS= read -r name; do
        awk -v s="_$name" '$2 == s || index($2, s "$") == 1' "$work/imports"
    done | sort -u | sed 's/^/    /' >&2
    exit 1
fi
echo "Every one of the $count symbols the libraries import from macOS is in macOS $min."
