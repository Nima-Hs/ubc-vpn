#!/usr/bin/env bash
# Prototype only, never shipped: builds OpenSSL 3.5 LTS and libopenconnect
# 9.21 against it, into <work-dir>/prefix, to see whether the OpenSSL backend
# can keep our certificate rules. See test.sh.
#
#   native/openssl-proto/build.sh <linux|macos|windows> <work-dir>
#
# Windows: run in the pinned MSYS2's UCRT64 shell after native/windows/setup.sh.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=versions.env
. "$here/versions.env"
# The openconnect archive and commit the macOS build pins; the same 9.21.
# shellcheck source=../macos/versions.env
. "$here/../macos/versions.env"

os=${1:?usage: build.sh <linux|macos|windows> <work-dir>}
mkdir -p "${2:?usage: build.sh <linux|macos|windows> <work-dir>}"
work=$(cd "$2" && pwd)
prefix=$work/prefix
mkdir -p "$prefix" "$work/src" "$work/sources"

sha256() {
    if command -v sha256sum > /dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}
fetch() { # <url> <sha256>
    local file=$work/sources/${1##*/}
    [ -f "$file" ] || curl -fsSL --retry 3 -o "$file" "$1"
    [ "$(sha256 "$file")" = "$2" ] || {
        echo "error: ${1##*/} does not have the pinned SHA-256" >&2
        exit 1
    }
}

case $os in
    linux)
        target=linux-x86_64
        cflags=(-O2)
        jobs=$(nproc)
        ;;
    macos)
        target=darwin64-arm64-cc
        export DEVELOPER_DIR=$XCODE/Contents/Developer
        export MACOSX_DEPLOYMENT_TARGET=$MACOS_MIN
        cflags=(-O2 "-mmacosx-version-min=$MACOS_MIN" -Werror=unguarded-availability-new)
        jobs=$(sysctl -n hw.ncpu)
        ;;
    windows)
        target=mingw64
        cflags=(-O2)
        jobs=$(nproc)
        ;;
    *)
        echo "error: unknown system $os" >&2
        exit 2
        ;;
esac

# --- OpenSSL -------------------------------------------------------------------

# Shared libraries. Nothing is read at start-up and nothing is loaded at run
# time: no automatic configuration file (no-autoload-config), no loadable
# modules, engines or shared-object loader (no-module no-engine no-dso), and no
# key log (SSLKEYLOGFILE support is off by default; checked below). Unused
# protocols and the legacy provider are left out. The configuration folder is
# inside the prefix so the tests can plant files there.
fetch "$OPENSSL_URL" "$OPENSSL_SHA256"
rm -rf "$work/src/openssl-$OPENSSL_VERSION"
tar -xzf "$work/sources/${OPENSSL_URL##*/}" -C "$work/src"
(
    cd "$work/src/openssl-$OPENSSL_VERSION"
    perl Configure "$target" shared --prefix="$prefix" --libdir=lib --openssldir="$prefix/ssl" \
        no-autoload-config no-module no-engine no-dso no-legacy no-quic no-comp no-ssl3 \
        no-srp no-docs no-tests "${cflags[@]}"
    make -j"$jobs"
    make install_sw
)
conf=$prefix/include/openssl/configuration.h
# no-module and no-legacy leave no macro; they show as no modules installed.
for feature in AUTOLOAD_CONFIG ENGINE DYNAMIC_ENGINE DSO SSLKEYLOG; do
    grep -qE "^# *define OPENSSL_NO_$feature\b" "$conf" || {
        echo "error: OpenSSL was built with $feature" >&2
        exit 1
    }
done
if find "$prefix" -path "*ossl-modules*" -type f | grep .; then
    echo "error: OpenSSL installed loadable modules" >&2
    exit 1
fi
echo "OpenSSL $OPENSSL_VERSION: no autoload-config, engine, dso, sslkeylog or loadable modules"

# --- openconnect -----------------------------------------------------------------

fetch "$OPENCONNECT_URL" "$OPENCONNECT_SHA256"
rm -rf "$work/src/openconnect-$OPENCONNECT_VERSION"
tar -xzf "$work/sources/${OPENCONNECT_URL##*/}" -C "$work/src"
cd "$work/src/openconnect-$OPENCONNECT_VERSION"
for patch in "$here/../$os/patches/openconnect"/*.patch; do
    patch -p1 < "$patch"
done

export PKG_CONFIG_PATH=$prefix/lib/pkgconfig
extra=()
case $os in
    linux)
        export LDFLAGS="-Wl,-rpath,$prefix/lib"
        extra=(--with-vpnc-script=/nonexistent/vpnc-script)
        ;;
    macos)
        sdk=$(xcrun --show-sdk-path)
        export LDFLAGS="-mmacosx-version-min=$MACOS_MIN"
        extra=(--with-vpnc-script=/nonexistent/vpnc-script ac_cv_func_strchrnul=no
            LIBXML2_CFLAGS="-I$sdk/usr/include/libxml2" LIBXML2_LIBS=-lxml2)
        ;;
    windows)
        extra=(--with-vpnc-script=vpnc-script-win.js)
        ;;
esac
./configure --prefix="$prefix" --libdir="$prefix/lib" --enable-shared --disable-static \
    --with-openssl --without-gnutls --disable-nls --disable-docs \
    --without-libproxy --without-stoken --without-libpskc --without-libpcsclite \
    --without-lz4 --without-gssapi --without-external-browser \
    ac_cv_func_gnutls_hkdf_expand=no "${extra[@]}" CFLAGS="${cflags[*]}"
grep -E '^#define (OPENCONNECT_OPENSSL|OPENCONNECT_GNUTLS|HAVE_ENGINE|HAVE_HPKE_SUPPORT|DEFAULT_EXTERNAL_BROWSER)' config.h || true
grep -q '^#define OPENCONNECT_OPENSSL' config.h || {
    echo "error: openconnect was not configured for OpenSSL" >&2
    exit 1
}
# The library only, as the Windows build makes it: the command-line program
# would download a script on Windows.
make -j"$jobs" libopenconnect.la
make install-libLTLIBRARIES install-includeHEADERS install-pkgconfigDATA
