#!/usr/bin/env bash
# Builds libopenconnect for Windows x64 and gathers everything that must ship
# with it into out/. Run in an MSYS2 UCRT64 shell, after setup.sh. See README.md.
set -euo pipefail
. "$(dirname "$0")/common.sh"
require_ucrt64

VERSION=9.21
COMMIT=8b702bf2dbaf11302ed98629214b1df5d50a12aa
REPO=https://gitlab.com/openconnect/openconnect.git
# Linked statically into the DLLs we build: C runtime start-up code and libgcc.
STATIC_RUNTIME="mingw-w64-ucrt-x86_64-crt mingw-w64-ucrt-x86_64-headers mingw-w64-ucrt-x86_64-gcc"

rm -rf "$work" "$out"
mkdir -p "$work/sources" "$out/bin" "$out/licenses/openconnect" "$out/licenses/gnutls" "$out/source"

# --- The installed packages must be the locked ones --------------------------

# Every installed MinGW package must be a locked one, and the other way round:
# an extra package could supply a header or a static library unnoticed.
diff <(pacman -Q | sed -n 's/^\(mingw-w64-ucrt-x86_64-[^ ]*\) \(.*\)$/\1-\2-any.pkg.tar.zst/p' | sort) \
    <(cut -d' ' -f3 "$here/packages.lock" | sort) ||
    die "the installed MinGW packages (<) are not those in packages.lock (>); run setup.sh"

# The rest of MSYS2 must be exactly the pinned base (base-packages.txt, from the
# archive in base.lock) plus the build tools in tools.lock, each at that
# version. An MSYS2 installed some other way fails here; base.sh makes one.
diff <(pacman -Q | grep -v '^mingw-w64-' | sed 's/ /-/' | sort) \
    <({ cat "$here/base-packages.txt" &&
        cut -d' ' -f3 "$here/tools.lock" | sed -E 's/-(x86_64|any)\.pkg\.tar\.zst$//'; } | sort) ||
    die "the installed MSYS packages (<) are not the pinned base and tools (>); install with base.sh and setup.sh"

# Sets version, pkgfile and pkgsha for an installed MinGW package.
locked() {
    version=$(pacman -Q "$1" | cut -d' ' -f2) || die "$1 is not installed; run setup.sh"
    pkgfile=$1-$version-any.pkg.tar.zst
    pkgsha=$(locked_sha packages.lock "$pkgfile")
}

# --- GnuTLS, built from source or reused from an earlier build ---------------

"$here/gnutls.sh"
# A build reused from an earlier run is recorded as such, and tests/approve.sh
# will not mark the output shippable.
if [ -e "$work/gnutls-built-in-this-run" ]; then gnutls_built=true; else gnutls_built=false; fi
# What configure decided when the library was built, checked on every run.
grep -q '^#define DISABLE_SYSTEM_CONFIG 1$' "$gnutls/build-info/config.h" ||
    die "GnuTLS was built with a system configuration file"
! grep -q '^#define ENABLE_PKCS11' "$gnutls/build-info/config.h" ||
    die "GnuTLS was built with PKCS#11 support"
gnutls_sha=$(locked_sha sources.lock "$GNUTLS_TARBALL")
[ "$(sha256 "$gnutls/$GNUTLS_TARBALL")" = "$gnutls_sha" ] ||
    die "$GNUTLS_TARBALL does not have the SHA-256 in sources.lock"
cp "$gnutls/$GNUTLS_TARBALL" "$out/source/"
tar -xf "$gnutls/$GNUTLS_TARBALL" -C "$out/licenses/gnutls" --strip-components=1 \
    "gnutls-$GNUTLS_VERSION/COPYING" "gnutls-$GNUTLS_VERSION/COPYING.LESSERv2"

# --- OpenConnect: the tag must still point at the pinned commit --------------

git init --quiet --bare "$work/git"
git -C "$work/git" fetch --quiet --depth 1 "$REPO" "refs/tags/v$VERSION"
fetched=$(git -C "$work/git" rev-parse "FETCH_HEAD^{commit}")
[ "$fetched" = "$COMMIT" ] || die "tag v$VERSION is $fetched, expected $COMMIT"

archive=openconnect-$VERSION.tar.gz
git -C "$work/git" -c core.autocrlf=false archive \
    --prefix="openconnect-$VERSION/" -o "$out/source/$archive" "$COMMIT"

# The recipe itself ships with the source: the LGPL asks for the scripts that
# control the build. That is this whole folder, patches, keys and lists
# included, without what a build leaves behind in it.
#
# In a checkout, only the files git tracks are copied, so nothing left lying in
# the folder can end up in the output. Outside one, which is where someone
# rebuilding from a shipped recipe is, the folder is all there is.
mkdir -p "$out/source/recipe"
repo_git() {
    git -c safe.directory='*' -C "$here" "$@"
}
if repo_git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    repo_git ls-files -z | tar -C "$here" --null -T - -cf - | tar -C "$out/source/recipe" -xf -
    # On GitHub the commit being built; elsewhere the one checked out.
    commit=${GITHUB_SHA:-$(repo_git rev-parse HEAD)}
else
    tar -C "$here" -cf - --exclude=./cache --exclude=./work --exclude=./out . | tar -C "$out/source/recipe" -xf -
    commit=unknown
fi

# --- Build it, from the archive and patches that ship ------------------------

tar -xzf "$out/source/$archive" -C "$work"
cd "$work/openconnect-$VERSION"
for p in "$out"/source/recipe/patches/openconnect/*.patch; do
    patch -p1 <"$p"
done
# The tree that is about to be built must hold the fix that stops the library
# closing file descriptor 0. On Windows the fault does nothing, so no run-time
# test can show the fix there; the Linux and macOS workflows run one.
if ! grep -qF 'vpninfo->cmd_fd_write = -1;' library.c; then
    echo "error: library.c does not initialise cmd_fd_write; the patch was not applied" >&2
    exit 1
fi
grep -qF 'vpninfo->no_external_auth = 1;' library.c ||
    die "library.c does not turn off the single sign-on offer; the patch was not applied"
grep -qF 'vpninfo->urlpath ? strdup(vpninfo->urlpath) : NULL' auth.c ||
    die "auth.c still copies a null path for a host-scan tag; the patch was not applied"
./autogen.sh
# -ffile-prefix-map keeps this folder's path out of the DLL.
# No external-browser login: no browser to start, and with the HKDF check
# answered "no" no HPKE, so a gateway's single sign-on form fails at once
# instead of the library listening on a local port for a browser.
PKG_CONFIG_PATH=$gnutls/lib/pkgconfig ./configure \
    --with-gnutls --without-lz4 --disable-nls --disable-docs \
    --without-libproxy --without-stoken --without-libpskc --without-libpcsclite \
    --without-external-browser --with-vpnc-script=vpnc-script-win.js \
    ac_cv_func_gnutls_hkdf_expand=no \
    CFLAGS="-O2 -ffile-prefix-map=$(cygpath -m "$work")=."
! grep -q '^#define HAVE_P11KIT' config.h || die "OpenConnect was configured with PKCS#11 support"
! grep -qE '^#define (HAVE_HPKE_SUPPORT|DEFAULT_EXTERNAL_BROWSER)' config.h ||
    die "OpenConnect was configured with the external-browser login"
make -j"$(nproc)" libopenconnect.la
cp .libs/libopenconnect-5.dll "$out/bin/"
cp COPYING.LGPL "$out/licenses/openconnect/"

# See the same check in gnutls.sh.
included=$(find . -name '*.Plo' -exec cat {} +)
grep -q '/include/windows\.h' <<<"$included" || die "the compiler's dependency files are missing"
! grep -q '/ddk/' <<<"$included" || die "a DDK header is compiled in; review the headers entry in licences.txt"
cd "$here"

# --- Dependencies: follow the import tables, starting from our DLL -----------

collect_dlls "$out/bin" libopenconnect-5.dll "$gnutls/bin" "$PREFIX/bin" >"$work/dlls.list"
declare -A files_of
gnutls_files=""
while read -r name dir; do
    if [ "$dir" = "$gnutls/bin" ]; then
        gnutls_files+="$name "
    else
        files_of[$(pacman -Qqo "$dir/$name")]+="$name "
    fi
done <"$work/dlls.list"

# dlls.txt is the list of DLLs we expect, each with the reason it is needed.
diff <(ls "$out/bin") <(grep -v '^#' "$here/dlls.txt" | awk 'NF { print $1 }' | sort) ||
    die "the DLLs in the output (<) are not those in dlls.txt (>)"

# --- Per MSYS2 package: licence, licence text and source ---------------------

# Sets pkgbase, srcfile and srcsha: the MSYS2 source package the installed
# binary was built from, which must be listed in sources.lock.
locked_source() {
    pkgbase=$(sed -n '/^%BASE%$/{n;p}' "/var/lib/pacman/local/$pkg-$version/desc")
    [ -n "$pkgbase" ] || die "cannot tell which source package $pkg was built from"
    srcfile=$pkgbase-$version.src.tar.zst
    srcsha=$(locked_sha sources.lock "$srcfile")
}

# Downloads that source package into out/source, and checks it against
# sources.lock and against the signature of an MSYS2 packager.
#
# One an earlier run kept in cache/sources is used instead of a download, and
# checked the same way, so nothing kept there can change what is built.
fetch_source() {
    local kept=$here/cache/sources
    if [ -f "$kept/$srcfile" ] && [ -f "$kept/$srcfile.sig" ]; then
        cp "$kept/$srcfile" "$kept/$srcfile.sig" "$work/sources/"
    else
        curl -fsSL -o "$work/sources/$srcfile" "$SOURCES/$srcfile" &&
            curl -fsSL -o "$work/sources/$srcfile.sig" "$SOURCES/$srcfile.sig" ||
            die "cannot download the source of $pkg from $SOURCES/$srcfile"
    fi
    [ "$(sha256 "$work/sources/$srcfile")" = "$srcsha" ] ||
        die "$srcfile does not have the SHA-256 in sources.lock"
    gpg --homedir "$work/gnupg" --no-permission-warning --batch --quiet --verify \
        "$work/sources/$srcfile.sig" "$work/sources/$srcfile" ||
        die "the signature of $srcfile is not from an MSYS2 packager"
    mkdir -p "$kept"
    cp "$work/sources/$srcfile" "$work/sources/$srcfile.sig" "$kept/"
    mv "$work/sources/$srcfile" "$out/source/"
}

# Copies a package's licence text to out/licenses: the files the package
# installed or, if it installed none, those at the top of its upstream source.
copy_licence_text() {
    local dest=$out/licenses/$pkg f inner
    mkdir -p "$dest"
    while read -r f; do
        mkdir -p "$(dirname "$dest/${f#"$PREFIX"/share/licenses/*/}")"
        cp "$f" "$dest/${f#"$PREFIX"/share/licenses/*/}"
    done < <(pacman -Qlq "$pkg" | grep "^$PREFIX/share/licenses/.*[^/]\$" || true)
    [ -z "$(ls -A "$dest")" ] || return 0

    [ -f "$out/source/$srcfile" ] || die "$pkg installs no licence text"
    mkdir -p "$work/unpacked/$pkg"
    tar -xf "$out/source/$srcfile" -C "$work/unpacked/$pkg"
    for inner in "$work/unpacked/$pkg"/*/*.tar.*; do
        case $inner in *.sig | *.asc) continue ;; esac
        tar -xf "$inner" -C "$dest" --strip-components=1 --wildcards --no-wildcards-match-slash \
            '*/COPYING*' '*/LICEN[CS]E*' 2>/dev/null || true # either pattern may match nothing
    done
    [ -n "$(ls -A "$dest")" ] || die "no licence text found for $pkg in $srcfile"
}

# Prints the licence we use a component under, which licences.txt must name.
elected_licence() {
    local licence
    licence=$(awk -v p="$1" '$1 == p { sub(/^[^ ]+ +/, ""); print }' "$here/licences.txt")
    [ -n "$licence" ] || die "$1 is not in licences.txt; review its licence before it ships"
    echo "$licence"
}

json_files() {
    local sep="" name
    for name in "$@"; do
        printf '%s\n        {"name": "bin/%s", "sha256": "%s"}' "$sep" "$name" "$(sha256 "$out/bin/$name")"
        sep=,
    done
}

# MSYS2's packager keys, in a keyring of our own: pacman's is not always readable.
mkdir "$work/gnupg"
gpg --homedir "$work/gnupg" --no-permission-warning --batch --quiet \
    --import /usr/share/pacman/keyrings/msys2.gpg

components=""
for pkg in $(printf '%s\n' "${!files_of[@]}" | sort) $STATIC_RUNTIME; do
    locked "$pkg"
    licence=$(elected_licence "$pkg")
    declared=$(LC_ALL=C pacman -Qi "$pkg" | sed -n 's/^Licenses *: //p' | sed 's/spdx://g; s/   */, /g')

    locked_source
    if [ -n "${files_of[$pkg]:-}" ]; then
        fetch_source
        # shellcheck disable=SC2086 # the file list is split on purpose
        detail=$(printf '"source": {"pkgbase": "%s", "file": "source/%s", "url": "%s", "sha256": "%s"},\n      "files": [%s\n      ]' \
            "$pkgbase" "$srcfile" "$SOURCES/$srcfile" "$srcsha" "$(json_files ${files_of[$pkg]})")
    else
        # The static runtime's source is recorded but not shipped.
        detail=$(printf '"source": {"pkgbase": "%s", "shipped": false, "url": "%s", "sha256": "%s"},\n      "linked": "statically, into the DLLs built from source"' \
            "$pkgbase" "$SOURCES/$srcfile" "$srcsha")
    fi
    copy_licence_text

    components+=$(
        cat <<EOF
,
    {
      "name": "$pkg",
      "origin": "MSYS2 package",
      "version": "$version",
      "licence": "$licence",
      "licence_declared": "$declared",
      "licence_text": "licenses/$pkg/",
      "package": {"file": "$pkgfile", "url": "$MINGW_PACKAGES/$pkgfile", "sha256": "$pkgsha"},
      $detail
    }
EOF
    )
done

# json_list <file>...: the names as a JSON list.
json_list() {
    local list
    list=$(printf '"%s", ' "$@")
    echo "[${list%, }]"
}
openconnect_patches=$(cd "$out" && json_list source/recipe/patches/openconnect/*.patch)
gnutls_patches=$(cd "$out" && json_list source/recipe/patches/gnutls/*.patch)
# shellcheck disable=SC2086 # the file list is split on purpose
cat >"$out/manifest.json" <<EOF
{
  "target": "x86_64-w64-mingw32 (MSYS2 UCRT64)",
  "shippable": false,
  "blockers": ["The tests in the Native library (Windows) workflow have not passed on this output."],
  "recipe": {
    "repository": "https://github.com/Nima-Hs/ubc-vpn",
    "commit": "$commit",
    "files": "source/recipe/"
  },
  "components": [
    {
      "name": "openconnect",
      "origin": "built from source",
      "version": "$VERSION",
      "licence": "LGPL-2.1-only",
      "licence_text": "licenses/openconnect/",
      "source": {
        "repository": "$REPO",
        "commit": "$COMMIT",
        "archive": "source/$archive",
        "sha256": "$(sha256 "$out/source/$archive")",
        "patches": $openconnect_patches
      },
      "files": [$(json_files libopenconnect-5.dll)
      ]
    },
    {
      "name": "gnutls",
      "origin": "built from source",
      "version": "$GNUTLS_VERSION",
      "licence": "$(elected_licence gnutls)",
      "licence_text": "licenses/gnutls/",
      "built_in_this_run": $gnutls_built,
      "source": {
        "file": "source/$GNUTLS_TARBALL",
        "url": "$GNUTLS_URL",
        "sha256": "$gnutls_sha",
        "patches": $gnutls_patches
      },
      "files": [$(json_files $gnutls_files)
      ]
    }$components
  ]
}
EOF

# Every MSYS2 package of the build environment, build tools included.
pacman -Q >"$out/build-packages.txt"

echo "Built $out:"
ls -l "$out/bin" "$out/source"
