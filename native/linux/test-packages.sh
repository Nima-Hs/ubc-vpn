#!/usr/bin/env bash
# Installs packages that CI needs, at pinned versions, from a dated snapshot
# of the Ubuntu archive: ocserv for the native Linux workflow's probe and the
# engine's ocserv tests (crates/engine/tests/ocserv/start.sh), and the D-Bus
# headers and pkg-config that building the command-line client on Linux
# needs (its keyring links the system's libdbus-1 at run time), the ar, tar
# and xz that fpm writes the Linux .deb with, rpm, whose rpmbuild the Linux
# installer workflow builds the .rpm with, and gnome-keyring, the real Secret
# Service that workflow tests the installed client against
# (packaging/linux/tests/keyring-session.sh). It is a test tool only: never
# shipped, and never linked into anything that ships.
#
# Only for a throwaway CI runner on Ubuntu 22.04 or 24.04: it fetches
# package lists as root and installs packages. Never run it on a machine
# that is kept.
#
# Usage: test-packages.sh <folder> <package>...
#   <folder> is a scratch folder for the snapshot's source list. Each
#   package must be one pinned below for the runner's Ubuntu release.
#   TEST_PACKAGES_CACHE, if set, is the folder that keeps the package lists
#   and packages between runs; otherwise they are kept in <folder>.
set -euo pipefail

# Everything comes from a dated snapshot, one per Ubuntu release, and each
# package at exactly the version pinned for the runner's release.
# libdbus-1-dev needs the system's libdbus-1-3 at its own version: if the
# runner's image has another, apt stops, and that release's snapshot and
# pins are moved together. The images of the two releases take security
# updates on different days, so each release has its own date. Ubuntu
# 22.04's image took libdbus-1-3 1.12.20-2ubuntu4.3 (a security update) in
# December 2026; 24.04's still has 1.14.10-4ubuntu4.1.
declare -A APT_SNAPSHOT_FOR=(
    [jammy]=20261213T000000Z
    [noble]=20261011T000000Z
)
declare -A PINNED_jammy=(
    [ocserv]=1.1.3-1
    [pkg-config]=0.29.2-1ubuntu3
    [libdbus-1-dev]=1.12.20-2ubuntu4.3
    [rpm]=4.17.0+dfsg1-4build1
    # The packaging tools, below.
    [binutils]=2.38-4ubuntu2.14
    [binutils-common]=2.38-4ubuntu2.14
    [binutils-x86-64-linux-gnu]=2.38-4ubuntu2.14
    [libbinutils]=2.38-4ubuntu2.14
    [libctf0]=2.38-4ubuntu2.14
    [libctf-nobfd0]=2.38-4ubuntu2.14
    [tar]=1.34+dfsg-1ubuntu0.1.22.04.7
    [xz-utils]=5.2.5-2ubuntu1.2
    [liblzma5]=5.2.5-2ubuntu1.2
    [liblzma-dev]=5.2.5-2ubuntu1.2
)
declare -A PINNED_noble=(
    [pkg-config]=1.8.1-2build1
    [libdbus-1-dev]=1.14.10-4ubuntu4.1
    [gnome-keyring]=46.1-2ubuntu0.2
)
# The packaging tools: the ar (binutils), tar and xz (xz-utils) that fpm
# writes the Linux .deb with, and the libraries of theirs that do the work
# (liblzma5 compresses for xz). Each binutils package needs the others at
# its own version, so all are pinned, and liblzma-dev, which the runner's
# image has, needs liblzma5 at its own. The runner's image may hold newer
# copies than the snapshot, so these, and only these, may be downgraded to
# their pins: they are asked for alone, apt may download no other package
# and remove none, and each must be at its pin afterwards.
declare -A PACKAGING_TOOLS=(
    [binutils]=1 [binutils-common]=1 [binutils-x86-64-linux-gnu]=1 [libbinutils]=1
    [libctf0]=1 [libctf-nobfd0]=1 [tar]=1 [xz-utils]=1 [liblzma5]=1 [liblzma-dev]=1
)
# The snapshot's release file for each suite, as fetched from it. A dated
# snapshot never changes, so the lists must start from exactly these:
# genuine, signed lists from another date are refused too.
declare -A RELEASE_SHA256=(
    [jammy]=c14060cd8c6d625874dfcb9523a35a395bf4865c28b6b6a82569ef326fe92dc6
    [jammy-updates]=1327553a4d165753554f336313a682811902aa5e3461c431bca049369c61d0d6
    [jammy-security]=dcdc38470b65c1b19b58e40170a0b61b727a98c67c971c58a85d64d6504f495b
    [noble]=cdb2f31d809f589719a53c6ad15f255b27569c4059542ada282aaa21b8e164b0
    [noble-updates]=e90154c79048da9dce495b64850efa9a549500fe24caf5278f286b508f4d08fe
    [noble-security]=e9f1574afc6e08e0f5cdce41515bcede1907fa1c92194d54f79e356905ce2d43
)

fail() { echo "error: $*" >&2; exit 1; }
[ $# -ge 2 ] || fail "usage: test-packages.sh <folder> <package>..."
dir=$(cd "$1" && pwd)
shift
codename=$(sed -n 's/^DISTRIB_CODENAME=//p' /etc/lsb-release)
case "$codename" in
    jammy | noble) ;;
    *) fail "this is not Ubuntu 22.04 or 24.04" ;;
esac
declare -n PINNED="PINNED_$codename"
wanted=()
for package in "$@"; do
    [ -n "${PINNED[$package]:-}" ] || fail "$package is not a pinned test package on $codename"
    wanted+=("$package=${PINNED[$package]}")
done
tools=0
for package in "$@"; do
    [ -z "${PACKAGING_TOOLS[$package]:-}" ] || tools=$((tools + 1))
done
install_opts=()
if [ "$tools" -gt 0 ]; then
    [ "$tools" = $# ] || fail "ask for the packaging tools alone, not with other packages"
    install_opts=(--allow-downgrades --no-remove)
    for package in "$@"; do
        before=$(dpkg-query -W -f '${Version}' "$package" 2>/dev/null || true)
        if [ -z "$before" ]; then
            change="to be installed"
        elif [ "$before" = "${PINNED[$package]}" ]; then
            change="already at its pin"
        elif dpkg --compare-versions "$before" gt "${PINNED[$package]}"; then
            change="newer than its pin, to be downgraded"
        else
            change="older than its pin, to be upgraded"
        fi
        echo "$package: the runner has ${before:-none}, pinned ${PINNED[$package]}: $change"
    done
fi


# Only the snapshot is asked: the machine's own sources are set aside for
# these commands, apt must download nothing from anywhere else, and the
# snapshot's lists must be signed by the Ubuntu archive key.
keyring=/usr/share/keyrings/ubuntu-archive-keyring.gpg
[ -r "$keyring" ] || fail "$keyring is missing"
snapshot_url="https://snapshot.ubuntu.com/ubuntu/${APT_SNAPSHOT_FOR[$codename]}"
suites=("$codename" "$codename-updates" "$codename-security")
sources="$dir/snapshot.list"
for suite in "${suites[@]}"; do
    echo "deb [signed-by=$keyring] $snapshot_url $suite main universe"
done > "$sources"

# What apt fetches is kept in a folder of its own, which CI saves with
# actions/cache and restores in later runs (TEST_PACKAGES_CACHE): the
# snapshot's signed package lists and the packages they list. Then a run
# needs nothing from the snapshot, which is down now and then for hours.
# Nothing in the folder is trusted: on every run the lists' signatures are
# checked again, and every package against the signed lists, whether it was
# just downloaded or restored. Anything that does not match stops the
# script; it is never fetched again in its place.
cache=${TEST_PACKAGES_CACHE:-$dir/cache}
lists="$cache/lists"
debs="$cache/debs"

# The folder must hold only real folders and regular files with one name
# each. A symbolic link could show the checks one file and apt another, or
# hide files from the checks altogether, and a hard link could make the
# change of owner below reach a file outside the folder. Everything must
# also be the runner's own and open to it: a folder it cannot read would
# hide its files from the checks, which run as the runner, but not from
# apt, which runs as root. Anything else stops the script; it is not
# deleted and fetched again, so that a tampered cache is seen.
check_cache() {
    local folder odd
    for folder in "$cache" "$lists" "$debs"; do
        [ ! -L "$folder" ] || fail "$folder in the cache is a symbolic link, not a folder"
        [ ! -e "$folder" ] || [ -d "$folder" ] || fail "$folder in the cache is not a folder"
    done
    [ -d "$cache" ] || return 0
    odd=$(sudo find -P "$cache" -mindepth 1 ! -type f ! -type d -print -quit)
    [ -z "$odd" ] || fail "$odd in the cache is neither a regular file nor a folder"
    odd=$(sudo find -P "$cache" -type f -links +1 -print -quit)
    [ -z "$odd" ] || fail "$odd in the cache has more than one name (a hard link)"
    odd=$(sudo find -P "$cache" \( ! -user "$(id -u)" -o -type d ! -perm -u=rwx -o -type f ! -perm -u=r \) -print -quit)
    [ -z "$odd" ] || fail "$odd in the cache is not the runner's own, or not open to it"
}
check_cache
# apt's folders for unfinished downloads are emptied, so that nothing apt
# could read goes unchecked.
sudo rm -rf "$lists/partial" "$debs/partial"
mkdir -p "$lists/partial" "$debs/partial"
work=$(mktemp -d "$dir/work.XXXXXX")
mkdir -p "$work/empty/partial"
apt_opts=(-o "Dir::Etc::sourcelist=$sources" -o "Dir::Etc::sourceparts=-"
    -o "Dir::State::lists=$lists/" -o "Dir::Cache::pkgcache=" -o "Dir::Cache::srcpkgcache="
    -o "Acquire::Languages=none" -o "Acquire::IndexTargets::deb::CNF::DefaultEnabled=false"
    -o "Acquire::GzipIndexes=false")
# When the snapshot must be asked, it may be failing for a while: apt
# retries each download and gives up on a stalled one, an index it cannot
# fetch is an error rather than a warning, and each network step as a whole
# is tried up to six times over about eight minutes. What may be installed,
# and from where, is checked the same on every try.
apt_opts+=(-o "Acquire::Retries=5" -o "Acquire::http::Timeout=30" -o "Acquire::https::Timeout=30"
    -o "APT::Update::Error-Mode=any")
TRIES=6
retry() {
    local attempt wait
    for attempt in $(seq "$TRIES"); do
        if "$@"; then
            return 0
        fi
        if [ "$attempt" -lt "$TRIES" ]; then
            wait=$((attempt < 5 ? attempt * 30 : 180))
            echo "try $attempt of $TRIES failed; trying again in $wait seconds" >&2
            sleep "$wait"
        fi
    done
    fail "the snapshot could not be reached after $TRIES tries: $*"
}

# Makes the folder the runner's own, so that it can be checked and saved.
own_cache() {
    sudo rm -f "$lists/lock" "$debs/lock"
    sudo chown -R "$(id -u):$(id -g)" "$cache"
}

# Whether every file in the lists is one the snapshot signed: each suite's
# InRelease has a good signature by the archive key and names that suite,
# and every other file has the size and SHA-256 that its suite's InRelease
# gives for its path. Only the signed part of an InRelease is read.
list_prefix=$(sed 's|^https://||; s|/|_|g' <<<"$snapshot_url")
verify_lists() {
    local suite release status file name path size hash matched
    local -A checked=()
    for suite in "${suites[@]}"; do
        release="$lists/${list_prefix}_dists_${suite}_InRelease"
        [ -f "$release" ] || { echo "the lists have no InRelease for $suite" >&2; return 1; }
        [ "$(sha256sum "$release" | cut -d ' ' -f 1)" = "${RELEASE_SHA256[$suite]}" ] ||
            { echo "$release is not the snapshot's release file pinned in this script" >&2; return 1; }
        rm -f "$work/$suite.Release"
        status=$(gpgv --status-fd 1 --keyring "$keyring" --output "$work/$suite.Release" "$release" 2>/dev/null || true)
        if ! grep -q '^\[GNUPG:\] GOODSIG ' <<<"$status" || grep -q '^\[GNUPG:\] BADSIG ' <<<"$status"; then
            echo "$release is not signed by the Ubuntu archive key" >&2
            return 1
        fi
        grep -qx "Suite: $suite" "$work/$suite.Release" || { echo "$release is not for $suite" >&2; return 1; }
    done
    # Read into a file first, so that a folder find cannot read stops the
    # check instead of leaving nothing to check.
    find -P "$lists" -type f -print0 > "$work/list-files" ||
        { echo "the lists folder $lists could not be read" >&2; return 1; }
    while IFS= read -r -d '' file; do
        name=${file#"$lists/"}
        matched=
        for suite in "${suites[@]}"; do
            [[ $name == "${list_prefix}_dists_${suite}_"* ]] || continue
            path=${name#"${list_prefix}_dists_${suite}_"}
            if [ "$path" = InRelease ]; then
                matched=1
            else
                path=${path//_//}
                size=$(stat -c %s "$file")
                hash=$(sha256sum "$file" | cut -d ' ' -f 1)
                if awk -v h="$hash" -v s="$size" -v p="$path" '
                    /^[^ ]/ { section = $0 }
                    section == "SHA256:" && $1 == h && $2 == s && $3 == p { ok = 1 }
                    END { exit !ok }' "$work/$suite.Release"; then
                    matched=1
                    [[ $path != */Packages ]] || checked[$suite]=1
                fi
            fi
            break
        done
        [ -n "$matched" ] || { echo "$name in the lists is not one the snapshot signed" >&2; return 1; }
    done < "$work/list-files"
    for suite in "${suites[@]}"; do
        [ -n "${checked[$suite]:-}" ] || { echo "the lists hold no checked package list for $suite" >&2; return 1; }
    done
}

# The size and SHA-256 that the checked lists give for the package at a
# path in the archive, one line for each different pair.
signed_entry() {
    awk -v path="$1" 'BEGIN { RS = "" }
        index($0 "\n", "\nFilename: " path "\n") {
            size = sha256 = ""
            n = split($0, field, "\n")
            for (i = 1; i <= n; i++) {
                if (field[i] ~ /^Size: /) size = substr(field[i], 7)
                if (field[i] ~ /^SHA256: /) sha256 = substr(field[i], 9)
            }
            print size, sha256
        }' "$lists"/*_Packages | sort -u
}

# Whether every package asked for is already installed at its pinned
# version, so that apt has nothing to download.
all_in_place() {
    local package
    for package in "$@"; do
        [ "$(dpkg-query -W -f '${Version}' "$package" 2>/dev/null)" = "${PINNED[$package]}" ] || return 1
    done
}

export DEBIAN_FRONTEND=noninteractive
# Fetches the snapshot's lists into an empty folder and checks them.
fetch_lists() {
    sudo find "$lists" -mindepth 1 -delete
    mkdir -p "$lists/partial"
    sudo apt-get "${apt_opts[@]}" update || return 1
    own_cache
    rm -rf "$lists/partial"
    mkdir "$lists/partial"
    verify_lists
}
if [ -f "$cache/lists.ok" ]; then
    verify_lists || fail "the cached lists in $lists are not the snapshot's signed lists"
    echo "Package lists: already in $cache, signatures checked again; the snapshot was not asked"
else
    retry fetch_lists
    touch "$cache/lists.ok"
    echo "Package lists: fetched from $snapshot_url, signatures checked"
fi

# What apt would download, with each package's size and hash from the signed
# lists. Listed as if nothing were downloaded yet, so that every package is
# checked, cached or not. An empty list, with packages still to install,
# means something is wrong with the lists.
# If apt cannot, its whole plan is shown, such as what it would remove.
plan=$(sudo apt-get "${apt_opts[@]}" -o "Dir::Cache::archives=$work/empty/" install -y \
    --no-install-recommends "${install_opts[@]}" --print-uris "${wanted[@]}") ||
    { echo "$plan" >&2; fail "apt cannot install the pinned packages as asked"; }
listing=$(grep "^'" <<<"$plan" || true)
uris=$(cut -d "'" -f 2 <<<"$listing")
[ -n "$uris" ] || all_in_place "$@" || fail "apt would download nothing, yet not every package is installed"
echo "Packages to download:"
echo "${listing:-(none)}"
stray=$(grep -v "^$snapshot_url/" <<<"$uris" || true)
[ -z "$stray" ] || fail "these packages are not from the snapshot: $stray"
# With the packaging tools, which may be downgraded, nothing else may change.
if [ "$tools" -gt 0 ] && [ -n "$listing" ]; then
    while read -r _ name _ _; do
        [ -n "${PACKAGING_TOOLS[${name%%_*}]:-}" ] ||
            fail "apt would also download ${name%%_*}, which is not a packaging tool"
    done <<<"$listing"
fi

if [ -n "$listing" ]; then
    missing=0
    while read -r _ name _ _; do
        [ -f "$debs/$name" ] || missing=1
    done <<<"$listing"
    if [ "$missing" = 1 ]; then
        retry sudo apt-get "${apt_opts[@]}" -o "Dir::Cache::archives=$debs/" install -y \
            --no-install-recommends "${install_opts[@]}" --download-only "${wanted[@]}"
        own_cache
        echo "Packages: downloaded from $snapshot_url"
    else
        echo "Packages: already in $cache; the snapshot was not asked"
    fi
    # apt prints only an MD5 sum here, so each package's size and SHA-256
    # are read from the checked lists, by the path apt would fetch it from.
    # Every entry for that path must agree. apt writes some characters of
    # the path as %XX, which are decoded first.
    hex='\x'
    while read -r uri name size _; do
        uri=${uri//\'/}
        path=${uri#"$snapshot_url/"}
        path=$(printf '%b' "${path//%/$hex}")
        expected=$(signed_entry "$path")
        [ -n "$expected" ] && [ "$(wc -l <<<"$expected")" = 1 ] ||
            fail "the signed lists give no single size and SHA-256 for $name"
        read -r want_size want_sha256 <<<"$expected"
        [ -n "$want_sha256" ] && [ "$want_size" = "$size" ] ||
            fail "the signed lists give no single size and SHA-256 for $name"
        file="$debs/$name"
        [ -f "$file" ] || fail "$name was not downloaded"
        [ "$(stat -c %s "$file")" = "$want_size" ] && [ "$(sha256sum "$file" | cut -d ' ' -f 1)" = "$want_sha256" ] ||
            fail "$name is not the package the snapshot's signed lists give"
        echo "$name: size and SHA-256 match the signed lists ($want_sha256)"
    done <<<"$listing"
fi

# A package with a service would start it, with the package's own settings:
# ocserv's listens on every address at port 443. A policy-rc.d that refuses
# every start keeps any of them from ever running; it is removed once the
# packages are in. Only the packages checked above are installed: apt may
# download nothing here.
own_cache
check_cache
[ ! -e /usr/sbin/policy-rc.d ] || fail "/usr/sbin/policy-rc.d is already there"
printf '#!/bin/sh\nexit 101\n' | sudo tee /usr/sbin/policy-rc.d > /dev/null
sudo chmod 755 /usr/sbin/policy-rc.d
sudo apt-get "${apt_opts[@]}" -o "Dir::Cache::archives=$debs/" install -y --no-install-recommends \
    "${install_opts[@]}" --no-download "${wanted[@]}"
sudo rm /usr/sbin/policy-rc.d
own_cache
rm -rf "$work" "$lists/partial" "$debs/partial"

for package in "$@"; do
    installed=$(dpkg-query -W -f '${Version}' "$package")
    [ "$installed" = "${PINNED[$package]}" ] ||
        fail "$package $installed is installed, not ${PINNED[$package]}"
    echo "$package $installed from $snapshot_url"
done
