#!/usr/bin/env bash
# Tests packaging/macos/update.sh, the script that installs an update as root:
# what it refuses, and that it installs only its own checked copy, once the app
# has quit, and always removes that copy. Runs on any system with bash, macOS's
# bash 3.2 among them, as the user who runs it: the script's main runs in its
# own process with stand-ins for id, logger, installer, wc, ps, sudo, mktemp
# and the ownership check, and a data folder of its own, so it changes nothing outside its own
# temporary folder. tests/installer.sh runs the installed script for real, as
# root, on a macOS runner.
#
# Usage: packaging/macos/tests/update.sh
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd -P)
helper=$(cd "$here/.." && pwd -P)/update.sh
T=$(mktemp -d)
T=$(cd "$T" && pwd -P)
export T
failures=0
sleepers=
trap 'kill $sleepers 2> /dev/null || true; rm -rf "$T"' EXIT
mkdir "$T/data" "$T/user"

# Sourced after update.sh, so they take the place of what it defines and of the
# commands it runs by name. STUB_UID is the user it runs as, STUB_OPEN a folder
# others can change, STUB_APP the app's process and STUB_INSTALL_STATUS what
# the installer says.
cat > "$T/stubs.sh" <<'EOF'
DATA=$T/data
WAIT_SECONDS=2
id() { echo "${STUB_UID:-0}"; }
logger() { :; }
only_root_changes() { [ -d "$1" ] && [ "$1" != "${STUB_OPEN:-}" ]; }
wc() {
    local n
    n=$(command wc -c)
    echo "$((n))" > "$T/measured"
    echo "$n"
}
if ! command -v shasum > /dev/null; then shasum() { sha256sum "$3"; }; fi
# ps -o uid= -p <pid>: the app's user, STUB_APP_UID (501), as ps pads it, or
# no such process with STUB_NO_PROCESS.
ps() {
    [ "$1 $2 $3" = "-o uid= -p" ] || return 99
    [ -z "${STUB_NO_PROCESS:-}" ] || return 1
    echo "  ${STUB_APP_UID:-501}"
}
# sudo -n -u #<uid> <command>...: runs it as the app's user, who cannot read
# what is in $T/root, through a link or not. Any other user is refused.
sudo() {
    [ "$1 $2 $3" = "-n -u #${STUB_APP_UID:-501}" ] || return 99
    shift 3
    local last
    for last; do :; done
    case $(readlink -f -- "$last") in
        "$T/root/"*) echo "$last: Permission denied" >&2; return 1 ;;
    esac
    "$@"
}
# After the source's type is checked and before it is read, STUB_SWAP_TO is
# linked in its place, as a program of the user's could.
mktemp() {
    if [ -n "${STUB_SWAP_TO:-}" ]; then ln -sf "$STUB_SWAP_TO" "$STUB_SWAP_AT"; fi
    command mktemp "$@"
}
installer() {
    [ "$#" = 4 ] && [ "$1" = -pkg ] && [ "$3" = -target ] && [ "$4" = / ] || return 99
    echo "$2" > "$T/installed"
    cp "$2" "$T/installed.pkg"
    ls -ld "$(dirname "$2")" | cut -c1-10 > "$T/installed-mode"
    if [ -n "${STUB_APP:-}" ] && kill -0 "$STUB_APP" 2> /dev/null; then : > "$T/app-running"; fi
    return "${STUB_INSTALL_STATUS:-0}"
}
EOF

sha_of() { sha256sum "$1" | cut -d' ' -f1; }
# A process that is not this shell's child, so nothing leaves it a zombie
# that kill -0 still finds once it has ended.
detached() { "$@" > /dev/null 2>&1 & echo $!; }

pkg=$T/user/ubc-vpn-1.2.3-arm64.pkg
head -c 3000 /dev/urandom > "$pkg"
cp "$pkg" "$T/original.pkg"
size=3000
sha=$(sha_of "$pkg")
head -c 3000 /dev/urandom > "$T/user/other.pkg"
other_sha=$(sha_of "$T/user/other.pkg")
# The package, then a mebibyte more: its first <size> bytes have <sha>.
{ cat "$pkg"; head -c 1048576 /dev/zero; } > "$T/user/big.pkg"
ln -s "$pkg" "$T/user/link.pkg"

fail_check() {
    echo "FAIL: $*" >&2
    failures=$((failures + 1))
}

# <status> <about> <args>...: runs main with the stand-ins, in its own process,
# and checks its exit status, that it left nothing in the data folder, and
# that it installed only when it says so. NAME=value settings in STUB_* are
# taken from the environment.
run() {
    local want=$1 about=$2 got=0
    shift 2
    rm -f "$T/installed" "$T/installed.pkg" "$T/installed-mode" "$T/app-running" "$T/measured"
    bash -c '. "$1"; . "$2"; shift 2; main "$@"' run "$helper" "$T/stubs.sh" "$@" \
        > "$T/out" 2>&1 || got=$?
    if [ "$got" != "$want" ]; then
        fail_check "$about: exit $got, not $want"
        sed 's/^/    /' "$T/out" >&2
    elif [ -n "$(ls -A "$T/data")" ]; then
        fail_check "$about: left $(ls -A "$T/data") in the data folder"
        rm -rf "${T:?}/data/"*
    elif [ "$want" = 0 ] && [ ! -e "$T/installed" ]; then
        fail_check "$about: said it installed, and did not"
    elif [ "$want" != 0 ] && [ "$want" != 6 ] && [ -e "$T/installed" ]; then
        fail_check "$about: installed"
    elif [ -e "$T/measured" ] && [ "$(cat "$T/measured")" -gt $((size + 1)) ]; then
        fail_check "$about: copied $(cat "$T/measured") bytes, more than one past $size"
    else
        echo "ok: $about"
    fi
}

# --- What it installs ---------------------------------------------------------

app=$(detached sleep 1)
STUB_APP=$app run 0 "a good update, once the app has quit" "$pkg" "$size" "$sha" "$app"
if [ -e "$T/installed" ]; then
    case $(cat "$T/installed") in
        "$T/data/update."*/*) ;;
        *) fail_check "it installed from $(cat "$T/installed"), not its own folder" ;;
    esac
    cmp -s "$T/installed.pkg" "$pkg" || fail_check "it installed other bytes than the package"
    [ "$(cat "$T/installed-mode")" = drwx------ ] ||
        fail_check "its folder was $(cat "$T/installed-mode"), not root's alone"
    [ ! -e "$T/app-running" ] || fail_check "it installed while the app ran"
fi

STUB_INSTALL_STATUS=1 run 6 "the installer fails" "$pkg" "$size" "$sha" 99999

# --- What it refuses ----------------------------------------------------------

app=$(detached sleep 60)
sleepers="$sleepers $app"
STUB_APP=$app run 4 "an app that never quits" "$pkg" "$size" "$sha" "$app"

# The package changes while it waits, after the app checked it.
app=$(detached sh -c 'sleep 1; cp "$1" "$2.new"; mv "$2.new" "$2"' swap "$T/user/other.pkg" "$pkg")
STUB_APP=$app run 5 "a package swapped after its hash was given" "$pkg" "$size" "$sha" "$app"
cp "$T/original.pkg" "$pkg"

[ -L "$T/user/link.pkg" ] || fail_check "this system made no link to test with"
# A file only root can read, with the very bytes the hash names, linked in
# after the check: read as the user, it cannot be opened.
mkdir "$T/root"
cp "$pkg" "$T/root/secret.pkg"
cp "$pkg" "$T/user/swapped.pkg"
STUB_SWAP_TO=$T/root/secret.pkg STUB_SWAP_AT=$T/user/swapped.pkg \
    run 5 "a link to a root-only file swapped in after the check" \
    "$T/user/swapped.pkg" "$size" "$sha" 99999
[ -L "$T/user/swapped.pkg" ] || fail_check "the root-only file was not swapped in"
STUB_NO_PROCESS=1 run 1 "the app's process gone" "$pkg" "$size" "$sha" 99999
STUB_APP_UID=0 run 1 "an app run by root" "$pkg" "$size" "$sha" 99999
run 5 "a link to the package" "$T/user/link.pkg" "$size" "$sha" 99999
mkdir "$T/user/dir.pkg"
run 5 "a folder" "$T/user/dir.pkg" "$size" "$sha" 99999
# A pipe that would give the package's very bytes.
mkfifo "$T/user/pipe.pkg"
sleepers="$sleepers $(detached sh -c 'cat "$1" > "$2"' feed "$pkg" "$T/user/pipe.pkg")"
run 5 "a pipe" "$T/user/pipe.pkg" "$size" "$sha" 99999
# Lets the feeder finish, if the script left it waiting.
cat "$T/user/pipe.pkg" > /dev/null
run 5 "a bigger file whose start has the hash" "$T/user/big.pkg" "$size" "$sha" 99999
run 5 "a shorter file" "$pkg" $((size + 1)) "$sha" 99999
run 5 "a wrong hash" "$pkg" "$size" "$other_sha" 99999

STUB_OPEN=$(dirname "$helper") run 3 "its own folder open" "$pkg" "$size" "$sha" 99999
STUB_OPEN=$(dirname "$(dirname "$helper")") run 3 "a folder above its own open" \
    "$pkg" "$size" "$sha" 99999
STUB_OPEN=$T/data run 3 "the data folder open" "$pkg" "$size" "$sha" 99999
STUB_OPEN=$T run 3 "a folder above the data folder open" "$pkg" "$size" "$sha" 99999

STUB_UID=501 run 1 "not root" "$pkg" "$size" "$sha" 99999

run 2 "no arguments"
run 2 "three arguments" "$pkg" "$size" "$sha"
run 2 "five arguments" "$pkg" "$size" "$sha" 99999 extra
run 2 "a relative path" "user/ubc-vpn.pkg" "$size" "$sha" 99999
run 2 "not a .pkg" "$T/user/ubc-vpn.exe" "$size" "$sha" 99999
run 2 "a path through .." "$T/user/../user/ubc-vpn-1.2.3-arm64.pkg" "$size" "$sha" 99999
run 2 "a path with a newline" "$T/user/a
b.pkg" "$size" "$sha" 99999
run 2 "size 0" "$pkg" 0 "$sha" 99999
run 2 "a size with a leading 0" "$pkg" "0$size" "$sha" 99999
run 2 "a size that is not a number" "$pkg" 3e3 "$sha" 99999
run 2 "a size over the largest" "$pkg" 536870913 "$sha" 99999
run 2 "an empty size" "$pkg" "" "$sha" 99999
run 2 "an uppercase hash" "$pkg" "$size" "$(tr a-f A-F <<<"$sha")" 99999
run 2 "a short hash" "$pkg" "$size" "${sha:1}" 99999
run 2 "a long hash" "$pkg" "$size" "${sha}0" 99999
run 2 "a hash and a newline" "$pkg" "$size" "$sha
" 99999
run 2 "process 0" "$pkg" "$size" "$sha" 0
run 2 "a negative process" "$pkg" "$size" "$sha" -1
run 2 "a process that is not a number" "$pkg" "$size" "$sha" app
run 2 "a process number too long" "$pkg" "$size" "$sha" 1234567

if [ "$failures" -ne 0 ]; then
    echo "error: $failures of the update script's checks failed" >&2
    exit 1
fi
echo "All update script checks passed."
