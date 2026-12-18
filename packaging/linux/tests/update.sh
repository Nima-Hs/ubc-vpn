#!/usr/bin/env bash
# Tests packaging/linux/update.sh, the script that installs an update as root:
# what it refuses, that it installs only its own checked copy, with the
# package tool this system installed UBC VPN with, once the app has quit and
# only if it is newer, and always removes that copy. Runs on any Linux with
# bash, as the user who runs it: the script's main runs in its own process
# with stand-ins for id, logger, ps, setpriv, mktemp, wc, flock, systemd-run,
# env, dpkg, dpkg-query, dpkg-deb, rpm and the ownership check, and a state
# folder of its own, so it changes nothing outside its own temporary folder.
# tests/installer.sh runs the installed script for real, as root, on a runner.
#
# Usage: packaging/linux/tests/update.sh
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd -P)
helper=$(cd "$here/.." && pwd -P)/update.sh
T=$(mktemp -d)
T=$(cd "$T" && pwd -P)
export T
failures=0
sleepers=
trap 'kill $sleepers 2> /dev/null || true; rm -rf "$T"' EXIT
mkdir "$T/state" "$T/user" "$T/systemd"

# Sourced after update.sh, so they take the place of what it defines and of the
# commands it runs by name. Each refuses, with 99, any call it was not written
# for. STUB_UID is the user it runs as, STUB_OPEN a folder others can change,
# STUB_APP the app's process, STUB_KIND which database holds UBC VPN (deb,
# rpm, both or none), STUB_INSTALLED and STUB_NEW the installed and the new
# versions, STUB_NAME the new package's name and STUB_INSTALL_STATUS what
# dpkg or rpm says.
cat > "$T/stubs.sh" <<'EOF'
STATE=$T/state
WAIT_SECONDS=2
LOCK_TRIES=3
LOCK_PAUSE=0
SYSTEMD=$T/systemd
[ -z "${STUB_NO_SYSTEMD:-}" ] || SYSTEMD=$T/no-systemd
# Another update holds the lock while $T/lock-held is there.
flock() { [ "$1 $2" = "--nonblock 9" ] || return 99; [ ! -e "$T/lock-held" ]; }
# A scope of its own: what runs in it sees IN_SCOPE.
systemd-run() {
    case "$1 $2 $3 $4 $5 $6" in
        "--scope --quiet --collect --description=UBC VPN update --unit=ubc-vpn-update-"*" --") ;;
        *) return 99 ;;
    esac
    shift 6
    IN_SCOPE=1 "$@"
}
env() { [ "$1" = DEBIAN_FRONTEND=noninteractive ] || return 99; shift; DEBIAN_FRONTEND=noninteractive "$@"; }
id() { [ "$*" = -u ] || return 99; echo "${STUB_UID:-0}"; }
# What reaches the system log, one message a line, with its tag.
logger() { printf '%s\n' "$*" >> "$T/logged"; }
only_root_changes() { [ -d "$1" ] && [ "$1" != "${STUB_OPEN:-}" ]; }
wc() {
    local n
    n=$(command wc -c)
    echo "$((n))" > "$T/measured"
    echo "$n"
}
# ps -o uid= -o gid= -p <pid>: the app's user and group, STUB_APP_UID (1000)
# and 1000, as ps pads them, or no such process with STUB_NO_PROCESS.
ps() {
    [ "$1 $2 $3 $4 $5" = "-o uid= -o gid= -p" ] || return 99
    [ -z "${STUB_NO_PROCESS:-}" ] || return 1
    echo "  ${STUB_APP_UID:-1000}  1000"
}
# setpriv as the app's user, who cannot read what is in $T/root, through a
# link or not. Any other user, or a call that keeps root's groups, is refused.
setpriv() {
    [ "$1 $2 $3 $4" = "--reuid=${STUB_APP_UID:-1000} --regid=1000 --clear-groups --no-new-privs" ] ||
        return 99
    shift 4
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
installed() {
    # The session ends during the install, when STUB_TERM is set.
    if [ -n "${STUB_TERM:-}" ]; then kill -TERM $$; fi
    # dpkg and rpm talk on both outputs; all of it must reach the log, the
    # last line with no newline too, and none of it the launcher.
    echo "Unpacking ubc-vpn over the version installed"
    echo "warning: a stand-in warning" >&2
    printf 'last words'
    echo "$1 $2 ${IN_SCOPE:-unscoped}" > "$T/installed"
    cp "$2" "$T/installed.pkg"
    ls -ld "$(dirname "$2")" | cut -c1-10 > "$T/installed-mode"
    if [ -n "${STUB_APP:-}" ] && kill -0 "$STUB_APP" 2> /dev/null; then : > "$T/app-running"; fi
    return "${STUB_INSTALL_STATUS:-0}"
}
dpkg-query() {
    case "$*" in
        '--show --showformat=${db:Status-Status} ubc-vpn')
            case ${STUB_KIND:-deb} in deb | both) printf installed ;; *) return 1 ;; esac ;;
        '--show --showformat=${Version} ubc-vpn') printf '%s' "${STUB_INSTALLED:-1.0.0}" ;;
        '--show --showformat=${Depends} ubc-vpn') printf '%s' "libc6 (>= 2.34), zlib1g" ;;
        '--show --showformat=${Pre-Depends} ubc-vpn') ;;
        *) return 99 ;;
    esac
}
dpkg-deb() {
    [ "$1" = --field ] && [ "$#" = 3 ] || return 99
    case $3 in
        Package) echo "${STUB_NAME:-ubc-vpn}" ;;
        Version) echo "${STUB_NEW:-1.1.0}" ;;
        Depends) echo "${STUB_DEPENDS-libc6 (>= 2.34), zlib1g}" ;;
        Pre-Depends) echo "${STUB_PRE_DEPENDS:-}" ;;
        *) return 99 ;;
    esac
}
dpkg() {
    case "$1 $#" in
        "--compare-versions 4")
            local newest
            newest=$(printf '%s\n' "$2" "$4" | sort -V | tail -n 1)
            case $3 in
                gt) [ "$2" != "$4" ] && [ "$newest" = "$2" ] ;;
                ge) [ "$newest" = "$2" ] ;;
                *) return 99 ;;
            esac ;;
        "--refuse-downgrade 3")
            [ "$2" = --install ] && [ "${DEBIAN_FRONTEND:-}" = noninteractive ] || return 99
            # Another program holds the lock for the first STUB_LOCKED tries.
            # At most 20 tries are answered, so a script that never stops
            # trying still ends.
            local tried
            tried=$(( $(cat "$T/tried" 2> /dev/null || echo 0) + 1 ))
            echo "$tried" > "$T/tried"
            [ "$tried" -le 20 ] || return 98
            if [ "$tried" -le "${STUB_LOCKED:-0}" ]; then
                echo "dpkg: error: dpkg frontend lock was locked by another process with pid 4242" >&2
                return 2
            fi
            installed dpkg "$3" ;;
        *) return 99 ;;
    esac
}
rpm() {
    case "$*" in
        "--query --quiet ubc-vpn")
            case ${STUB_KIND:-deb} in rpm | both) ;; *) return 1 ;; esac ;;
        "--query --package --queryformat %{NAME} $T/state/"*) printf '%s' "${STUB_NAME:-ubc-vpn}" ;;
        # rpm itself refuses the same or an older version.
        "--upgrade --test $T/state/"*)
            [ "${STUB_NEW:-1.1.0}" != "${STUB_INSTALLED:-1.0.0}" ] &&
                [ "$(printf '%s\n' "${STUB_NEW:-1.1.0}" "${STUB_INSTALLED:-1.0.0}" | sort -V | tail -n 1)" = "${STUB_NEW:-1.1.0}" ] ;;
        "--upgrade $T/state/"*) installed rpm "$2" ;;
        *) return 99 ;;
    esac
}
EOF

sha_of() { sha256sum "$1" | cut -d' ' -f1; }
# A process that is not this shell's child, so nothing leaves it a zombie
# that kill -0 still finds once it has ended.
detached() { "$@" > /dev/null 2>&1 & echo $!; }

deb=$T/user/ubc-vpn_1.1.0_amd64.deb
rpm=$T/user/ubc-vpn-1.1.0.x86_64.rpm
head -c 3000 /dev/urandom > "$deb"
cp "$deb" "$rpm"
cp "$deb" "$T/original"
size=3000
sha=$(sha_of "$deb")
head -c 3000 /dev/urandom > "$T/user/other.deb"
other_sha=$(sha_of "$T/user/other.deb")
# The package, then a mebibyte more: its first <size> bytes have <sha>.
{ cat "$deb"; head -c 1048576 /dev/zero; } > "$T/user/big.deb"
ln -s "$deb" "$T/user/link.deb"

fail_check() {
    echo "FAIL: $*" >&2
    failures=$((failures + 1))
}

# <status> <about> <args>...: runs main with the stand-ins, in its own process,
# and checks its exit status, that it said "approved" alone on its standard
# output if and only if it runs as root, that it left nothing in the state
# folder, and that it installed only when it says so. STUB_* settings are
# taken from the environment.
run() {
    local want=$1 about=$2 got=0 approved=approved
    shift 2
    rm -f "$T/installed" "$T/installed.pkg" "$T/installed-mode" "$T/app-running" "$T/measured" "$T/logged" "$T/tried"
    bash -c '. "$1"; . "$2"; shift 2; main "$@"' run "$helper" "$T/stubs.sh" "$@" \
        > "$T/out" 2> "$T/err" || got=$?
    [ "${STUB_UID:-0}" = 0 ] || approved=
    if [ "$got" != "$want" ]; then
        fail_check "$about: exit $got, not $want"
        sed 's/^/    /' "$T/err" >&2
    elif [ "$(cat "$T/out")" != "$approved" ]; then
        fail_check "$about: said \"$(cat "$T/out")\" on its standard output, not \"$approved\""
    elif ls -A "$T/state" | grep -v -x -e update.lock -e "${OTHER_COPY:-update.lock}" | grep -q '^update'; then
        fail_check "$about: left $(ls -A "$T/state" | grep -v -x -e update.lock -e "${OTHER_COPY:-update.lock}" | grep '^update') in the state folder"
        rm -rf "${T:?}/state/update."??????
    elif [ "$want" = 0 ] && [ ! -e "$T/installed" ]; then
        fail_check "$about: said it installed, and did not"
    elif [ -e "$T/installed" ] && ! said_by "$(cut -d' ' -f1 "$T/installed")"; then
        :
    elif [ "$want" != 0 ] && ! grep -q -- "^-t ubc-vpn-update -- error: " "$T/logged"; then
        fail_check "$about: its error did not reach the log"
    elif [ "$want" != 0 ] && [ "$want" != 6 ] && [ -e "$T/installed" ]; then
        fail_check "$about: installed"
    elif [ -e "$T/measured" ] && [ "$(cat "$T/measured")" -gt $((size + 1)) ]; then
        fail_check "$about: copied $(cat "$T/measured") bytes, more than one past $size"
    else
        echo "ok: $about"
    fi
}

# <tool>: whether all <tool> said in the last run reached the log, each line
# marked as <tool>'s, the last one with no newline too. Says what did not.
said_by() {
    local line
    for line in "Unpacking ubc-vpn over the version installed" "warning: a stand-in warning" "last words"; do
        grep -qxF -- "-t ubc-vpn-update -- $1: $line" "$T/logged" && continue
        fail_check "$about: \"$line\" from $1 did not reach the log as $1's"
        return 1
    done
}

# <tool> [unscoped]: what the last run installed was its own checked copy, with <tool>,
# in a folder only root can use, once the app had quit.
installed_well() {
    [ -e "$T/installed" ] || return 0
    local tool path scope
    read -r tool path scope < "$T/installed"
    [ "$tool" = "$1" ] || fail_check "it installed with $tool, not $1"
    [ "$scope" = "${2:-1}" ] || fail_check "it installed with $tool in scope \"$scope\", not \"${2:-1}\""
    case $path in
        "$T/state/update."*/*) ;;
        *) fail_check "it installed from $path, not its own folder" ;;
    esac
    cmp -s "$T/installed.pkg" "$T/original" || fail_check "it installed other bytes than the package"
    [ "$(cat "$T/installed-mode")" = drwx------ ] ||
        fail_check "its folder was $(cat "$T/installed-mode"), not root's alone"
    [ ! -e "$T/app-running" ] || fail_check "it installed while the app ran"
}

# --- What it installs ---------------------------------------------------------

app=$(detached sleep 1)
STUB_APP=$app run 0 "a newer .deb, once the app has quit" "$deb" "$size" "$sha" "$app"
installed_well dpkg
app=$(detached sleep 1)
STUB_KIND=rpm STUB_APP=$app run 0 "a newer .rpm, once the app has quit" "$rpm" "$size" "$sha" "$app"
installed_well rpm

STUB_INSTALL_STATUS=1 run 6 "dpkg fails" "$deb" "$size" "$sha" 99999
STUB_KIND=rpm STUB_INSTALL_STATUS=1 run 6 "rpm fails" "$rpm" "$size" "$sha" 99999

# --- Out of the session, one at a time, and after another program ------------

STUB_NO_SYSTEMD=1 run 0 "a .deb on a system without systemd" "$deb" "$size" "$sha" 99999
installed_well dpkg unscoped
STUB_TERM=1 run 0 "the session ending during the install" "$deb" "$size" "$sha" 99999
installed_well dpkg

# Left by a run that was killed: removed, and nothing else there is.
mkdir "$T/state/update.Ab12Cd" "$T/state/kept"
: > "$T/state/update.Ab12Cd/update.deb"
: > "$T/state/settings.json"
run 0 "a copy left by a killed run" "$deb" "$size" "$sha" 99999
[ ! -e "$T/state/update.Ab12Cd" ] || fail_check "the copy left by a killed run is still there"
[ -d "$T/state/kept" ] && [ -f "$T/state/settings.json" ] ||
    fail_check "it removed more than copies left by killed runs"
mkdir "$T/state/update.Ef34Gh"
: > "$T/lock-held"
OTHER_COPY=update.Ef34Gh run 7 "another update running" "$deb" "$size" "$sha" 99999
[ -d "$T/state/update.Ef34Gh" ] || fail_check "it removed another update's copy"
rm -rf "$T/lock-held" "$T/state/update.Ef34Gh"

STUB_LOCKED=2 run 0 "dpkg's lock taken, then free" "$deb" "$size" "$sha" 99999
[ "$(grep -c "another program is using dpkg" "$T/logged")" = 2 ] ||
    fail_check "it did not say twice that dpkg was busy"
STUB_LOCKED=99 run 6 "dpkg's lock never free" "$deb" "$size" "$sha" 99999
[ "$(cat "$T/tried")" = 4 ] || fail_check "it tried dpkg $(cat "$T/tried") times, not 4"

# --- What the .deb needs -----------------------------------------------------

STUB_DEPENDS="libc6 (>= 2.34), zlib1g, libfoo1" run 5 "a .deb that needs another package" \
    "$deb" "$size" "$sha" 99999
STUB_PRE_DEPENDS="libbar1" run 5 "a .deb that needs another package first" \
    "$deb" "$size" "$sha" 99999
STUB_DEPENDS="libc6 (>=2.34),  zlib1g" run 0 "a .deb that needs the same, spaced otherwise" \
    "$deb" "$size" "$sha" 99999

# --- Which package it takes ---------------------------------------------------

STUB_KIND=rpm run 5 "a .deb where UBC VPN came from a .rpm" "$deb" "$size" "$sha" 99999
run 5 "a .rpm where UBC VPN came from a .deb" "$rpm" "$size" "$sha" 99999
STUB_KIND=none run 5 "a system where no package holds UBC VPN" "$deb" "$size" "$sha" 99999
STUB_KIND=both run 5 "a system where both databases hold UBC VPN" "$deb" "$size" "$sha" 99999
STUB_NAME=other run 5 "a .deb of another package" "$deb" "$size" "$sha" 99999
STUB_KIND=rpm STUB_NAME=other run 5 "a .rpm of another package" "$rpm" "$size" "$sha" 99999
STUB_NEW=1.0.0 run 5 "a .deb of the version installed" "$deb" "$size" "$sha" 99999
STUB_NEW=0.9.0 run 5 "an older .deb" "$deb" "$size" "$sha" 99999
STUB_KIND=rpm STUB_NEW=1.0.0 run 5 "a .rpm of the version installed" "$rpm" "$size" "$sha" 99999
STUB_KIND=rpm STUB_NEW=0.9.0 run 5 "an older .rpm" "$rpm" "$size" "$sha" 99999

# --- What it refuses ----------------------------------------------------------

app=$(detached sleep 60)
sleepers="$sleepers $app"
STUB_APP=$app run 4 "an app that never quits" "$deb" "$size" "$sha" "$app"

# The package changes while it waits, after the app checked it.
app=$(detached sh -c 'sleep 1; cp "$1" "$2.new"; mv "$2.new" "$2"' swap "$T/user/other.deb" "$deb")
STUB_APP=$app run 5 "a package swapped after its hash was given" "$deb" "$size" "$sha" "$app"
cp "$T/original" "$deb"

[ -L "$T/user/link.deb" ] || fail_check "this system made no link to test with"
# A file only root can read, with the very bytes the hash names, linked in
# after the check: read as the user, it cannot be opened.
mkdir "$T/root"
cp "$deb" "$T/root/secret.deb"
cp "$deb" "$T/user/swapped.deb"
STUB_SWAP_TO=$T/root/secret.deb STUB_SWAP_AT=$T/user/swapped.deb \
    run 5 "a link to a root-only file swapped in after the check" \
    "$T/user/swapped.deb" "$size" "$sha" 99999
[ -L "$T/user/swapped.deb" ] || fail_check "the root-only file was not swapped in"
# Where only root can look, a file there and one missing are refused alike.
run 5 "a file only root can reach" "$T/root/secret.deb" "$size" "$sha" 99999
there=$(grep -- "-- error: " "$T/logged" | sed "s#$T/root/secret.deb#<path>#")
run 5 "a missing file only root could see" "$T/root/missing.deb" "$size" "$sha" 99999
missing=$(grep -- "-- error: " "$T/logged" | sed "s#$T/root/missing.deb#<path>#")
[ "$there" = "$missing" ] ||
    fail_check "it told a root-only file from a missing one: \"$there\", \"$missing\""
STUB_NO_PROCESS=1 run 1 "the app's process gone" "$deb" "$size" "$sha" 99999
STUB_APP_UID=0 run 1 "an app run by root" "$deb" "$size" "$sha" 99999
run 5 "a link to the package" "$T/user/link.deb" "$size" "$sha" 99999
mkdir "$T/user/dir.deb"
run 5 "a folder" "$T/user/dir.deb" "$size" "$sha" 99999
# A pipe that would give the package's very bytes.
mkfifo "$T/user/pipe.deb"
sleepers="$sleepers $(detached sh -c 'cat "$1" > "$2"' feed "$deb" "$T/user/pipe.deb")"
run 5 "a pipe" "$T/user/pipe.deb" "$size" "$sha" 99999
# Lets the feeder finish, if the script left it waiting.
cat "$T/user/pipe.deb" > /dev/null
run 5 "a bigger file whose start has the hash" "$T/user/big.deb" "$size" "$sha" 99999
run 5 "a shorter file" "$deb" $((size + 1)) "$sha" 99999
run 5 "a wrong hash" "$deb" "$size" "$other_sha" 99999

STUB_OPEN=$(dirname "$helper") run 3 "its own folder open" "$deb" "$size" "$sha" 99999
STUB_OPEN=$(dirname "$(dirname "$helper")") run 3 "a folder above its own open" \
    "$deb" "$size" "$sha" 99999
STUB_OPEN=$T/state run 3 "the state folder open" "$deb" "$size" "$sha" 99999
STUB_OPEN=$T run 3 "a folder above the state folder open" "$deb" "$size" "$sha" 99999

STUB_UID=1000 run 1 "not root" "$deb" "$size" "$sha" 99999

run 2 "no arguments"
run 2 "three arguments" "$deb" "$size" "$sha"
run 2 "five arguments" "$deb" "$size" "$sha" 99999 extra
run 2 "a relative path" "user/ubc-vpn.deb" "$size" "$sha" 99999
run 2 "not a .deb or a .rpm" "$T/user/ubc-vpn.pkg" "$size" "$sha" 99999
run 2 "a path through .." "$T/user/../user/ubc-vpn_1.1.0_amd64.deb" "$size" "$sha" 99999
run 2 "a path through ." "$T/user/./ubc-vpn_1.1.0_amd64.deb" "$size" "$sha" 99999
run 2 "a path with a newline" "$T/user/a
b.deb" "$size" "$sha" 99999
run 2 "size 0" "$deb" 0 "$sha" 99999
run 2 "a size with a leading 0" "$deb" "0$size" "$sha" 99999
run 2 "a size that is not a number" "$deb" 3e3 "$sha" 99999
run 2 "a size over the largest" "$deb" 536870913 "$sha" 99999
run 2 "an empty size" "$deb" "" "$sha" 99999
run 2 "an uppercase hash" "$deb" "$size" "$(tr a-f A-F <<<"$sha")" 99999
run 2 "a short hash" "$deb" "$size" "${sha:1}" 99999
run 2 "a long hash" "$deb" "$size" "${sha}0" 99999
run 2 "a hash and a newline" "$deb" "$size" "$sha
" 99999
run 2 "process 0" "$deb" "$size" "$sha" 0
run 2 "a negative process" "$deb" "$size" "$sha" -1
run 2 "a process that is not a number" "$deb" "$size" "$sha" app
run 2 "a process over the largest" "$deb" "$size" "$sha" 4194305
run 2 "a process number too long" "$deb" "$size" "$sha" 12345678

# --- The ownership check itself, without stand-ins -----------------------------

# <status> <about> <path>: the script's own only_root_changes on a real path.
owned() {
    local want=$1 about=$2 got=0
    bash -c '. "$1"; only_root_changes "$2"' owned "$helper" "$3" || got=$?
    if [ "$got" = "$want" ]; then echo "ok: $about"; else fail_check "$about: $got, not $want"; fi
}
if [ "$(id -u)" != 0 ] && [ "$(stat -c %u / 2> /dev/null)" = 0 ]; then
    owned 0 "/, root's alone" /
    owned 1 "a folder of the user's" "$T"
    # /tmp is root's, and everyone may write in it.
    owned 1 "a folder root owns that others can change" /tmp
    ln -s / "$T/root-link"
    owned 1 "a link to a folder root owns" "$T/root-link"
    owned 1 "a missing folder" "$T/missing"
    owned 1 "a file" "$deb"
else
    echo "skipped: the ownership check needs a user who is not root, on a system whose / is root's"
fi

if [ "$failures" -ne 0 ]; then
    echo "error: $failures of the update script's checks failed" >&2
    exit 1
fi
echo "All update script checks passed."
