#!/bin/bash -p
# Installs an update the app has downloaded and checked, as root, once the
# administrator prompt is approved. The app's launcher runs it as
#
#   /usr/bin/pkexec --disable-internal-agent \
#       "/opt/UBC VPN/resources/bin/update.sh" <file> <size> <sha256> <pid>
#
# pkexec asks for an administrator's password through the desktop's polkit
# agent, under the action io.github.nima-hs.ubc-vpn.update
# (/usr/share/polkit-1/actions), and runs this with an environment of its own
# making. <file> is the app's own copy of the .deb or .rpm, in a folder the
# user can write, <size> its size in bytes, <sha256> its SHA-256 in lowercase
# hex, from the signed update list, and <pid> the app's process, which quits
# once this has started.
#
# Nothing the user can write is trusted after the prompt. The package is copied
# into a fresh folder only root can use, and the copy's size and SHA-256 are
# checked there, so a file changed during the prompt, or a link to another
# file, is refused, and nothing is installed. Only that copy is installed, and
# only if it is UBC VPN's package, of the kind this system installed it from,
# and newer than the version installed. The package is read as the user who
# runs the app, never as root, so a link swapped in reaches only files that
# user could read anyway.
#
# It is part of the package, in /opt/UBC VPN/resources/bin beside the service,
# which only root can change. It reads nothing from the environment: -p on the
# first line, and pkexec gives it only a fixed, minimal one. Its first line on
# standard output is "approved", which tells the launcher the prompt was
# approved; nothing else is written there. Its messages, and everything
# dpkg and rpm say, go to the system log, tagged ubc-vpn-update, and to its
# standard error, so a failed install is explained in the log. Neither ever holds a
# secret: there is none here.
#
# Exits with:
#   0  installed
#   1  not run as root, the app's process not found or run by root, or
#      anything unexpected
#   2  arguments of the wrong shape
#   3  a folder it relies on can be changed by others than root
#   4  the app did not quit within 30 seconds
#   5  the package was refused: not a regular file, not readable by the
#      app's user, not the size or SHA-256 given, not UBC VPN's, not the kind
#      of package this system installed UBC VPN from, or not newer than the
#      version installed
#   6  dpkg or rpm failed
set -euo pipefail

export PATH=/usr/sbin:/usr/bin:/sbin:/bin
# The shape checks and what the tools print do not depend on the locale.
export LC_ALL=C
unset CDPATH
umask 077

PACKAGE=ubc-vpn
# The service's state folder (root's, 0700), where the copy is made.
STATE=/var/lib/ubc-vpn
# The largest package the app takes from the update list (MAX_INSTALLER_BYTES).
MAX_SIZE=536870912
# The largest process number Linux gives out (PID_MAX_LIMIT).
MAX_PID=4194304
WAIT_SECONDS=30

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)

# Each line of its standard input, as a message: what dpkg and rpm say.
relay() {
    local line
    while IFS= read -r line; do log "$line"; done
}
log() {
    echo "ubc-vpn update: $*" >&2
    logger -t ubc-vpn-update -- "$*" 2> /dev/null || true
}
# <code> <message>: says why, and stops with that code.
refuse() {
    local code=$1
    shift
    log "error: $*. Nothing was installed."
    exit "$code"
}

# Whether $1 is a real folder, root's, and changeable by root alone: no group
# or other write. An access list's named entries are capped by its mask, which
# Linux shows as the group's bits, so they are covered too. Anything that
# cannot be told, such as a stat that fails, is a no. stat does not follow a
# link, and a link's mode is 777, so the link check only says so first.
only_root_changes() {
    local owner mode
    [ -d "$1" ] && [ ! -L "$1" ] || return 1
    owner=$(stat -c %u -- "$1") || return 1
    [ "$owner" = 0 ] || return 1
    mode=$(stat -c %a -- "$1") || return 1
    case $mode in
        "" | *[!0-7]*) return 1 ;;
    esac
    [ $((0$mode & 022)) = 0 ]
}

# Whether $1, an absolute path, and every folder above it pass
# only_root_changes.
only_root_changes_up() {
    local path=$1
    while only_root_changes "$path"; do
        [ "$path" = / ] && return 0
        path=$(dirname "$path")
    done
    return 1
}

# Which package database holds UBC VPN: deb or rpm, or nothing if neither or
# both do.
installed_kind() {
    local deb= rpm=
    if [ "$(dpkg-query --show --showformat='${db:Status-Status}' "$PACKAGE" 2> /dev/null)" = installed ]; then
        deb=1
    fi
    if rpm --query --quiet "$PACKAGE" 2> /dev/null; then
        rpm=1
    fi
    if [ -n "$deb" ] && [ -z "$rpm" ]; then
        echo deb
    elif [ -n "$rpm" ] && [ -z "$deb" ]; then
        echo rpm
    fi
}

work=
clean_up() {
    if [ -n "$work" ]; then rm -rf "$work"; fi
}

main() {
    [ "$(id -u)" = 0 ] || refuse 1 "not run as root"
    # The launcher's sign that the prompt was approved. Nothing else goes to
    # standard output.
    echo approved
    exec >&2
    [ $# -eq 4 ] || refuse 2 "expected <file> <size> <sha256> <pid>, not $# arguments"
    local source=$1 size=$2 sha=$3 pid=$4 kind
    case $source in
        /*.deb) kind=deb ;;
        /*.rpm) kind=rpm ;;
        *) refuse 2 "the package is not an absolute path to a .deb or a .rpm" ;;
    esac
    case $source in
        *[[:cntrl:]]* | */./* | */../*) refuse 2 "the package's path is not plain" ;;
    esac
    [[ $size =~ ^[1-9][0-9]{0,8}$ ]] && [ "$size" -le "$MAX_SIZE" ] ||
        refuse 2 "the size is not a whole number of bytes from 1 to $MAX_SIZE"
    [[ $sha =~ ^[0-9a-f]{64}$ ]] || refuse 2 "the SHA-256 is not 64 lowercase hex digits"
    [[ $pid =~ ^[1-9][0-9]{0,6}$ ]] && [ "$pid" -le "$MAX_PID" ] ||
        refuse 2 "the process is not a process number"
    log "installing $source, $size bytes, SHA-256 $sha, once process $pid has quit"

    # Everything below runs and writes as root in these folders.
    only_root_changes_up "$here" ||
        refuse 3 "only root must be able to change $here and every folder above it"
    only_root_changes_up "$STATE" ||
        refuse 3 "only root must be able to change $STATE and every folder above it"

    # The same kind of package as the one this system installed UBC VPN from,
    # so dpkg or rpm updates it in place.
    local installed
    installed=$(installed_kind)
    [ -n "$installed" ] || refuse 5 "neither dpkg nor rpm alone lists $PACKAGE as installed"
    [ "$kind" = "$installed" ] ||
        refuse 5 "$source is a .$kind, but this system installed $PACKAGE with a .$installed"

    # Whose the package is: the app's user, taken while the app still runs. It
    # is read as that user, so root opens nothing the user chose.
    local ids uid gid
    ids=$(ps -o uid= -o gid= -p "$pid") || refuse 1 "the app's process $pid was not found"
    read -r uid gid _ <<< "$ids" || true
    [[ $uid =~ ^[1-9][0-9]{0,9}$ ]] || refuse 1 "the app's process $pid is not run by a user"
    [[ $gid =~ ^[0-9]{1,10}$ ]] || refuse 1 "the app's process $pid has no group"

    # The app's files must not be replaced under a running app.
    local waited=0
    while kill -0 "$pid" 2> /dev/null; do
        [ "$waited" -lt "$WAIT_SECONDS" ] || refuse 4 "the app did not quit within $WAIT_SECONDS seconds"
        sleep 1
        waited=$((waited + 1))
    done

    # A link, a folder, a device or a pipe is refused before it is opened. One
    # swapped in after this is opened as the user, and caught by the SHA-256
    # below, or, for a pipe, waits with nothing installed.
    [ -f "$source" ] && [ ! -L "$source" ] || refuse 5 "$source is not a regular file"
    trap clean_up EXIT
    work=$(mktemp -d "$STATE/update.XXXXXX") || refuse 1 "no folder could be made in $STATE"
    local copy=$work/update.$kind
    # Opened by head as the app's user; only the copy is written as root. One
    # byte more than the size, so a bigger file is seen and an endless one
    # cannot fill the disk.
    setpriv --reuid="$uid" --regid="$gid" --clear-groups --no-new-privs \
        head -c $((size + 1)) -- "$source" > "$copy" ||
        refuse 5 "$source could not be read as the app's user"

    # From here on only the copy is read, which only root can change. Neither
    # what it holds nor its size is logged: a link may have pointed at a file
    # only root may read.
    local got
    got=$(wc -c < "$copy") || refuse 1 "the copy could not be measured"
    [ "$((got))" = "$size" ] || refuse 5 "$source is not $size bytes"
    got=$(sha256sum < "$copy") || refuse 1 "the copy's SHA-256 could not be taken"
    [ "${got%% *}" = "$sha" ] || refuse 5 "$source does not have the SHA-256 given"

    # UBC VPN's package, and newer than the one installed: never a downgrade,
    # nor the same version again. rpm --upgrade refuses both by itself, as it
    # is given neither --oldpackage nor --replacepkgs; dpkg is told to.
    local name
    if [ "$kind" = deb ]; then
        name=$(dpkg-deb --field "$copy" Package) || refuse 5 "$source is not a .deb dpkg can read"
        [ "$name" = "$PACKAGE" ] || refuse 5 "$source is not $PACKAGE's package"
        local new old
        new=$(dpkg-deb --field "$copy" Version) || refuse 5 "$source has no version"
        old=$(dpkg-query --show --showformat='${Version}' "$PACKAGE") ||
            refuse 1 "the installed version could not be read"
        dpkg --compare-versions "$new" gt "$old" ||
            refuse 5 "$source is version $new, not newer than the installed $old"
        log "the copy is checked; updating $old to $new with dpkg"
        # With pipefail, the pipe fails when dpkg does.
        if ! DEBIAN_FRONTEND=noninteractive dpkg --refuse-downgrade --install "$copy" 2>&1 | relay; then
            log "error: dpkg failed. Its messages are logged above, tagged ubc-vpn-update."
            exit 6
        fi
    else
        name=$(rpm --query --package --queryformat '%{NAME}' "$copy") ||
            refuse 5 "$source is not a .rpm rpm can read"
        [ "$name" = "$PACKAGE" ] || refuse 5 "$source is not $PACKAGE's package"
        # Changes nothing: says whether rpm would take it.
        rpm --upgrade --test "$copy" 2>&1 | relay ||
            refuse 5 "rpm would not update to $source: it is not newer than the version" \
                "installed, or needs a package that is not installed"
        log "the copy is checked; updating with rpm"
        if ! rpm --upgrade "$copy" 2>&1 | relay; then
            log "error: rpm failed. Its messages are logged above, tagged ubc-vpn-update."
            exit 6
        fi
    fi
    log "installed"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    main "$@"
fi
