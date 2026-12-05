#!/bin/bash -p
# Installs an update the app has downloaded and checked, as root, once the
# administrator prompt is approved. The app runs it, in the background, as
#
#   /usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin /bin/bash -p \
#       /Library/PrivilegedHelperTools/io.github.nima-hs.ubc-vpn/update.sh \
#       <pkg> <size> <sha256> <pid>
#
# <pkg> is the app's own copy of the package, in a folder the user can write,
# <size> its size in bytes, <sha256> its SHA-256 in lowercase hex, from the
# signed update list, and <pid> the app's process, which quits once this has
# started.
#
# Nothing the user can write is trusted after the prompt. The package is copied
# into a fresh folder only root can use, and the copy's size and SHA-256 are
# checked there, so a file changed during the prompt, or a link to another
# file, is refused, and nothing is installed. Only that copy is installed. The
# package is read as the user who runs the app, never as root, so a link
# swapped in reaches only files that user could read anyway.
#
# It lives in the service's folder, which only root can change, and postinstall
# puts it there with the service. It reads nothing from the environment: -p on
# the first line, and the app empties the rest with env -i. Its messages go to
# /var/log/install.log, each starting with "ubc-vpn update:", and to its
# standard error. Neither ever holds a secret: there is none here.
#
# Exits with:
#   0  installed
#   1  not run as root, the app's process not found or run by root, or
#      anything unexpected
#   2  arguments of the wrong shape
#   3  a folder it relies on can be changed by others than root
#   4  the app did not quit within 30 seconds
#   5  the package was refused: not a regular file, not readable by the
#      app's user, or not the size or SHA-256 given
#   6  the system's installer failed; the package's own script has put back
#      the service that was there
set -euo pipefail

export PATH=/usr/bin:/bin:/usr/sbin:/sbin
unset CDPATH
umask 077

DATA="/Library/Application Support/UBC VPN"
# The largest package the app takes from the update list (MAX_INSTALLER_BYTES).
MAX_SIZE=536870912
WAIT_SECONDS=30

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
# only_root_changes and only_root_changes_up, from this script's own folder:
# whoever could change it there could change this script too.
# shellcheck source=ownership.sh
. "$here/ownership.sh"

log() {
    echo "ubc-vpn update: $*" >&2
    logger -p install.notice "ubc-vpn update: $*" || true
}
# <code> <message>: says why, and stops with that code.
refuse() {
    local code=$1
    shift
    log "error: $*. Nothing was installed."
    exit "$code"
}

work=
clean_up() {
    if [ -n "$work" ]; then rm -rf "$work"; fi
}

main() {
    [ "$(id -u)" = 0 ] || refuse 1 "not run as root"
    [ $# -eq 4 ] || refuse 2 "expected <pkg> <size> <sha256> <pid>, not $# arguments"
    local source=$1 size=$2 sha=$3 pid=$4
    case $source in
        /*.pkg) ;;
        *) refuse 2 "the package is not an absolute path to a .pkg" ;;
    esac
    case $source in
        *[[:cntrl:]]* | */./* | */../*) refuse 2 "the package's path is not plain" ;;
    esac
    [[ $size =~ ^[1-9][0-9]{0,8}$ ]] && [ "$size" -le "$MAX_SIZE" ] ||
        refuse 2 "the size is not a whole number of bytes from 1 to $MAX_SIZE"
    [[ $sha =~ ^[0-9a-f]{64}$ ]] || refuse 2 "the SHA-256 is not 64 lowercase hex digits"
    [[ $pid =~ ^[1-9][0-9]{0,5}$ ]] || refuse 2 "the process is not a process number"
    log "installing $source, $size bytes, SHA-256 $sha, once process $pid has quit"

    # Everything below runs and writes as root in these folders.
    only_root_changes_up "$here" ||
        refuse 3 "only root must be able to change $here and every folder above it"
    only_root_changes_up "$DATA" ||
        refuse 3 "only root must be able to change $DATA and every folder above it"

    # Whose the package is: the app's user, taken while the app still runs. It
    # is read as that user, so root opens nothing the user chose.
    local uid
    uid=$(ps -o uid= -p "$pid" | tr -d ' ') || refuse 1 "the app's process $pid was not found"
    [[ $uid =~ ^[1-9][0-9]{0,9}$ ]] || refuse 1 "the app's process $pid is not run by a user"

    # The app's bundle must not be replaced under a running app.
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
    work=$(mktemp -d "$DATA/update.XXXXXX") || refuse 1 "no folder could be made in $DATA"
    local copy=$work/update.pkg
    # Opened by head as the app's user; only the copy is written as root. One
    # byte more than the size, so a bigger file is seen and an endless one
    # cannot fill the disk.
    sudo -n -u "#$uid" head -c $((size + 1)) -- "$source" > "$copy" ||
        refuse 5 "$source could not be read as the app's user"

    # From here on only the copy is read, which only root can change. Neither
    # what it holds nor its size is logged: a link may have pointed at a file
    # only root may read.
    local got
    got=$(wc -c < "$copy") || refuse 1 "the copy could not be measured"
    [ "$((got))" = "$size" ] || refuse 5 "$source is not $size bytes"
    got=$(shasum -a 256 "$copy") || refuse 1 "the copy's SHA-256 could not be taken"
    [ "${got%% *}" = "$sha" ] || refuse 5 "$source does not have the SHA-256 given"

    log "the copy is checked; starting the installer"
    if ! installer -pkg "$copy" -target / >&2; then
        log "error: the installer failed, and the package's script has put back the" \
            "service that was there. The installer's messages are above."
        exit 6
    fi
    log "installed"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    main "$@"
fi
