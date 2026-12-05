# shellcheck shell=bash
# Whether only root can change a folder: the one check the package's scripts and
# its test share. Source it; do not run it. Each script that sources it sets
# PATH to the system's own folders first, so stat, ls, grep and dirname are
# macOS's.
#
# stage.sh puts it beside the service. postinstall sources it from the package's
# scripts folder, where postinstall itself is, and uninstall.sh from the
# service's folder, where uninstall.sh itself is. So it is trusted exactly as
# much as the script that sources it: whoever could change it could change that
# script.

# Whether $1 is a real folder, root's, and changeable by root alone: no group or
# other write, and no access list entry that allows anything. Anything that
# can't be told, such as a stat, ls or grep that fails, is a no. Callers use it
# in a condition, where `set -e` stops nothing, so each step checks its own.
only_root_changes() {
    local owner mode list found
    [ -d "$1" ] && [ ! -L "$1" ] || return 1
    owner=$(stat -f %u "$1") || return 1
    [ "$owner" = 0 ] || return 1
    mode=$(stat -f %Lp "$1") || return 1
    case $mode in
        "" | *[!0-7]*) return 1 ;;
    esac
    [ $((0$mode & 022)) = 0 ] || return 1
    list=$(ls -lde "$1") || return 1
    # grep says 1 when nothing matches, and more than 1 when it could not look.
    found=0
    grep -qE '^ *[0-9]+: .* allow ' <<<"$list" || found=$?
    [ "$found" = 1 ]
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
