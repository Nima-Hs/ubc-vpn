#!/bin/bash -p
# Removes UBC VPN from this Mac: a .pkg has no uninstall of its own.
#
# Usage, in Terminal, with no arguments:
#
#   sudo /Library/PrivilegedHelperTools/io.github.nima-hs.ubc-vpn/uninstall.sh
#
# It stops the service, which removes its routes and DNS first, and removes the
# service and its folder, the policy and the state, the app, the `ubc-vpn`
# command and the record of the package. Each user's own settings stay in their
# ~/Library/Application Support/UBC VPN, as on the other systems. It reads
# nothing from the environment.
set -euo pipefail

export PATH=/usr/bin:/bin:/usr/sbin:/sbin
unset CDPATH

LABEL=io.github.nima-hs.ubc-vpn
FOLDER=/Library/PrivilegedHelperTools/$LABEL
HELPERS=/Library/PrivilegedHelperTools
LINK=/usr/local/bin/ubc-vpn
APP="/Applications/UBC VPN.app"
CLIENT="$APP/Contents/Resources/bin/ubc-vpn"

# only_root_changes, from this script's own folder: whoever could change it there
# could change this script too.
# shellcheck source=ownership.sh
. "$FOLDER/ownership.sh"

fail() { echo "error: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || fail "run this with sudo: sudo \"$FOLDER/uninstall.sh\""
# This runs the service as root, and removes things, from these folders.
for folder in / /Library "$HELPERS"; do
    only_root_changes "$folder" ||
        fail "only root must be able to change $folder, so nothing was removed." \
            "Make it root's, with no group or other write and no access list, and run this again."
done

/usr/bin/env -i "$FOLDER/ubc-vpn-service" uninstall

# Only our own link, and only in a folder that is what the install required:
# one that is real and root's alone. Anything else there is not ours to touch.
if only_root_changes /usr/local && only_root_changes /usr/local/bin &&
    [ -L "$LINK" ] && [ "$(readlink "$LINK")" = "$CLIENT" ]; then
    rm -f "$LINK"
fi
rm -rf "$APP"
# Not an error when the record is gone already.
pkgutil --forget "$LABEL" > /dev/null 2>&1 || true
# With what a run of the install that was cut short left.
rm -rf "$FOLDER" "$FOLDER.next" "$FOLDER.old" "$FOLDER.policy"
echo "UBC VPN has been removed."
