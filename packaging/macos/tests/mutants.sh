#!/usr/bin/env bash
# Runs installer.sh on the package the Installer (macOS) workflow built at
# this commit, with this checkout's postinstall in place of the package's,
# for the hand-written mutants of postinstall
# (.github/mutants/hand/macos-postinstall.json). Without a mutant the
# package is the same as the one built, so the run is the same as that
# workflow's.
#
# A mutant's run may stop halfway, with the package installed and a folder
# left open, so each run first puts the machine back as a runner starts:
# nothing of UBC VPN, and /Library and /Library/PrivilegedHelperTools
# root's alone.
#
# Only for a throwaway CI runner, like installer.sh: it installs a root
# service and changes /Applications and /Library. It needs
# UBC_VPN_TEST_THROWAWAY_MACHINE=1 and HAND_MUTANTS_ARTIFACTS, where the
# hand-mutants workflow put the artifacts, checked against their SHA-256.
#
# With `app`, for the hand-written mutants of the app's packaging
# (.github/mutants/hand/macos-after-pack.json), the package is built again
# from this checkout's app, with the stage the workflow built, in place of
# the workflow's package. Only the installer-stage-macos artifact is needed.
# `app check` builds it and runs only scripts/check-package.mjs on it, as the
# workflow does after the build.
#
# Usage: mutants.sh [setup [app] | app [check]]
#   setup  installs the app's packages, which installer.sh's check of the
#          installed app needs, with the pnpm the app pins. Once per shard,
#          before any run (the file's "setup"). With `app`, it also fetches
#          the Electron the lockfile pins and builds the app's code.
set -euo pipefail

fail() { echo "error: $*" >&2; exit 1; }

if [ "${1:-}" = setup ]; then
    cd "$(dirname "$0")/../../../app"
    node --version
    pnpm=$(node -p "require('./package.json').packageManager")
    case $pnpm in
        pnpm@[0-9]*.[0-9]*.[0-9]*) ;;
        *) fail "the app pins no exact pnpm: $pnpm" ;;
    esac
    npx --yes "$pnpm" install --frozen-lockfile
    if [ "${2:-}" = app ]; then
        node node_modules/electron/install.js
        npx --yes "$pnpm" build:release
    fi
    exit 0
fi
mode=${1:-}
case "$mode ${2:-}" in
    " " | "app " | "app check") ;;
    *) fail "usage: mutants.sh [setup [app] | app [check]]" ;;
esac

[ "${UBC_VPN_TEST_THROWAWAY_MACHINE:-}" = 1 ] || fail "only for a throwaway CI runner"
[ "$(uname)" = Darwin ] || fail "this is not macOS"
[ -n "${HAND_MUTANTS_ARTIFACTS:-}" ] || fail "HAND_MUTANTS_ARTIFACTS must name the artifacts' folder"
artifacts=$HAND_MUTANTS_ARTIFACTS
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)

LABEL=io.github.nima-hs.ubc-vpn
HELPERS=/Library/PrivilegedHelperTools
FOLDER=$HELPERS/$LABEL

# --- The machine as a runner starts ---------------------------------------------

if [ -L "$HELPERS" ] && [ -d "$HELPERS.aside" ]; then
    sudo rm -f "$HELPERS"
    sudo mv "$HELPERS.aside" "$HELPERS"
fi
# A runner may not have it until the first install makes it.
if [ -d "$HELPERS" ]; then
    sudo chown root:wheel "$HELPERS"
    sudo chmod go-w "$HELPERS"
    sudo chmod -N "$HELPERS" 2> /dev/null || true
fi
sudo chmod go-w /Library
pkill -x "UBC VPN" 2> /dev/null || true
sudo launchctl bootout "system/$LABEL" 2> /dev/null || true
# A job left that ignores SIGTERM, as installer.sh's section 12c loads, would
# hold the label for a minute.
sudo launchctl kill SIGKILL "system/$LABEL" 2> /dev/null || true
for _ in $(seq 150); do
    sudo launchctl print "system/$LABEL" > /dev/null 2>&1 || break
    sleep 0.5
done
sudo rm -f "/Library/LaunchDaemons/$LABEL.plist" /usr/local/bin/ubc-vpn
sudo rm -rf "/Applications/UBC VPN.app" "$FOLDER" "$FOLDER.next" "$FOLDER.old" \
    "$FOLDER.policy" "/Library/Application Support/UBC VPN"
sudo pkgutil --forget "$LABEL" > /dev/null 2>&1 || true

work=$(mktemp -d)

# --- Or the package built again from this checkout's app ---------------------------

if [ "$mode" = app ]; then
    tar -xzf "$artifacts/installer-stage-macos/stage.tar.gz" -C "$work"
    app=$repo/app
    rm -rf "$app/stage" "$app/dist"
    cp -Rp "$work/stage" "$app/stage"
    # electron-builder runs pnpm by name, so the pinned one is on the PATH.
    pnpm=$(cd "$app" && node -p "require('./package.json').packageManager")
    mkdir "$work/pnpm"
    printf '#!/bin/sh\nexec npx --yes %s "$@"\n' "$pnpm" > "$work/pnpm/pnpm"
    chmod 755 "$work/pnpm/pnpm"
    export PATH="$work/pnpm:$PATH"
    (cd "$app" && pnpm exec electron-builder --mac --config electron-builder.mac.yml --publish never)
    if [ "${2:-}" = check ]; then
        (cd "$app" && pnpm check:package:mac)
        exit 0
    fi
    packages=("$app"/dist/ubc-vpn-*-arm64.pkg)
    [ "${#packages[@]}" = 1 ] && [ -f "${packages[0]}" ] || fail "not one package was built"
    bash "$here/installer.sh" "${packages[0]}" "$work/stage" "$work/installer"
    exit 0
fi

# --- The package, with this checkout's postinstall --------------------------------

packages=("$artifacts"/ubc-vpn-macos-arm64-pkg-unsigned/ubc-vpn-*-arm64.pkg)
[ "${#packages[@]}" = 1 ] && [ -f "${packages[0]}" ] || fail "not one package in the artifact"
pkg=${packages[0]}
tar -xzf "$artifacts/installer-stage-macos/stage.tar.gz" -C "$work"
pkgutil --expand "$pkg" "$work/expanded"
scripts="$work/expanded/$LABEL.pkg/Scripts"
[ -f "$scripts/postinstall" ] || fail "the package has no postinstall at $scripts"
cp "$repo/packaging/macos/scripts/postinstall" "$scripts/postinstall"
chmod 755 "$scripts/postinstall"
pkgutil --flatten "$work/expanded" "$work/$(basename "$pkg")"

bash "$here/installer.sh" "$work/$(basename "$pkg")" "$work/stage" "$work/installer"
