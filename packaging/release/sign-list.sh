#!/usr/bin/env bash
# Signs a release's update list, for the Release workflow's sign job.
#
# Usage: UPDATE_SIGNING_KEYS=<both private keys in PEM> \
#          packaging/release/sign-list.sh <version> <folder> <list.json>
#
# <folder> is assemble.sh's output. The list names the installers the app
# updates itself with: the Windows setup program (windows-x64), the macOS
# package (macos-arm64), and the Linux .deb and .rpm (linux-x64-deb and
# linux-x64-rpm: the Linux app takes the kind it was installed from, see
# docs/architecture.md, "Updates"). Writes the signed list to <list.json>.
#
# The keys are read from UPDATE_SIGNING_KEYS and given to
# packaging/update/sign.mjs on its standard input, never as an argument, and
# nothing here prints them. Run it with the Node version in
# app/.node-version. Exit code 2 on a wrong command line.
set -euo pipefail

if [ $# -ne 3 ]; then
  echo "usage: UPDATE_SIGNING_KEYS=<keys> $0 <version> <folder> <list.json>" >&2
  exit 2
fi
version=$1 folder=$2 out=$3
fail() {
  echo "error: $*" >&2
  exit 1
}
if [ -z "${UPDATE_SIGNING_KEYS:-}" ]; then
  fail "UPDATE_SIGNING_KEYS is empty. A release needs the update-signing keys as the UPDATE_SIGNING_KEYS secret of the \"release\" environment (CONTRIBUTING.md, \"Release keys\"); a dry run needs none."
fi
[[ $version =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || fail "$version is not X.Y.Z"
here=$(cd "$(dirname "$0")" && pwd)

keys=$UPDATE_SIGNING_KEYS
unset UPDATE_SIGNING_KEYS
# printf is bash's own, so the keys go through a pipe and no command line.
printf '%s\n' "$keys" | node "$here/../update/sign.mjs" --version "$version" \
  --file "windows-x64=$folder/ubc-vpn-setup-$version-x64.exe" \
  --file "macos-arm64=$folder/ubc-vpn-$version-arm64.pkg" \
  --file "linux-x64-deb=$folder/ubc-vpn_${version}_amd64.deb" \
  --file "linux-x64-rpm=$folder/ubc-vpn-$version.x86_64.rpm" \
  --out "$out"
