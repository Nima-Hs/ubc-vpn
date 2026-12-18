#!/usr/bin/env bash
# Gathers a release's files from what the installer workflows built, and
# lists them with their SHA-256 in SHA256SUMS.
#
# Usage: packaging/release/assemble.sh <version> <built> <out>
#
# <built> holds one folder per artifact the installer workflows keep, as
# actions/download-artifact writes them, and notes/release-notes.md from
# plan.sh. <out> must not exist; it is left holding the installers, the
# source of their LGPL libraries, SHA256SUMS and release-notes.md. Appends
# "sums=<SHA-256 of SHA256SUMS>" to $GITHUB_OUTPUT when it is set.
#
# Each installer and source bundle must be there, named for <version>, and
# nothing else may be: a missing or extra artifact stops it. An installer
# that came with its own .sha256 file must match it.
set -euo pipefail

if [ $# -ne 3 ]; then
  echo "usage: $0 <version> <built> <out>" >&2
  exit 2
fi
version=$1 built=$2 out=$3
fail() {
  echo "error: $*" >&2
  exit 1
}
[[ $version =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || fail "$version is not X.Y.Z"
[ -d "$built" ] || fail "$built is not a folder"
[ ! -e "$out" ] || fail "$out already exists"

# artifact folder -> the release file in it, and its own checksum file if any.
files=(
  "ubc-vpn-windows-x64-setup-unsigned ubc-vpn-setup-$version-x64.exe ubc-vpn.exe.sha256"
  "ubc-vpn-macos-arm64-pkg-unsigned ubc-vpn-$version-arm64.pkg ubc-vpn.pkg.sha256"
  "ubc-vpn-linux-x64-deb-unsigned ubc-vpn_${version}_amd64.deb ubc-vpn.deb.sha256"
  "ubc-vpn-linux-x64-rpm-unsigned ubc-vpn-$version.x86_64.rpm ubc-vpn.rpm.sha256"
  "ubc-vpn-windows-x64-sources ubc-vpn-$version-windows-x64-sources.tar.gz -"
  "ubc-vpn-macos-arm64-sources ubc-vpn-$version-macos-arm64-sources.tar.gz -"
  "ubc-vpn-linux-x64-sources ubc-vpn-$version-linux-x64-sources.tar.gz -"
)

want=$( (for entry in "${files[@]}"; do echo "${entry%% *}"; done; echo notes) | LC_ALL=C sort)
have=$(find "$built" -mindepth 1 -maxdepth 1 -printf '%f\n' | LC_ALL=C sort)
[ "$have" = "$want" ] || fail "the built artifacts are not the expected ones: $(echo "$have" | tr '\n' ' ')"

mkdir -p "$out"
for entry in "${files[@]}"; do
  read -r folder name sum <<<"$entry"
  [ -f "$built/$folder/$name" ] && [ ! -L "$built/$folder/$name" ] ||
    fail "$folder has no $name; is every version $version?"
  if [ "$sum" != - ]; then
    read -r hash listed <"$built/$folder/$sum"
    # sha256sum may mark the name with "*" for binary mode.
    [ "${listed#\*}" = "$name" ] && [ "$hash" = "$(sha256sum "$built/$folder/$name" | cut -d' ' -f1)" ] ||
      fail "$name does not match the SHA-256 its build recorded"
  fi
  cp "$built/$folder/$name" "$out/$name"
done
cp "$built/notes/release-notes.md" "$out/release-notes.md"

(
  cd "$out"
  for entry in "${files[@]}"; do
    read -r _ name _ <<<"$entry"
    sha256sum "$name"
  done >SHA256SUMS
)
sums=$(sha256sum "$out/SHA256SUMS" | cut -d' ' -f1)
cat "$out/SHA256SUMS"
echo "SHA256SUMS: $sums"
if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "sums=$sums" >>"$GITHUB_OUTPUT"; fi
