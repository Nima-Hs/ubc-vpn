#!/usr/bin/env bash
# Downloads the git-cliff release pinned in git-cliff.pin into <folder> and
# stops unless its SHA-256 is the pinned one. Prints the program's path.
#
# Usage: packaging/release/install-git-cliff.sh <folder>
#
# Leaves the unpacked release in <folder>.
#
# git-cliff (MIT OR Apache-2.0) writes CHANGELOG.md and works out the next
# version; it is a release tool and is never shipped. To move to a newer
# release at least two weeks old, change the version and the three
# checksums, taken from the release's own page.
set -euo pipefail

if [ $# -ne 1 ]; then
  echo "usage: $0 <folder>" >&2
  exit 2
fi
here=$(cd "$(dirname "$0")" && pwd)
dest=$1

pin=()
while IFS= read -r line || [ -n "$line" ]; do pin+=("$line"); done <"$here/git-cliff.pin"
if [ "${#pin[@]}" -ne 4 ]; then
  echo "error: $here/git-cliff.pin is not as expected" >&2
  exit 1
fi
value() { printf '%s\n' "${pin[@]}" | sed -n "s/^$1=\([0-9a-z.]*\)\$/\1/p"; }
version=$(value GIT_CLIFF_VERSION)

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) target=x86_64-unknown-linux-gnu sum=$(value GIT_CLIFF_LINUX_X64_SHA256) ext=tar.gz exe= ;;
  Darwin-arm64) target=aarch64-apple-darwin sum=$(value GIT_CLIFF_MACOS_ARM64_SHA256) ext=tar.gz exe= ;;
  MINGW64_NT*-x86_64 | MSYS_NT*-x86_64)
    target=x86_64-pc-windows-msvc sum=$(value GIT_CLIFF_WINDOWS_X64_SHA256) ext=zip exe=.exe ;;
  *)
    echo "error: no pinned git-cliff for $(uname -s) $(uname -m)" >&2
    exit 1
    ;;
esac
if ! [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && $sum =~ ^[0-9a-f]{64}$ ]]; then
  echo "error: $here/git-cliff.pin is not as expected" >&2
  exit 1
fi

name="git-cliff-$version-$target.$ext"
mkdir -p "$dest"
dest=$(cd "$dest" && pwd)
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
  --retry 3 --max-time 300 \
  --output "$dest/$name" \
  "https://github.com/orhun/git-cliff/releases/download/v$version/$name"
if [ "$(sha256sum "$dest/$name" | cut -d' ' -f1)" != "$sum" ]; then
  rm -f "$dest/$name"
  echo "error: $name is not the pinned file (SHA-256 differs)" >&2
  exit 1
fi
if [ "$ext" = zip ]; then
  powershell.exe -NoProfile -Command "Expand-Archive -Force -LiteralPath '$(cygpath -w "$dest/$name")' -DestinationPath '$(cygpath -w "$dest")'" >&2
else
  tar -xzf "$dest/$name" -C "$dest"
fi
rm -f "$dest/$name"
program="$dest/git-cliff-$version/git-cliff$exe"
if [ "$("$program" --version)" != "git-cliff $version" ]; then
  echo "error: the unpacked git-cliff is not version $version" >&2
  exit 1
fi
echo "$program"
