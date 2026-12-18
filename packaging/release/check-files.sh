#!/usr/bin/env bash
# Checks that a downloaded release-draft artifact is what assemble.sh wrote,
# before a job of the Release workflow signs or publishes it.
#
# Usage: packaging/release/check-files.sh <folder> <sha256 of SHA256SUMS>
#
# <folder> must hold exactly the files SHA256SUMS lists, SHA256SUMS and
# release-notes.md; every file must match SHA256SUMS, and SHA256SUMS must
# have the SHA-256 assemble gave as its job output. Changes nothing.
set -euo pipefail

if [ $# -ne 2 ]; then
  echo "usage: $0 <folder> <sha256 of SHA256SUMS>" >&2
  exit 2
fi
fail() {
  echo "error: $*" >&2
  exit 1
}
cd "$1"
[ -f SHA256SUMS ] || fail "there is no SHA256SUMS"
[ "$(sha256sum SHA256SUMS | cut -d' ' -f1)" = "$2" ] ||
  fail "SHA256SUMS is not the one assemble wrote"
sha256sum --check --strict --quiet SHA256SUMS || fail "a file does not match SHA256SUMS"
want=$( (sed -E 's/^[0-9a-f]{64} [ *]//' SHA256SUMS; echo SHA256SUMS; echo release-notes.md) | LC_ALL=C sort)
have=$(find . -mindepth 1 | sed 's|^\./||' | LC_ALL=C sort)
[ "$have" = "$want" ] || fail "the folder holds other files than SHA256SUMS lists: $(echo "$have" | tr '\n' ' ')"
echo "every file is the one assembled"
