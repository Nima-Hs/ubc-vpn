#!/usr/bin/env bash
# Finds a release that was prepared and merged but not yet published: the
# newest "chore(release): v<version>" commit since the last v-tag.
#
# Usage: GIT_CLIFF=<path to git-cliff> packaging/release/unpublished.sh <version>
#
# Run it from the top of a checkout with its whole history and tags. Prints
# "<commit> <count>": the release commit, and how many commits merged after
# it release something under cliff.toml's rules or are reverts. Exit code 1
# if there is no such commit, 2 on a wrong command line. Changes nothing.
#
# prepare.sh uses it to prepare such a release again when more was merged
# after it, and plan.sh to publish one after which only commits that release
# nothing were merged.
set -euo pipefail

if [ $# -ne 1 ] || ! [[ $1 =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
  echo "usage: GIT_CLIFF=<path to git-cliff> $0 <X.Y.Z>" >&2
  exit 2
fi
version=$1
cliff=${GIT_CLIFF:-git-cliff}

last=$(git describe --tags --abbrev=0 --match 'v[0-9]*' HEAD 2>/dev/null || true)
range=HEAD
if [ -n "$last" ]; then range="$last..HEAD"; fi
# Subjects as a squash merge writes them, with or without "(#N)".
pattern="^chore\\(release\\): v${version//./\\.}( \\(#[0-9]+\\))?\$"
commit=
while IFS=' ' read -r sha subject; do
  if [[ $subject =~ $pattern ]]; then
    commit=$sha
    break
  fi
done < <(git log --first-parent --format='%H %s' "$range")
if [ -z "$commit" ]; then
  echo "error: no unpublished release commit for v$version since ${last:-the start}" >&2
  exit 1
fi

count=$("$cliff" "$commit..HEAD" --context 2>/dev/null |
  node -e 'const r = JSON.parse(require("fs").readFileSync(0, "utf8")); console.log(r.reduce((n, release) => n + release.commits.length, 0))')
# A revert releases nothing by itself, but the change it takes back may be
# in the prepared changelog. Counting it means the release is prepared
# again, and prepare.sh leaves reverted changes out.
reverts=$(git log --first-parent --format=%s "$commit..HEAD" | grep -cE '^(revert(\([^)]*\))?!?: |Revert ")' || true)
echo "$commit $((count + reverts))"
