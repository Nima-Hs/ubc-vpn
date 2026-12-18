#!/usr/bin/env bash
# Tags the release commit and publishes the GitHub release, for the Release
# workflow's publish job, after it has checked every file against
# SHA256SUMS.
#
# Usage: packaging/release/publish.sh <version> <folder> <update-list.json>
#
# Reads GH_TOKEN, GITHUB_REPOSITORY and GITHUB_SHA. <folder> is
# assemble.sh's output: the files SHA256SUMS lists, SHA256SUMS itself and
# release-notes.md. Uploads the files, SHA256SUMS and the signed update list,
# which must be named update-list.json, the name the app asks for; the notes
# become the release's text.
#
# The release is made as a draft, given every file, checked, and only then
# published, so the app never sees a release with files missing. A run that
# stopped part way is resumed with "Re-run failed jobs" on the same run: it
# takes up a tag at the same commit and a draft, and refuses a tag at
# another commit or a release that is already published.
set -euo pipefail

if [ $# -ne 3 ]; then
  echo "usage: $0 <version> <folder> <update-list.json>" >&2
  exit 2
fi
version=$1 folder=$2 list=$3
fail() {
  echo "error: $*" >&2
  exit 1
}
[[ $version =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || fail "$version is not X.Y.Z"
: "${GITHUB_REPOSITORY:?}" "${GITHUB_SHA:?}" "${GH_TOKEN:?}"
[[ $GITHUB_SHA =~ ^[0-9a-f]{40}$ ]] || fail "GITHUB_SHA is not a commit"
tag="v$version"
# sha256sum writes "<hash>  <name>", or "<hash> *<name>" in binary mode.
mapfile -t names < <(sed -E 's/^[0-9a-f]{64} [ *]//' "$folder/SHA256SUMS")
[ "${#names[@]}" -gt 0 ] || fail "SHA256SUMS lists nothing"
assets=()
for name in "${names[@]}" SHA256SUMS; do assets+=("$folder/$name"); done
[ "$(basename "$list")" = update-list.json ] && [ -f "$list" ] || fail "$list is not an update-list.json"
assets+=("$list")

# The tag: made here, at the commit this run built, or found there.
if at=$(gh api "repos/$GITHUB_REPOSITORY/git/ref/tags/$tag" --jq '.object.sha' 2>/dev/null); then
  [ "$at" = "$GITHUB_SHA" ] || fail "$tag already exists, at another commit"
  echo "$tag is already at $GITHUB_SHA"
else
  gh api --silent "repos/$GITHUB_REPOSITORY/git/refs" -f "ref=refs/tags/$tag" -f "sha=$GITHUB_SHA"
  echo "tagged $GITHUB_SHA as $tag"
fi

# The release, as a draft until it holds every file.
if draft=$(gh release view "$tag" --repo "$GITHUB_REPOSITORY" --json isDraft --jq .isDraft 2>/dev/null); then
  [ "$draft" = true ] || fail "$tag is already published"
  gh release edit "$tag" --repo "$GITHUB_REPOSITORY" --notes-file "$folder/release-notes.md"
else
  gh release create "$tag" --repo "$GITHUB_REPOSITORY" --verify-tag --draft \
    --title "UBC VPN $version" --notes-file "$folder/release-notes.md"
fi
gh release upload "$tag" --repo "$GITHUB_REPOSITORY" --clobber "${assets[@]}"

# Exactly these files, each at its size.
want=$(for asset in "${assets[@]}"; do printf '%s %s\n' "$(basename "$asset")" "$(stat -c %s "$asset")"; done | LC_ALL=C sort)
have=$(gh release view "$tag" --repo "$GITHUB_REPOSITORY" --json assets --jq '.assets[] | "\(.name) \(.size)"' | LC_ALL=C sort)
[ "$have" = "$want" ] || fail "the draft's files are not the ones assembled: $(echo "$have" | tr '\n' ' ')"

gh release edit "$tag" --repo "$GITHUB_REPOSITORY" --draft=false --latest
echo "published $tag: https://github.com/$GITHUB_REPOSITORY/releases/tag/$tag"
