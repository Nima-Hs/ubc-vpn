#!/usr/bin/env bash
# Says which version the Release workflow publishes, and checks that it may.
# Writes that version's section of CHANGELOG.md to release-notes.md.
#
# Usage: DRY_RUN=<true|false> GIT_CLIFF=<path to git-cliff> packaging/release/plan.sh
#
# Run it from the top of a checkout with its whole history and tags. Reads
# DRY_RUN, GIT_CLIFF and GITHUB_REF; appends "version=<X.Y.Z>" to
# $GITHUB_OUTPUT when it is set. Leaves release-notes.md in the working
# folder.
#
# Always: Cargo.toml's workspace version and app/package.json's agree, and
# CHANGELOG.md has a section for it. Unless DRY_RUN is true: the run is on
# main; no tag vX.Y.Z points at another commit; unless the tag is already at
# this commit, the squash-merged "chore(release): vX.Y.Z" commit is on main
# since the last tag, every commit merged after it is of a type that
# releases nothing and none is a revert (packaging/release/unpublished.sh),
# and CHANGELOG.md is as that commit left it, so the changelog still says
# what the release holds; and the app trusts a real pair of update keys
# (app/scripts/check-release-keys.mjs), so the release can update itself.
set -euo pipefail

fail() {
  echo "error: $*" >&2
  exit 1
}
case "${DRY_RUN:-}" in
  true | false) ;;
  *) fail "set DRY_RUN to true or false" ;;
esac
[ -f Cargo.toml ] && [ -f app/package.json ] || fail "run this from the top of the repository"

version=$(awk '/^\[/ { section = $0 } section == "[workspace.package]" && /^version = "/ { gsub(/^version = "|"$/, ""); print }' Cargo.toml)
[[ $version =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] ||
  fail "Cargo.toml's workspace version is not a plain X.Y.Z"
package=$(node -p 'JSON.parse(require("fs").readFileSync("app/package.json", "utf8")).version')
[ "$package" = "$version" ] || fail "app/package.json says $package, Cargo.toml says $version"

# The section's lines, between its heading and the next release's.
[ -f CHANGELOG.md ] || fail "there is no CHANGELOG.md; prepare the release first (Release (prepare))"
awk -v head="## [$version] - " '
  index($0, head) == 1 { on = 1; next }
  on && /^(## |\[[0-9]+\.[0-9]+\.[0-9]+\]: )/ { exit }
  on' CHANGELOG.md >release-notes.md
grep -q '^- ' release-notes.md || fail "CHANGELOG.md has no entries for $version; prepare the release first"

tag="v$version"
if [ "$DRY_RUN" = false ]; then
  [ "${GITHUB_REF:-}" = refs/heads/main ] || fail "a release is published from main only; start the workflow on main"
  if existing=$(git rev-parse --quiet --verify "refs/tags/$tag^{commit}"); then
    [ "$existing" = "$(git rev-parse HEAD)" ] || fail "$tag already exists, at another commit"
    echo "$tag already points at this commit; publishing continues where it stopped." >&2
  else
    here=$(cd "$(dirname "$0")" && pwd)
    pending=$(bash "$here/unpublished.sh" "$version") ||
      fail "main has no release commit for $tag since the last release. Prepare and merge the release first (Release (prepare))."
    read -r release_commit after <<<"$pending"
    [ "$after" -eq 0 ] ||
      fail "$after commit(s) that release something or revert a change were merged after the release commit for $tag ($release_commit), so its changelog would not say what it holds. Start Release (prepare) again: it prepares $tag again with them."
    # The changelog is the one the release pull request wrote.
    git diff --quiet "$release_commit" HEAD -- CHANGELOG.md ||
      fail "CHANGELOG.md changed after the release commit for $tag ($release_commit), and it is never edited by hand. Undo that change, or start Release (prepare) again."
    if [ "$release_commit" != "$(git rev-parse HEAD)" ]; then
      echo "Only commits that release nothing were merged after the release commit; publishing main as it is." >&2
    fi
  fi
  (cd app && node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON scripts/check-release-keys.mjs) ||
    fail "the app does not trust a real pair of update keys, so this release could never update itself"
else
  echo "Dry run: building $tag as an unsigned draft; nothing is tagged or published." >&2
fi

echo "version=$version"
if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "version=$version" >>"$GITHUB_OUTPUT"; fi
