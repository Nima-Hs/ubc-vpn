#!/usr/bin/env bash
# Says which version the Release workflow publishes, and checks that it may.
# Writes that version's section of CHANGELOG.md to release-notes.md.
#
# Usage: DRY_RUN=<true|false> packaging/release/plan.sh
#
# Run it from the top of a checkout with its tags. Reads DRY_RUN and
# GITHUB_REF; appends "version=<X.Y.Z>" to $GITHUB_OUTPUT when it is set.
# Leaves release-notes.md in the working folder.
#
# Always: Cargo.toml's workspace version and app/package.json's agree, and
# CHANGELOG.md has a section for it. Unless DRY_RUN is true: the run is on
# main, the checkout's commit is the squash-merged
# "chore(release): vX.Y.Z" commit for that version, no tag vX.Y.Z points
# at another commit, and the app trusts a real pair of update keys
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
  subject=$(git log -1 --format=%s HEAD)
  [[ $subject =~ ^chore\(release\):\ v${version//./\\.}(\ \(#[0-9]+\))?$ ]] ||
    fail "main's newest commit is \"$subject\", not the release commit for $tag. Prepare and merge the release first, and publish before anything else is merged."
  if existing=$(git rev-parse --quiet --verify "refs/tags/$tag^{commit}"); then
    [ "$existing" = "$(git rev-parse HEAD)" ] || fail "$tag already exists, at another commit"
    echo "$tag already points at this commit; publishing continues where it stopped." >&2
  fi
  (cd app && node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON scripts/check-release-keys.mjs) ||
    fail "the app does not trust a real pair of update keys, so this release could never update itself"
else
  echo "Dry run: building $tag as an unsigned draft; nothing is tagged or published." >&2
fi

echo "version=$version"
if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "version=$version" >>"$GITHUB_OUTPUT"; fi
