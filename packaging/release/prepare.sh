#!/usr/bin/env bash
# Prepares the next release in the working tree: works out its version from
# the commits since the last release, sets it in Cargo.toml, Cargo.lock and
# app/package.json together, and writes CHANGELOG.md again from the whole
# history. It commits nothing and pushes nothing; the Release (prepare)
# workflow does that, onto a branch of its own.
#
# Usage: GIT_CLIFF=<path to git-cliff> packaging/release/prepare.sh
#
# Run it from the top of a clean checkout of main with its whole history and
# tags. The rules are in .claude/rules/workflow.md, "Versions and
# changelog", and cliff.toml puts them into git-cliff's terms;
# packaging/release/tests/version.sh checks them on made-up histories.
#
# A release prepared and merged but not published, because other pull
# requests were merged first, is prepared again from the last tag with what
# was merged since (packaging/release/unpublished.sh), unless only types that
# release nothing were merged since: then it is ready to publish as it is.
#
# Prints "version=<X.Y.Z>" and "release=true", or "release=false" when only
# commit types that release nothing were merged since the last release, with
# "unpublished=<X.Y.Z>" when that release is prepared but not published; and
# appends the same lines to $GITHUB_OUTPUT when it is set. Exit code 1 on any
# problem, 2 on a wrong command line.
set -euo pipefail

if [ $# -ne 0 ]; then
  echo "usage: GIT_CLIFF=<path to git-cliff> $0" >&2
  exit 2
fi
cliff=${GIT_CLIFF:-git-cliff}
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
fail() {
  echo "error: $*" >&2
  exit 1
}
say() {
  echo "$1"
  if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "$1" >>"$GITHUB_OUTPUT"; fi
}

[ -f cliff.toml ] && [ -f Cargo.toml ] && [ -f app/package.json ] ||
  fail "run this from the top of the repository"
[ -z "$(git status --porcelain)" ] || fail "the working tree has changes; start from a clean checkout"
[ "$(git rev-parse --is-shallow-repository)" = false ] ||
  fail "the checkout is shallow; the changelog needs the whole history and its tags"

semver='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'

# The version every file holds now. Cargo.toml's is the one under
# [workspace.package]; every crate takes it from there.
cargo_version() {
  awk '/^\[/ { section = $0 } section == "[workspace.package]" && /^version = "/ { gsub(/^version = "|"$/, ""); print }' Cargo.toml
}
package_version() {
  node -p 'JSON.parse(require("fs").readFileSync("app/package.json", "utf8")).version'
}
current=$(cargo_version)
[[ $current =~ $semver ]] || fail "Cargo.toml's workspace version is not a plain X.Y.Z"
[ "$(package_version)" = "$current" ] ||
  fail "app/package.json says $(package_version), Cargo.toml says $current; they must match"

# The last release: the newest v-tag that is part of this history.
last=$(git describe --tags --abbrev=0 --match 'v[0-9]*' HEAD 2>/dev/null || true)
released=0.0.0
if [ -n "$last" ]; then
  [[ ${last#v} =~ $semver ]] || fail "the last tag, $last, is not vX.Y.Z"
  released=${last#v}
fi

# A release that was prepared and merged but not published yet, because
# more was merged before it could be: the files hold its version, and
# main holds its "chore(release)" commit since the last tag. It is
# prepared again, with what was merged since.
here=$(cd "$(dirname "$0")" && pwd)
pending_commit=
if pending=$(GIT_CLIFF="$cliff" bash "$here/unpublished.sh" "$current" 2>/dev/null); then
  read -r pending_commit pending_count <<<"$pending"
  if [ "$pending_count" -eq 0 ]; then
    echo "v$current is prepared (commit $pending_commit) and only commit types that release nothing were merged since. Publish it as it is: start the Release workflow." >&2
    say "release=false"
    say "unpublished=$current"
    exit 0
  fi
  echo "v$current was prepared but not published, and $pending_count commit(s) that release something or revert a change were merged since. Preparing it again with them." >&2
elif [ -n "$last" ]; then
  [ "$released" = "$current" ] ||
    fail "the files say $current but the last release is $last, and no unpublished release of $current is on main; versions are only changed by this script"
else
  # Before the first release the files hold the first version.
  [ "$current" = 0.1.0 ] || fail "there is no release yet, so the files must say 0.1.0, not $current"
fi

# Changes taken back since the last release are left out of the version and
# the changelog: each commit a revert since then names with git's "This
# reverts commit <sha>." line, if that commit is also since the last
# release. Only a commit whose own subject is a revert (the subjects
# unpublished.sh counts) can name one, so the line quoted in another
# commit's message leaves nothing out. A revert of an older release's change
# leaves that release's section as it was.
#
# A known limit: reverting the revert puts the change back in the code but
# not in the changelog. The first revert still names the original commit, so
# that commit stays left out, and the revert of the revert releases nothing
# by its type.
range=HEAD
if [ -n "$last" ]; then range="$last..HEAD"; fi
revert_subject='^(revert(\([^)]*\))?!?: |Revert ")'
# Prints the full SHA of each commit that a revert in $range names, once each.
reverted_commits() {
  local commit subject
  git log --format='%H %s' "$range" | while read -r commit subject; do
    [[ $subject =~ $revert_subject ]] || continue
    git log -1 --format=%B "$commit" | sed -nE 's/^This reverts commit ([0-9a-f]{40})\.?$/\1/p'
  done | LC_ALL=C sort -u
}
skip=()
while IFS= read -r sha; do
  if [ -n "$(git rev-list "$range" | grep -x "$sha")" ]; then
    skip+=(--skip-commit "$sha")
    echo "Leaving out $sha: it was reverted." >&2
  fi
done < <(reverted_commits)
run_cliff() { "$cliff" ${skip[@]+"${skip[@]}"} "$@"; }

# Only commits that release something are left after cliff.toml's filters.
count=$(run_cliff --unreleased --context 2>/dev/null |
  node -e 'const r = JSON.parse(require("fs").readFileSync(0, "utf8")); console.log(r.length === 0 ? 0 : r.length === 1 ? r[0].commits.length : -1)')
[ "$count" -ge 0 ] || fail "git-cliff gave more than one unreleased release"
if [ "$count" -eq 0 ]; then
  echo "Nothing to release: only commit types that release nothing were merged since ${last:-the start}." >&2
  say "release=false"
  exit 0
fi

next=$(run_cliff --bumped-version 2>/dev/null)
next=${next#v}
[[ $next =~ $semver ]] || fail "git-cliff worked out a version that is not X.Y.Z"
# <a> <b>: above, at or below 0 as a is newer than, the same as or older
# than b, in SemVer order.
compare() {
  node -e '
    const [a, b] = process.argv.slice(1).map((v) => v.split(".").map(Number));
    console.log(a[0] - b[0] || a[1] - b[1] || a[2] - b[2]);' "$1" "$2"
}
# An unpublished release is prepared again at the higher of the version
# worked out now and the one it already has. Leaving out a reverted change
# can lower the bump (a reverted "feat!", then a "fix"), and the files'
# version never goes down: SemVer allows a version that skips one.
if [ -n "$pending_commit" ] && [ "$(compare "$next" "$current")" -lt 0 ]; then
  echo "Keeping $current, the version v$current was prepared at; what is left since ${last:-the start} alone would make $next." >&2
  next=$current
fi
if [ -n "$last" ]; then
  [ "$(compare "$next" "$released")" -gt 0 ] || fail "the next version, $next, is not newer than $last"
  # An unpublished release is never prepared again at a lower version.
  [ "$(compare "$next" "$current")" -ge 0 ] || fail "the next version, $next, is older than the files' $current"
else
  [ "$next" = 0.1.0 ] || fail "the first release must be 0.1.0, not $next"
fi
echo "Releasing $next: $count commit(s) since ${last:-the start} release something." >&2

if [ "$next" != "$current" ]; then
  # The one version line in Cargo.toml, and app/package.json's top-level
  # version, with nothing else in either file changed.
  awk -v next_version="$next" '
    /^\[/ { section = $0 }
    section == "[workspace.package]" && /^version = "/ && !done { print "version = \"" next_version "\""; done = 1; next }
    { print }' Cargo.toml >"$scratch/Cargo.toml"
  cat "$scratch/Cargo.toml" >Cargo.toml
  node -e '
    const fs = require("fs");
    const [path, from, to] = process.argv.slice(1);
    const text = fs.readFileSync(path, "utf8");
    const line = `\n  "version": "${from}",\n`;
    if (text.split(line).length !== 2) throw new Error(`${path} has no single top-level version line`);
    fs.writeFileSync(path, text.replace(line, `\n  "version": "${to}",\n`));' app/package.json "$current" "$next"
  [ "$(cargo_version)" = "$next" ] && [ "$(package_version)" = "$next" ] ||
    fail "the new version did not land in Cargo.toml and app/package.json"

  # Cargo writes the workspace crates' new version into Cargo.lock. Nothing
  # else in it may change: every changed line is a version line.
  cargo update --workspace --quiet
  if git diff --unified=0 Cargo.lock | grep -E '^[-+][^-+]' | grep -vqE '^[-+]version = "'; then
    git diff Cargo.lock >&2
    fail "cargo changed more of Cargo.lock than the workspace crates' versions"
  fi
fi

run_cliff --tag "v$next" --output CHANGELOG.md 2>/dev/null
# One newline at the end, whatever the template leaves.
node -e '
  const fs = require("fs");
  fs.writeFileSync("CHANGELOG.md", fs.readFileSync("CHANGELOG.md", "utf8").trimEnd() + "\n");'
grep -qE "^## \[${next//./\\.}\] - [0-9]{4}-[0-9]{2}-[0-9]{2}\$" CHANGELOG.md ||
  fail "CHANGELOG.md has no section for $next"

changed=$(git status --porcelain | sed 's/^...//' | LC_ALL=C sort | tr '\n' ' ')
case "$changed" in
  "CHANGELOG.md " | "CHANGELOG.md Cargo.lock Cargo.toml app/package.json ") ;;
  *) fail "preparing changed files it should not have: $changed" ;;
esac
say "version=$next"
say "release=true"
