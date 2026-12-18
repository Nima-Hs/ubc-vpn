#!/usr/bin/env bash
# Checks packaging/release/prepare.sh and cliff.toml against the table in
# .claude/rules/workflow.md, "Versions and changelog", on made-up
# histories: each case makes a small repository with the real cliff.toml,
# a one-crate workspace and an app/package.json, adds the commits, runs
# prepare.sh, and compares the version and the changelog with what the
# rules say.
#
# Usage: GIT_CLIFF=<path to git-cliff> packaging/release/tests/version.sh
#
# Needs git, cargo and node. Touches nothing outside a folder of its own.
set -euo pipefail

root=$(cd "$(dirname "$0")/../../.." && pwd)
: "${GIT_CLIFF:?set GIT_CLIFF to the pinned git-cliff (packaging/release/install-git-cliff.sh)}"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GIT_AUTHOR_NAME=Test GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=Test GIT_COMMITTER_EMAIL=test@example.invalid
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
# No cargo registry is needed: the crate has no dependencies.
export CARGO_NET_OFFLINE=true

failures=0
case_name=
repo=
bad() {
  echo "FAIL [$case_name]: $*" >&2
  failures=$((failures + 1))
}

# A repository at version <version>, tagged v<version> unless it is "none".
start() {
  case_name=$1
  local version=$2
  repo="$work/$(printf '%s' "$case_name" | tr -c 'a-z0-9' '-')"
  mkdir -p "$repo/crates/one/src" "$repo/app"
  cd "$repo"
  git init --quiet --initial-branch=main
  cp "$root/cliff.toml" .
  printf '[workspace]\nresolver = "3"\nmembers = ["crates/*"]\n\n[workspace.package]\n# The one version.\nversion = "%s"\nedition = "2024"\n' \
    "${version/none/0.1.0}" >Cargo.toml
  printf '[package]\nname = "one"\nversion.workspace = true\nedition.workspace = true\n' >crates/one/Cargo.toml
  : >crates/one/src/lib.rs
  printf '{\n  "name": "app",\n  "version": "%s",\n  "private": true,\n  "devDependencies": {\n    "x": {\n      "version": "9.9.9"\n    }\n  }\n}\n' \
    "${version/none/0.1.0}" >app/package.json
  printf 'target/\n' >.gitignore
  cargo generate-lockfile --quiet
  git add -A
  git commit --quiet -m "chore: start"
  if [ "$version" != none ]; then git tag "v$version"; fi
}

commit() {
  git commit --quiet --allow-empty -m "$1"
}

# Runs prepare.sh and checks what it says and writes.
expect() {
  local want=$1 out
  if ! out=$(GIT_CLIFF="$GIT_CLIFF" GITHUB_OUTPUT= bash "$root/packaging/release/prepare.sh" 2>"$work/err"); then
    bad "prepare.sh failed: $(cat "$work/err")"
    return
  fi
  if [ "$want" = none ]; then
    [ "$out" = "release=false" ] || bad "expected nothing to release, got: $out"
    [ -z "$(git status --porcelain)" ] || bad "nothing to release, but files changed"
    return
  fi
  [ "$out" = $'version='"$want"$'\nrelease=true' ] || bad "expected $want, got: $out"
  grep -q "^version = \"$want\"\$" Cargo.toml || bad "Cargo.toml does not say $want"
  [ "$(node -p 'require("./app/package.json").version')" = "$want" ] || bad "app/package.json does not say $want"
  [ "$(node -p 'require("./app/package.json").devDependencies.x.version')" = 9.9.9 ] ||
    bad "app/package.json's other version fields changed"
  grep -A1 '^name = "one"$' Cargo.lock | grep -q "^version = \"$want\"\$" || bad "Cargo.lock does not say $want"
  grep -qE "^## \[$want\] - [0-9]{4}-[0-9]{2}-[0-9]{2}\$" CHANGELOG.md || bad "CHANGELOG.md has no section for $want"
  grep -q "^\[$want\]: https://github.com/Nima-Hs/ubc-vpn/releases/tag/v$want\$" CHANGELOG.md ||
    bad "CHANGELOG.md does not link $want"
}

# What the changelog of the last prepared release holds.
has() { grep -qxF -- "$1" CHANGELOG.md || bad "CHANGELOG.md lacks: $1"; }
lacks() { if grep -qF -- "$1" CHANGELOG.md; then bad "CHANGELOG.md should not hold: $1"; fi; }

# --- Before 1.0.0 -----------------------------------------------------------

start "first release" none
commit "feat: connect to the vpn (#1)"
commit "docs: explain it"
expect 0.1.0
has "### Added"
has "- connect to the vpn ([#1](https://github.com/Nima-Hs/ubc-vpn/pull/1))"
lacks "explain it"

start "first release, nothing that releases" none
commit "docs: explain it"
expect none

for type in docs test build ci chore revert; do
  start "0.x $type alone" 0.1.0
  commit "$type: something"
  commit "$type(scope): something else"
  expect none
done

start "0.x fix" 0.1.0
commit "fix: stop a leak"
expect 0.1.1
has "### Fixed"
has "- stop a leak"

start "0.x feat bumps the patch" 0.1.0
commit "feat(app): add a screen"
commit "fix: stop a leak"
expect 0.1.1
has "- app: add a screen"

start "0.x perf and refactor" 0.3.4
commit "perf: faster"
commit "refactor(core): tidier"
expect 0.3.5
has "### Changed"
has "- faster"
has "- core: tidier"

start "0.x breaking feat bumps the minor" 0.3.4
commit "feat!: drop the old setting"
commit "fix: stop a leak"
expect 0.4.0
has "- **Breaking:** drop the old setting"

start "0.x breaking of a type that releases nothing" 0.3.4
commit "chore(deps)!: require a newer system"
expect 0.4.0
has "- **Breaking:** deps: require a newer system"

start "0.x breaking change footer" 0.3.4
commit $'build: move the files\n\nBREAKING CHANGE: the service is in a new folder'
expect 0.4.0
has "- **Breaking:** move the files"

# --- From 1.0.0 -------------------------------------------------------------

start "1.x fix" 1.2.3
commit "fix: stop a leak"
commit "docs: explain it"
expect 1.2.4

start "1.x feat bumps the minor" 1.2.3
commit "fix: stop a leak"
commit "feat: add a screen"
expect 1.3.0

start "1.x perf" 1.2.3
commit "perf: faster"
expect 1.2.4

start "1.x breaking bumps the major" 1.2.3
commit "feat: add a screen"
commit "fix(core)!: refuse a bad route"
expect 2.0.0
has "- **Breaking:** core: refuse a bad route"

start "1.x nothing that releases" 1.2.3
commit "ci: faster runs"
expect none

# --- The sections and the history -------------------------------------------

start "sections in order, older releases kept" 0.1.0
commit "fix: first fix"
git tag v0.1.1
# Files follow the tag, as after a release pull request.
sed -i.bak 's/^version = "0.1.0"$/version = "0.1.1"/' Cargo.toml && rm Cargo.toml.bak
sed -i.bak 's/^  "version": "0.1.0",$/  "version": "0.1.1",/' app/package.json && rm app/package.json.bak
cargo update --workspace --quiet
git commit --quiet -am "chore(release): v0.1.1"
commit "fix: second fix"
commit "refactor: tidier"
commit "feat: a feature"
commit "test: more tests"
expect 0.1.2
order=$(grep -E '^## |^### ' CHANGELOG.md | sed -E 's/ - [0-9]{4}-[0-9]{2}-[0-9]{2}$//' | tr '\n' '|')
[ "$order" = "## [0.1.2]|### Added|### Changed|### Fixed|## [0.1.1]|### Fixed|## [0.1.0]|" ] ||
  bad "sections out of order: $order"
has "[0.1.1]: https://github.com/Nima-Hs/ubc-vpn/releases/tag/v0.1.1"
lacks "more tests"
lacks "- v0.1.1"

# --- A release prepared, merged, and not published --------------------------

# Merges what prepare.sh wrote, as the release pull request's squash merge.
merge_release() {
  git add -A
  git commit --quiet -m "chore(release): v$1 (#9)"
}
# The changelog's own section for <version>, without its date.
section() {
  awk -v head="## [$1] - " 'index($0, head) == 1 { on = 1; next } on && /^(## |\[)/ { exit } on' CHANGELOG.md
}

start "unpublished, then only types that release nothing" 0.1.0
commit "fix: stop a leak"
expect 0.1.1
merge_release 0.1.1
commit "docs: explain it"
commit "ci: faster runs"
out=$(GIT_CLIFF="$GIT_CLIFF" GITHUB_OUTPUT= bash "$root/packaging/release/prepare.sh" 2>"$work/err") ||
  bad "prepare.sh failed: $(cat "$work/err")"
[ "$out" = $'release=false\nunpublished=0.1.1' ] || bad "expected v0.1.1 to be ready to publish, got: $out"
[ -z "$(git status --porcelain)" ] || bad "a ready release changed files"

start "unpublished, then a fix: prepared again at the same version" 0.1.0
commit "fix: stop a leak"
expect 0.1.1
merge_release 0.1.1
commit "fix: stop another leak"
expect 0.1.1
[ "$(section 0.1.1 | grep -c '^- ')" -eq 2 ] || bad "the section should list both fixes: $(section 0.1.1)"
[ "$(grep -c '^## \[0\.1\.1\]' CHANGELOG.md)" -eq 1 ] || bad "0.1.1 has more than one section"

start "unpublished, then a breaking change: prepared again at a higher version" 0.1.0
commit "fix: stop a leak"
expect 0.1.1
merge_release 0.1.1
commit "feat!: drop the old setting"
expect 0.2.0
has "- stop a leak"
lacks "## [0.1.1]"

start "unpublished, then a revert: prepared again without the reverted change" 0.1.0
commit "fix: stop a leak"
commit "feat: add a screen (#3)"
reverted=$(git rev-parse HEAD)
expect 0.1.1
merge_release 0.1.1
has "- add a screen ([#3](https://github.com/Nima-Hs/ubc-vpn/pull/3))"
commit $'revert: add a screen (#4)\n\nThis reverts commit '"$reverted"'.'
expect 0.1.1
lacks "add a screen"
has "- stop a leak"

start "a revert of an older release's change leaves that release as it was" 0.1.0
commit "feat: add a screen (#3)"
reverted=$(git rev-parse HEAD)
git tag v0.1.1
sed -i.bak 's/^version = "0.1.0"$/version = "0.1.1"/' Cargo.toml && rm Cargo.toml.bak
sed -i.bak 's/^  "version": "0.1.0",$/  "version": "0.1.1",/' app/package.json && rm app/package.json.bak
cargo update --workspace --quiet
git commit --quiet -am "chore(release): v0.1.1"
commit $'revert: add a screen (#4)\n\nThis reverts commit '"$reverted"'.'
commit "fix: stop a leak"
expect 0.1.2
has "- add a screen ([#3](https://github.com/Nima-Hs/ubc-vpn/pull/3))"

start "unpublished breaking change, reverted, then a fix: keeps its version" 0.1.0
commit "feat!: drop a setting (#3)"
reverted=$(git rev-parse HEAD)
expect 0.2.0
merge_release 0.2.0
commit $'revert: drop a setting (#4)\n\nThis reverts commit '"$reverted"'.'
commit "fix: stop a leak (#5)"
expect 0.2.0
lacks "drop a setting"
has "- stop a leak ([#5](https://github.com/Nima-Hs/ubc-vpn/pull/5))"

start "the revert line in a commit that is not a revert leaves nothing out" 0.1.0
commit "feat: add a screen (#3)"
quoted=$(git rev-parse HEAD)
commit $'fix: stop a leak (#4)\n\nThis reverts commit '"$quoted"'.'
expect 0.1.1
has "- add a screen ([#3](https://github.com/Nima-Hs/ubc-vpn/pull/3))"

start "unpublished first release, then a feature" none
commit "feat: connect"
expect 0.1.0
merge_release 0.1.0
commit "feat: disconnect"
expect 0.1.0
has "- disconnect"

# --- What prepare.sh refuses ------------------------------------------------

refuses() {
  local why=$1
  if GIT_CLIFF="$GIT_CLIFF" GITHUB_OUTPUT= bash "$root/packaging/release/prepare.sh" >/dev/null 2>"$work/err"; then
    bad "prepare.sh should have refused: $why"
  elif ! grep -q "^error: " "$work/err"; then
    bad "prepare.sh failed without saying why: $(cat "$work/err")"
  fi
}

start "a hand-edited version" 0.1.0
commit "feat!: drop a setting"
sed -i.bak 's/^version = "0.1.0"$/version = "0.1.5"/' Cargo.toml && rm Cargo.toml.bak
sed -i.bak 's/^  "version": "0.1.0",$/  "version": "0.1.5",/' app/package.json && rm app/package.json.bak
git commit --quiet -am "fix: claim a version"
refuses "both files say a version the last tag does not"

start "versions that disagree" 0.1.0
commit "fix: stop a leak"
sed -i.bak 's/^  "version": "0.1.0",$/  "version": "0.1.5",/' app/package.json && rm app/package.json.bak
git commit --quiet -am "fix: claim a version"
refuses "app/package.json does not match Cargo.toml"

start "a dirty tree" 0.1.0
commit "fix: stop a leak"
echo stray >stray.txt
refuses "the working tree has changes"

if [ "$failures" -ne 0 ]; then
  echo "$failures check(s) failed" >&2
  exit 1
fi
echo "every version and changelog check passed"
