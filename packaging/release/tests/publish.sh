#!/usr/bin/env bash
# Checks packaging/release/plan.sh and assemble.sh, the Release workflow's
# checks before anything is published, on made-up repositories and
# artifacts. Each case must fail if the rule it names is taken out.
#
# Usage: packaging/release/tests/publish.sh
#
# Needs git, node, GNU coreutils, and GIT_CLIFF set to the pinned
# git-cliff (packaging/release/install-git-cliff.sh). Touches nothing
# outside a folder of its own.
set -euo pipefail

root=$(cd "$(dirname "$0")/../../.." && pwd)
: "${GIT_CLIFF:?set GIT_CLIFF to the pinned git-cliff (packaging/release/install-git-cliff.sh)}"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GIT_AUTHOR_NAME=Test GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=Test GIT_COMMITTER_EMAIL=test@example.invalid
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
unset GITHUB_OUTPUT

failures=0
bad() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}
# <name> <command...>: the command must succeed.
passes() {
  local name=$1
  shift
  if "$@" >"$work/log" 2>&1; then echo "ok: $name"; else bad "$name: $(cat "$work/log")"; fi
}
# <name> <command...>: the command must fail, saying why.
refuses() {
  local name=$1
  shift
  if "$@" >"$work/log" 2>&1; then
    bad "$name: it should have refused"
  elif ! grep -q '^error: ' "$work/log"; then
    bad "$name: it failed without saying why: $(cat "$work/log")"
  else
    echo "ok: $name"
  fi
}

# --- plan.sh ------------------------------------------------------------------

# A repository at <version> whose last commit is <subject>, with a
# changelog section for <section>.
repo() {
  local version=$1 subject=$2 section=$3
  rm -rf "$work/repo"
  mkdir -p "$work/repo/app/scripts" "$work/repo/app/src/main/update"
  cd "$work/repo"
  git init --quiet --initial-branch=main
  cp "$root/cliff.toml" .
  printf '[workspace.package]\nversion = "%s"\n' "$version" >Cargo.toml
  printf '{\n  "version": "%s"\n}\n' "$version" >app/package.json
  printf '# Changelog\n\n## [%s] - 2026-01-02\n\n### Fixed\n\n- stop a leak\n\n## [0.0.9] - 2026-01-01\n\n### Added\n\n- older\n\n[%s]: x\n' \
    "$section" "$section" >CHANGELOG.md
  # Stands in for the real key check: passes unless told to fail.
  printf 'if (process.env.KEYS_MISSING) { console.error("placeholder"); process.exit(1); }\n' \
    >app/scripts/check-release-keys.mjs
  git add -A
  git commit --quiet -m "$subject"
}
plan() { (cd "$work/repo" && DRY_RUN=$1 GITHUB_REF=${2:-refs/heads/main} bash "$root/packaging/release/plan.sh"); }

repo 0.1.0 "chore(release): v0.1.0 (#12)" 0.1.0
passes "a merged release commit is published" plan false
[ "$(cat "$work/repo/release-notes.md")" = $'\n### Fixed\n\n- stop a leak' ] ||
  bad "the release notes are not the version's section alone: $(cat "$work/repo/release-notes.md")"
refuses "only from main" plan false refs/heads/feat/x
passes "a dry run from any branch" plan true refs/heads/feat/x
refuses "the keys must be real" env KEYS_MISSING=1 bash -c "cd '$work/repo' && DRY_RUN=false GITHUB_REF=refs/heads/main bash '$root/packaging/release/plan.sh'"
passes "a dry run needs no keys" env KEYS_MISSING=1 bash -c "cd '$work/repo' && DRY_RUN=true bash '$root/packaging/release/plan.sh'"
(cd "$work/repo" && git tag v0.1.0)
passes "a tag at the release commit is taken up" plan false
(cd "$work/repo" && git commit --quiet --allow-empty -m "chore(release): v0.1.0" && git tag -f v0.1.0 HEAD~1 >/dev/null)
refuses "a tag at another commit" plan false

repo 0.1.0 "fix: something merged after the release" 0.1.0
refuses "no release commit on main" plan false
passes "a dry run of an unreleased main" plan true

# Merged after the release commit, before it was published.
repo 0.1.0 "chore(release): v0.1.0 (#12)" 0.1.0
(cd "$work/repo" && git commit --quiet --allow-empty -m "docs: explain it (#13)" &&
  git commit --quiet --allow-empty -m "ci: faster runs (#14)")
passes "only types that release nothing merged after the release commit" plan false
(cd "$work/repo" && git commit --quiet --allow-empty -m "fix: stop a leak (#15)")
refuses "a fix merged after the release commit" plan false
grep -q "Start Release (prepare) again" "$work/log" || bad "it does not say to prepare the release again"

repo 0.1.0 "chore(release): v0.1.0 (#12)" 0.1.0
(cd "$work/repo" && git commit --quiet --allow-empty -m "feat(app)!: drop a setting (#13)")
refuses "a breaking change merged after the release commit" plan false

repo 0.1.0 "chore(release): v0.1.0 (#12)" 0.1.0
(cd "$work/repo" && git commit --quiet --allow-empty -m "revert: add a screen (#13)")
refuses "a revert merged after the release commit" plan false
repo 0.1.0 "chore(release): v0.1.0 (#12)" 0.1.0
(cd "$work/repo" && git commit --quiet --allow-empty -m 'Revert "feat: add a screen"')
refuses "a revert as git writes it, merged after the release commit" plan false

repo 0.1.0 "chore(release): v0.1.0 (#12)" 0.1.0
(cd "$work/repo" && echo "- added by hand" >>CHANGELOG.md && git commit --quiet -am "docs: touch the changelog (#13)")
refuses "CHANGELOG.md changed after the release commit" plan false

repo 0.1.0 "chore(release): v0.1.1" 0.1.0
refuses "the release commit names another version" plan false

repo 0.1.0 "chore(release): v0.1.0" 0.2.0
refuses "no changelog section for the version" plan true

repo 0.1.0 "chore(release): v0.1.0" 0.1.0
printf '{\n  "version": "0.1.1"\n}\n' >"$work/repo/app/package.json"
refuses "the versions disagree" plan true

# --- assemble.sh --------------------------------------------------------------

v=1.2.3
built() {
  rm -rf "$work/built" "$work/out"
  local b=$work/built
  mkdir -p "$b"/{ubc-vpn-windows-x64-setup-unsigned,ubc-vpn-macos-arm64-pkg-unsigned,ubc-vpn-linux-x64-deb-unsigned,ubc-vpn-linux-x64-rpm-unsigned}
  mkdir -p "$b"/{ubc-vpn-windows-x64-sources,ubc-vpn-macos-arm64-sources,ubc-vpn-linux-x64-sources,notes}
  echo exe >"$b/ubc-vpn-windows-x64-setup-unsigned/ubc-vpn-setup-$v-x64.exe"
  (cd "$b/ubc-vpn-windows-x64-setup-unsigned" && sha256sum --binary "ubc-vpn-setup-$v-x64.exe" >ubc-vpn.exe.sha256)
  echo pkg >"$b/ubc-vpn-macos-arm64-pkg-unsigned/ubc-vpn-$v-arm64.pkg"
  (cd "$b/ubc-vpn-macos-arm64-pkg-unsigned" && sha256sum "ubc-vpn-$v-arm64.pkg" >ubc-vpn.pkg.sha256 && cp ubc-vpn.pkg.sha256 SHA256SUMS)
  echo deb >"$b/ubc-vpn-linux-x64-deb-unsigned/ubc-vpn_${v}_amd64.deb"
  (cd "$b/ubc-vpn-linux-x64-deb-unsigned" && sha256sum "ubc-vpn_${v}_amd64.deb" >ubc-vpn.deb.sha256)
  echo rpm >"$b/ubc-vpn-linux-x64-rpm-unsigned/ubc-vpn-$v.x86_64.rpm"
  (cd "$b/ubc-vpn-linux-x64-rpm-unsigned" && sha256sum "ubc-vpn-$v.x86_64.rpm" >ubc-vpn.rpm.sha256)
  for os in windows-x64 macos-arm64 linux-x64; do
    echo "$os source" >"$b/ubc-vpn-$os-sources/ubc-vpn-$v-$os-sources.tar.gz"
  done
  printf 'notes\n' >"$b/notes/release-notes.md"
}
assemble() { bash "$root/packaging/release/assemble.sh" "$1" "$work/built" "$work/out"; }

built
passes "every installer and source bundle is gathered" assemble "$v"
(cd "$work/out" && sha256sum --check --strict --quiet SHA256SUMS) || bad "SHA256SUMS does not match the files"
[ "$(wc -l <"$work/out/SHA256SUMS")" -eq 7 ] || bad "SHA256SUMS should list 7 files"
[ -f "$work/out/release-notes.md" ] || bad "the notes are not kept"
grep -q 'sources.tar.gz$' "$work/out/SHA256SUMS" || bad "the LGPL source bundles are not listed"

built
refuses "another version's installers" assemble 1.2.4

built
rm -r "$work/built/ubc-vpn-linux-x64-sources"
refuses "a missing source bundle" assemble "$v"

built
mkdir "$work/built/ubc-vpn-extra"
refuses "an artifact that is not expected" assemble "$v"

built
echo changed >"$work/built/ubc-vpn-linux-x64-deb-unsigned/ubc-vpn_${v}_amd64.deb"
refuses "an installer that does not match its build's SHA-256" assemble "$v"

built
echo changed >"$work/built/ubc-vpn-windows-x64-setup-unsigned/ubc-vpn-setup-$v-x64.exe"
refuses "a setup program that does not match its build's SHA-256" assemble "$v"

built
mkdir "$work/out"
refuses "an output folder that already exists" assemble "$v"

# --- publish.sh, against a stand-in for gh ------------------------------------

# The stand-in keeps the tag, the release and its files in $GH_STATE, and
# answers only the calls publish.sh makes; any other call fails.
mkdir -p "$work/bin"
cat >"$work/bin/gh" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
s=$GH_STATE
case "$1 $2" in
  "api repos/"*) [ -f "$s/tag" ] && cat "$s/tag" ;;
  "api --silent") [ "$5" = "ref=refs/tags/v1.2.3" ] && echo "${7#sha=}" >"$s/tag" ;;
  "release view")
    [ -f "$s/release" ] || exit 1
    if [ "$7" = isDraft ]; then cat "$s/release"; else
      for f in "$s"/assets/*; do
        if [ -e "$f" ]; then echo "$(basename "$f") $(stat -c %s "$f")"; fi
      done
    fi ;;
  "release create") echo true >"$s/release" ;;
  "release edit") if [ "$6" = --draft=false ]; then echo false >"$s/release"; fi ;;
  "release upload") shift 6; mkdir -p "$s/assets"; cp "$@" "$s/assets/" ;;
  *) echo "unexpected gh call: $*" >&2; exit 9 ;;
esac
STUB
chmod +x "$work/bin/gh"
commit_sha=0123456789abcdef0123456789abcdef01234567
publish() {
  PATH="$work/bin:$PATH" GH_STATE="$work/gh" GH_TOKEN=x GITHUB_REPOSITORY=o/r GITHUB_SHA=$commit_sha \
    bash "$root/packaging/release/publish.sh" "$v" "$work/out" "$work/list/update-list.json"
}
fresh() {
  rm -rf "$work/gh"
  mkdir -p "$work/gh"
  built
  assemble "$v" >/dev/null
  rm -rf "$work/list"
  mkdir "$work/list"
  echo "{}" >"$work/list/update-list.json"
}

fresh
passes "tags the commit and publishes every file" publish
[ "$(cat "$work/gh/tag")" = "$commit_sha" ] || bad "the tag is not at the release commit"
[ "$(cat "$work/gh/release")" = false ] || bad "the release is still a draft"
[ "$(find "$work/gh/assets" -type f | wc -l)" -eq 9 ] || bad "the release should hold 7 files, SHA256SUMS and the list"
[ -f "$work/gh/assets/update-list.json" ] || bad "the release has no update-list.json"
refuses "a release that is already published" publish

fresh
echo fedcba9876543210fedcba9876543210fedcba98 >"$work/gh/tag"
refuses "a tag at another commit" publish
[ ! -e "$work/gh/release" ] || bad "a release was made for a tag at another commit"

fresh
echo "$commit_sha" >"$work/gh/tag"
echo true >"$work/gh/release"
passes "a run that stopped part way is taken up" publish
[ "$(cat "$work/gh/release")" = false ] || bad "the release taken up is still a draft"

fresh
mv "$work/list/update-list.json" "$work/list/list.json"
refuses "a list not named as the app asks for it"   env PATH="$work/bin:$PATH" GH_STATE="$work/gh" GH_TOKEN=x GITHUB_REPOSITORY=o/r GITHUB_SHA=$commit_sha   bash "$root/packaging/release/publish.sh" "$v" "$work/out" "$work/list/list.json"

# --- check-files.sh -------------------------------------------------------------

check() { bash "$root/packaging/release/check-files.sh" "$work/out" "$(sha256sum "$work/out/SHA256SUMS" | cut -d" " -f1)"; }
fresh
passes "the assembled files pass" check
fresh
echo changed >>"$work/out/ubc-vpn-$v-arm64.pkg"
refuses "a changed file" check
fresh
echo extra >"$work/out/extra.txt"
refuses "a file SHA256SUMS does not list" check
fresh
refuses "a SHA256SUMS other than assemble's" bash "$root/packaging/release/check-files.sh" "$work/out" "$(printf "%064d" 0)"

if [ "$failures" -ne 0 ]; then
  echo "$failures check(s) failed" >&2
  exit 1
fi
echo "every publishing check passed"
