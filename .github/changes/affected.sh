#!/usr/bin/env bash
# Which checks a pull request's changes need: the paths it changes, one per
# line on standard input, become lines for $GITHUB_OUTPUT on standard
# output. Used by .github/workflows/changes.yml; tested by test.sh here.
#
# Usage: affected.sh < <changed paths>
#        affected.sh all
#
#   linux, windows, macos  true when code that one system builds, tests or
#                          ships changed. Code for one system only
#                          (crates/platform/src/<os>/, packaging/<os>/,
#                          native/<os>/) counts for that system, unix/ for
#                          Linux and macOS; anything else for all three.
#   rust                   true when the Rust tests could change: anything
#                          but the app and documentation. (The crates read
#                          files from packaging/ into their builds.)
#   deps                   true when the Rust dependencies or their rules
#                          could change.
#   scripts                true when anything under .github/ changed, which
#                          the CI scripts' tests cover.
#   rust_systems           JSON list of linux, windows and macos, those with
#                          rust.
#   runners, rust_runners, unix_runners
#                          JSON lists of the runners for the systems that
#                          are true, all of them or those of them with rust,
#                          and Linux and macOS only.
#
# Documentation (*.md, docs/, LICENSE*) counts for nothing. A path outside
# the folders it knows runs every check, deps and scripts included: a path
# it should not have run costs a few minutes, one it wrongly skipped could
# hide a failure until main. The caller must list both paths of a rename
# (git diff --no-renames), or a file moved into docs/ would hide where it
# came from.
set -euo pipefail

linux=false windows=false macos=false rust=false deps=false scripts=false
everything() { linux=true windows=true macos=true rust=true deps=true scripts=true; }

if [ "${1:-}" = all ]; then
  everything
else
  while IFS= read -r path || [ -n "$path" ]; do
    path=${path%$'\r'}
    case $path in
      "") ;;
      # How a release is prepared and published. Release (check) tests it;
      # nothing else builds, tests or ships it.
      cliff.toml | packaging/release/* | .github/workflows/release-*.yml) scripts=true ;;
      .github/*) everything ;;
      *.md | docs/* | LICENSE*) ;;
      Cargo.toml | Cargo.lock | */Cargo.toml | deny.toml | rust-toolchain.toml)
        linux=true windows=true macos=true rust=true deps=true ;;
      crates/platform/src/windows/*) windows=true rust=true ;;
      crates/platform/src/linux/*) linux=true rust=true ;;
      crates/platform/src/macos/*) macos=true rust=true ;;
      crates/platform/src/unix/*) linux=true macos=true rust=true ;;
      # The policy every system's package ships, and the service's tests
      # read on all three.
      packaging/windows/policy.json) linux=true windows=true macos=true rust=true ;;
      packaging/windows/*) windows=true rust=true ;;
      packaging/linux/*) linux=true rust=true ;;
      packaging/macos/*) macos=true rust=true ;;
      native/windows/*) windows=true rust=true ;;
      native/linux/*) linux=true rust=true ;;
      native/macos/*) macos=true rust=true ;;
      # Written by the Rust tests, which check they match.
      app/src/shared/protocol/*) linux=true windows=true macos=true rust=true ;;
      app/*) linux=true windows=true macos=true ;;
      # Shared code: every system and the Rust tests.
      crates/* | native/* | packaging/* | tests/*) linux=true windows=true macos=true rust=true ;;
      # Anything else, such as .cargo/config.toml, which can change where
      # crates come from, runs every check.
      *) everything ;;
    esac
  done
fi

list() { # <linux?> <windows?> <macos?>: the runners of those that are true
  local out=()
  if [ "$1" = true ]; then out+=('"ubuntu-24.04"'); fi
  if [ "$2" = true ]; then out+=('"windows-latest"'); fi
  if [ "$3" = true ]; then out+=('"macos-latest"'); fi
  local IFS=,
  echo "[${out[*]+"${out[*]}"}]"
}
and() { if [ "$1" = true ] && [ "$2" = true ]; then echo true; else echo false; fi; }

echo "linux=$linux"
echo "windows=$windows"
echo "macos=$macos"
echo "rust=$rust"
echo "deps=$deps"
echo "scripts=$scripts"
echo "runners=$(list "$linux" "$windows" "$macos")"
echo "rust_runners=$(list "$(and "$linux" "$rust")" "$(and "$windows" "$rust")" "$(and "$macos" "$rust")")"
echo "unix_runners=$(list "$linux" false "$macos")"
systems=()
for system in linux windows macos; do
  eval "on=\$$system"
  if [ "$(and "$on" "$rust")" = true ]; then systems+=("\"$system\""); fi
done
IFS=,
echo "rust_systems=[${systems[*]+"${systems[*]}"}]"
