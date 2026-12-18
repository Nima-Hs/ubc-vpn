#!/usr/bin/env bash
# Tests for affected.sh: which checks a change reaches. Each case must fail
# if the rule it names is taken out. Needs only bash and coreutils; runs on
# macOS's bash 3.2 as well.
#
# Usage: .github/changes/test.sh
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
failures=0

# <name> <expected outputs, space-separated> <changed paths...>
reaches() {
  local name=$1 want=$2 got
  shift 2
  got=$(printf '%s\n' "$@" | bash "$here/affected.sh" | tr '\n' ' ')
  for pair in $want; do
    case " $got" in
      *" $pair "*) ;;
      *)
        echo "FAIL: $name: wanted $pair, got: $got" >&2
        failures=$((failures + 1))
        return
        ;;
    esac
  done
  echo "ok: $name"
}

none='linux=false windows=false macos=false rust=false deps=false scripts=false runners=[] rust_runners=[]'
everything='linux=true windows=true macos=true rust=true deps=true scripts=true'
three='runners=["ubuntu-24.04","windows-latest","macos-latest"]'

reaches "documentation reaches nothing" "$none" README.md docs/architecture.md crates/core/README.md LICENSE-MIT
reaches "macOS code reaches macOS alone" \
  'linux=false windows=false macos=true rust=true runners=["macos-latest"] rust_systems=["macos"]' \
  crates/platform/src/macos/route.rs
reaches "Windows code reaches Windows alone" \
  'linux=false windows=true macos=false rust=true runners=["windows-latest"] rust_systems=["windows"]' \
  crates/platform/src/windows/dns.rs
reaches "Linux code reaches Linux alone" \
  'linux=true windows=false macos=false rust=true runners=["ubuntu-24.04"]' crates/platform/src/linux/dns.rs
reaches "Unix code reaches Linux and macOS" \
  'linux=true windows=false macos=true unix_runners=["ubuntu-24.04","macos-latest"] rust_systems=["linux","macos"]' \
  crates/platform/src/unix/socket.rs
reaches "packaging for one system reaches it, and its Rust tests, which read it" \
  'linux=true windows=false macos=false rust=true' packaging/linux/ubc-vpn.service
reaches "packaging for macOS reaches macOS" 'linux=false windows=false macos=true rust=true' packaging/macos/scripts/postinstall
reaches "packaging for Windows reaches Windows" 'linux=false windows=true macos=false rust=true' packaging/windows/installer.nsh
reaches "the policy every package ships reaches all three" "$three rust=true" packaging/windows/policy.json
reaches "a system's native library reaches that system" 'linux=false windows=false macos=true rust=true' native/macos/build.sh
reaches "Linux's native library reaches Linux" 'linux=true windows=false macos=false' native/linux/test-packages.sh
reaches "Windows's native library reaches Windows" 'linux=false windows=true macos=false' native/windows/build.sh
reaches "shared platform code reaches all three" "$three rust=true" crates/platform/src/network.rs
reaches "another crate reaches all three" "$three rust=true deps=false scripts=false" crates/core/src/policy.rs
reaches "the app reaches all three, but not the Rust tests" "$three rust=false rust_runners=[]" app/src/App.tsx
reaches "the generated types reach the Rust tests" "$three rust=true" app/src/shared/protocol/Status.ts
reaches "the lockfile reaches the dependency checks" "$three rust=true deps=true" Cargo.lock
reaches "a crate's manifest reaches the dependency checks" "deps=true" crates/cli/Cargo.toml
reaches "the dependency rules reach the dependency checks" "deps=true" deny.toml
reaches "the toolchain reaches everything Rust" "$three rust=true deps=true" rust-toolchain.toml
reaches "CI's own files reach everything" "$everything $three" .github/ran/engine/macos/device.txt
reaches "a workflow reaches everything" "$everything" .github/workflows/platform-unix.yml
reaches "how releases are made reaches the CI scripts' checks alone" \
  'linux=false windows=false macos=false rust=false deps=false scripts=true runners=[]' \
  cliff.toml packaging/release/prepare.sh packaging/release/tests/version.sh \
  .github/workflows/release-prepare.yml .github/workflows/release-check.yml CHANGELOG.md
reaches "a workflow named like a release one elsewhere reaches everything" "$everything" \
  .github/actions/release-x/action.yml packaging/release.sh
reaches "shared native code reaches all three and the Rust tests" "$three rust=true deps=false scripts=false" native/probe/probe.c
reaches "an unknown path reaches every check" "$everything $three" tools/new.sh
reaches "Cargo's own settings reach the dependency checks" "$everything" .cargo/config.toml
reaches "documentation adds nothing to a change for one system" \
  'linux=false windows=true macos=false' docs/troubleshooting.md crates/platform/src/windows/dns.rs
reaches "a system's code with shared code reaches all three" "$three" crates/platform/src/macos/route.rs crates/core/src/lib.rs
# Without the strip, "Cargo.lock\r" would be an unknown path, which runs
# the CI scripts' tests too.
reaches "carriage returns are ignored" 'deps=true scripts=false' "$(printf 'Cargo.lock\r')"

# A move lists the path it left, so a script moved into docs/ still counts
# for its folder.
repo=$(mktemp -d)
trap 'rm -rf "$repo"' EXIT
(
  cd "$repo"
  git init -q
  git config user.email test@example.invalid
  git config user.name test
  mkdir -p packaging/linux docs
  printf '#!/bin/sh\necho installed\n' > packaging/linux/after-install.sh
  git add -A
  git commit -qm base
  git mv packaging/linux/after-install.sh docs/after-install.sh
  git commit -qm move
)
moved=$(cd "$repo" && bash "$here/changed.sh" HEAD^1 HEAD)
got=$(printf '%s\n' "$moved" | bash "$here/affected.sh" | tr '\n' ' ')
case " $got" in
  *" linux=true "*" rust=true "*) echo "ok: a file moved into docs/ still counts for the folder it left" ;;
  *) echo "FAIL: a move should list the path it left, got: $moved -> $got" >&2; failures=$((failures + 1)) ;;
esac

# The required check: needed jobs succeed, others are skipped, and the
# changes job succeeded.
verdict() { # <want status> <name> <check.sh arguments...>
  local want=$1 name=$2 status=0
  shift 2
  bash "$here/check.sh" "$@" > /dev/null 2>&1 || status=$?
  if [ "$status" = "$want" ]; then
    echo "ok: check: $name"
  else
    echo "FAIL: check: $name: status $status, wanted $want" >&2
    failures=$((failures + 1))
  fi
}
verdict 0 "needed and passed, unneeded and skipped" success test success true scripts skipped false
verdict 1 "a needed job that was skipped fails" success test skipped true
verdict 1 "a needed job that failed fails" success test failure true
verdict 1 "an unneeded job that failed fails" success scripts failure false
verdict 1 "an unneeded job that was cancelled fails" success scripts cancelled false
verdict 1 "the changes job failing fails" failure test skipped false
verdict 2 "needed must be true or false" success test success ""

got=$(bash "$here/affected.sh" all | tr '\n' ' ')
case " $got" in
  *" linux=true windows=true macos=true rust=true deps=true scripts=true "*) echo "ok: all runs everything" ;;
  *) echo "FAIL: all should run everything, got: $got" >&2; failures=$((failures + 1)) ;;
esac

if [ "$failures" -ne 0 ]; then
  echo "$failures failed." >&2
  exit 1
fi
echo "All passed."
