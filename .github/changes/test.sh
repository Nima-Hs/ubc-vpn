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
reaches "packaging for Windows reaches Windows" 'linux=false windows=true macos=false rust=true' packaging/windows/policy.json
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
reaches "an unknown path reaches all three and the Rust tests" "$three rust=true" native/probe/probe.c tools/new.sh
reaches "documentation adds nothing to a change for one system" \
  'linux=false windows=true macos=false' docs/troubleshooting.md crates/platform/src/windows/dns.rs
reaches "a system's code with shared code reaches all three" "$three" crates/platform/src/macos/route.rs crates/core/src/lib.rs
reaches "carriage returns are ignored" 'linux=false windows=false macos=true' "$(printf 'packaging/macos/x\r')"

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
