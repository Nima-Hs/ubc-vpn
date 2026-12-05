#!/usr/bin/env bash
# Runs one shard of cargo-mutants over the lines a pull request changed.
# The working directory is a throwaway checkout of the pull request's head:
# cargo-mutants changes its files in place and puts each one back. Nothing
# is committed or pushed.
#
# Usage: shard.sh <diff> <shard> <shards> <out>
#
# MUTANTS_OS names the OS, linux, windows or macos. Each OS shares out the
# mutants it can build among its shards. A mutant is tested first with its
# own crate's tests and the features CI tests that crate with, and only if
# those miss it, with the whole workspace, then both again in release
# builds, and on Linux and macOS the platform crate's tests as root. A rule
# that exists in only one of those builds is still checked, and a mutant the
# first run catches costs no more.
# A mutant that only timed out goes on to the later runs, as a missed one
# does: a timeout is not a catch.
#
# <out>/results.tsv gets a line for each run of each mutant: the outcome
# (caught, missed, timeout or unviable), a tab, and the mutant's name.
# <out>/cargo-mutants/ keeps each run's mutants.out.
set -euo pipefail

if [ "$#" -ne 4 ]; then
  echo "Usage: shard.sh <diff> <shard> <shards> <out>" >&2
  exit 2
fi
diff=$1 shard=$2 shards=$3 out=$4
os=${MUTANTS_OS:-}
# Every cargo goes through cargo.sh, for Windows (see token.ps1).
here=$(cd "$(dirname "$0")" && pwd)
case $os in
  linux | windows | macos) ;;
  *) echo "MUTANTS_OS must be linux, windows or macos." >&2; exit 2 ;;
esac
if ! [[ $shard =~ ^[0-9]+$ && $shards =~ ^[1-9][0-9]*$ ]] || [ "$shard" -ge "$shards" ]; then
  echo "The shard must be a number below the number of shards." >&2
  exit 2
fi

# The folders of code built only for another OS, whose mutants can never be
# caught here: they would cost four runs each and always look missed. The
# macOS jobs mutate the macOS folder; Linux and Windows still both try the
# shared and Unix code, and Linux the Windows folder, as before.
if [ "$os" = macos ]; then
  exclude=(--exclude 'crates/platform/src/windows/**')
else
  exclude=(--exclude 'crates/platform/src/macos/**')
fi

# This also runs on macOS's bash 3.2, where an empty array is unset: each
# array that may be empty is expanded as ${a[@]+"${a[@]}"}.

# The features CI tests each crate with besides its defaults
# (.github/workflows/ci.yml, platform-*.yml).
own_features() {
  case $1 in
    ubc-vpn-engine) echo fake,debug-logs ;;
    ubc-vpn-platform | ubc-vpn-service | ubc-vpn-cli) echo dev-mode ;;
    *) echo "" ;;
  esac
}

# A list of mutant names as a cargo-mutants config that selects exactly
# those: each name as a regex matching only itself, in a TOML string.
to_config() {
  printf 'examine_re = [\n'
  sed -e 's/[][\\.+*?(){}|^$#&~-]/\\&/g' \
    -e 's/\\/\\\\/g' -e 's/"/\\"/g' \
    -e 's/^/  "^/' -e 's/$/$",/' "$1"
  printf ']\n'
}

mkdir -p "$out/lists" "$out/cargo-mutants"
: > "$out/results.tsv"
none=$out/lists/none.toml
: > "$none"

# Every mutant in the diff, crate by crate, then this shard's share.
: > "$out/lists/all.tsv"
for manifest in crates/*/Cargo.toml; do
  package=$(sed -n 's/^name = "\(.*\)"$/\1/p' "$manifest" | head -n 1)
  if [ -z "$package" ]; then
    echo "No package name in $manifest." >&2
    exit 1
  fi
  bash "$here/cargo.sh" mutants --list --colors=never --line-col=true --in-diff "$diff" \
    --config "$none" -p "$package" "${exclude[@]}" > "$out/lists/$package.txt"
  awk -v p="$package" '{ print p "\t" $0 }' "$out/lists/$package.txt" >> "$out/lists/all.tsv"
done
LC_ALL=C sort -t "$(printf '\t')" -k 2 "$out/lists/all.tsv" |
  awk -v k="$shard" -v n="$shards" '(NR - 1) % n == k' > "$out/lists/shard.tsv"
echo "$(wc -l < "$out/lists/all.tsv" | tr -d ' ') mutants in the diff, $(wc -l < "$out/lists/shard.tsv" | tr -d ' ') of them in shard $shard of $shards."

# Runs cargo-mutants once over the mutants of $package that no earlier run
# caught, then proves the same tests still pass without any mutation, so a
# mutant that left the machine broken cannot pass for caught.
#   run <name> <cargo-mutants arguments...> -- <cargo test arguments...>
prefix=()
head=$(git rev-parse HEAD)
clean() {
  [ -z "$(git status --porcelain --untracked-files=no)" ] && [ "$(git rev-parse HEAD)" = "$head" ]
}
if ! clean; then
  echo "The checkout has changes before any mutant is tested." >&2
  exit 1
fi
run() {
  local name=$1
  shift
  local margs=() targs=()
  while [ "$1" != "--" ]; do margs+=("$1"); shift; done
  shift
  targs=("$@")
  local remaining=$out/lists/$package.remaining
  if ! [ -s "$remaining" ]; then
    return 0
  fi
  local dir=$out/cargo-mutants/$package/$name
  mkdir -p "$dir"
  to_config "$remaining" > "$dir.toml"
  local count status=0
  count=$(wc -l < "$remaining" | tr -d ' ')
  echo "::group::$package, $name: $count mutants"
  ${prefix[@]+"${prefix[@]}"} bash "$here/cargo.sh" mutants --in-place --cap-lints=true --colors=never \
    --in-diff "$diff" --config "$dir.toml" -p "$package" "${exclude[@]}" \
    --output "$dir" ${margs[@]+"${margs[@]}"} || status=$?
  echo "::endgroup::"
  # 2 is a missed mutant and 3 a timeout, which the summary reports.
  case $status in
    0 | 2 | 3) ;;
    *) echo "cargo-mutants stopped with status $status: $package, $name." >&2; exit 1 ;;
  esac
  local tested=0 outcome file
  for outcome in caught missed timeout unviable; do
    file=$dir/mutants.out/$outcome.txt
    if [ -f "$file" ]; then
      awk -v o="$outcome" '{ print o "\t" $0 }' "$file" >> "$out/results.tsv"
      tested=$((tested + $(wc -l < "$file")))
    fi
  done
  # Every mutant asked for must have been tested, or a name the config did
  # not match would pass unnoticed.
  if [ "$tested" -ne "$count" ]; then
    echo "cargo-mutants tested $tested of $count mutants: $package, $name." >&2
    exit 1
  fi
  # Only a catch takes a mutant out of the later runs. A timeout is not a
  # catch: a slow suite runs out of time too.
  awk -v caught="$dir/mutants.out/caught.txt" \
    'BEGIN { while ((getline line < caught) > 0) seen[line] = 1 } !($0 in seen)' \
    "$remaining" > "$remaining.next"
  mv "$remaining.next" "$remaining"
  echo "::group::$package, $name: the tests pass without a mutation"
  if ! ${prefix[@]+"${prefix[@]}"} bash "$here/cargo.sh" test --locked "${targs[@]}"; then
    echo "::endgroup::"
    echo "The tests fail without a mutation after $package, $name: its results cannot be trusted." >&2
    exit 1
  fi
  echo "::endgroup::"
  # And no mutation was left in place.
  if ! clean; then
    echo "The checkout does not match its commit after $package, $name:" >&2
    git status --short --untracked-files=no >&2
    exit 1
  fi
}

# cargo-mutants sets the test timeout from a baseline of the mutated crate's
# own tests, which is far too short for the whole workspace: on Windows the
# platform crate's event tests alone take longer. The runs that test the
# workspace get a floor of their own, so they end in a pass or a failure
# rather than a timeout.
slow=(--minimum-test-timeout=600)
if [ "$os" = windows ]; then slow=(--minimum-test-timeout=900); fi

# The first run of each crate, its own tests, runs cargo-mutants' baseline:
# the tests pass unmutated, and they set its time limit. Each run then
# proves its own tests pass without a mutation, so the later runs skip the
# baseline, which for the workspace tests in a release build costs minutes
# for what are often one or two mutants left. Without a baseline
# cargo-mutants sets no time limit of its own, so they get the floor.
later=(--baseline=skip --timeout=600)
if [ "$os" = windows ]; then later=(--baseline=skip --timeout=900); fi

while IFS= read -r package; do
  awk -F '\t' -v p="$package" '$1 == p { print $2 }' "$out/lists/shard.tsv" > "$out/lists/$package.remaining"
  features=$(own_features "$package")
  own=()
  if [ -n "$features" ]; then own=(--features "$features"); fi
  run own ${own[@]+"${own[@]}"} -- -p "$package" ${own[@]+"${own[@]}"}
  run workspace --test-workspace=true "${slow[@]}" "${later[@]}" -- --workspace
  run own-release ${own[@]+"${own[@]}"} --profile=release "${later[@]}" -- -p "$package" ${own[@]+"${own[@]}"} --release
  run workspace-release --test-workspace=true --profile=release "${slow[@]}" "${later[@]}" -- --workspace --release
  # The channel's rules that only root can test (platform-unix.yml), on
  # Linux and macOS.
  if [ "$os" != windows ] && [ "$package" = ubc-vpn-platform ]; then
    prefix=(sudo env "PATH=$PATH" "HOME=$HOME" UBC_VPN_REQUIRE_ROOT=1)
    run root --features dev-mode "${later[@]}" -- -p "$package" --features dev-mode
    prefix=()
    sudo chown -R "$(id -u):$(id -g)" . "$out" "$HOME/.cargo" "$HOME/.rustup"
  fi
done < <(cut -f 1 "$out/lists/shard.tsv" | sort -u)
