#!/usr/bin/env bash
# Runs one shard of a file of hand-written mutants (.github/mutants/hand/,
# format in hand.pl): changes cargo-mutants cannot make, such as to shell
# scripts and installer scripts. The working directory is a throwaway
# checkout. Nothing is committed or pushed.
#
# Usage: hand.sh <file> <shard> <shards> <out>
#
# The file's setup runs first, unmutated. Then each test this shard's
# mutants name must pass without a mutant, and its output must not already
# hold the text a mutant expects. Each mutant is then applied to the
# commit, alone, and its test run: it is caught only if the test fails and
# prints the text the mutant expects. A test that passes means missed; one
# that fails without that text failed for another reason, which proves
# nothing; one that runs out of time timed out. The checkout must match the
# commit again after each. Once all have run, each test must still pass.
#
# <out>/results.tsv gets one line for each mutant: the outcome, a tab, and
# its id. Exits 1 unless every mutant was caught. HAND_MUTANTS_ARTIFACTS,
# when set, is passed on to the setup and the tests. It also runs on
# macOS's bash 3.2.
set -euo pipefail

if [ "$#" -ne 4 ]; then
  echo "Usage: hand.sh <file> <shard> <shards> <out>" >&2
  exit 2
fi
file=$1 shard=$2 shards=$3 out=$4
here=$(cd "$(dirname "$0")" && pwd)

mkdir -p "$out"
work=$out/hand
rm -rf "$work"
perl "$here/hand.pl" split "$file" "$shard" "$shards" "$work"
count=$(tr -d '\r\n' < "$work/count")
limit=$(tr -d '\r\n' < "$work/timeout")
: > "$out/results.tsv"

head=$(git rev-parse HEAD)
clean() {
  [ -z "$(git status --porcelain --untracked-files=no)" ] && [ "$(git rev-parse HEAD)" = "$head" ]
}
if ! clean; then
  echo "The checkout has changes before any mutant is applied." >&2
  exit 1
fi

# Runs a command with the time limit, its output in a file and on the log.
# Status 124 is a timeout. macOS has no `timeout`, so there perl starts the
# command in a process group of its own and, when the time runs out, stops
# the whole group, as patches.sh does.
limited() { # <log> <command>
  local log=$1 status=0
  shift
  if [ -z "${HAND_MUTANTS_NO_TIMEOUT:-}" ] && command -v timeout > /dev/null; then
    timeout "$limit" bash -c "$1" > "$log" 2>&1 < /dev/null || status=$?
  else
    perl -e '
      my $limit = shift;
      my $pid = fork;
      die "fork: $!\n" unless defined $pid;
      if ($pid == 0) {
        setpgrp(0, 0);
        exec { $ARGV[0] } @ARGV;
        die "exec $ARGV[0]: $!\n";
      }
      setpgrp($pid, $pid);
      $SIG{ALRM} = sub { kill "KILL", -$pid; waitpid($pid, 0); exit 124 };
      alarm $limit;
      waitpid($pid, 0);
      exit($? & 127 ? 128 + ($? & 127) : $? >> 8);
    ' "$limit" bash -c "$1" > "$log" 2>&1 < /dev/null || status=$?
  fi
  cat "$log"
  return "$status"
}

# The output without carriage returns, which PowerShell and CRLF files add.
says() { # <log> <text>
  tr -d '\r' < "$1" | grep -qF -- "$2"
}

if [ -s "$work/setup" ]; then
  echo "::group::Setup"
  if ! limited "$work/setup.log" "$(cat "$work/setup")"; then
    echo "::endgroup::"
    echo "The setup failed." >&2
    exit 1
  fi
  echo "::endgroup::"
  if ! clean; then
    echo "The setup changed the checkout." >&2
    git status --short --untracked-files=no >&2
    exit 1
  fi
fi

# Each test once without a mutant. The tests, one per line, with the
# number of the log of each, in a file: macOS's bash 3.2 has no
# associative arrays.
tests=$work/tests
: > "$tests"
for n in $(seq 1 "$count"); do
  test=$(cat "$work/$n/test")
  id=$(cat "$work/$n/id")
  expect=$(cat "$work/$n/expect")
  base=$(TEST=$test awk -F '\t' '$2 == ENVIRON["TEST"] { print $1 }' "$tests")
  if [ -z "$base" ]; then
    base=$(($(wc -l < "$tests") + 1))
    printf '%s\t%s\n' "$base" "$test" >> "$tests"
    echo "::group::Without a mutant: $test"
    if ! limited "$work/base-$base.log" "$test"; then
      echo "::endgroup::"
      echo "The test '$test' fails without a mutant, so a failure with one proves nothing." >&2
      exit 1
    fi
    echo "::endgroup::"
    git checkout HEAD -- .
  fi
  if says "$work/base-$base.log" "$expect"; then
    echo "Mutant $id: its test prints '$expect' without the mutant too, so that text proves nothing." >&2
    exit 1
  fi
done

for n in $(seq 1 "$count"); do
  id=$(cat "$work/$n/id")
  path=$(cat "$work/$n/file")
  test=$(cat "$work/$n/test")
  expect=$(cat "$work/$n/expect")
  if ! git ls-files --error-unmatch -- "$path" > /dev/null 2>&1; then
    echo "Mutant $id: $path is not a file in the repository." >&2
    exit 1
  fi
  if ! perl "$here/hand.pl" apply "$path" "$work/$n/find" "$work/$n/replace"; then
    echo "Mutant $id: it does not apply." >&2
    exit 1
  fi
  if git diff --quiet; then
    echo "Mutant $id: applying it changed nothing." >&2
    exit 1
  fi
  echo "::group::Mutant $id: $test"
  git --no-pager diff
  status=0
  limited "$work/$n/test.log" "$test" || status=$?
  echo "::endgroup::"
  if [ "$status" -eq 0 ]; then
    outcome=missed
  elif [ "$status" -eq 124 ]; then
    outcome=timeout
  elif says "$work/$n/test.log" "$expect"; then
    outcome=caught
  else
    outcome=other-failure
  fi
  git checkout HEAD -- .
  if ! clean; then
    echo "Mutant $id: the checkout does not match its commit after the mutant was taken out." >&2
    git status --short --untracked-files=no >&2
    exit 1
  fi
  printf '%s\t%s\n' "$outcome" "$id" >> "$out/results.tsv"
  echo "Mutant $id: $outcome."
done

# A mutant that left the machine broken must not pass for caught.
while IFS="$(printf '\t')" read -r base test; do
  echo "::group::After the mutants: $test"
  if ! limited "$work/after-$base.log" "$test"; then
    echo "::endgroup::"
    echo "The test '$test' fails after the mutants: their results cannot be trusted." >&2
    exit 1
  fi
  echo "::endgroup::"
  git checkout HEAD -- .
done < "$tests"

{
  echo "| Mutant | Outcome |"
  echo "|---|---|"
  awk -F '\t' '{ print "| `" $2 "` | " $1 " |" }' "$out/results.tsv"
} > "$out/summary.md"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  { echo "### $file, shard $shard of $shards"; cat "$out/summary.md"; } >> "$GITHUB_STEP_SUMMARY"
fi
cat "$out/summary.md"
if awk -F '\t' '$1 != "caught"' "$out/results.tsv" | grep -q .; then
  echo "Not every mutant was caught for the reason it expects." >&2
  exit 1
fi
echo "All $count mutants in this shard were caught."
