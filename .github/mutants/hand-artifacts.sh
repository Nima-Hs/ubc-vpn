#!/usr/bin/env bash
# Fetches the artifacts a file of hand-written mutants names, from the run
# of each named workflow at this commit, for this event, and checks them.
#
# Usage: hand-artifacts.sh <file of mutants> <commit> <event> <dir>
#
# For each "<workflow> <name>" (hand.pl artifacts), it waits for that
# workflow's newest run at <commit> started by <event>, then requires:
# - the run finished and succeeded: a failed run may carry an artifact from
#   a job that should not have made it;
# - the run is at <commit> and was started by <event>, as GitHub reports
#   it, not only as the query asked for;
# - after the download, every file matches the SHA256SUMS the producing run
#   wrote into the artifact, with none missing or added (hand.pl verify).
# What is trusted: GitHub's record of the run, and that run, which built
# the same commit as this one, for the same event, under a read-only token.
#
# Each artifact goes to <dir>/<name>. It runs in GitHub Actions with gh,
# which needs GH_TOKEN and `actions: read`. For its tests, HAND_MUTANTS_GH
# names a stand-in for gh, accepted only with HAND_MUTANTS_TEST=1, and
# HAND_MUTANTS_POLL the seconds between looks (20).
set -euo pipefail

if [ "$#" -ne 4 ]; then
  echo "Usage: hand-artifacts.sh <file of mutants> <commit> <event> <dir>" >&2
  exit 2
fi
file=$1 sha=$2 event=$3 dir=$4
here=$(cd "$(dirname "$0")" && pwd)
gh=gh
if [ -n "${HAND_MUTANTS_GH:-}" ]; then
  if [ "${HAND_MUTANTS_TEST:-}" != 1 ]; then
    echo "HAND_MUTANTS_GH is for this script's tests only." >&2
    exit 2
  fi
  gh=$HAND_MUTANTS_GH
fi
poll=${HAND_MUTANTS_POLL:-20}
if ! [[ $sha =~ ^[0-9a-f]{40}$ ]]; then
  echo "The commit must be a full SHA, not '$sha'." >&2
  exit 2
fi
if ! [[ $event =~ ^[a-z_]+$ ]]; then
  echo "The event must be an event name, not '$event'." >&2
  exit 2
fi

mkdir -p "$dir"
perl "$here/hand.pl" artifacts "$file" > "$dir/.wanted"
while read -r workflow name; do
  run=""
  # How long it waits follows the run, not a fixed time: a run not listed
  # yet has 30 looks to appear, as it starts with this one; a listed run that
  # is queued or running is waited for up to 360 looks (two hours at 20
  # seconds), since macOS runners can be busy for a long time. A run that
  # completes stops the wait at once, whatever its conclusion, and is judged
  # below: a failed or cancelled one is refused then.
  unlisted=0 running=0
  while :; do
    id="" status="" conclusion="" got_event="" got_sha=""
    run=$("$gh" run list --repo "${GITHUB_REPOSITORY:-}" --workflow "$workflow" --commit "$sha" --event "$event" \
      --limit 1 --json databaseId,status,conclusion,event,headSha \
      --jq '.[0] | "\(.databaseId) \(.status) \(.conclusion) \(.event) \(.headSha)"' < /dev/null)
    read -r id status conclusion got_event got_sha <<< "$run" || true
    if [ "${status:-}" = completed ]; then break; fi
    if [[ ${id:-} =~ ^[0-9]+$ ]] && [ -n "${status:-}" ] && [ "$status" != null ]; then
      running=$((running + 1))
      [ "$running" -le 360 ] || break
    else
      unlisted=$((unlisted + 1))
      [ "$unlisted" -le 30 ] || break
    fi
    echo "Waiting for $workflow at $sha (${status:-not listed yet})."
    sleep "$poll"
  done
  if ! [[ ${id:-} =~ ^[0-9]+$ ]] || [ "${status:-}" != completed ]; then
    echo "$workflow has no finished run at $sha for $event: $run." >&2
    exit 1
  fi
  if [ "${conclusion:-}" != success ]; then
    echo "$workflow's run $id at $sha did not succeed ($conclusion): its artifacts are not used." >&2
    exit 1
  fi
  if [ "${got_event:-}" != "$event" ] || [ "${got_sha:-}" != "$sha" ]; then
    echo "$workflow's run $id is for $got_event at $got_sha, not $event at $sha." >&2
    exit 1
  fi
  echo "Run $id of $workflow: $name"
  "$gh" run download "$id" --repo "${GITHUB_REPOSITORY:-}" --name "$name" --dir "$dir/$name" < /dev/null
  perl "$here/hand.pl" verify "$dir/$name"
done < "$dir/.wanted"
rm -f "$dir/.wanted"
