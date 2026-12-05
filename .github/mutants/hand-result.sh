#!/usr/bin/env bash
# The verdict of hand-mutants.yml's result job: the plan must have
# succeeded, and the shards must have succeeded, or have been skipped
# because the plan chose none.
#
# Usage: hand-result.sh <plan result> <mutants result> <number of shards>
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "Usage: hand-result.sh <plan result> <mutants result> <number of shards>" >&2
  exit 2
fi
plan=$1 mutants=$2 count=$3
echo "plan: $plan, mutants: $mutants, shards: $count"
if [ "$plan" != success ]; then
  echo "The plan did not succeed." >&2
  exit 1
fi
if [ "$count" = 0 ]; then
  want=skipped
elif [[ $count =~ ^[1-9][0-9]*$ ]]; then
  want=success
else
  echo "The number of shards is not a number: '$count'." >&2
  exit 1
fi
if [ "$mutants" != "$want" ]; then
  echo "The shards' result is $mutants, not $want." >&2
  exit 1
fi
