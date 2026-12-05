#!/usr/bin/env bash
# The required `check` job's verdict (ci.yml): the changes job must have
# succeeded, each job the changes need must have succeeded, and each one
# they do not need must have been skipped, not failed or cancelled.
#
# Usage: check.sh <changes result> [<name> <result> <needed: true|false>]...
set -euo pipefail

if [ "$#" -lt 1 ] || [ $((($# - 1) % 3)) -ne 0 ]; then
  echo "Usage: check.sh <changes result> [<name> <result> <needed>]..." >&2
  exit 2
fi
status=0
echo "changes: $1 (wanted success)"
if [ "$1" != success ]; then status=1; fi
shift
while [ "$#" -gt 0 ]; do
  name=$1 result=$2 needed=$3
  shift 3
  case $needed in
    true) want=success ;;
    false) want=skipped ;;
    *) echo "$name: needed must be true or false, not '$needed'." >&2; exit 2 ;;
  esac
  echo "$name: $result (wanted $want)"
  if [ "$result" != "$want" ]; then status=1; fi
done
exit "$status"
