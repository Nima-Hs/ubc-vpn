#!/usr/bin/env bash
# The paths a pull request changes, one per line: every path between its
# base and its head. With --no-renames, a moved file is listed at both its
# old and its new path, so moving a script into docs/ still counts for the
# folder it left (affected.sh).
#
# Usage: changed.sh <base> <head>
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "Usage: changed.sh <base> <head>" >&2
  exit 2
fi
git diff --name-only --no-renames "$1" "$2"
