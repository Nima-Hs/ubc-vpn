#!/usr/bin/env bash
# Checks every shell script with ShellCheck and every workflow with
# actionlint, which also runs ShellCheck on their `run` steps. Both are test
# tools: never shipped.
# Usage: lint.sh
#
# Only for a GitHub-hosted Linux x86_64 runner, from the repository root: it
# stops anywhere else. It downloads both tools, at the versions in tools.lock,
# into a folder it removes, and stops before unpacking them if a SHA-256
# differs.
set -euo pipefail

SHELLCHECK_URL=https://github.com/koalaman/shellcheck/releases/download/v0.11.0
ACTIONLINT_URL=https://github.com/rhysd/actionlint/releases/download/v1.7.12
SHELLCHECK_ARCHIVE=shellcheck-v0.11.0.linux.x86_64.tar.xz
ACTIONLINT_ARCHIVE=actionlint_1.7.12_linux_amd64.tar.gz

die() {
    echo "error: $*" >&2
    exit 1
}

[ $# -eq 0 ] || die "usage: lint.sh"
[ "${GITHUB_ACTIONS:-}" = true ] || die "lint.sh runs only on GitHub's runners"
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

curl -fsSL --retry 3 -o "$work/$SHELLCHECK_ARCHIVE" "$SHELLCHECK_URL/$SHELLCHECK_ARCHIVE"
curl -fsSL --retry 3 -o "$work/$ACTIONLINT_ARCHIVE" "$ACTIONLINT_URL/$ACTIONLINT_ARCHIVE"
(cd "$work" && sha256sum --check --strict "$here/tools.lock") ||
    die "a tool is not the one tools.lock names"

tar -xJf "$work/$SHELLCHECK_ARCHIVE" -C "$work" --strip-components=1 shellcheck-v0.11.0/shellcheck
tar -xzf "$work/$ACTIONLINT_ARCHIVE" -C "$work" actionlint

# Captured first, so a failing git stops here rather than listing no files.
listed=$(git ls-files '*.sh')
[ -n "$listed" ] || die "no shell script found; run from the repository root"
mapfile -t scripts <<<"$listed"

failed=0
# Follows what a script sources, from the script's own folder.
"$work/shellcheck" --external-sources --source-path=SCRIPTDIR "${scripts[@]}" || failed=1
"$work/actionlint" -shellcheck "$work/shellcheck" -pyflakes "" || failed=1
exit "$failed"
