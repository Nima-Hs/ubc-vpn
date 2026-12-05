#!/usr/bin/env bash
# Tests packaging/macos/ownership.sh, the check the package's scripts make before
# they run anything as root: a folder passes only when it is root's and nothing
# else can change it, and anything that can't be told is a no. Runs on any
# system with bash, macOS's bash 3.2 among them: stat, ls and grep are stand-ins
# on PATH, which say what each case needs, so it changes nothing outside its own
# temporary folder.
#
# Usage: packaging/macos/tests/ownership.sh
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
work=$(cd "$work" && pwd -P)
failures=0

# shellcheck source=../ownership.sh
. "$here/../ownership.sh"

REAL_GREP=$(command -v grep)
export REAL_GREP
stubs=$work/stubs
mkdir -p "$stubs" "$work/a/b"

# stat -f %u|%Lp <path>: STUB_OWNER (0) and STUB_MODE (755), or 777 for the
# path in STUB_OPEN. STUB_STAT_FAILS=owner|mode prints the usual answer and
# then fails, so only the failure itself can refuse.
cat > "$stubs/stat" <<'EOF'
#!/usr/bin/env bash
case $2 in
    %u)
        echo "${STUB_OWNER:-0}"
        [ "${STUB_STAT_FAILS:-}" != owner ] ;;
    %Lp)
        if [ "$3" = "${STUB_OPEN:-}" ]; then echo 777; exit 0; fi
        echo "${STUB_MODE-755}"
        [ "${STUB_STAT_FAILS:-}" != mode ] ;;
    *) exit 64 ;;
esac
EOF
# ls -lde <path>: a folder's line, then STUB_ACL's entry if there is one.
# STUB_LS_FAILS=1 prints the same and then fails.
cat > "$stubs/ls" <<'EOF'
#!/usr/bin/env bash
echo "drwxr-xr-x  4 root  wheel  128 Dec  5 10:00 $2"
if [ -n "${STUB_ACL:-}" ]; then echo " 0: $STUB_ACL"; fi
[ -z "${STUB_LS_FAILS:-}" ]
EOF
# grep: the real one, or STUB_GREP_STATUS's status with nothing done.
cat > "$stubs/grep" <<'EOF'
#!/usr/bin/env bash
if [ -n "${STUB_GREP_STATUS:-}" ]; then exit "$STUB_GREP_STATUS"; fi
exec "$REAL_GREP" "$@"
EOF
chmod 755 "$stubs/stat" "$stubs/ls" "$stubs/grep"

# <passes|refused> <what> <function> <folder> [NAME=value...]: runs the check
# as the scripts do, in a condition, with the stand-ins first on PATH.
expect() {
    local want=$1 about=$2 check=$3 folder=$4 got=passes
    shift 4
    (
        for setting in "$@"; do export "${setting?}"; done
        PATH="$stubs:$PATH"
        "$check" "$folder"
    ) || got=refused
    if [ "$got" = "$want" ]; then
        echo "ok: $about: $got"
    else
        echo "FAIL: $about: $got, not $want" >&2
        failures=$((failures + 1))
    fi
}

folder=$work/a
expect passes "a root-only 755 folder" only_root_changes "$folder"
expect passes "a sticky root-only 1755 folder" only_root_changes "$folder" STUB_MODE=1755
expect passes "an access list that only denies" only_root_changes "$folder" \
    "STUB_ACL=group:everyone deny delete"
expect refused "mode 777" only_root_changes "$folder" STUB_MODE=777
expect refused "mode 775" only_root_changes "$folder" STUB_MODE=775
expect refused "another owner" only_root_changes "$folder" STUB_OWNER=501
expect refused "an access list that allows" only_root_changes "$folder" \
    "STUB_ACL=group:everyone allow add_file"
expect refused "stat fails on the owner" only_root_changes "$folder" STUB_STAT_FAILS=owner
expect refused "stat fails on the mode" only_root_changes "$folder" STUB_STAT_FAILS=mode
expect refused "stat gives no mode" only_root_changes "$folder" STUB_MODE=
expect refused "stat gives no number" only_root_changes "$folder" STUB_MODE=rwx
expect refused "ls fails" only_root_changes "$folder" STUB_LS_FAILS=1
expect refused "grep cannot look" only_root_changes "$folder" STUB_GREP_STATUS=2
expect refused "no such folder" only_root_changes "$work/missing"
expect refused "a file, not a folder" only_root_changes "$here/ownership.sh"

expect passes "every folder above is root-only" only_root_changes_up "$work/a/b"
expect refused "a folder above is open" only_root_changes_up "$work/a/b" "STUB_OPEN=$work/a"
expect refused "the top is open" only_root_changes_up "$work/a/b" STUB_OPEN=/
expect refused "the folder itself is open" only_root_changes_up "$work/a/b" \
    "STUB_OPEN=$work/a/b"

if [ "$failures" -ne 0 ]; then
    echo "error: $failures of the ownership checks failed" >&2
    exit 1
fi
echo "All ownership checks passed."
