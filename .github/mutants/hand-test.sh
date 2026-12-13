#!/usr/bin/env bash
# Tests for hand.sh and hand.pl, the hand-written mutants, in a throwaway
# repository, and the rules of hand-mutants.yml. Needs bash, git, perl and
# coreutils; runs on macOS's bash 3.2 and in Git Bash as well.
#
# Usage: .github/mutants/hand-test.sh
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0

fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}
pass() {
  echo "ok: $*"
}

# A repository with a rule and a test of it.
repo=$work/repo
mkdir -p "$repo"
cd "$repo"
git init -q
git config user.email test@example.invalid
git config user.name test
git config core.autocrlf false
cat > rule.sh <<'EOF'
#!/usr/bin/env bash
[ "$1" = good ] || { echo "refused: $1"; exit 1; }
echo accepted
EOF
cat > t.sh <<'EOF'
#!/usr/bin/env bash
if bash rule.sh bad > /dev/null; then echo "FAIL: bad was accepted"; exit 1; fi
echo "the test passed"
EOF
printf 'first\r\nsecond\r\nthird\r\n' > crlf.txt
cat > crlf-test.sh <<'EOF'
#!/usr/bin/env bash
if grep -q gone crlf.txt; then echo "FAIL: second is gone"; exit 1; fi
EOF
git add -A
git commit -qm fixture

# Writes a file of mutants with these mutant objects, in JSON.
mutants() { # <name> <os and other keys> <mutants...>
  local name=$1 keys=$2
  shift 2
  local IFS=,
  printf '{%s, "mutants": [%s]}\n' "$keys" "$*" > "$work/$name.json"
}
m() { # <id> <find> <replace> <test> <expect>
  printf '{"id": "%s", "file": "rule.sh", "find": "%s", "replace": "%s", "test": "%s", "expect": "%s"}' "$@"
}
run() { # <name> <shard> <shards>: the status, with the output in $work/out
  local status=0
  rm -rf "$work/res"
  HAND_MUTANTS_NO_TIMEOUT=${NO_TIMEOUT:-} bash "$here/hand.sh" "$work/$1.json" "$2" "$3" "$work/res" > "$work/out" 2>&1 || status=$?
  echo "$status"
}
unchanged() {
  [ -z "$(git status --porcelain)" ]
}

caught=$(m caught '[ \"$1\" = good ]' true 'bash t.sh' 'FAIL: bad was accepted')
missed=$(m missed 'echo accepted' 'echo fine' 'bash t.sh' 'FAIL: bad was accepted')
other=$(m other 'echo accepted' 'exit 3' 'bash t.sh && bash rule.sh good' 'FAIL: bad was accepted')

mutants one '"os": ["linux"]' "$caught"
if [ "$(run one 0 1)" = 0 ] && grep -qx "$(printf 'caught\tcaught')" "$work/res/results.tsv" && unchanged; then
  pass "a mutant the test catches for its reason passes, and is taken out again"
else
  fail "a caught mutant should pass"; cat "$work/out"
fi

mutants missed '"os": ["linux"]' "$caught" "$missed"
if [ "$(run missed 0 1)" = 1 ] && grep -qx "$(printf 'missed\tmissed')" "$work/res/results.tsv" &&
  grep -qx "$(printf 'caught\tcaught')" "$work/res/results.tsv" && unchanged; then
  pass "a missed mutant fails the shard"
else
  fail "a missed mutant should fail the shard"; cat "$work/out"
fi

mutants other '"os": ["linux"]' "$other"
if [ "$(run other 0 1)" = 1 ] && grep -qx "$(printf 'other-failure\tother')" "$work/res/results.tsv" && unchanged; then
  pass "a test that fails for another reason does not count as caught"
else
  fail "a failure without the expected text should fail the shard"; cat "$work/out"
fi

mutants absent '"os": ["linux"]' "$(m absent 'not in the file' x 'bash t.sh' 'FAIL: bad was accepted')"
if [ "$(run absent 0 1)" = 1 ] && grep -q "is not in rule.sh" "$work/out" && unchanged; then
  pass "a mutant whose text is not there fails"
else
  fail "a mutant that does not apply should fail"; cat "$work/out"
fi

mutants twice '"os": ["linux"]' "$(m twice 'echo' 'printf' 'bash t.sh' 'FAIL: bad was accepted')"
if [ "$(run twice 0 1)" = 1 ] && grep -q "2 times; it must be there once" "$work/out" && unchanged; then
  pass "a mutant whose text is there twice fails"
else
  fail "a mutant with an ambiguous text should fail"; cat "$work/out"
fi

mutants broken '"os": ["linux"]' "$(m broken 'echo accepted' 'echo fine' 'bash t.sh; false' 'FAIL: bad was accepted')"
if [ "$(run broken 0 1)" = 1 ] && grep -q "fails without a mutant" "$work/out" && unchanged; then
  pass "a test that fails without the mutant fails the shard"
else
  fail "a test failing without a mutant should fail the shard"; cat "$work/out"
fi

mutants always '"os": ["linux"]' "$(m always '[ \"$1\" = good ]' true 'bash t.sh' 'the test passed')"
if [ "$(run always 0 1)" = 1 ] && grep -q "without the mutant too" "$work/out" && unchanged; then
  pass "an expected text the unmutated test prints fails the shard"
else
  fail "an expected text printed without the mutant should fail the shard"; cat "$work/out"
fi

# A mutant that breaks the machine, here a file the tests read, is not
# trusted: the tests must pass again after the mutants.
cat > "$work/mark.json" <<'EOF'
{"os": ["linux"], "mutants": [{"id": "mark", "file": "rule.sh", "find": "echo accepted", "replace": "echo accepted # MARK",
 "test": "bash t.sh && if [ -e broken ]; then exit 1; fi; if grep -q MARK rule.sh; then touch broken; echo FAIL: marked; exit 1; fi", "expect": "FAIL: marked"}]}
EOF
if [ "$(run mark 0 1)" = 1 ] && grep -q "fails after the mutants" "$work/out"; then
  pass "a mutant that leaves the machine broken fails the shard"
else
  fail "the tests must pass again after the mutants"; cat "$work/out"
fi
rm -f broken

cat > "$work/crlf.json" <<'EOF'
{"os": ["windows"], "mutants": [{"id": "crlf", "file": "crlf.txt", "find": "first\nsecond\n", "replace": "first\ngone\n",
 "test": "bash crlf-test.sh", "expect": "FAIL: second is gone"}]}
EOF
if [ "$(run crlf 0 1)" = 0 ] && unchanged; then
  pass "a mutant over several lines applies to a file with CRLF line ends"
else
  fail "a multi-line mutant should apply to a CRLF file"; cat "$work/out"
fi

cat > "$work/slow.json" <<'EOF'
{"os": ["linux"], "timeout": 2, "mutants": [{"id": "slow", "file": "rule.sh", "find": "[ \"$1\" = good ]", "replace": "sleep 30; false",
 "test": "bash t.sh", "expect": "FAIL: bad was accepted"}]}
EOF
for kind in timeout perl; do
  NO_TIMEOUT=
  if [ "$kind" = perl ]; then NO_TIMEOUT=1; fi
  if [ "$(run slow 0 1)" = 1 ] && grep -qx "$(printf 'timeout\tslow')" "$work/res/results.tsv" && unchanged; then
    pass "a test that runs out of time is not a catch ($kind)"
  else
    fail "a timed-out mutant should fail the shard ($kind)"; cat "$work/out"
  fi
done
NO_TIMEOUT=

c2=$(m c2 'echo accepted' 'echo accepted; exit 0' 'bash t.sh' 'FAIL: bad was accepted')
c3=$(m c3 'exit 1; }' 'exit 0; }' 'bash t.sh' 'FAIL: bad was accepted')
mutants shards '"os": ["linux"]' "$caught" "$c2" "$c3"
status0=$(run shards 0 2)
ids0=$(cut -f 2 "$work/res/results.tsv" | tr '\n' ' ')
status1=$(run shards 1 2)
ids1=$(cut -f 2 "$work/res/results.tsv" | tr '\n' ' ')
if [ "$status0" = 0 ] && [ "$ids0" = "caught c3 " ] && [ "$status1" = 1 ] && [ "$ids1" = "c2 " ]; then
  pass "the mutants are shared out among the shards in order"
else
  fail "shards should get mutants 1 and 3, and 2: got '$ids0' ($status0) and '$ids1' ($status1)"; cat "$work/out"
fi

# --- hand.pl's checks of a file -----------------------------------------

refuse() { # <reason> <json>
  printf '%s\n' "$2" > "$work/bad.json"
  if ! perl "$here/hand.pl" check "$work/bad.json" > "$work/out" 2>&1 && grep -qF -- "$1" "$work/out"; then
    pass "a file is refused: $1"
  else
    fail "a file was not refused with '$1':"; cat "$work/out"
  fi
}
good='"id": "a", "file": "x.sh", "find": "a", "replace": "b", "test": "t", "expect": "e"'
refuse "not JSON" '{"os": ['
refuse "unknown key 'extra'" "{\"os\": [\"linux\"], \"extra\": 1, \"mutants\": [{$good}]}"
refuse "os must be a list" "{\"os\": [\"solaris\"], \"mutants\": [{$good}]}"
refuse "mutants must be a list with at least one" '{"os": ["linux"], "mutants": []}'
refuse "file must be a path in the repository" '{"os": ["linux"], "mutants": [{"id": "a", "file": "../x.sh", "find": "a", "replace": "b", "test": "t", "expect": "e"}]}'
refuse "replace must differ from find" '{"os": ["linux"], "mutants": [{"id": "a", "file": "x.sh", "find": "a", "replace": "a", "test": "t", "expect": "e"}]}'
refuse "expect must be some text" '{"os": ["linux"], "mutants": [{"id": "a", "file": "x.sh", "find": "a", "replace": "b", "test": "t", "expect": ""}]}'
refuse "test must be a command on one line" '{"os": ["linux"], "mutants": [{"id": "a", "file": "x.sh", "find": "a", "replace": "b", "test": "t\nu", "expect": "e"}]}'
refuse "the id must be letters" '{"os": ["linux"], "mutants": [{"id": "a b", "file": "x.sh", "find": "a", "replace": "b", "test": "t", "expect": "e"}]}'
refuse "each artifact needs" "{\"os\": [\"linux\"], \"artifacts\": [{\"workflow\": \"../x.yml\", \"name\": \"a\"}], \"mutants\": [{$good}]}"

printf '{"os": ["linux"], "mutants": [{%s}]}\n' "$good" > "$work/a.json"
printf '{"os": ["macos"], "mutants": [{%s}]}\n' "$good" > "$work/b.json"
if ! perl "$here/hand.pl" check "$work/a.json" "$work/b.json" > "$work/out" 2>&1 && grep -q "is used in" "$work/out"; then
  pass "an id used in two files is refused"
else
  fail "an id used twice across files should be refused"; cat "$work/out"
fi

# --- the plan -----------------------------------------------------------

cd "$work"
mkdir -p plan
printf '{"os": ["linux", "macos"], "paths": ["pkg/"], "mutants": [%s, %s, %s, %s, %s]}\n' \
  "$(m p1 a b t e)" "$(m p2 a b t e)" "$(m p3 a b t e)" "$(m p4 a b t e)" "$(m p5 a b t e)" > plan/one.json
printf '{"os": ["windows"], "mutants": [{"id": "w1", "file": "other.sh", "find": "a", "replace": "b", "test": "t", "expect": "e"}]}\n' > plan/two.json
printf '{"os": ["linux"], "setup": "bash tests/prepare.sh", "mutants": [{"id": "g1", "file": "guard.sh", "find": "a", "replace": "b", "test": "bash tests/guard-test.sh --all", "expect": "e"}]}\n' > plan/three.json
plan() { # <changed lines...>: the plan's entries, one per line
  printf '%s\n' "$@" > changed
  perl "$here/hand.pl" plan changed plan/one.json plan/two.json plan/three.json |
    perl -MJSON::PP -e 'local $/; for (@{ decode_json(<STDIN>)->{include} }) { print "$_->{file} $_->{runner} $_->{shard}/$_->{shards}\n" }'
}
expected=$(printf '%s\n' "plan/one.json ubuntu-24.04 0/2" "plan/one.json ubuntu-24.04 1/2" \
  "plan/one.json macos-latest 0/2" "plan/one.json macos-latest 1/2")
if [ "$(plan rule.sh)" = "$expected" ] && [ "$(plan pkg/scripts/postinstall)" = "$expected" ] &&
  [ "$(plan plan/one.json)" = "$expected" ]; then
  pass "a change to a mutated file, a watched folder or the file of mutants runs that file, on each OS, in shards of 4"
else
  fail "the plan for a change to rule.sh is wrong:"; plan rule.sh
fi
if [ -z "$(plan docs/readme.md)" ] && [ "$(plan other.sh)" = "plan/two.json windows-latest 0/1" ]; then
  pass "a change that touches no mutant runs none"
else
  fail "a change to an unrelated file should run nothing"
fi
if [ "$(plan tests/guard-test.sh)" = "plan/three.json ubuntu-24.04 0/1" ]; then
  pass "a change to the test that must catch a mutant runs its file"
else
  fail "weakening a mutant's test should run its mutants:"; plan tests/guard-test.sh
fi
if [ "$(plan tests/prepare.sh)" = "plan/three.json ubuntu-24.04 0/1" ]; then
  pass "a change to a file's setup runs that file"
else
  fail "a change to the setup should run its mutants:"; plan tests/prepare.sh
fi
if [ "$(perl "$here/hand.pl" plan all plan/one.json plan/two.json | grep -o '"file"' | wc -l | tr -d ' ')" = 5 ]; then
  pass "all runs every file"
else
  fail "'all' should run every file"
fi

# --- the result job -----------------------------------------------------

result() { # <want status> <name> <plan> <mutants> <count>
  local want=$1 name=$2 status=0
  shift 2
  bash "$here/hand-result.sh" "$@" > "$work/out" 2>&1 || status=$?
  if [ "$status" = "$want" ]; then pass "result: $name"; else fail "result: $name: status $status, wanted $want"; cat "$work/out"; fi
}
result 0 "shards that succeeded pass" success success 3
result 0 "no shards, skipped, passes" success skipped 0
result 1 "a failed shard fails" success failure 3
result 1 "a cancelled shard fails" success cancelled 3
result 1 "shards skipped when some were planned fail" success skipped 3
result 1 "shards that ran when none were planned fail" success success 0
result 1 "a failed plan fails" failure skipped 0
result 1 "a shard count that is not a number fails" success success ""

# --- the artifacts ------------------------------------------------------

art=$work/art
mkdir -p "$art/ok/sub"
printf 'package\n' > "$art/ok/app.pkg"
printf 'notes\n' > "$art/ok/sub/notes.txt"
(cd "$art/ok" && perl -MDigest::SHA -e 'for (@ARGV) { print Digest::SHA->new(256)->addfile($_, "b")->hexdigest, "  $_\n" }' app.pkg sub/notes.txt > SHA256SUMS)
verify() { # <want status> <name> <dir>
  local status=0
  perl "$here/hand.pl" verify "$3" > "$work/out" 2>&1 || status=$?
  if [ "$status" = "$1" ]; then pass "verify: $2"; else fail "verify: $2: status $status, wanted $1"; cat "$work/out"; fi
}
variant() { rm -rf "$art/$1"; cp -R "$art/ok" "$art/$1"; }
verify 0 "files that match SHA256SUMS pass" "$art/ok"
variant changed; printf 'other\n' > "$art/changed/app.pkg"
verify 1 "a changed file fails" "$art/changed"
variant extra; printf 'x\n' > "$art/extra/added.sh"
verify 1 "a file not listed fails" "$art/extra"
variant missing; rm "$art/missing/sub/notes.txt"
verify 1 "a listed file that is missing fails" "$art/missing"
variant nosums; rm "$art/nosums/SHA256SUMS"
verify 1 "no SHA256SUMS fails" "$art/nosums"
variant outside; printf '%s  ../escape\n' "$(printf '0%.0s' $(seq 1 64))" >> "$art/outside/SHA256SUMS"
verify 1 "a path outside the artifact fails" "$art/outside"

# A stand-in for gh: `run list` prints $FAKE_RUN, or with FAKE_RUNS the next
# line of that file at each look, then its last line again; it counts its
# looks in FAKE_LOOKS. `run download` copies the good artifact, or a changed
# one when FAKE_BAD is set.
cat > "$art/gh" <<EOF
#!/usr/bin/env bash
case "\$1 \$2" in
  "run list")
    if [ -n "\${FAKE_RUNS:-}" ]; then
      n=\$(( \$(cat "\$FAKE_LOOKS" 2>/dev/null || echo 0) + 1 ))
      echo "\$n" > "\$FAKE_LOOKS"
      lines=\$(wc -l < "\$FAKE_RUNS")
      [ "\$n" -le "\$lines" ] || n=\$lines
      sed -n "\${n}p" "\$FAKE_RUNS"
    else
      printf '%s\n' "\$FAKE_RUN"
    fi ;;
  "run download")
    echo download >> "$art/downloads"
    while [ "\$#" -gt 0 ]; do if [ "\$1" = --dir ]; then dir=\$2; fi; shift; done
    cp -R "$art/ok" "\$dir"
    if [ -n "\${FAKE_BAD:-}" ]; then printf 'tampered\n' > "\$dir/app.pkg"; fi ;;
  *) exit 3 ;;
esac
EOF
chmod +x "$art/gh"
printf '{"os": ["linux"], "artifacts": [{"workflow": "build.yml", "name": "pkg"}], "mutants": [%s]}\n' "$(m a1 a b t e)" > "$art/file.json"
sha=0123456789abcdef0123456789abcdef01234567
artifacts() { # <want status> <name> <run line> [bad]
  local status=0
  rm -rf "$art/got"
  FAKE_RUN=$3 FAKE_BAD=${4:-} HAND_MUTANTS_TEST=1 HAND_MUTANTS_GH="$art/gh" HAND_MUTANTS_POLL=0 \
    bash "$here/hand-artifacts.sh" "$art/file.json" "$sha" pull_request "$art/got" > "$work/out" 2>&1 || status=$?
  if [ "$status" = "$1" ]; then pass "artifacts: $2"; else fail "artifacts: $2: status $status, wanted $1"; cat "$work/out"; fi
}
artifacts 0 "a successful run at this commit for this event is used" "7 completed success pull_request $sha"
if [ -f "$art/got/pkg/app.pkg" ]; then pass "artifacts: downloaded to <dir>/<name>"; else fail "artifacts: nothing in got/pkg"; fi
artifacts 1 "a failed run is refused" "7 completed failure pull_request $sha"
artifacts 1 "a cancelled run is refused" "7 completed cancelled pull_request $sha"
artifacts 1 "a run for another event is refused" "7 completed success workflow_dispatch $sha"
artifacts 1 "a run at another commit is refused" "7 completed success pull_request fedcba9876543210fedcba9876543210fedcba98"
artifacts 1 "a run that never finishes is refused" "7 in_progress  pull_request $sha"

# The wait follows the run: <want status> <name> <want looks> <run line>...
# One look per line, the last line repeated.
waits() {
  local status=0 want=$1 about=$2 looks=$3
  shift 3
  rm -rf "$art/got" "$art/looks"
  printf '%s\n' "$@" > "$art/runs"
  FAKE_RUNS="$art/runs" FAKE_LOOKS="$art/looks" HAND_MUTANTS_TEST=1 HAND_MUTANTS_GH="$art/gh" HAND_MUTANTS_POLL=0 \
    bash "$here/hand-artifacts.sh" "$art/file.json" "$sha" pull_request "$art/got" > "$work/out" 2>&1 || status=$?
  local got
  got=$(cat "$art/looks")
  if [ "$status" = "$want" ] && [ "$got" = "$looks" ]; then
    pass "artifacts: $about"
  else
    fail "artifacts: $about: status $status after $got looks, wanted $want after $looks"
    tail -n 3 "$work/out"
  fi
}
queued_lines=()
for _ in $(seq 1 200); do queued_lines+=("7 queued  pull_request $sha"); done
waits 0 "a run queued longer than an unlisted run may take is still waited for" 202 \
  "null null null null null" "${queued_lines[@]}" "7 completed success pull_request $sha"
waits 1 "a run that fails while waited for is refused at once" 3 \
  "7 queued  pull_request $sha" "7 in_progress  pull_request $sha" "7 completed failure pull_request $sha"
waits 1 "a cancelled run is refused at once" 2 \
  "7 in_progress  pull_request $sha" "7 completed cancelled pull_request $sha"
waits 1 "a run never listed is given up on after 31 looks" 31 "null null null null null"
waits 1 "a run running for ever is given up on after 361 looks" 361 "7 in_progress  pull_request $sha"
artifacts 1 "an artifact that does not match its SHA256SUMS is refused" "7 completed success pull_request $sha" bad

# --wait waits for and checks the same runs, but downloads nothing.
waitonly() { # <want status> <name> <run line>
  local status=0
  rm -f "$art/downloads"
  FAKE_RUN=$3 HAND_MUTANTS_TEST=1 HAND_MUTANTS_GH="$art/gh" HAND_MUTANTS_POLL=0 \
    bash "$here/hand-artifacts.sh" --wait "$art/file.json" "$sha" pull_request > "$work/out" 2>&1 || status=$?
  if [ "$status" = "$1" ] && [ ! -e "$art/downloads" ]; then
    pass "artifacts --wait: $2"
  else
    fail "artifacts --wait: $2: status $status, wanted $1, downloads: $(cat "$art/downloads" 2>/dev/null | wc -l)"
    cat "$work/out"
  fi
}
waitonly 0 "a successful run passes, with nothing downloaded" "7 completed success pull_request $sha"
waitonly 1 "a failed run is refused" "7 completed failure pull_request $sha"
waitonly 1 "a cancelled run is refused" "7 completed cancelled pull_request $sha"
waitonly 1 "a run for another event is refused" "7 completed success workflow_dispatch $sha"
waitonly 1 "a run at another commit is refused" "7 completed success pull_request fedcba9876543210fedcba9876543210fedcba98"
rm -f "$art/downloads"
artifacts 0 "without --wait the artifact is downloaded" "7 completed success pull_request $sha"
if [ -e "$art/downloads" ]; then pass "artifacts: the stand-in saw the download"; else fail "artifacts: the stand-in never saw a download"; fi
status=0
FAKE_RUN="7 completed success pull_request $sha" HAND_MUTANTS_TEST=1 HAND_MUTANTS_GH="$art/gh" HAND_MUTANTS_POLL=0 \
  bash "$here/hand-artifacts.sh" --wait "$art/file.json" "$sha" pull_request "$art/got" > "$work/out" 2>&1 || status=$?
if [ "$status" = 2 ]; then pass "artifacts --wait: a folder after it is a usage error"; else fail "artifacts --wait with a folder: status $status, wanted 2"; fi
status=0
HAND_MUTANTS_GH="$art/gh" bash "$here/hand-artifacts.sh" "$art/file.json" "$sha" pull_request "$art/got" > "$work/out" 2>&1 || status=$?
if [ "$status" = 2 ]; then pass "artifacts: the stand-in for gh is refused outside the tests"; else fail "artifacts: HAND_MUTANTS_GH without HAND_MUTANTS_TEST should be refused"; fi

# --- the committed files ------------------------------------------------

if perl "$here/hand.pl" check "$root"/.github/mutants/hand/*.json > "$work/out" 2>&1; then
  pass "the committed files of mutants are well formed"
else
  fail "a committed file of mutants is not well formed:"; cat "$work/out"
fi

# --- the workflow -------------------------------------------------------

workflow=$root/.github/workflows/hand-mutants.yml
if [ "$(sed -n '/^permissions:$/,/^[^ ]/{/^  /p;}' "$workflow")" = "  contents: read" ]; then
  pass "the workflow's token can only read the repository"
else
  fail "hand-mutants.yml must have exactly 'permissions: contents: read' at the top"
fi
checkouts=$(grep -c 'uses: actions/checkout@' "$workflow")
if [ "$checkouts" -gt 0 ] && [ "$(grep -c 'persist-credentials: false' "$workflow")" = "$checkouts" ]; then
  pass "no checkout keeps the token"
else
  fail "every checkout in hand-mutants.yml must set persist-credentials: false"
fi
if grep -nE 'secrets\.|git (commit|push)|pull_request_target|: write' "$workflow"; then
  fail "hand-mutants.yml must use no secrets, never run with a writing token, and never commit or push"
else
  pass "no secrets, no writing token, no commits or pushes"
fi
if [ "$(grep -c '^    timeout-minutes:' "$workflow")" = "$(grep -c '^    runs-on:' "$workflow")" ]; then
  pass "every job has a time limit"
else
  fail "every job in hand-mutants.yml needs timeout-minutes"
fi
if sed -n '/^  result:$/,$p' "$workflow" | grep -q '^    if: always()$' &&
  ! grep -q 'continue-on-error' "$workflow"; then
  pass "the result always runs and nothing continues on error"
else
  fail "hand-mutants.yml's result job must run always(), and no step may continue on error"
fi
# The verdicts tested above are the ones the workflow uses.
if [ "$(sed -n '/^  result:$/,$p' "$workflow" | grep -c 'run: bash .github/mutants/hand-result.sh "$PLAN" "$MUTANTS" "$COUNT"$')" = 1 ] &&
  [ "$(grep -c 'bash .github/mutants/hand-artifacts.sh "$FILE" "$SHA" "$EVENT" "$RUNNER_TEMP/artifacts"$' "$workflow")" = 1 ] &&
  [ "$(grep -c 'bash .github/mutants/hand-artifacts.sh --wait "$file" "$SHA" "$EVENT" < /dev/null$' "$workflow")" = 1 ] &&
  [ "$(sed -n '/^  mutants:$/,/^  [a-z]*:$/p' "$workflow" | grep -c '^    needs: \[plan, artifacts\]$')" = 1 ] &&
  ! grep -qE 'gh run (list|download)|HAND_MUTANTS_(GH|TEST)' "$workflow"; then
  pass "the workflow's verdict and artifacts come from the tested scripts"
else
  fail "hand-mutants.yml must judge with hand-result.sh and fetch artifacts only with hand-artifacts.sh, after its --wait on Linux"
fi

if [ "$failures" -ne 0 ]; then
  echo "$failures failed." >&2
  exit 1
fi
echo "All passed."
