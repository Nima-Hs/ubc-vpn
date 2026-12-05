// Tests for find-run.mjs: which run it takes, waits for or refuses, from
// runs as gh lists them. Needs only Node; asks nothing of GitHub.
//
// Usage: node .github/native/test.mjs

import { changes, choose, refuse } from './find-run.mjs';

let failures = 0;
function check(name, ok, detail) {
  if (ok) {
    console.log(`ok: ${name}`);
  } else {
    console.error(`FAIL: ${name}: ${JSON.stringify(detail)}`);
    failures += 1;
  }
}

const sha = (c) => c.repeat(40);
// Commits a, b, c and 9 are on main; p is a pull request's head, 7 its merge
// commit, f a commit of a fork. T1 is the checkout's native/windows. GitHub
// also answers for a branch name, so "main" is here as well.
const trees = { [sha('a')]: 'T0', [sha('b')]: 'T1', [sha('c')]: 'T1', [sha('7')]: 'T1', [sha('f')]: 'T1', [sha('9')]: 'T0', main: 'T1' };
const main = new Set([sha('a'), sha('b'), sha('c'), sha('9'), 'main']);
const look = { treeOf: (c) => trees[c] ?? null, onMain: (c) => main.has(c) };

const run = (id, commit, fields = {}) => ({
  databaseId: id,
  event: 'push',
  headBranch: 'main',
  headSha: commit,
  status: 'completed',
  conclusion: 'success',
  workflowName: 'Native library (Windows)',
  ...fields,
});
const onMain = { event: 'push', changed: false, headTree: 'T1' };
const pull = { event: 'pull_request', changed: true, headTree: 'T1', prHead: sha('p'), baseSha: sha('a') };
const pr = (id, fields) => run(id, sha('p'), { event: 'pull_request', headBranch: 'feature', ...fields });
const picked = (choice) => choice.use?.databaseId;
// Nothing to take and no run to wait for: find waits ten minutes for one to
// be listed, then gives up.
const nothing = (choice) => choice.wait !== undefined && !choice.run && !choice.use && !choice.fail;

// Whether a pull request changes native/<os>.
check('a pull request whose tree differs from its base changes it', changes(pull, look) === true);
check('a pull request whose tree is its base\'s does not', changes({ ...pull, baseSha: sha('b') }, look) === false);
check('a push changes nothing', changes({ ...onMain, baseSha: sha('a') }, look) === false);

// Runs on main.
let c = choose([run(1, sha('b')), run(2, sha('c'))], 'windows', onMain, look);
check('the newest matching run on main is taken', picked(c) === 2, c);
c = choose([run(3, sha('c')), run(2, sha('b'))].reverse(), 'windows', onMain, look);
check('newest by run ID, whatever order gh lists them in', picked(c) === 3, c);
c = choose([run(1, sha('b')), run(2, sha('a'))], 'windows', onMain, look);
check('a newer run built from another native/windows is skipped', picked(c) === 1, c);
c = choose([run(1, sha('b')), run(2, sha('c'), { conclusion: 'failure' })], 'windows', onMain, look);
check('a failed run is skipped', picked(c) === 1, c);
c = choose([run(1, sha('b')), run(2, sha('c'), { conclusion: 'cancelled' })], 'windows', onMain, look);
check('a cancelled run is skipped', picked(c) === 1, c);
c = choose([run(1, sha('b')), run(2, sha('c'), { event: 'pull_request' })], 'windows', onMain, look);
check('a pull request from a fork\'s main is skipped', picked(c) === 1, c);
c = choose([run(1, sha('b')), run(2, sha('c'), { event: 'workflow_dispatch' })], 'windows', onMain, look);
check('a run started by hand is skipped', picked(c) === 1, c);
c = choose([run(1, sha('b')), run(2, sha('c'), { headBranch: 'feature' })], 'windows', onMain, look);
check('a push to another branch is skipped', picked(c) === 1, c);
c = choose([run(1, sha('b')), run(2, sha('f'))], 'windows', onMain, look);
check('a run of a commit not on main is skipped', picked(c) === 1, c);
c = choose([run(1, sha('b')), run(2, sha('c'), { workflowName: 'Native library (Linux)' })], 'windows', onMain, look);
check('a run of another workflow is skipped', picked(c) === 1, c);
c = choose([run(1, sha('b')), run(2, sha('c'), { status: 'in_progress', conclusion: '' })], 'windows', onMain, look);
check('a finished matching run is taken before waiting for a newer one', picked(c) === 1, c);
c = choose([run(1, sha('a')), run(2, sha('c'), { status: 'in_progress', conclusion: '' })], 'windows', onMain, look);
check('with none finished, it waits for a matching run under way', c.wait && c.run?.databaseId === 2, c);
c = choose([run(1, sha('a')), run(2, sha('9'), { status: 'queued', conclusion: '' })], 'windows', onMain, look);
check('it does not wait for a run built from another native/windows', nothing(c), c);
c = choose([run(1, sha('a')), run(2, sha('c'), { conclusion: 'failure' })], 'windows', onMain, look);
check('it does not wait for a matching run that failed', nothing(c), c);
c = choose([run(1, sha('a'))], 'windows', onMain, look);
check('with no matching run, it waits for none in particular', nothing(c), c);

// A pull request that changes native/windows.
c = choose([run(9, sha('c')), pr(5)], 'windows', pull, look);
check('a pull request that changes it takes its own run, not main\'s', picked(c) === 5, c);
c = choose([pr(5, { headSha: sha('f') })], 'windows', pull, look);
check('a run of another head is not its own', picked(c) === undefined, c);
c = choose([pr(5, { event: 'push' })], 'windows', pull, look);
check('a push of the same commit is not its own run', picked(c) === undefined, c);
c = choose([pr(5, { workflowName: 'Native library (macOS)' })], 'windows', pull, look);
check('a run of another workflow is not its own run', picked(c) === undefined, c);
c = choose([pr(5), pr(6, { status: 'in_progress', conclusion: '' })], 'windows', pull, look);
check('it waits for its newest run', c.wait && c.run?.databaseId === 6, c);
c = choose([pr(5), pr(6, { conclusion: 'failure' })], 'windows', pull, look);
check('it fails if its newest run failed, taking no older one', c.fail !== undefined && !c.use, c);
c = choose([run(9, sha('c'))], 'windows', pull, look);
check('it waits while its own run has not started', nothing(c), c);

// Checking the run again, and the manifest of its artifact.
const manifest = (commit) => ({ recipe: { commit } });
check('a matching run on main passes', refuse(run(1, sha('b')), manifest(sha('b')), 'windows', onMain, look) === undefined);
check('the run must have succeeded', refuse(run(1, sha('b'), { conclusion: 'failure' }), manifest(sha('b')), 'windows', onMain, look) !== undefined);
check('the run must be a push to main', refuse(run(1, sha('b'), { event: 'pull_request' }), manifest(sha('b')), 'windows', onMain, look) !== undefined);
check('the run must be of the workflow', refuse(run(1, sha('b'), { workflowName: 'Native library (Linux)' }), manifest(sha('b')), 'windows', onMain, look) !== undefined);
check('the manifest must name a commit', refuse(run(1, sha('b')), manifest('main'), 'windows', onMain, look) !== undefined);
check('the commit must have the checkout\'s native/windows', refuse(run(1, sha('b')), manifest(sha('a')), 'windows', onMain, look) !== undefined);
check('the commit must be on main', refuse(run(1, sha('b')), manifest(sha('f')), 'windows', onMain, look) !== undefined);
check('the pull request\'s own run passes with its merge commit', refuse(pr(5), manifest(sha('7')), 'windows', pull, look) === undefined);
check('another head\'s run is refused on a pull request', refuse(pr(5, { headSha: sha('f') }), manifest(sha('7')), 'windows', pull, look) !== undefined);
check('a run on main is refused on a pull request that changes it', refuse(run(1, sha('b')), manifest(sha('b')), 'windows', pull, look) !== undefined);
const linux = { ...run(1, sha('b')), workflowName: 'Native library (Linux)' };
check('Linux names the commit as build.repository_commit', refuse(linux, { build: { repository_commit: sha('b') } }, 'linux', onMain, look) === undefined);
check('Linux does not take recipe.commit', refuse(linux, manifest(sha('b')), 'linux', onMain, look) !== undefined);

if (failures !== 0) {
  console.error(`${failures} failed`);
  process.exit(1);
}
console.log('All passed.');
