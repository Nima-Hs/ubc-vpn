// Tests for find-run.mjs: which run it takes, waits for or refuses, from
// runs as gh lists them, and the whole script against a git repository it
// makes and fake-gh.mjs in place of gh. Needs Node, git and tar; asks
// nothing of GitHub.
//
// Usage: node .github/native/test.mjs

import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  changes,
  choose,
  giveUp,
  isOnMain,
  refuseManifest,
  refuseRun,
  treeIn,
  validRunId,
} from './find-run.mjs';

const here = dirname(fileURLToPath(import.meta.url));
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
// commit, 8 another merge commit, f a commit of a fork. T1 is the
// checkout's native/windows. GitHub also answers for a branch name, so
// "main" is here as well, and for any commit-like name.
const long = `${sha('b')}b`;
const suffixed = `${sha('b')}x`;
const trees = {
  [sha('a')]: 'T0',
  [sha('b')]: 'T1',
  [sha('c')]: 'T1',
  [sha('7')]: 'T1',
  [sha('8')]: 'T1',
  [sha('f')]: 'T1',
  [sha('9')]: 'T0',
  main: 'T1',
  [long]: 'T1',
  [suffixed]: 'T1',
};
const main = new Set([sha('a'), sha('b'), sha('c'), sha('9'), 'main', long, suffixed]);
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
const onMain = { event: 'push', changed: false, headSha: sha('c'), headTree: 'T1' };
const pull = { event: 'pull_request', changed: true, headSha: sha('7'), headTree: 'T1', baseTree: 'T0', prHead: sha('p') };
const pr = (id, fields) => run(id, sha('p'), { event: 'pull_request', headBranch: 'feature', ...fields });
const picked = (choice) => choice.use?.databaseId;
// Nothing to take and no run to wait for: find waits ten minutes for one to
// be listed, then gives up.
const nothing = (choice) => choice.wait !== undefined && !choice.run && !choice.use && !choice.fail;

// Whether a pull request changes native/<os>.
check('a pull request whose tree differs from its base changes it', changes(pull) === true);
check("a pull request whose tree is its base's does not", changes({ ...pull, baseTree: 'T1' }) === false);
check('a push changes nothing', changes({ ...onMain, baseTree: 'T0' }) === false);

// What GitHub answers.
check('native/<os> is the folder of that name', treeIn([{ name: 'linux', type: 'dir', sha: 'L' }, { name: 'windows', type: 'dir', sha: 'W' }], 'windows') === 'W');
check('a file of that name is not the folder', treeIn([{ name: 'windows', type: 'file', sha: 'F' }, { name: 'windows', type: 'dir', sha: 'W' }], 'windows') === 'W');
check('no folder, no tree', treeIn([{ name: 'windows', type: 'file', sha: 'F' }], 'windows') === null);
check('an answer that is not a listing has no tree', treeIn({ message: 'Not Found' }, 'windows') === null);
check('"ahead" of a commit means it is on main', isOnMain('ahead'));
check('"identical" means it is on main', isOnMain('identical'));
check('"behind" means it is not', !isOnMain('behind'));
check('"diverged" means it is not', !isOnMain('diverged'));
check('a run ID is digits', validRunId('47494874801'));
check('a run ID has nothing else', !validRunId('474948 74801') && !validRunId('12a') && !validRunId('1\n2') && !validRunId(''));

// When find stops waiting.
check('it waits up to ten minutes for a run to be listed', !giveUp({ wait: 'w' }, 9.9));
check('then it gives up', giveUp({ wait: 'w' }, 10.1));
check('it waits longer for a run under way', !giveUp({ wait: 'w', run: {} }, 69.9));
check('but not past seventy minutes', giveUp({ wait: 'w', run: {} }, 70.1));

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
check("a pull request from a fork's main is skipped", picked(c) === 1, c);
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
check("a pull request that changes it takes its own run, not main's", picked(c) === 5, c);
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

// Checking the run again, before anything is downloaded.
check('a run on main passes', refuseRun(run(1, sha('b')), 'windows', onMain) === undefined);
check('the run must have succeeded', refuseRun(run(1, sha('b'), { conclusion: 'failure' }), 'windows', onMain) !== undefined);
check('the run must have finished', refuseRun(run(1, sha('b'), { status: 'in_progress', conclusion: 'success' }), 'windows', onMain) !== undefined);
check('the run must be a push', refuseRun(run(1, sha('b'), { event: 'pull_request' }), 'windows', onMain) !== undefined);
check('the push must be to main', refuseRun(run(1, sha('b'), { headBranch: 'feature' }), 'windows', onMain) !== undefined);
check('the run must be of the workflow', refuseRun(run(1, sha('b'), { workflowName: 'Native library (Linux)' }), 'windows', onMain) !== undefined);
check("the pull request's own run passes", refuseRun(pr(5), 'windows', pull) === undefined);
check("another head's run is refused on a pull request", refuseRun(pr(5, { headSha: sha('f') }), 'windows', pull) !== undefined);
check('a run on main is refused on a pull request that changes it', refuseRun(run(1, sha('p')), 'windows', pull) !== undefined);

// And the manifest of its artifact.
const manifest = (commit) => ({ recipe: { commit } });
check('a manifest naming a matching commit on main passes', refuseManifest(manifest(sha('b')), 'windows', onMain, look) === undefined);
check('the manifest must name a commit', refuseManifest(manifest('main'), 'windows', onMain, look) !== undefined);
check('a commit is 40 characters, not 41', refuseManifest(manifest(long), 'windows', onMain, look) !== undefined);
check('a commit has nothing after it', refuseManifest(manifest(suffixed), 'windows', onMain, look) !== undefined);
check('a commit is lowercase hex', refuseManifest(manifest(sha('B')), 'windows', onMain, { ...look, treeOf: () => 'T1', onMain: () => true }) !== undefined);
check("the commit must have the checkout's native/windows", refuseManifest(manifest(sha('a')), 'windows', onMain, look) !== undefined);
check('the commit must be on main', refuseManifest(manifest(sha('f')), 'windows', onMain, look) !== undefined);
check("on a pull request, the checkout's own merge commit passes", refuseManifest(manifest(sha('7')), 'windows', pull, look) === undefined);
check('on a pull request, another merge commit is refused', refuseManifest(manifest(sha('8')), 'windows', pull, look) !== undefined);
check('Linux names the commit as build.repository_commit', refuseManifest({ build: { repository_commit: sha('b') } }, 'linux', onMain, look) === undefined);
check('Linux does not take recipe.commit', refuseManifest(manifest(sha('b')), 'linux', onMain, look) !== undefined);
check('Windows does not take build.repository_commit', refuseManifest({ build: { repository_commit: sha('b') } }, 'windows', onMain, look) !== undefined);
check('macOS does not take build.repository_commit', refuseManifest({ build: { repository_commit: sha('b') } }, 'macos', onMain, look) !== undefined);

// The whole script, in a repository of two commits: the base, and a head
// that changes native/windows only, standing for GitHub's merge commit.
const work = mkdtempSync(join(tmpdir(), 'find-run-'));
try {
  const repo = join(work, 'repo');
  mkdirSync(repo);
  const git = (...args) => execFileSync('git', ['-C', repo, ...args], { encoding: 'utf8' }).trim();
  git('init', '-q');
  git('config', 'user.email', 'test@example.invalid');
  git('config', 'user.name', 'Test');
  git('config', 'commit.gpgsign', 'false');
  git('config', 'core.autocrlf', 'false');
  // No hooks: a template or global setting may install some.
  mkdirSync(join(work, 'no-hooks'));
  git('config', 'core.hooksPath', join(work, 'no-hooks'));
  for (const os of ['windows', 'macos', 'linux']) {
    mkdirSync(join(repo, 'native', os), { recursive: true });
    writeFileSync(join(repo, 'native', os, 'recipe.txt'), `${os} 1\n`);
  }
  git('add', '-A');
  git('commit', '-q', '-m', 'base');
  writeFileSync(join(repo, 'native', 'windows', 'recipe.txt'), 'windows 2\n');
  git('commit', '-q', '-am', 'head');
  const head = git('rev-parse', 'HEAD');
  const tree = (os) => git('rev-parse', `HEAD:native/${os}`);
  const listing = (os, t) => [{ name: 'README.md', type: 'file', sha: sha('0') }, { name: os, type: 'dir', sha: t }];

  // Artifacts: Windows as a folder; Linux and macOS as tarballs, the macOS
  // one with a top-level folder.
  const artifact = (name, files) => {
    const folder = join(work, 'artifacts', name);
    for (const [file, text] of Object.entries(files)) {
      mkdirSync(dirname(join(folder, file)), { recursive: true });
      writeFileSync(join(folder, file), text);
    }
    return folder;
  };
  const tarred = (name, artifactName, inside) => {
    const source = join(work, 'tar-source', name);
    for (const [file, text] of Object.entries(inside)) {
      mkdirSync(dirname(join(source, file)), { recursive: true });
      writeFileSync(join(source, file), text);
    }
    const folder = join(work, 'artifacts', name);
    mkdirSync(folder, { recursive: true });
    execFileSync('tar', ['-czf', `../../artifacts/${name}/${artifactName}.tar.gz`, '.'], { cwd: source });
    return folder;
  };
  const M = sha('d');
  const winRun = (fields) => ({ ...run(21, sha('e'), { event: 'pull_request', headBranch: 'feature' }), ...fields });
  const data = {
    list: [
      run(11, M, { workflowName: 'Native library (Linux)' }),
      run(12, sha('5'), { workflowName: 'Native library (Linux)' }),
      winRun(),
      // Newer runs of other pull requests, more than gh lists by default:
      // only asking for this pull request's own head finds its run.
      ...Array.from({ length: 25 }, (_, i) => winRun({ databaseId: 100 + i, headSha: sha('6') })),
      // And newer runs of its head started by hand: only asking for
      // pull_request runs finds it.
      ...Array.from({ length: 25 }, (_, i) => winRun({ databaseId: 200 + i, event: 'workflow_dispatch' })),
    ],
    view: {
      11: run(11, M, { workflowName: 'Native library (Linux)' }),
      13: run(13, M, { workflowName: 'Native library (macOS)' }),
      21: winRun(),
      22: winRun({ databaseId: 22 }),
      23: winRun({ databaseId: 23, conclusion: 'failure' }),
      24: winRun({ databaseId: 24 }),
      25: winRun({ databaseId: 25 }),
    },
    contents: {
      [M]: [...listing('linux', tree('linux')), { name: 'macos', type: 'dir', sha: tree('macos') }],
      [sha('5')]: listing('linux', tree('linux')),
      [head]: listing('windows', tree('windows')),
    },
    compare: { [M]: 'ahead', [sha('5')]: 'behind' },
    artifacts: {
      11: tarred('linux', 'libopenconnect-linux-x64', { 'manifest.json': JSON.stringify({ build: { repository_commit: M } }), 'lib/libopenconnect.so.5': 'so' }),
      13: tarred('macos', 'libopenconnect-macos-arm64', {
        'libopenconnect-macos-arm64/manifest.json': JSON.stringify({ recipe: { commit: M } }),
      }),
      21: artifact('windows', { 'manifest.json': JSON.stringify({ recipe: { commit: head } }), 'bin/libopenconnect-5.dll': 'dll' }),
      22: artifact('windows-other', { 'manifest.json': JSON.stringify({ recipe: { commit: sha('8') } }) }),
      23: artifact('windows-failed', { 'manifest.json': JSON.stringify({ recipe: { commit: head } }) }),
      24: artifact('windows-no-manifest', { 'bin/libopenconnect-5.dll': 'dll' }),
      25: artifact('windows-bad-manifest', { 'manifest.json': `{"recipe": {"commit": "${head}"` }),
    },
  };
  data.contents[sha('8')] = listing('windows', tree('windows'));
  writeFileSync(join(work, 'gh.json'), JSON.stringify(data));
  const calls = join(work, 'calls.txt');
  const event = (name, payload) => {
    const file = join(work, `${name}.json`);
    writeFileSync(file, JSON.stringify(payload));
    return file;
  };
  const prEvent = event('pr', { pull_request: { head: { sha: sha('e') }, base: { sha: sha('0') } } });
  const pushEvent = event('push', {});
  // The script in a checkout, with more environment, for an event.
  const scriptIn = (workspace, more, eventName, eventPath, ...args) => {
    writeFileSync(calls, '');
    const result = spawnSync(process.execPath, [join(here, 'find-run.mjs'), ...args], {
      cwd: work,
      encoding: 'utf8',
      // Each case answers at once. One that waits, as find does for a run
      // under way, is stopped here and fails.
      timeout: 30000,
      env: {
        ...process.env,
        GITHUB_EVENT_NAME: eventName,
        GITHUB_EVENT_PATH: eventPath,
        GITHUB_REPOSITORY: 'example/repo',
        GITHUB_WORKSPACE: workspace,
        FIND_RUN_GH_STUB: join(here, 'fake-gh.mjs'),
        FIND_RUN_TEST: '1',
        FAKE_GH: join(work, 'gh.json'),
        FAKE_GH_CALLS: calls,
        FIND_RUN_MINUTE_MS: '20',
        ...more,
      },
    });
    return { ...result, calls: readFileSync(calls, 'utf8') };
  };
  const script = (...args) => scriptIn(repo, {}, ...args);
  const ok = (r) => r.status === 0;

  let r = script('pull_request', prEvent, 'changed', 'windows');
  check('changed: true for the folder the pull request changes', ok(r) && r.stdout.trim() === 'true', r);
  r = script('pull_request', prEvent, 'changed', 'linux');
  check('changed: false for a folder it leaves alone', ok(r) && r.stdout.trim() === 'false', r);
  r = script('push', pushEvent, 'changed', 'windows');
  check('changed: false on a push', ok(r) && r.stdout.trim() === 'false', r);

  r = script('pull_request', prEvent, 'find', 'windows');
  check('find: a pull request that changes native/windows takes its own run', ok(r) && r.stdout.trim() === '21', r);
  r = script('pull_request', prEvent, 'find', 'linux');
  check('find: otherwise the run on main, not a newer one of a commit main is behind', ok(r) && r.stdout.trim() === '11', r);
  r = script('push', pushEvent, 'find', 'macos');
  const polls = r.calls.split('\n').filter((line) => line.startsWith('run list')).length;
  check('find: with no run to take, it asks again each minute, then gives up', !ok(r) && polls > 1 && r.stderr.includes('error: gave up waiting'), { polls, stderr: r.stderr });

  r = script('pull_request', prEvent, 'fetch', 'windows', '21', 'win');
  check('fetch: the own run of a pull request, built from this checkout', ok(r) && existsSync(join(work, 'win', 'bin', 'libopenconnect-5.dll')), r);
  r = script('pull_request', prEvent, 'fetch', 'windows', '22', 'win-other');
  check('fetch: refuses an artifact built from another merge commit, and deletes it', !ok(r) && r.calls.includes('run download') && !existsSync(join(work, 'win-other')), r);
  r = script('pull_request', prEvent, 'fetch', 'windows', '23', 'win-failed');
  check('fetch: refuses a failed run before downloading anything', !ok(r) && r.calls.includes('run view') && !r.calls.includes('run download') && !existsSync(join(work, 'win-failed.download')), r);
  r = script('pull_request', prEvent, 'fetch', 'windows', '2x1', 'win-id');
  check('fetch: refuses a run ID that is not a number, asking gh nothing', !ok(r) && r.calls === '', r);
  check('errors start with "error:"', r.stderr.startsWith('error: '), r.stderr);
  r = script('push', pushEvent, 'fetch', 'linux', '11', 'linux');
  check('fetch: unpacks the Linux tarball', ok(r) && existsSync(join(work, 'linux', 'lib', 'libopenconnect.so.5')) && !existsSync(join(work, 'linux.download')), r);
  r = script('push', pushEvent, 'fetch', 'macos', '13', 'macos');
  check("fetch: unpacks the macOS tarball's top-level folder", ok(r) && existsSync(join(work, 'macos', 'manifest.json')), r);
  r = script('push', pushEvent, 'fetch', 'linux', '11', 'linux');
  check('fetch: refuses a folder that already exists', !ok(r) && r.calls === '', r);
  r = script('pull_request', prEvent, 'fetch', 'windows', '24', 'win-no-manifest');
  check('fetch: refuses an artifact with no manifest, and deletes it', !ok(r) && r.calls.includes('run download') && !existsSync(join(work, 'win-no-manifest')), r);
  r = script('pull_request', prEvent, 'fetch', 'windows', '25', 'win-bad-manifest');
  check('fetch: refuses a manifest that is not JSON, and deletes it', !ok(r) && r.calls.includes('run download') && !existsSync(join(work, 'win-bad-manifest')), r);

  // A pull request's checkout of one commit, with no parent to compare.
  const single = join(work, 'single');
  mkdirSync(join(single, 'native', 'windows'), { recursive: true });
  writeFileSync(join(single, 'native', 'windows', 'recipe.txt'), 'windows 1\n');
  const gitSingle = (...args) => execFileSync('git', ['-C', single, ...args], { encoding: 'utf8' });
  gitSingle('init', '-q');
  for (const [key, value] of [['user.email', 'test@example.invalid'], ['user.name', 'Test'], ['commit.gpgsign', 'false'], ['core.autocrlf', 'false'], ['core.hooksPath', join(work, 'no-hooks')]]) {
    gitSingle('config', key, value);
  }
  gitSingle('add', '-A');
  gitSingle('commit', '-q', '-m', 'only');
  r = scriptIn(single, {}, 'pull_request', prEvent, 'changed', 'windows');
  check('a pull request checkout with no parent commit stops, naming fetch-depth', !ok(r) && r.stderr.includes('fetch-depth: 2'), r.stderr);

  // In a workflow, the stand-in for gh is refused unless the tests set it.
  r = scriptIn(repo, { GITHUB_ACTIONS: 'true', FIND_RUN_TEST: '' }, 'push', pushEvent, 'find', 'linux');
  check('in a workflow, FIND_RUN_GH_STUB is refused without FIND_RUN_TEST', !ok(r) && r.calls === '' && r.stderr.includes('for the tests only'), r.stderr);
  r = scriptIn(repo, { GITHUB_ACTIONS: 'true', FIND_RUN_TEST: '0' }, 'push', pushEvent, 'find', 'linux');
  check('in a workflow, FIND_RUN_TEST must be 1, not just set', !ok(r) && r.calls === '' && r.stderr.includes('for the tests only'), r.stderr);
  r = scriptIn(repo, { GITHUB_ACTIONS: 'true' }, 'push', pushEvent, 'find', 'linux');
  check('in a workflow, the tests may use it', ok(r) && r.stdout.trim() === '11', r.stderr);
} finally {
  rmSync(work, { recursive: true, force: true });
}

if (failures !== 0) {
  console.error(`${failures} failed`);
  process.exit(1);
}
console.log('All passed.');
