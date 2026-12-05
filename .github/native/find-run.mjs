// Picks the run of a Native library workflow whose artifact a workflow
// tests or ships, waits for it if it is still building, and fetches it.
// Every workflow that takes our libopenconnect picks it here, by one rule:
// the artifact must be built from the same native/<os> as the checkout.
//
//   node .github/native/find-run.mjs changed <os>
//     Prints true if this is a pull request that changes native/<os>.
//   node .github/native/find-run.mjs find <os>
//     Prints the ID of the run to take, waiting up to 70 minutes for it.
//   node .github/native/find-run.mjs fetch <os> <run-id> <folder>
//     Checks that run again, and only then downloads its artifact into
//     <folder>, which must not exist, and checks the commit its manifest
//     names. A folder that fails that check is deleted.
//
// <os> is windows, macos or linux. It runs in GitHub Actions: it reads the
// event from GITHUB_EVENT_NAME and GITHUB_EVENT_PATH, the repository from
// GITHUB_REPOSITORY, and asks GitHub with gh, which needs GH_TOKEN and, for
// the runs and artifacts, `actions: read`. The checkout is GITHUB_WORKSPACE;
// on a pull request it needs `fetch-depth: 2`, for the base, which is the
// first parent of GitHub's merge commit. Its tests (test.mjs) set
// FIND_RUN_GH_STUB to a script that stands in for gh, which a workflow
// refuses unless FIND_RUN_TEST is 1 too, and
// FIND_RUN_MINUTE_MS to make its minutes shorter.
//
// Which run counts:
// - On a pull request that changes native/<os>, that pull request's own
//   run, at its head commit, built from the same merge commit as this
//   checkout. Nothing on main was built from its recipe.
// - Everywhere else, a run started by a push to main. A pull request from
//   a fork whose branch is called main has "main" as its branch too, but not
//   the push event. The newest one built from a native/<os> that is the
//   same as the checkout's, from a commit on main (native/windows/README.md).
//   If none has finished, it waits for one under way, or up to ten minutes
//   for one to be listed, as the run of a push that changes native/<os>.
// - Only a run that succeeded. A failed one may carry an artifact of the
//   same name from a job that should not have made it (native/windows/
//   README.md, "The artifact's name").
// The trees are compared by their git object IDs, so "the same" means the
// same files with the same contents, nothing less.

import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmdirSync, rmSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const OSES = {
  windows: {
    workflow: 'native-windows.yml',
    name: 'Native library (Windows)',
    artifact: 'libopenconnect-windows-x64',
    commit: (manifest) => manifest?.recipe?.commit,
  },
  macos: {
    workflow: 'native-macos.yml',
    name: 'Native library (macOS)',
    artifact: 'libopenconnect-macos-arm64',
    commit: (manifest) => manifest?.recipe?.commit,
  },
  linux: {
    workflow: 'native-linux.yml',
    name: 'Native library (Linux)',
    artifact: 'libopenconnect-linux-x64',
    commit: (manifest) => manifest?.build?.repository_commit,
  },
};

export const SHA = /^[0-9a-f]{40}$/;
const RUN_FIELDS = 'databaseId,event,headBranch,headSha,status,conclusion,workflowName';

const finished = (run) => run.status === 'completed';
const succeeded = (run) => finished(run) && run.conclusion === 'success';
export const fromMain = (run) => run.event === 'push' && run.headBranch === 'main';
export const ownRun = (run, context) => run.event === 'pull_request' && run.headSha === context.prHead;

// A run ID as the workflows pass it: digits only.
export const validRunId = (id) => typeof id === 'string' && /^[0-9]+$/.test(id);

// native/<os>'s tree in GitHub's listing of native/ at a commit, or null.
export function treeIn(entries, os) {
  if (!Array.isArray(entries)) return null;
  return entries.find((e) => e.name === os && e.type === 'dir')?.sha ?? null;
}

// Whether GitHub's comparison of a commit with main says the commit is part
// of main. "behind" and "diverged" mean it is not.
export const isOnMain = (status) => status === 'ahead' || status === 'identical';

// Whether this is a pull request that changes native/<os>: whether the tree
// of the checkout, GitHub's merge of the pull request into its base,
// differs from the base's, the merge commit's first parent.
export function changes(context) {
  return context.event === 'pull_request' && context.baseTree !== context.headTree;
}

// Whether find stops waiting: after ten minutes with no run listed to wait
// for, as the workflows of one push start together, or after seventy.
export function giveUp(choice, minutes) {
  return (!choice.run && minutes > 10) || minutes > 70;
}

// What to do with the runs gh lists: { use: run }, { wait: why, run } with
// the run to wait for if there is one, or { fail: why }. `look` answers
// treeOf(commit), native/<os>'s tree there, and onMain(commit).
export function choose(runs, os, context, look) {
  const newest = runs.filter((run) => run.workflowName === OSES[os].name).sort((a, b) => b.databaseId - a.databaseId);
  if (context.changed) {
    const run = newest.find((r) => ownRun(r, context));
    if (!run) return { wait: `no ${OSES[os].workflow} run of this pull request's head has started yet` };
    if (!finished(run)) return { wait: `run ${run.databaseId} is ${run.status}`, run };
    if (!succeeded(run)) return { fail: `run ${run.databaseId}, of this pull request's head, ended: ${run.conclusion}` };
    return { use: run };
  }
  let pending;
  for (const run of newest) {
    if (!fromMain(run) || (finished(run) && !succeeded(run))) continue;
    if (look.treeOf(run.headSha) !== context.headTree || !look.onMain(run.headSha)) continue;
    if (succeeded(run)) return { use: run };
    pending ??= run;
  }
  if (pending) return { wait: `run ${pending.databaseId} is ${pending.status}`, run: pending };
  // The run of a push to main that changes native/<os> may not be listed
  // yet; find gives up if none appears.
  return { wait: `no ${OSES[os].workflow} run on main was built from this native/${os}` };
}

// Whether the run may be used, by the same rules as choose: checked before
// anything is downloaded. Returns the reason it may not, or nothing.
export function refuseRun(run, os, context) {
  if (run.workflowName !== OSES[os].name) return `run ${run.databaseId} is not of ${OSES[os].workflow}`;
  if (!succeeded(run)) return `run ${run.databaseId} did not succeed`;
  if (context.changed && !ownRun(run, context)) return `run ${run.databaseId} is not this pull request's own, at its head`;
  if (!context.changed && !fromMain(run)) return `run ${run.databaseId} was not started by a push to main`;
  return undefined;
}

// Whether the manifest of its artifact may be used: the commit it names
// must be this checkout's on a pull request that changes native/<os>, as
// both workflows ran on the same merge commit, and on main otherwise; and
// it must have the checkout's native/<os>. Returns the reason, or nothing.
export function refuseManifest(manifest, os, context, look) {
  const commit = OSES[os].commit(manifest);
  if (typeof commit !== 'string' || !SHA.test(commit)) return 'the manifest names no commit';
  if (context.changed && commit !== context.headSha) {
    return `the library was built from ${commit}, not from this checkout, ${context.headSha}`;
  }
  if (look.treeOf(commit) !== context.headTree) {
    return `the library was built from ${commit}, whose native/${os} differs from the checkout's`;
  }
  if (!context.changed && !look.onMain(commit)) return `the library was built from ${commit}, which is not on main`;
  return undefined;
}

// Everything below asks git and GitHub.

const log = (line) => console.error(line);

function gh(...args) {
  const stub = process.env.FIND_RUN_GH_STUB;
  // In a workflow, only the tests may stand something in for gh.
  if (stub && process.env.GITHUB_ACTIONS === 'true' && process.env.FIND_RUN_TEST !== '1') {
    throw new Error('FIND_RUN_GH_STUB is for the tests only (test.mjs sets FIND_RUN_TEST)');
  }
  const [file, argv] = stub ? [process.execPath, [stub, ...args]] : ['gh', args];
  return execFileSync(file, argv, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'], maxBuffer: 16 << 20 });
}

function lookup(os) {
  const repo = process.env.GITHUB_REPOSITORY;
  const trees = new Map();
  const onMain = new Map();
  return {
    treeOf(commit) {
      if (!trees.has(commit)) trees.set(commit, treeIn(JSON.parse(gh('api', `repos/${repo}/contents/native?ref=${commit}`)), os));
      return trees.get(commit);
    },
    onMain(commit) {
      if (!onMain.has(commit)) {
        // Only the status: the whole comparison can be megabytes.
        onMain.set(commit, isOnMain(gh('api', `repos/${repo}/compare/${commit}...main`, '--jq', '.status').trim()));
      }
      return onMain.get(commit);
    },
  };
}

function contextFor(os) {
  const event = process.env.GITHUB_EVENT_NAME;
  const payload = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8'));
  const workspace = process.env.GITHUB_WORKSPACE || process.cwd();
  const git = (...args) => execFileSync('git', ['-C', workspace, ...args], { encoding: 'utf8' }).trim();
  const context = {
    event,
    headSha: git('rev-parse', 'HEAD'),
    headTree: git('rev-parse', `HEAD:native/${os}`),
  };
  if (event === 'pull_request') {
    context.prHead = payload.pull_request.head.sha;
    try {
      context.baseTree = git('rev-parse', `HEAD^1:native/${os}`);
    } catch {
      throw new Error('the checkout has no parent commit: check it out with fetch-depth: 2');
    }
  }
  context.changed = changes(context);
  return context;
}

function listRuns(os, context) {
  const args = ['run', 'list', '--repo', process.env.GITHUB_REPOSITORY, '--workflow', OSES[os].workflow];
  if (context.changed) args.push('--event', 'pull_request', '--commit', context.prHead, '--limit', '20');
  else args.push('--branch', 'main', '--event', 'push', '--limit', '50');
  return JSON.parse(gh(...args, '--json', RUN_FIELDS));
}

// find asks GitHub again each minute. The tests make a minute shorter.
const MINUTE = Number(process.env.FIND_RUN_MINUTE_MS) || 60000;

async function find(os) {
  const look = lookup(os);
  const context = contextFor(os);
  log(
    context.changed
      ? `This pull request changes native/${os}: taking its own ${OSES[os].workflow} run.`
      : `Taking the ${OSES[os].workflow} run on main built from native/${os} ${context.headTree}.`,
  );
  const start = Date.now();
  for (;;) {
    const choice = choose(listRuns(os, context), os, context, look);
    if (choice.use) {
      log(`Run ${choice.use.databaseId}, at commit ${choice.use.headSha}.`);
      return choice.use.databaseId;
    }
    if (choice.fail) throw new Error(choice.fail);
    if (giveUp(choice, (Date.now() - start) / MINUTE)) throw new Error(`gave up waiting: ${choice.wait}`);
    log(`Waiting: ${choice.wait}.`);
    await new Promise((done) => setTimeout(done, MINUTE));
  }
}

function fetch(os, id, folder) {
  if (!validRunId(id)) throw new Error(`the run ID must be a number: ${id}`);
  const download = `${folder}.download`;
  if (existsSync(folder) || existsSync(download)) throw new Error(`${folder} already exists`);
  const look = lookup(os);
  const context = contextFor(os);
  const run = JSON.parse(gh('run', 'view', id, '--repo', process.env.GITHUB_REPOSITORY, '--json', RUN_FIELDS));
  const refused = refuseRun(run, os, context);
  if (refused) throw new Error(refused);
  const { artifact } = OSES[os];
  gh('run', 'download', id, '--repo', process.env.GITHUB_REPOSITORY, '--name', artifact, '--dir', download);
  // Windows uploads the folder itself. The others upload a tarball, to keep
  // symbolic links; the macOS one has a top-level folder. tar is given
  // paths relative to the parent folder: GNU tar reads "C:" as a host.
  const tarball = join(download, `${artifact}.tar.gz`);
  if (existsSync(tarball)) {
    mkdirSync(folder);
    execFileSync('tar', ['-xzf', `${basename(download)}/${artifact}.tar.gz`, '-C', basename(folder)], {
      cwd: dirname(folder),
      stdio: 'inherit',
    });
    rmSync(download, { recursive: true });
    const inside = readdirSync(folder);
    if (inside.length === 1 && inside[0] === artifact) {
      renameSync(join(folder, artifact), `${folder}.unwrapped`);
      rmdirSync(folder);
      renameSync(`${folder}.unwrapped`, folder);
    }
  } else {
    renameSync(download, folder);
  }
  let why;
  try {
    why = refuseManifest(JSON.parse(readFileSync(join(folder, 'manifest.json'), 'utf8')), os, context, look);
  } catch (error) {
    why = `the manifest cannot be read: ${error.message}`;
  }
  if (why) {
    rmSync(folder, { recursive: true });
    throw new Error(why);
  }
  log(`Run ${id} of ${OSES[os].workflow}, checked; the library is in ${folder}.`);
}

const USAGE = 'usage: find-run.mjs changed <os> | find <os> | fetch <os> <run-id> <folder>, <os> windows, macos or linux';

async function main([command, os, ...rest]) {
  if (!Object.hasOwn(OSES, os ?? '')) throw new Error(USAGE);
  if (command === 'changed' && rest.length === 0) {
    console.log(String(contextFor(os).changed));
  } else if (command === 'find' && rest.length === 0) {
    console.log(String(await find(os)));
  } else if (command === 'fetch' && rest.length === 2) {
    fetch(os, rest[0], resolve(rest[1]));
  } else {
    throw new Error(USAGE);
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).catch((error) => {
    console.error(`error: ${error.message}`);
    process.exit(1);
  });
}
