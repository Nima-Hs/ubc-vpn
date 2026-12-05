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
//     Checks that run again, downloads its artifact into <folder>, which
//     must not exist, and checks the commit its manifest names.
//
// <os> is windows, macos or linux. It runs in GitHub Actions: it reads the
// event from GITHUB_EVENT_NAME and GITHUB_EVENT_PATH, the repository from
// GITHUB_REPOSITORY, and asks GitHub with gh, which needs GH_TOKEN and, for
// the runs and artifacts, `actions: read`. The checkout is GITHUB_WORKSPACE.
//
// Which run counts:
// - On a pull request that changes native/<os>, that pull request's own
//   run, at its head commit. Nothing on main was built from its recipe.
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
import { join, resolve } from 'node:path';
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

const SHA = /^[0-9a-f]{40}$/;
const RUN_FIELDS = 'databaseId,event,headBranch,headSha,status,conclusion,workflowName';

const finished = (run) => run.status === 'completed';
const succeeded = (run) => finished(run) && run.conclusion === 'success';
export const fromMain = (run) => run.event === 'push' && run.headBranch === 'main';
export const ownRun = (run, context) => run.event === 'pull_request' && run.headSha === context.prHead;

// Whether this is a pull request that changes native/<os>: whether the
// tree of the checkout, GitHub's merge of the pull request into its base,
// differs from the base's.
export function changes(context, look) {
  if (context.event !== 'pull_request') return false;
  return look.treeOf(context.baseSha) !== context.headTree;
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

// Whether the run and the manifest of its artifact may be used: the same
// rules as choose, and the commit the manifest names must have the
// checkout's native/<os>. Returns the reason it may not, or nothing.
export function refuse(run, manifest, os, context, look) {
  if (run.workflowName !== OSES[os].name) return `run ${run.databaseId} is not of ${OSES[os].workflow}`;
  if (!succeeded(run)) return `run ${run.databaseId} did not succeed`;
  if (context.changed ? !ownRun(run, context) : !fromMain(run)) {
    return context.changed
      ? `run ${run.databaseId} is not this pull request's own, at its head`
      : `run ${run.databaseId} was not started by a push to main`;
  }
  const commit = OSES[os].commit(manifest);
  if (typeof commit !== 'string' || !SHA.test(commit)) return 'the manifest names no commit';
  if (look.treeOf(commit) !== context.headTree) {
    return `the library was built from ${commit}, whose native/${os} differs from the checkout's`;
  }
  if (!context.changed && !look.onMain(commit)) return `the library was built from ${commit}, which is not on main`;
  return undefined;
}

// Everything below asks git and GitHub.

const log = (line) => console.error(line);

function gh(...args) {
  return execFileSync('gh', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] });
}

function lookup(os) {
  const repo = process.env.GITHUB_REPOSITORY;
  const trees = new Map();
  const onMain = new Map();
  return {
    treeOf(commit) {
      if (!trees.has(commit)) {
        const entries = JSON.parse(gh('api', `repos/${repo}/contents/native?ref=${commit}`, '--jq', '[.[] | {name, type, sha}]'));
        trees.set(commit, entries.find((e) => e.name === os && e.type === 'dir')?.sha ?? null);
      }
      return trees.get(commit);
    },
    onMain(commit) {
      if (!onMain.has(commit)) {
        // "behind" and "diverged" mean the commit is not part of main.
        // Only the status: the whole comparison can be megabytes.
        const status = gh('api', `repos/${repo}/compare/${commit}...main`, '--jq', '.status').trim();
        onMain.set(commit, status === 'ahead' || status === 'identical');
      }
      return onMain.get(commit);
    },
  };
}

function contextFor(os, look) {
  const event = process.env.GITHUB_EVENT_NAME;
  const payload = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8'));
  const workspace = process.env.GITHUB_WORKSPACE || process.cwd();
  const headTree = execFileSync('git', ['-C', workspace, 'rev-parse', `HEAD:native/${os}`], { encoding: 'utf8' }).trim();
  const context = {
    event,
    headTree,
    prHead: event === 'pull_request' ? payload.pull_request.head.sha : undefined,
    baseSha: event === 'pull_request' ? payload.pull_request.base.sha : undefined,
  };
  context.changed = changes(context, look);
  return context;
}

function listRuns(os, context) {
  const args = ['run', 'list', '--repo', process.env.GITHUB_REPOSITORY, '--workflow', OSES[os].workflow];
  if (context.changed) args.push('--event', 'pull_request', '--commit', context.prHead, '--limit', '20');
  else args.push('--branch', 'main', '--event', 'push', '--limit', '50');
  return JSON.parse(gh(...args, '--json', RUN_FIELDS));
}

async function find(os) {
  const look = lookup(os);
  const context = contextFor(os, look);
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
    const minutes = (Date.now() - start) / 60000;
    // A run that is not listed after ten minutes never will be: the
    // workflows of one push start together.
    if ((!choice.run && minutes > 10) || minutes > 70) throw new Error(`gave up waiting: ${choice.wait}`);
    log(`Waiting: ${choice.wait}.`);
    await new Promise((done) => setTimeout(done, 60000));
  }
}

function fetch(os, id, folder) {
  if (!/^[0-9]+$/.test(id)) throw new Error(`the run ID must be a number: ${id}`);
  if (existsSync(folder)) throw new Error(`${folder} already exists`);
  const look = lookup(os);
  const context = contextFor(os, look);
  const run = JSON.parse(gh('run', 'view', id, '--repo', process.env.GITHUB_REPOSITORY, '--json', RUN_FIELDS));
  const { artifact } = OSES[os];
  const download = `${folder}.download`;
  gh('run', 'download', id, '--repo', process.env.GITHUB_REPOSITORY, '--name', artifact, '--dir', download);
  // Windows uploads the folder itself. The others upload a tarball, to keep
  // symbolic links; the macOS one has a top-level folder.
  const tarball = join(download, `${artifact}.tar.gz`);
  if (existsSync(tarball)) {
    mkdirSync(folder);
    execFileSync('tar', ['-xzf', tarball, '-C', folder], { stdio: 'inherit' });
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
  const manifest = JSON.parse(readFileSync(join(folder, 'manifest.json'), 'utf8'));
  const why = refuse(run, manifest, os, context, look);
  if (why) {
    rmSync(folder, { recursive: true });
    throw new Error(why);
  }
  log(`Run ${id} of ${OSES[os].workflow}; the library was built from ${OSES[os].commit(manifest)}.`);
}

async function main([command, os, ...rest]) {
  if (!Object.hasOwn(OSES, os ?? '')) throw new Error(`usage: find-run.mjs changed|find|fetch <windows|macos|linux> ...`);
  if (command === 'changed' && rest.length === 0) {
    console.log(String(contextFor(os, lookup(os)).changed));
  } else if (command === 'find' && rest.length === 0) {
    console.log(String(await find(os)));
  } else if (command === 'fetch' && rest.length === 2) {
    fetch(os, rest[0], resolve(rest[1]));
  } else {
    throw new Error(`usage: find-run.mjs changed|find|fetch <windows|macos|linux> ...`);
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).catch((error) => {
    console.error(error.message);
    process.exit(1);
  });
}
