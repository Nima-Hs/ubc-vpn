// Stands in for gh in test.mjs, which names it in FIND_RUN_GH_STUB. It
// answers from the JSON file FAKE_GH names, and adds each call, as one line
// of its arguments, to the file FAKE_GH_CALLS names:
//
//   list       the runs `gh run list` chooses from
//   view       run ID -> what `gh run view` prints
//   contents   commit -> GitHub's listing of native/ there
//   compare    commit -> the status of its comparison with main
//   artifacts  run ID -> a folder whose files `gh run download` copies

import { appendFileSync, cpSync, readFileSync } from 'node:fs';

const args = process.argv.slice(2);
appendFileSync(process.env.FAKE_GH_CALLS, `${args.join(' ')}\n`);
const data = JSON.parse(readFileSync(process.env.FAKE_GH, 'utf8'));
const after = (flag) => (args.includes(flag) ? args[args.indexOf(flag) + 1] : undefined);

// As gh run list does: the workflow's runs, newest first, only those that
// match --branch, --event and --commit, at most --limit of them (20 if not
// given).
const WORKFLOWS = {
  'native-windows.yml': 'Native library (Windows)',
  'native-macos.yml': 'Native library (macOS)',
  'native-linux.yml': 'Native library (Linux)',
};
function list() {
  const filters = [
    ['--workflow', (run, value) => run.workflowName === WORKFLOWS[value]],
    ['--branch', (run, value) => run.headBranch === value],
    ['--event', (run, value) => run.event === value],
    ['--commit', (run, value) => run.headSha === value],
  ];
  let runs = [...(data.list ?? [])].sort((a, b) => b.databaseId - a.databaseId);
  for (const [flag, keep] of filters) {
    const value = after(flag);
    if (value !== undefined) runs = runs.filter((run) => keep(run, value));
  }
  return runs.slice(0, Number(after('--limit') ?? 20));
}

function answer() {
  if (args[0] === 'run' && args[1] === 'list') return JSON.stringify(list());
  if (args[0] === 'run' && args[1] === 'view' && data.view?.[args[2]]) return JSON.stringify(data.view[args[2]]);
  if (args[0] === 'run' && args[1] === 'download' && data.artifacts?.[args[2]]) {
    cpSync(data.artifacts[args[2]], after('--dir'), { recursive: true });
    return '';
  }
  const contents = /^repos\/[^/]+\/[^/]+\/contents\/native\?ref=(.+)$/.exec(args[1] ?? '');
  if (args[0] === 'api' && contents && data.contents?.[contents[1]]) return JSON.stringify(data.contents[contents[1]]);
  const compare = /^repos\/[^/]+\/[^/]+\/compare\/(.+)\.\.\.main$/.exec(args[1] ?? '');
  if (args[0] === 'api' && compare && data.compare?.[compare[1]] && after('--jq') === '.status') return data.compare[compare[1]];
  return undefined;
}

const out = answer();
if (out === undefined) {
  console.error(`fake gh: no answer for: ${args.join(' ')}`);
  process.exit(1);
}
process.stdout.write(out);
