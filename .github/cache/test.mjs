// Tests for prune.mjs: which cache entries it picks to delete, from entries
// as GitHub lists them, and the script itself on a file of them. Asks
// nothing of GitHub.
//
// Usage: node .github/cache/test.mjs

import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { prefixOf, toDelete } from './prune.mjs';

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

const MAIN = 'refs/heads/main';
let next = 1;
// An entry as GitHub lists it, created on the given day of December.
function entry(key, day, ref = MAIN) {
  return { id: next++, key, ref, created_at: `2026-12-${String(day).padStart(2, '0')}T10:00:00Z` };
}
const ids = (picked) => picked.map((p) => p.id).sort((a, b) => a - b);

// Three generations of one prefix, the newest saved a moment ago.
{
  const old1 = entry('v0-rust-ci-test-Linux-x64-2c31b657-6d21e7c6', 1);
  const old2 = entry('v0-rust-ci-test-Linux-x64-2c31b657-74dba442', 2);
  const saved = entry('v0-rust-ci-test-Linux-x64-2c31b657-e3d95376', 5);
  const picked = toDelete([saved, old1, old2]);
  check('the older entries of a prefix are picked', JSON.stringify(ids(picked)) === JSON.stringify([old1.id, old2.id]), picked);
  check('the entry just saved is never picked', !ids(picked).includes(saved.id), picked);
}

// An older entry under another environment hash (a toolchain change) is in
// the same prefix.
{
  const before = entry('v0-rust-ci-test-Windows_NT-x64-ceda1bc3-6d21e7c6', 1);
  const after = entry('v0-rust-ci-test-Windows_NT-x64-775137bf-6d21e7c6', 2);
  const picked = toDelete([before, after]);
  check('an entry of an older toolchain is picked', JSON.stringify(ids(picked)) === JSON.stringify([before.id]), picked);
}

// Each OS keeps its own newest entry, however old it is next to another
// OS's.
{
  const mac = entry('v0-rust-ci-test-Darwin-arm64-c44ccd10-6d21e7c6', 1);
  const linux = entry('v0-rust-ci-test-Linux-x64-2c31b657-6d21e7c6', 3);
  const windows = entry('v0-rust-ci-test-Windows_NT-x64-775137bf-6d21e7c6', 5);
  const picked = toDelete([mac, linux, windows]);
  check('the newest entry of each OS is kept', picked.length === 0, picked);
}

// A prefix that starts another is a group of its own: the newer entry of
// the longer one does not replace the shorter one's.
{
  const short = entry('v0-rust-system-debug-together-Linux-x64-2c31b657-6d21e7c6', 1);
  const long = entry('v0-rust-system-debug-together-extra-Linux-x64-2c31b657-6d21e7c6', 5);
  const picked = toDelete([short, long]);
  check('an entry is never replaced by another prefix\'s', picked.length === 0, picked);
}

// Entries that are not Rust entries are never picked, even when older
// entries of the same name exist.
{
  const caches = [
    entry('pnpm-store-macOS-ARM64-0123456789abcdef', 1),
    entry('pnpm-store-macOS-ARM64-0123456789abcdef', 5),
    entry('native-sources-macos-0123456789abcdef', 1),
    entry('native-sources-macos-0123456789abcdef', 5),
    entry('node-cache-macOS-arm64-pnpm-c8e1a9ef', 1),
    entry('node-cache-macOS-arm64-pnpm-c8e1a9ef', 5),
    entry('v1-rust-ci-test-Linux-x64-2c31b657-6d21e7c6', 1),
    entry('v1-rust-ci-test-Linux-x64-2c31b657-74dba442', 5),
    // A Rust entry's name inside another kind's: only a name that starts
    // with it is a Rust entry.
    entry('other-v0-rust-ci-test-Linux-x64-2c31b657-6d21e7c6', 1),
    entry('other-v0-rust-ci-test-Linux-x64-2c31b657-74dba442', 5),
  ];
  const picked = toDelete(caches);
  check('no entry but a Rust entry is picked', picked.length === 0, picked);
}

// A name that does not end in the two hashes is left alone.
{
  const caches = [
    entry('v0-rust-ci-test-Linux-x64-2c31b657', 1),
    entry('v0-rust-ci-test-Linux-x64-2c31b657-6d21e7c6', 5),
    entry('v0-rust-ci-test-Linux-x64-2c31b657-6d21e7c6-x', 1),
    entry('v0-rust-ci-test-Linux-x64-2C31B657-6d21e7c6', 1),
  ];
  const picked = toDelete(caches);
  check('an entry without the two hashes is never picked', picked.length === 0, picked);
}

// Only main's entries: a pull request's are neither picked nor count as
// newer.
{
  const main = entry('v0-rust-ci-test-Linux-x64-2c31b657-6d21e7c6', 1);
  const pull = entry('v0-rust-ci-test-Linux-x64-2c31b657-74dba442', 5, 'refs/pull/7/merge');
  const pullOld = entry('v0-rust-ci-test-Linux-x64-2c31b657-e3d95376', 0, 'refs/pull/7/merge');
  const fork = entry('v0-rust-ci-test-Linux-x64-2c31b657-aaaaaaaa', 6, 'refs/heads/main-fork');
  const picked = toDelete([main, pull, pullOld, fork]);
  check('only main\'s entries are picked or kept', picked.length === 0, picked);
}

// Entries created at the same time as the newest are all kept.
{
  const a = entry('v0-rust-ci-test-Linux-x64-2c31b657-6d21e7c6', 5);
  const b = entry('v0-rust-ci-test-Linux-x64-2c31b657-74dba442', 5);
  const picked = toDelete([a, b]);
  check('entries as new as the newest are kept', picked.length === 0, picked);
}

// An entry without a usable time or ID is never picked, does not count as
// newer, and does not stop the others being pruned.
{
  const old = entry('v0-rust-ci-test-Linux-x64-2c31b657-6d21e7c6', 1);
  const kept = entry('v0-rust-ci-test-Linux-x64-2c31b657-aaaaaaaa', 2);
  const noTime = { ...entry('v0-rust-ci-test-Linux-x64-2c31b657-74dba442', 5), created_at: 'soon' };
  const noId = { ...entry('v0-rust-ci-test-Linux-x64-2c31b657-e3d95376', 6), id: '12' };
  const picked = toDelete([old, kept, noTime, noId]);
  check('an entry without a time or an ID is never picked nor counts', JSON.stringify(ids(picked)) === JSON.stringify([old.id]), picked);
}

check('the prefix stops before the two hashes', prefixOf('v0-rust-ci-test-Linux-x64-2c31b657-6d21e7c6') === 'v0-rust-ci-test-Linux-x64', prefixOf('v0-rust-ci-test-Linux-x64-2c31b657-6d21e7c6'));

// The script on a file of entries, one JSON object per line, prints the ID
// and the key of each to delete.
{
  const dir = mkdtempSync(join(tmpdir(), 'prune-'));
  try {
    const old = entry('v0-rust-engine-load-Linux-x64-2c31b657-6d21e7c6', 1);
    const saved = entry('v0-rust-engine-load-Linux-x64-2c31b657-74dba442', 2);
    const other = entry('pnpm-store-Linux-X64-0123456789abcdef', 1);
    writeFileSync(join(dir, 'caches.jsonl'), [old, saved, other].map((c) => JSON.stringify(c)).join('\n') + '\n');
    const out = execFileSync(process.execPath, [join(here, 'prune.mjs'), join(dir, 'caches.jsonl')], { encoding: 'utf8' });
    check('the script prints the ID and the key of each entry to delete', out === `${old.id}\t${old.key}\n`, out);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

if (failures > 0) {
  console.error(`${failures} failed`);
  process.exit(1);
}
