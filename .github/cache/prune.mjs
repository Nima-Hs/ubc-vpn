// Picks the Rust cache entries on main that a newer entry has replaced, for
// .github/workflows/cache-prune.yml to delete.
//
//   node .github/cache/prune.mjs <caches.jsonl>
//
// <caches.jsonl> holds the repository's cache entries, one JSON object per
// line, as GitHub's REST API lists them (id, key, ref, created_at). It
// prints one line per entry to delete: its ID, a tab, and its key.
//
// Swatinem/rust-cache names an entry
//   v0-rust-<key>[-<job>]-<OS>-<arch>-<environment hash>-<lockfile hash>
// and each job restores the newest entry whose name starts the same way up
// to the OS and architecture. So within each such prefix only the newest
// entry is ever restored on main, and the older ones only take space: a
// change to Cargo.lock or the toolchain leaves one behind every time.
//
// What it never picks:
// - the newest entry of a prefix, which includes one saved a moment ago,
//   nor any entry created at the same time as it;
// - an entry of another prefix: entries are grouped by their whole name
//   without the two hashes, so one prefix that starts another is a group of
//   its own;
// - an entry whose name is not a Rust entry's, or does not end in the two
//   eight-digit hashes;
// - an entry of any ref but main: a pull request's own entries are not
//   restored on main, and GitHub removes them when they go unused.
// Its tests are test.mjs.

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const RUST = /^(v0-rust-.+)-[0-9a-f]{8}-[0-9a-f]{8}$/;
const MAIN = 'refs/heads/main';

// The prefix of a Rust entry's name, or null for any other entry.
export function prefixOf(key) {
  const match = RUST.exec(key ?? '');
  return match ? match[1] : null;
}

// The entries of `caches` to delete.
export function toDelete(caches) {
  const groups = new Map();
  for (const cache of caches) {
    if (cache.ref !== MAIN || !Number.isInteger(cache.id)) continue;
    const prefix = prefixOf(cache.key);
    const created = Date.parse(cache.created_at);
    if (prefix === null || Number.isNaN(created)) continue;
    if (!groups.has(prefix)) groups.set(prefix, []);
    groups.get(prefix).push({ ...cache, created });
  }
  const picked = [];
  for (const entries of groups.values()) {
    const newest = Math.max(...entries.map((entry) => entry.created));
    for (const entry of entries) {
      if (entry.created < newest) picked.push({ id: entry.id, key: entry.key });
    }
  }
  return picked;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  if (process.argv.length !== 3) {
    console.error('usage: node .github/cache/prune.mjs <caches.jsonl>');
    process.exit(2);
  }
  const caches = readFileSync(process.argv[2], 'utf8')
    .split('\n')
    .filter((line) => line.trim() !== '')
    .map((line) => JSON.parse(line));
  for (const { id, key } of toDelete(caches)) console.log(`${id}\t${key}`);
}
