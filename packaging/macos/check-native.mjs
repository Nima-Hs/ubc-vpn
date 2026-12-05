// Checks an unpacked libopenconnect-macos-arm64 artifact against its own
// manifest.json, and its recipe against this repository, before
// packaging/macos/stage.sh stages anything from it:
//
//   node packaging/macos/check-native.mjs <native-folder> <recipe-folder>
//
// Every library in lib/, every source archive in sources/, and every file in
// include/ and licenses/ (the licence texts that ship with the libraries)
// must be listed in the manifest, and must have the SHA-256 it records there
// (native/macos/bundle.sh writes them). The manifest is what SOURCES.txt and the sources
// tarball describe, so this is what ties each shipped library to the source
// published for it. The only other things allowed in lib/ are the link for
// the linker, to a listed library beside it, and pkgconfig/.
//
// The only folder in sources/ is recipe/, the build scripts and patches,
// which ship as the scripts that control the build. It must hold exactly the
// files of <recipe-folder> but its README.md, byte for byte: native/macos as
// git has it in the checkout. The workflow has checked that the commit the
// manifest names (recipe.commit) has the same native/macos
// (.github/native/find-run.mjs).
//
// It stops with exit code 1 at a file whose checksum or contents differ, a
// listed file that is missing, or a file or folder the manifest or the
// recipe does not account for. The Windows check is
// packaging/windows/check-native.mjs.

import { createHash } from 'node:crypto';
import { lstatSync, readdirSync, readFileSync, readlinkSync } from 'node:fs';
import { join } from 'node:path';

if (process.argv.length !== 4) {
  console.error('usage: node check-native.mjs <native-folder> <recipe-folder>');
  process.exit(2);
}
const [native, recipe] = process.argv.slice(2);
const manifest = JSON.parse(readFileSync(join(native, 'manifest.json'), 'utf8'));

// Every file the manifest gives a checksum for, by its path in the artifact.
const listed = new Map();
function list(name, sha256) {
  if (typeof name !== 'string' || !/^[0-9a-f]{64}$/.test(sha256 ?? '')) {
    throw new Error(`manifest.json: a file without a name or a SHA-256: ${JSON.stringify({ name, sha256 })}`);
  }
  if (listed.has(name) && listed.get(name) !== sha256) {
    throw new Error(`manifest.json lists ${name} twice, with different checksums`);
  }
  listed.set(name, sha256);
}
for (const component of manifest.components ?? []) {
  for (const file of component.files ?? []) list(file.name, file.sha256);
  list(component.source, component.source_sha256);
}
for (const file of manifest.other_files ?? []) list(file.name, file.sha256);

const problems = [];
// The files that ship or stand for the shipped ones' source: everything in
// lib/ but the link and pkgconfig/, everything at the top of sources/ but
// the recipe, and everything in include/ and licenses/.
const present = [];
for (const folder of ['include', 'licenses']) {
  try {
    present.push(...files(join(native, folder), `${folder}/`));
  } catch {
    problems.push(`${folder}/ is missing`);
  }
}
const links = [];
for (const name of readdirSync(join(native, 'lib'))) {
  const stat = lstatSync(join(native, 'lib', name));
  if (stat.isDirectory() && name === 'pkgconfig') continue;
  if (stat.isSymbolicLink()) links.push(name);
  else present.push(`lib/${name}`);
}
for (const name of readdirSync(join(native, 'sources'))) {
  if (name === 'recipe' && lstatSync(join(native, 'sources', name)).isDirectory()) continue;
  present.push(`sources/${name}`);
}
for (const name of present) {
  if (!listed.has(name)) problems.push(`${name} is not listed in manifest.json`);
}
for (const name of links) {
  const target = readlinkSync(join(native, 'lib', name));
  // A path with a folder in it never names a listed library.
  if (!listed.has(`lib/${target}`)) {
    problems.push(`lib/${name} links to ${target}, not to a listed library beside it`);
  }
}
for (const [name, sha256] of listed) {
  let actual;
  try {
    actual = createHash('sha256')
      .update(readFileSync(join(native, name)))
      .digest('hex');
  } catch {
    problems.push(`${name} is listed in manifest.json but missing`);
    continue;
  }
  if (actual !== sha256) problems.push(`${name}: SHA-256 ${actual}, but manifest.json says ${sha256}`);
}

// Every file under `dir`, by its path from there with forward slashes.
function files(dir, prefix = '') {
  const found = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = `${prefix}${entry.name}`;
    if (entry.isDirectory()) found.push(...files(join(dir, entry.name), `${path}/`));
    else found.push(path);
  }
  return found;
}
const shipped = join(native, 'sources', 'recipe');
let inArtifact = [];
try {
  inArtifact = files(shipped);
} catch {
  problems.push('sources/recipe/ is missing');
}
const inRepository = new Set(files(recipe).filter((name) => name !== 'README.md'));
for (const name of inArtifact) {
  if (!inRepository.has(name)) {
    problems.push(`sources/recipe/${name} is not in native/macos at the recipe's commit`);
  } else if (!readFileSync(join(shipped, name)).equals(readFileSync(join(recipe, name)))) {
    problems.push(`sources/recipe/${name} differs from native/macos at the recipe's commit`);
  }
  inRepository.delete(name);
}
for (const name of inRepository) {
  problems.push(`sources/recipe/${name} is missing: native/macos has it at the recipe's commit`);
}

if (problems.length > 0) {
  for (const problem of problems) console.error(problem);
  process.exit(1);
}
console.log(`${listed.size} files match manifest.json, and ${inArtifact.length} the recipe`);
