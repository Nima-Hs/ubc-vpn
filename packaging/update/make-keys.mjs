// Makes a new pair of update-signing keys, for the owner, on the owner's own
// machine. Never run it in CI for a real pair, and never commit its output
// file.
//
// Usage:
//
//   node packaging/update/make-keys.mjs <private-keys.pem>
//
// Writes the Ed25519 and the ML-DSA-87 private key, each in PKCS#8 PEM, one
// after the other, to <private-keys.pem>, which must not exist yet, readable
// by its owner only on macOS and Linux; Windows ignores the mode, so write it
// into a folder only you can read and no cloud service syncs. Its whole text
// is the release environment's UPDATE_SIGNING_KEYS secret, and what
// packaging/update/sign.mjs reads. Then prints, for
// app/src/main/update/keys.ts, the pair's public keys as a TrustedKeyPair,
// and the pair's id: all of it public. CONTRIBUTING.md, "Release keys",
// says what to do with each.
//
// Run it with the Node version in app/.node-version. Exit code 2 on a wrong
// command line.

import { createHash, createPublicKey, generateKeyPairSync } from 'node:crypto';
import { closeSync, openSync, writeSync } from 'node:fs';

const args = process.argv.slice(2);
if (args.length !== 1 || args[0].startsWith('-')) {
  console.error('usage: node make-keys.mjs <private-keys.pem>');
  process.exit(2);
}
const [out] = args;

const ed25519 = generateKeyPairSync('ed25519').privateKey;
const mlDsa87 = generateKeyPairSync('ml-dsa-87').privateKey;
const pem = (key) => key.export({ format: 'pem', type: 'pkcs8' }).toString();
const rawPublic = (key, part) =>
  Buffer.from(createPublicKey(key).export({ format: 'jwk' })[part], 'base64url');
const edPublic = rawPublic(ed25519, 'x');
const mlPublic = rawPublic(mlDsa87, 'pub');
const pairId = createHash('sha256').update(edPublic).update(mlPublic).digest('hex');

let fd;
try {
  // "wx": refuse a file that exists, so an old pair is never overwritten.
  fd = openSync(out, 'wx', 0o600);
} catch {
  console.error(`error: cannot create ${out}; it must be a new file in a folder that exists`);
  process.exit(1);
}
try {
  writeSync(fd, pem(ed25519) + pem(mlDsa87));
} finally {
  closeSync(fd);
}

const date = new Date().toISOString().slice(0, 10);
console.log(`Wrote both private keys to ${out}. Keep it secret; see CONTRIBUTING.md, "Release keys".`);
console.log('');
console.log('Add this pair to TRUSTED_KEYS in app/src/main/update/keys.ts:');
console.log('');
console.log('    {');
console.log(`        label: "release keys made ${date}",`);
console.log(`        ed25519: "${edPublic.toString('base64')}",`);
console.log(`        mlDsa87:`);
console.log(`            "${mlPublic.toString('base64')}",`);
console.log('    },');
console.log('');
console.log(`The pair's id, which update lists it signs name: ${pairId}`);
