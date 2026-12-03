// Puts throwaway update keys in the source, for the "update end to end" job only.
//
// Usage: node throwaway-update-key.mjs <path to app/src/main/update/keys.ts>
//
// It makes a pair, writes the public keys in place of the placeholders, and
// keeps nothing of the private keys, so no list can ever be signed for it. A
// build with the placeholder never reads a note, so the job needs
// real-looking keys. It changes the source, so it must not run on a machine
// that is kept: it stops with exit code 2 unless GITHUB_ACTIONS is "true".
// Neither the edit nor those builds leave the runner: nothing from that job
// is uploaded.

import { generateKeyPairSync } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

if (process.env.GITHUB_ACTIONS !== 'true') {
  console.error('error: this changes the source, and is for CI runners only');
  process.exit(2);
}
const path = process.argv[2];
let source = readFileSync(path, 'utf8');
for (const [field, type, part] of [
  ['ed25519', 'ed25519', 'x'],
  ['mlDsa87', 'ml-dsa-87', 'pub'],
]) {
  const { publicKey } = generateKeyPairSync(type);
  const raw = Buffer.from(publicKey.export({ format: 'jwk' })[part], 'base64url').toString('base64');
  const placeholder = `${field}: PLACEHOLDER_KEY,`;
  if (!source.includes(placeholder)) {
    console.error(`error: the ${field} placeholder is not in the file; name keys.ts unchanged`);
    process.exit(1);
  }
  source = source.replace(placeholder, `${field}: "${raw}",`);
}
writeFileSync(path, source);
console.log('throwaway update keys are in place, on this runner only');
