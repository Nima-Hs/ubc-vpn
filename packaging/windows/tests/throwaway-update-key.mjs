// For the "update end to end" job only: makes a throwaway pair of update keys, puts the
// public keys in app/src/main/update/keys.ts on the runner, and keeps nothing of
// the private keys, so no list can ever be signed for it. A build with the
// placeholder never reads a note, so the job needs real-looking keys. Neither the
// edit nor those builds leave the runner: nothing from that job is uploaded.

import { generateKeyPairSync } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

if (process.env.GITHUB_ACTIONS !== 'true') {
  console.error('throwaway-update-key.mjs: this changes the source, and is for CI runners only');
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
    console.error(`throwaway-update-key.mjs: the ${field} placeholder was not found`);
    process.exit(1);
  }
  source = source.replace(placeholder, `${field}: "${raw}",`);
}
writeFileSync(path, source);
console.log('throwaway update keys are in place, on this runner only');
