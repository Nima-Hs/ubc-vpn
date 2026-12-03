// The public keys an update list may be signed with. Only public keys belong
// here: the private keys are the owner's, kept as a secret of the release
// workflow, and never appear in the repository. See docs/architecture.md,
// "Updates".
//
// This file imports nothing, so `scripts/check-release-keys.mjs` can load
// it with Node alone.

/**
 * Two public keys trusted together, and only together.
 *
 * A list counts only if both have signed it. Each is its raw public key bytes in base64, which is the
 * key's JWK `x` (Ed25519) or `pub` (ML-DSA-87) in plain base64.
 */
export interface TrustedKeyPair {
    /** Where the pair came from, for people reading this file. */
    label: string;
    ed25519: string;
    mlDsa87: string;
}

/**
 * Stands in for both halves of the real pair until the owner adds them.
 *
 * It is not a key: the verifier trusts nothing with it, and `pnpm check:release`
 * fails while it is here, so a release cannot ship it.
 */
export const PLACEHOLDER_KEY = "PLACEHOLDER-NOT-A-KEY-REPLACE-BEFORE-RELEASE";

/**
 * The pairs this app trusts.
 *
 * To rotate, add a new pair here, both halves new, and release; once that
 * version is out, sign with the new pair; later, remove the old one. A half
 * is never replaced alone or moved to another pair.
 */
export const TRUSTED_KEYS: readonly TrustedKeyPair[] = [
    {
        label: "placeholder until the owner adds the release keys",
        ed25519: PLACEHOLDER_KEY,
        mlDsa87: PLACEHOLDER_KEY,
    },
];

const ED25519_KEY_BYTES = 32;
const ML_DSA_87_KEY_BYTES = 2592;

/**
 * Gives a key's raw bytes, or `null` unless the text is exactly their base64.
 *
 * Re-encoding the bytes must give the same text back. One byte repeated,
 * such as all zeros, is filler, not a key.
 */
function rawKey(text: string, length: number): Buffer | null {
    const raw = Buffer.from(text, "base64");
    if (raw.length !== length || raw.toString("base64") !== text) {
        return null;
    }
    return raw.every((byte) => byte === raw[0]) ? null : raw;
}

/**
 * Gives the raw bytes of both halves, or `null` unless both are keys.
 *
 * The verifier
 * and the release check use the same rule, so a pair the check passes is one
 * the app trusts. One with the placeholder in either half is never one.
 */
export function rawKeyPair(pair: TrustedKeyPair): { ed25519: Buffer; mlDsa87: Buffer } | null {
    const ed25519 = rawKey(pair.ed25519, ED25519_KEY_BYTES);
    const mlDsa87 = rawKey(pair.mlDsa87, ML_DSA_87_KEY_BYTES);
    return ed25519 === null || mlDsa87 === null ? null : { ed25519, mlDsa87 };
}

/**
 * Lists what stops a release from shipping these pairs. Empty when they can ship.
 *
 * A problem is a half that is the placeholder, or not a key of its kind in
 * base64; a half listed twice, even in two different pairs; or no pair at
 * all.
 */
export function releaseKeyProblems(pairs: readonly TrustedKeyPair[]): string[] {
    const problems: string[] = [];
    if (pairs.length === 0) {
        problems.push("no pair of update keys is trusted");
    }
    const seen = new Set<string>();
    for (const pair of pairs) {
        for (const [name, text, length] of [
            ["Ed25519", pair.ed25519, ED25519_KEY_BYTES],
            ["ML-DSA-87", pair.mlDsa87, ML_DSA_87_KEY_BYTES],
        ] as const) {
            if (text === PLACEHOLDER_KEY) {
                problems.push(`the ${name} update key is still the placeholder`);
            } else if (rawKey(text, length) === null) {
                problems.push(
                    `the ${name} key of "${pair.label}" is not a ${length}-byte key in base64`,
                );
            } else if (seen.has(text)) {
                problems.push(`the ${name} key of "${pair.label}" is listed twice`);
            }
            seen.add(text);
        }
    }
    return problems;
}
