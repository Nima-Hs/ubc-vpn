# Update lists carry an Ed25519 and an ML-DSA-87 signature

## Context

The app installs what a signed update list names, so whoever can forge a list can run code as an administrator. Ed25519 falls to a large enough quantum computer. ML-DSA (FIPS 204) is not expected to, but it and its programs are young. No release exists yet, so the format can still change at no cost.

## Decision drivers

- A forger must break both schemes.
- Halves cannot be taken away, replaced or mixed between pairs of keys.
- Only what plain Node (signing) and Electron (checking) already have; no cryptography of our own.
- ML-DSA-87, the strongest level.

## Options

| Driver | Ed25519 alone | ML-DSA-87 alone | Two separate signatures | Composite, [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073) |
| --- | --- | --- | --- | --- |
| Both must be broken | no | no | yes | yes |
| Halves stay together | not needed | not needed | by our format's rules | by the scheme |
| In Node and Electron | yes | yes | yes | no: we would write the combiner |
| ML-DSA-87 | no | yes | yes | yes, but not with Ed25519: that goes with ML-DSA-44 and -65 |

## Outcome

Two separate signatures over the same bytes, and both must be valid. The rules that a list has exactly those two, that both sign their pair's id, and the context string keep the halves together. A composite suits protocols with room for one signature, which a format of our own is not. [Android's APK Signature Scheme v3.2](https://source.android.com/docs/security/features/apksigning/v3-2) also carries one classical and one ML-DSA signer that must both verify.

The installers' checksums stay SHA-256. Passing off another file needs a second file with the same SHA-256, and no practical attack that finds one is known.

## Consequences

- A list is about 6.3 KB larger (derived from 4627 signature bytes in base64 and the new fields), well inside its 64 KiB limit.
- Rotating replaces the whole pair. Signing needs Node 24.8 or later.
- Both private keys are kept in one place and used in one run, so a theft there takes both.
