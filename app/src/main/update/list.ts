// The signed update list: what it holds, and how the app decides to trust
// it. The format is described in docs/architecture.md, "Updates", and
// written by packaging/update/sign.mjs. No Electron import, so the rules can
// be tested on their own.

import { createHash, createPublicKey, type JsonWebKey, verify } from "node:crypto";
import { rawKeyPair, type TrustedKeyPair } from "./keys";
import { isNewer, parseVersion } from "./semver";

/** The product a list is for: the app's `appId` in electron-builder.yml. */
export const APP_ID = "io.github.nima-hs.ubc-vpn";
/** The list format this app reads. */
export const LIST_FORMAT = 2;
/**
 * The text both keys sign in front of the list, and the ML-DSA context string (FIPS 204).
 *
 * A signature made with either key for any other purpose can never pass as
 * one over a list.
 */
export const SIGNING_CONTEXT = "ubc-vpn update list v2\n";
/** The names of the two signatures, sorted, as `Object.keys` joins them. */
const SIGNATURE_NAMES = "ed25519,ml-dsa-87";
const ED25519_SIGNATURE_BYTES = 64;
const ML_DSA_87_SIGNATURE_BYTES = 4627;
/** The most a list may weigh, signature and all. */
export const MAX_LIST_BYTES = 64 * 1024;
/** The most an installer may weigh: well above any installer we build. */
export const MAX_INSTALLER_BYTES = 512 * 1024 * 1024;

/** What `checkInstaller` reads: an open file, such as Node's `FileHandle`. */
export interface OpenFile {
    read(
        buffer: Buffer,
        offset: number,
        length: number,
        position: number,
    ): Promise<{ bytesRead: number }>;
}

/** One installer in a list. */
export interface UpdateFile {
    /** Which system it installs on, such as `windows-x64`. */
    platform: string;
    /** The release asset's file name. */
    name: string;
    size: number;
    /** Lowercase hex. */
    sha256: string;
}

/** A list whose signature, product and contents have been checked. */
export interface UpdateList {
    version: string;
    files: UpdateFile[];
}

/** Why a list or an installer was not trusted. The text names no secret and no path. */
export class UpdateRefused extends Error {
    override name = "UpdateRefused";
}

function refuse(reason: string): never {
    throw new UpdateRefused(reason);
}

/**
 * Gives a pair's id, as a list names it: the SHA-256 of both raw public keys, in hex.
 *
 * Ed25519 comes first. Both have a fixed length, so no two pairs give the
 * same bytes.
 */
export function keyPairId(raw: { ed25519: Uint8Array; mlDsa87: Uint8Array }): string {
    return createHash("sha256").update(raw.ed25519).update(raw.mlDsa87).digest("hex");
}

/** Gives the exact bytes both keys sign: the context, the pair's id, and the list as it is. */
export function signedMessage(pairId: string, list: Uint8Array): Buffer {
    return Buffer.concat([Buffer.from(`${SIGNING_CONTEXT}${pairId}\n`, "utf8"), list]);
}

/** Decodes base64, refusing anything that does not re-encode the same. */
function strictBase64(text: unknown): Buffer {
    if (typeof text !== "string") {
        refuse("the list is not in the expected form");
    }
    const bytes = Buffer.from(text, "base64");
    if (bytes.toString("base64") !== text) {
        refuse("the list is not in the expected form");
    }
    return bytes;
}

/** A trusted pair's public keys, in the form `node:crypto` reads. */
interface PublicPair {
    id: string;
    ed25519: JsonWebKey;
    mlDsa87: JsonWebKey;
}

function findPair(id: unknown, pairs: readonly TrustedKeyPair[]): PublicPair {
    for (const pair of pairs) {
        const raw = rawKeyPair(pair);
        if (raw !== null && keyPairId(raw) === id) {
            return {
                id,
                ed25519: { kty: "OKP", crv: "Ed25519", x: raw.ed25519.toString("base64url") },
                mlDsa87: { kty: "AKP", alg: "ML-DSA-87", pub: raw.mlDsa87.toString("base64url") },
            };
        }
    }
    return refuse("the list is not signed with a trusted key");
}

/** Whether `key` made `signature` over `message`, with `context` for ML-DSA. */
function isSignedBy(
    key: JsonWebKey,
    message: Uint8Array,
    signature: Uint8Array,
    context?: Uint8Array,
): boolean {
    try {
        const publicKey = createPublicKey({ key, format: "jwk" });
        return verify(null, message, { key: publicKey, context }, signature);
    } catch {
        // Crypto that cannot use the key or the signature has not shown the list is signed.
        return false;
    }
}

/**
 * Refuses unless there are exactly the two signatures, each by its half of the pair.
 *
 * Both are over the same bytes, and one alone is never enough.
 */
function checkSignatures(signatures: unknown, pair: PublicPair, signed: Buffer): void {
    if (!isRecord(signatures) || Object.keys(signatures).sort().join() !== SIGNATURE_NAMES) {
        refuse("the list does not have the two signatures it must");
    }
    const ed25519 = strictBase64(signatures.ed25519);
    const mlDsa87 = strictBase64(signatures["ml-dsa-87"]);
    if (
        ed25519.length !== ED25519_SIGNATURE_BYTES ||
        mlDsa87.length !== ML_DSA_87_SIGNATURE_BYTES
    ) {
        refuse("the list has a signature of the wrong length");
    }

    const message = signedMessage(pair.id, signed);
    if (!isSignedBy(pair.ed25519, message, ed25519)) {
        refuse("the list's Ed25519 signature is not valid");
    }
    const context = Buffer.from(SIGNING_CONTEXT, "utf8");
    if (!isSignedBy(pair.mlDsa87, message, mlDsa87, context)) {
        refuse("the list's ML-DSA-87 signature is not valid");
    }
}

function isRecord(value: unknown): value is Record<string, unknown> {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}

const PLATFORM = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
// A plain file name: never a path, never hidden, never `.` or `..`.
const FILE_NAME = /^[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}$/;
const SHA256 = /^[0-9a-f]{64}$/;

function readFile(value: unknown): UpdateFile {
    if (!isRecord(value)) {
        return refuse("the list is not in the expected form");
    }
    const { platform, name, size, sha256 } = value;
    if (typeof platform !== "string" || platform.length > 32 || !PLATFORM.test(platform)) {
        refuse("the list names a system it cannot be for");
    }
    if (typeof name !== "string" || !FILE_NAME.test(name)) {
        refuse("the list names a file it cannot be for");
    }
    if (typeof size !== "number" || !Number.isInteger(size) || size < 1) {
        refuse("the list gives a size that cannot be right");
    }
    if (size > MAX_INSTALLER_BYTES) {
        refuse("the installer is larger than an update may be");
    }
    if (typeof sha256 !== "string" || !SHA256.test(sha256)) {
        refuse("the list gives a checksum that cannot be right");
    }
    return { platform, name, size, sha256 };
}

/**
 * Checks a list as downloaded and returns what it says.
 *
 * In order: its size, its signatures by both keys of one of `pairs` over the
 * exact bytes signed, and only then what it holds: that it is for this app,
 * in this format, for a version, with well-formed installers, at most one
 * per system. Fields this app does not know are ignored, so a later format
 * can add some.
 *
 * @throws `UpdateRefused` when a check fails.
 */
export function verifyUpdateList(bytes: Uint8Array, pairs: readonly TrustedKeyPair[]): UpdateList {
    if (bytes.length > MAX_LIST_BYTES) {
        refuse("the list is larger than a list may be");
    }
    let envelope: unknown;
    try {
        envelope = JSON.parse(Buffer.from(bytes).toString("utf8"));
    } catch {
        refuse("the list is not in the expected form");
    }
    if (!isRecord(envelope) || envelope.format !== LIST_FORMAT) {
        refuse("the list is not in a format this app reads");
    }
    const signed = strictBase64(envelope.list);
    checkSignatures(envelope.signatures, findPair(envelope.key, pairs), signed);

    let list: unknown;
    try {
        list = JSON.parse(signed.toString("utf8"));
    } catch {
        refuse("the list is not in the expected form");
    }
    if (!isRecord(list) || list.format !== LIST_FORMAT) {
        refuse("the list is not in a format this app reads");
    }
    if (list.app !== APP_ID) {
        refuse("the list is for another product");
    }
    const { version, files } = list;
    if (typeof version !== "string" || parseVersion(version) === null) {
        refuse("the list gives a version that cannot be right");
    }
    if (!Array.isArray(files) || files.length > 16) {
        refuse("the list is not in the expected form");
    }
    const read = files.map(readFile);
    if (new Set(read.map((file) => file.platform)).size !== read.length) {
        refuse("the list names a system twice");
    }
    return { version, files: read };
}

/**
 * The installer to update to from `current` on `platform`, or `null` when
 * there is none: the list is for this version or an older one, or has
 * nothing for this system.
 */
export function chooseUpdate(
    list: UpdateList,
    current: string,
    platform: string,
): UpdateFile | null {
    if (!isNewer(list.version, current)) {
        return null;
    }
    return list.files.find((file) => file.platform === platform) ?? null;
}

/**
 * Checks an installer on disk against its entry in a list: exactly `size`
 * bytes with that SHA-256. Reads at most one byte past the size, so a file
 * that keeps growing cannot hold it up. Throws `UpdateRefused` if not.
 */
export async function checkInstaller(file: OpenFile, expected: UpdateFile): Promise<void> {
    const hash = createHash("sha256");
    const chunk = Buffer.alloc(1024 * 1024);
    let total = 0;
    let position = 0;
    while (total <= expected.size) {
        const want = Math.min(chunk.length, expected.size + 1 - total);
        const { bytesRead } = await file.read(chunk, 0, want, position);
        if (bytesRead === 0) {
            break;
        }
        hash.update(chunk.subarray(0, bytesRead));
        total += bytesRead;
        position += bytesRead;
    }
    if (total !== expected.size) {
        refuse("the installer is not the size the list gives");
    }
    if (hash.digest("hex") !== expected.sha256) {
        refuse("the installer's checksum does not match the list");
    }
}
