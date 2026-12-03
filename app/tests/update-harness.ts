// Signed update lists for tests, made with throwaway keys generated here.
// No real key is in the repository; these keys live only while a test runs.

import {
    createHash,
    createPublicKey,
    generateKeyPairSync,
    type KeyObject,
    sign,
} from "node:crypto";
import type { TrustedKeyPair } from "../src/main/update/keys";
import {
    APP_ID,
    keyPairId,
    LIST_FORMAT,
    SIGNING_CONTEXT,
    signedMessage,
} from "../src/main/update/list";

/** A throwaway pair: both private keys, and what the app would trust. */
export interface TestKey {
    ed25519: KeyObject;
    mlDsa87: KeyObject;
    trusted: TrustedKeyPair;
    id: string;
}

/** Makes a new pair. */
export function makeKey(): TestKey {
    return pairOf(
        generateKeyPairSync("ed25519").privateKey,
        generateKeyPairSync("ml-dsa-87").privateKey,
    );
}

/** Puts two private keys together as one pair. */
export function pairOf(ed25519: KeyObject, mlDsa87: KeyObject): TestKey {
    const rawPublic = (key: KeyObject, part: "x" | "pub") =>
        Buffer.from(String(createPublicKey(key).export({ format: "jwk" })[part]), "base64url");
    const raw = { ed25519: rawPublic(ed25519, "x"), mlDsa87: rawPublic(mlDsa87, "pub") };
    return {
        ed25519,
        mlDsa87,
        trusted: {
            label: "test keys",
            ed25519: raw.ed25519.toString("base64"),
            mlDsa87: raw.mlDsa87.toString("base64"),
        },
        id: keyPairId(raw),
    };
}

/** Gives a private key in PEM, as sign.mjs reads it. */
export function pemOf(key: KeyObject): string {
    return key.export({ format: "pem", type: "pkcs8" }).toString();
}

export function sha256(bytes: Uint8Array): string {
    return createHash("sha256").update(bytes).digest("hex");
}

/** The list a release of `version` would carry for one Windows installer. */
export function listBody(version: string, installer: Uint8Array): Record<string, unknown> {
    return {
        format: LIST_FORMAT,
        app: APP_ID,
        version,
        files: [
            {
                platform: "windows-x64",
                name: `ubc-vpn-setup-${version}-x64.exe`,
                size: installer.length,
                sha256: sha256(installer),
            },
        ],
    };
}

/** Signs `body` as the release workflow would; the options make it wrong on purpose. */
export function signList(
    body: unknown,
    key: TestKey,
    options: {
        /** Another text in front of what both keys sign. */
        context?: string;
        /** Another ML-DSA context string. */
        mlDsaContext?: string;
        /** The pair the list claims and signs for, in place of `key`. */
        keyId?: string;
        signatures?: Record<string, unknown>;
        envelope?: Record<string, unknown>;
    } = {},
): Buffer {
    const list = Buffer.from(typeof body === "string" ? body : JSON.stringify(body), "utf8");
    let message = signedMessage(options.keyId ?? key.id, list);
    if (options.context !== undefined) {
        const rest = message.subarray(Buffer.byteLength(SIGNING_CONTEXT));
        message = Buffer.concat([Buffer.from(options.context, "utf8"), rest]);
    }
    const context = Buffer.from(options.mlDsaContext ?? SIGNING_CONTEXT, "utf8");
    return Buffer.from(
        JSON.stringify({
            format: LIST_FORMAT,
            key: options.keyId ?? key.id,
            list: list.toString("base64"),
            signatures: {
                ed25519: sign(null, message, key.ed25519).toString("base64"),
                "ml-dsa-87": sign(null, message, { key: key.mlDsa87, context }).toString("base64"),
                ...options.signatures,
            },
            ...options.envelope,
        }),
        "utf8",
    );
}
