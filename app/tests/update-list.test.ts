import { spawnSync } from "node:child_process";
import { generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { mkdtemp, open, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { PLACEHOLDER_KEY, releaseKeyProblems, TRUSTED_KEYS } from "../src/main/update/keys";
import {
    APP_ID,
    checkInstaller,
    chooseUpdate,
    MAX_INSTALLER_BYTES,
    MAX_LIST_BYTES,
    SIGNING_CONTEXT,
    signedMessage,
    type UpdateFile,
    type UpdateList,
    UpdateRefused,
    verifyUpdateList,
} from "../src/main/update/list";
import { EndlessMeter } from "./endless-fake";
import { listBody, makeKey, pairOf, sha256, signList } from "./update-harness";

const key = makeKey();
const installer = Buffer.from("not really an installer");

function refusal(run: () => unknown): string {
    try {
        run();
    } catch (error) {
        expect(error).toBeInstanceOf(UpdateRefused);
        return (error as Error).message;
    }
    throw new Error("was not refused");
}

/**
 * Gives the same bytes in base64 that is not canonical.
 *
 * The unused bits of the last digit are set, or a line break follows when it has none.
 */
function nonCanonical(canonical: string): string {
    const digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const padding = canonical.length - canonical.replace(/=+$/, "").length;
    if (padding === 0) {
        return `${canonical}\n`;
    }
    const last = canonical.length - padding - 1;
    const digit = digits.indexOf(canonical.charAt(last));
    return `${canonical.slice(0, last)}${digits.charAt(digit | 1)}${"=".repeat(padding)}`;
}

/** Gives a list's two signatures, so tests can take it apart. */
function signaturesOf(list: Buffer): { ed25519: string; "ml-dsa-87": string } {
    return JSON.parse(list.toString()).signatures;
}

function withFile(change: Record<string, unknown>): Record<string, unknown> {
    const body = listBody("0.2.0", installer);
    const [file] = body.files as Record<string, unknown>[];
    return { ...body, files: [{ ...file, ...change }] };
}

describe("trusting an update list", () => {
    it("accepts a list signed with a trusted key and returns what it says", () => {
        const list = verifyUpdateList(signList(listBody("0.2.0", installer), key), [key.trusted]);
        expect(list).toEqual({
            version: "0.2.0",
            files: [
                {
                    platform: "windows-x64",
                    name: "ubc-vpn-setup-0.2.0-x64.exe",
                    size: installer.length,
                    sha256: sha256(installer),
                },
            ],
        });
    });

    it("finds the signing key among several, so the key can be rotated", () => {
        const next = makeKey();
        const keys = [key.trusted, next.trusted];
        expect(verifyUpdateList(signList(listBody("0.2.0", installer), next), keys).version).toBe(
            "0.2.0",
        );
    });

    it("refuses a list whose signed bytes were changed", () => {
        const good = JSON.parse(signList(listBody("0.2.0", installer), key).toString());
        const forged = JSON.stringify(listBody("9.0.0", installer));
        const tampered = Buffer.from(
            JSON.stringify({ ...good, list: Buffer.from(forged).toString("base64") }),
        );
        expect(refusal(() => verifyUpdateList(tampered, [key.trusted]))).toMatch(/signature/);
    });

    it("refuses a signature by a key it does not trust, even one claiming a trusted id", () => {
        const stranger = makeKey();
        const body = listBody("0.2.0", installer);
        expect(refusal(() => verifyUpdateList(signList(body, stranger), [key.trusted]))).toMatch(
            /trusted key/,
        );
        const claimed = signList(body, stranger, { keyId: key.id });
        expect(refusal(() => verifyUpdateList(claimed, [key.trusted]))).toMatch(/signature/);
    });

    it("refuses a list unless both halves of the pair signed it", () => {
        const stranger = makeKey();
        const body = listBody("0.2.0", installer);
        const halves = [
            [pairOf(stranger.ed25519, key.mlDsa87), /Ed25519 signature is not valid/],
            [pairOf(key.ed25519, stranger.mlDsa87), /ML-DSA-87 signature is not valid/],
        ] as const;
        for (const [half, reason] of halves) {
            const signed = signList(body, half, { keyId: key.id });
            expect(refusal(() => verifyUpdateList(signed, [key.trusted]))).toMatch(reason);
        }
    });

    it("refuses two good halves from two trusted pairs", () => {
        const next = makeKey();
        const trusted = [key.trusted, next.trusted];
        const body = listBody("0.2.0", installer);
        const mine = signaturesOf(signList(body, key));
        const theirs = signaturesOf(signList(body, next));
        for (const id of [key.id, next.id]) {
            for (const signatures of [
                { ed25519: mine.ed25519, "ml-dsa-87": theirs["ml-dsa-87"] },
                { ed25519: theirs.ed25519, "ml-dsa-87": mine["ml-dsa-87"] },
            ]) {
                const mixed = signList(body, key, { keyId: id, signatures });
                expect(refusal(() => verifyUpdateList(mixed, trusted))).toMatch(/not valid/);
            }
        }
        // Nor is a pair of one half of each trusted, under its own id.
        const cross = pairOf(key.ed25519, next.mlDsa87);
        expect(refusal(() => verifyUpdateList(signList(body, cross), trusted))).toMatch(
            /trusted key/,
        );
    });

    it("binds each signature to its pair, even if two pairs share a key", () => {
        const body = listBody("0.2.0", installer);
        const shared = pairOf(key.ed25519, makeKey().mlDsa87);
        const other = signList(body, shared);
        const { ed25519 } = signaturesOf(other);
        const moved = signList(body, key, { signatures: { ed25519 } });
        expect(refusal(() => verifyUpdateList(moved, [key.trusted]))).toMatch(/Ed25519/);
        const post = pairOf(makeKey().ed25519, key.mlDsa87);
        const mlDsa87 = signaturesOf(signList(body, post))["ml-dsa-87"];
        const moved2 = signList(body, key, { signatures: { "ml-dsa-87": mlDsa87 } });
        expect(refusal(() => verifyUpdateList(moved2, [key.trusted]))).toMatch(/ML-DSA-87/);
    });

    it("refuses a missing, unknown or extra signature", () => {
        const body = listBody("0.2.0", installer);
        const good = signaturesOf(signList(body, key));
        for (const signatures of [
            undefined,
            null,
            {},
            [],
            [good.ed25519, good["ml-dsa-87"]],
            good.ed25519,
            { ed25519: good.ed25519 },
            { "ml-dsa-87": good["ml-dsa-87"] },
            { ed25519: good.ed25519, "ml-dsa-65": good["ml-dsa-87"] },
            { ...good, "ml-dsa-65": good["ml-dsa-87"] },
            { ...good, rsa: "" },
        ]) {
            const signed = signList(body, key, { envelope: { signatures } });
            expect(
                refusal(() => verifyUpdateList(signed, [key.trusted])),
                JSON.stringify(signatures)?.slice(0, 60),
            ).toMatch(/two signatures/);
        }
        // The single signature of format 1 is no way around it.
        const old = signList(body, key, {
            envelope: { signatures: undefined, signature: good.ed25519 },
        });
        expect(refusal(() => verifyUpdateList(old, [key.trusted]))).toMatch(/two signatures/);
    });

    it("refuses a half that is the wrong length or not canonical base64", () => {
        const body = listBody("0.2.0", installer);
        const good = signaturesOf(signList(body, key));
        for (const name of ["ed25519", "ml-dsa-87"] as const) {
            const bytes = Buffer.from(good[name], "base64");
            expect(bytes.length).toBe(name === "ed25519" ? 64 : 4627);
            const change = (value: unknown) =>
                refusal(() =>
                    verifyUpdateList(signList(body, key, { signatures: { [name]: value } }), [
                        key.trusted,
                    ]),
                );
            for (const wrong of [
                Buffer.alloc(0),
                bytes.subarray(1),
                bytes.subarray(0, -1),
                Buffer.concat([bytes, Buffer.from([0])]),
            ]) {
                expect(change(wrong.toString("base64"))).toMatch(/length/);
            }
            const odd = nonCanonical(good[name]);
            expect(Buffer.from(odd, "base64")).toEqual(bytes);
            for (const wrong of [odd, bytes.toString("base64url"), 1, null, [good[name]]]) {
                expect(change(wrong)).toMatch(/expected form/);
            }
            const flipped = Buffer.from(bytes);
            flipped[0] = (flipped[0] ?? 0) ^ 1;
            expect(change(flipped.toString("base64"))).toMatch(/not valid/);
        }
    });

    it("refuses a correctly signed list that is not canonical base64", () => {
        const body = listBody("0.2.0", installer);
        for (const note of ["", "a", "aa"]) {
            const good = JSON.parse(signList({ ...body, note }, key).toString());
            const odd = nonCanonical(good.list);
            expect(Buffer.from(odd, "base64")).toEqual(Buffer.from(good.list, "base64"));
            const carried = Buffer.from(JSON.stringify({ ...good, list: odd }));
            expect(refusal(() => verifyUpdateList(carried, [key.trusted]))).toMatch(
                /expected form/,
            );
        }
    });

    it("checks the signatures over the exact bytes, not the text they decode to", () => {
        const good = JSON.parse(
            signList({ ...listBody("0.2.0", installer), note: "\u{FFFD}" }, key).toString(),
        );
        const signed = Buffer.from(good.list, "base64");
        const at = signed.indexOf("\u{FFFD}");
        const changed = Buffer.concat([
            signed.subarray(0, at),
            Buffer.from([0xff]),
            signed.subarray(at + Buffer.byteLength("\u{FFFD}")),
        ]);
        expect(changed.toString("utf8")).toBe(signed.toString("utf8"));
        const carried = Buffer.from(JSON.stringify({ ...good, list: changed.toString("base64") }));
        expect(refusal(() => verifyUpdateList(carried, [key.trusted]))).toMatch(/not valid/);
    });

    it("takes the format only as the number, in the envelope and in the signed body", () => {
        const body = listBody("0.2.0", installer);
        for (const format of ["2", [2], undefined]) {
            for (const signed of [
                signList(body, key, { envelope: { format } }),
                signList({ ...body, format }, key),
            ]) {
                expect(refusal(() => verifyUpdateList(signed, [key.trusted]))).toMatch(
                    /format this app reads/,
                );
            }
        }
    });

    it("refuses the signatures the other way round", () => {
        const body = listBody("0.2.0", installer);
        const good = signaturesOf(signList(body, key));
        const swapped = { ed25519: good["ml-dsa-87"], "ml-dsa-87": good.ed25519 };
        const signed = signList(body, key, { signatures: swapped });
        expect(refusal(() => verifyUpdateList(signed, [key.trusted]))).toMatch(/length/);
    });

    it("refuses a signature made by the right keys for any other purpose", () => {
        const body = listBody("0.2.0", installer);
        for (const context of ["", "ubc-vpn update list v1\n"]) {
            const signed = signList(body, key, { context });
            expect(refusal(() => verifyUpdateList(signed, [key.trusted]))).toMatch(/signature/);
        }
        for (const mlDsaContext of ["", "ubc-vpn update list v1\n"]) {
            const signed = signList(body, key, { mlDsaContext });
            expect(refusal(() => verifyUpdateList(signed, [key.trusted]))).toMatch(/ML-DSA-87/);
        }
        // Each half on its own, over the list with no text in front of it.
        const bare = Buffer.from(JSON.stringify(body));
        const context = Buffer.from(SIGNING_CONTEXT);
        for (const signatures of [
            { ed25519: sign(null, bare, key.ed25519).toString("base64") },
            {
                "ml-dsa-87": sign(null, bare, { key: key.mlDsa87, context }).toString("base64"),
            },
        ]) {
            const signed = signList(body, key, { signatures });
            expect(refusal(() => verifyUpdateList(signed, [key.trusted]))).toMatch(/not valid/);
        }
    });

    it("signs the text, the pair's id and the list, in the form the documentation gives", () => {
        expect(signedMessage("ab", Buffer.from("{}")).toString()).toBe(
            "ubc-vpn update list v2\nab\n{}",
        );
        expect(key.id).toBe(
            sha256(
                Buffer.concat([
                    Buffer.from(key.trusted.ed25519, "base64"),
                    Buffer.from(key.trusted.mlDsa87, "base64"),
                ]),
            ),
        );
    });

    it("takes only the exact id of a trusted pair, and only that pair's", () => {
        const body = listBody("0.2.0", installer);
        for (const keyId of [key.id.slice(0, 16), key.id.toUpperCase(), ""]) {
            const signed = signList(body, key, { keyId });
            expect(refusal(() => verifyUpdateList(signed, [key.trusted]))).toMatch(/trusted key/);
        }
        for (const id of [undefined, null, [key.id]]) {
            const signed = signList(body, key, { envelope: { key: id } });
            expect(refusal(() => verifyUpdateList(signed, [key.trusted]))).toMatch(/trusted key/);
        }
    });

    it("reads a built-in key only as plain base64 of its exact length", () => {
        const body = listBody("0.2.0", installer);
        const other = generateKeyPairSync("ml-dsa-65").publicKey.export({ format: "jwk" });
        for (const half of ["ed25519", "mlDsa87"] as const) {
            const good = key.trusted[half];
            const raw = Buffer.from(good, "base64");
            const odd = nonCanonical(good);
            expect(Buffer.from(odd, "base64")).toEqual(raw);
            for (const wrong of [
                odd,
                `${good} `,
                Buffer.concat([raw, Buffer.from([0])]).toString("base64"),
                raw.subarray(1).toString("base64"),
                Buffer.alloc(raw.length).toString("base64"),
                Buffer.from(String(other.pub), "base64url").toString("base64"),
                PLACEHOLDER_KEY,
                "",
            ]) {
                const pair = { ...key.trusted, [half]: wrong };
                const bytes = Buffer.from(wrong, "base64");
                // Claim the id these bytes would have, so only the key's own form refuses it.
                const keyId = sha256(
                    half === "ed25519"
                        ? Buffer.concat([bytes, Buffer.from(key.trusted.mlDsa87, "base64")])
                        : Buffer.concat([Buffer.from(key.trusted.ed25519, "base64"), bytes]),
                );
                const signed = signList(body, key, { keyId });
                expect(refusal(() => verifyUpdateList(signed, [pair]))).toMatch(/trusted key/);
                expect(releaseKeyProblems([pair]), wrong.slice(0, 20)).toHaveLength(1);
            }
        }
    });

    it("trusts nothing while only the placeholder key is built in", () => {
        const placeholder = {
            label: "placeholder",
            ed25519: PLACEHOLDER_KEY,
            mlDsa87: PLACEHOLDER_KEY,
        };
        const signed = signList(listBody("0.2.0", installer), key);
        expect(refusal(() => verifyUpdateList(signed, [placeholder]))).toMatch(/trusted key/);
    });

    it("refuses a correctly signed list for another product", () => {
        const signed = signList({ ...listBody("0.2.0", installer), app: "io.example.other" }, key);
        expect(refusal(() => verifyUpdateList(signed, [key.trusted]))).toMatch(/another product/);
        const missing = { ...listBody("0.2.0", installer), app: undefined };
        expect(refusal(() => verifyUpdateList(signList(missing, key), [key.trusted]))).toMatch(
            /another product/,
        );
    });

    it("refuses a list larger than a list may be, before checking anything else", () => {
        const padded = { ...listBody("0.2.0", installer), note: "x".repeat(MAX_LIST_BYTES) };
        const signed = signList(padded, key);
        expect(signed.length).toBeGreaterThan(MAX_LIST_BYTES);
        expect(refusal(() => verifyUpdateList(signed, [key.trusted]))).toMatch(/larger/);
    });

    it("refuses an installer larger than an update may be, and allows one at the limit", () => {
        const verify = (size: number) =>
            verifyUpdateList(signList(withFile({ size }), key), [key.trusted]);
        expect(verify(MAX_INSTALLER_BYTES).files[0]?.size).toBe(MAX_INSTALLER_BYTES);
        expect(refusal(() => verify(MAX_INSTALLER_BYTES + 1))).toMatch(/larger/);
    });

    it("refuses entries that cannot be right", () => {
        for (const change of [
            { name: "../ubc-vpn-setup.exe" },
            { name: "folder/ubc-vpn-setup.exe" },
            { name: "folder\\ubc-vpn-setup.exe" },
            { name: ".hidden.exe" },
            { name: ".." },
            { name: "" },
            { platform: "Windows x64" },
            { size: 0 },
            { size: 1.5 },
            { size: "12" },
            { sha256: "A".repeat(64) },
            { sha256: "a".repeat(63) },
        ]) {
            const signed = signList(withFile(change), key);
            expect(() => verifyUpdateList(signed, [key.trusted]), JSON.stringify(change)).toThrow(
                UpdateRefused,
            );
        }
    });

    it("refuses a list that names a system twice, or is not in this format", () => {
        const body = listBody("0.2.0", installer);
        const twice = {
            ...body,
            files: [...(body.files as unknown[]), ...(body.files as unknown[])],
        };
        expect(refusal(() => verifyUpdateList(signList(twice, key), [key.trusted]))).toMatch(
            /twice/,
        );
        for (const wrong of [
            signList({ ...body, format: 1 }, key),
            signList(body, key, { envelope: { format: 1 } }),
            signList({ ...body, format: 3 }, key),
            signList(body, key, { envelope: { format: 3 } }),
            signList({ ...body, version: "v0.2.0" }, key),
            signList("not json", key),
            signList(body, key, { envelope: { list: "not base64!" } }),
            Buffer.from("not json"),
        ]) {
            expect(() => verifyUpdateList(wrong, [key.trusted])).toThrow(UpdateRefused);
        }
    });

    it("is bound to this app's id, the one the installer is built with", () => {
        const yml = readFileSync(resolve(__dirname, "../electron-builder.yml"), "utf8");
        expect(yml).toMatch(new RegExp(`^appId: ${APP_ID.replaceAll(".", "\\.")}$`, "m"));
    });
});

describe("choosing an update", () => {
    const file: UpdateFile = { platform: "windows-x64", name: "a.exe", size: 1, sha256: "0" };
    const list = (version: string): UpdateList => ({ version, files: [file] });

    it("takes this system's installer from a newer list", () => {
        expect(chooseUpdate(list("0.2.0"), "0.1.0", "windows-x64")).toEqual(file);
        expect(chooseUpdate(list("0.1.0"), "0.1.0-rc.1", "windows-x64")).toEqual(file);
    });

    it("never downgrades or reinstalls", () => {
        expect(chooseUpdate(list("0.1.0"), "0.2.0", "windows-x64")).toBeNull();
        expect(chooseUpdate(list("0.2.0"), "0.2.0", "windows-x64")).toBeNull();
        expect(chooseUpdate(list("0.2.0-rc.1"), "0.2.0", "windows-x64")).toBeNull();
    });

    it("has nothing when the list has nothing for this system", () => {
        expect(chooseUpdate(list("0.2.0"), "0.1.0", "macos-arm64")).toBeNull();
    });
});

describe("checking a downloaded installer", () => {
    let folder: string;
    const entry: UpdateFile = {
        platform: "windows-x64",
        name: "ubc-vpn-setup-0.2.0-x64.exe",
        size: installer.length,
        sha256: sha256(installer),
    };

    beforeAll(async () => {
        folder = await mkdtemp(join(tmpdir(), "upd-check-"));
    });
    afterAll(async () => {
        await rm(folder, { recursive: true, force: true });
    });

    async function check(bytes: Uint8Array): Promise<void> {
        const path = join(folder, "upd-installer.exe");
        await writeFile(path, bytes);
        const file = await open(path, "r");
        try {
            await checkInstaller(file, entry);
        } finally {
            await file.close();
        }
    }

    it("accepts the exact file the list names", async () => {
        await expect(check(installer)).resolves.toBeUndefined();
    });

    it("refuses a file with other contents of the same size", async () => {
        const changed = Buffer.from(installer);
        changed[0] = (changed[0] ?? 0) ^ 1;
        await expect(check(changed)).rejects.toThrow(/checksum/);
    });

    it("reads at most one byte past the size, however long the file is", async () => {
        const meter = new EndlessMeter();
        const endless = {
            read: async (buffer: Buffer, offset: number, length: number) => {
                meter.take(length);
                buffer.fill(0, offset, offset + length);
                return { bytesRead: length };
            },
        };
        await expect(checkInstaller(endless, entry)).rejects.toThrow(/size/);
        expect(meter.served).toBe(entry.size + 1);
    });

    it("refuses a file that is longer or shorter", async () => {
        await expect(check(Buffer.concat([installer, Buffer.from("x")]))).rejects.toThrow(/size/);
        await expect(check(installer.subarray(1))).rejects.toThrow(/size/);
    });
});

describe("the release key check", () => {
    const real = makeKey().trusted;

    it("fails with the placeholder in either half, or no pair", () => {
        const placeholder = { label: "p", ed25519: PLACEHOLDER_KEY, mlDsa87: PLACEHOLDER_KEY };
        expect(releaseKeyProblems([placeholder])).toEqual([
            "the Ed25519 update key is still the placeholder",
            "the ML-DSA-87 update key is still the placeholder",
        ]);
        expect(releaseKeyProblems([{ ...real, ed25519: PLACEHOLDER_KEY }])).toEqual([
            "the Ed25519 update key is still the placeholder",
        ]);
        expect(releaseKeyProblems([{ ...real, mlDsa87: PLACEHOLDER_KEY }])).toEqual([
            "the ML-DSA-87 update key is still the placeholder",
        ]);
        expect(releaseKeyProblems([real, placeholder])).not.toEqual([]);
        expect(releaseKeyProblems([])).not.toEqual([]);
    });

    it("fails when a half is used twice, so rotating replaces the whole pair", () => {
        const next = makeKey().trusted;
        expect(releaseKeyProblems([real, real])).toHaveLength(2);
        expect(releaseKeyProblems([real, { ...next, ed25519: real.ed25519 }])).toEqual([
            'the Ed25519 key of "test keys" is listed twice',
        ]);
        expect(releaseKeyProblems([real, { ...next, mlDsa87: real.mlDsa87 }])).toEqual([
            'the ML-DSA-87 key of "test keys" is listed twice',
        ]);
    });

    it("passes real keys", () => {
        expect(releaseKeyProblems([real])).toEqual([]);
        expect(releaseKeyProblems([real, makeKey().trusted])).toEqual([]);
    });

    it("is what `pnpm check:release` runs on the keys built into the app", () => {
        const run = spawnSync(
            process.execPath,
            ["--disable-warning=MODULE_TYPELESS_PACKAGE_JSON", "scripts/check-release-keys.mjs"],
            { cwd: resolve(__dirname, ".."), encoding: "utf8" },
        );
        const ready = releaseKeyProblems(TRUSTED_KEYS).length === 0;
        expect(run.status, run.stderr).toBe(ready ? 0 : 1);
    });
});
