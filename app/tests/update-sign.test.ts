// packaging/update/sign.mjs, which the release workflow will run, checked
// against the app's own reader with throwaway keys made here.

import { spawn, spawnSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { MAX_LIST_BYTES, verifyUpdateList } from "../src/main/update/list";
import { makeKey, pemOf, sha256 } from "./update-harness";

const SCRIPT = resolve(__dirname, "../../packaging/update/sign.mjs");
const key = makeKey();
const ed25519Pem = pemOf(key.ed25519);
const mlDsa87Pem = pemOf(key.mlDsa87);
const pem = ed25519Pem + mlDsa87Pem;
// The secret parts of the keys, as they would appear if printed in any form.
const secrets = [
    String(key.ed25519.export({ format: "jwk" }).d),
    String(key.mlDsa87.export({ format: "jwk" }).priv),
];
const secretForms = [
    ...pem.split("\n").filter((line) => line !== "" && !line.startsWith("-----")),
    ...secrets.flatMap((secret) => {
        const bytes = Buffer.from(secret, "base64url");
        return [secret, bytes.toString("base64"), bytes.toString("hex")];
    }),
];
const installer = Buffer.from("a stand-in for the Windows setup program");

let folder: string;
let installerPath: string;
/** An installer with the longest name a list may give. */
let longestPath: string;

beforeAll(async () => {
    folder = await mkdtemp(join(tmpdir(), "upd-sign-"));
    installerPath = join(folder, "ubc-vpn-setup-0.2.0-x64.exe");
    await writeFile(installerPath, installer);
    longestPath = join(folder, "n".repeat(128));
    await writeFile(longestPath, installer);
});
afterAll(async () => {
    await rm(folder, { recursive: true, force: true });
});

function run(args: string[], input: string) {
    return spawnSync(process.execPath, [SCRIPT, ...args], { input, encoding: "utf8" });
}

function expectNoSecret(output: string): void {
    for (const form of secretForms) {
        expect(output).not.toContain(form);
    }
}

describe("signing an update list", () => {
    it("writes a list the app trusts, with the installer's real size and checksum", () => {
        const result = run(["--version", "0.2.0", "--file", `windows-x64=${installerPath}`], pem);
        expect(result.status, result.stderr).toBe(0);
        expect(verifyUpdateList(Buffer.from(result.stdout), [key.trusted])).toEqual({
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
        expect(result.stderr).toContain(key.id);
        expectNoSecret(result.stdout + result.stderr);
    });

    it("reads the key from a file descriptor and writes the list to a file", async () => {
        const out = join(folder, "upd-list.json");
        const child = spawn(
            process.execPath,
            [
                SCRIPT,
                "--version",
                "0.2.0",
                "--file",
                `windows-x64=${installerPath}`,
                "--key-fd",
                "3",
                "--out",
                out,
            ],
            { stdio: ["ignore", "pipe", "pipe", "pipe"] },
        );
        let printed = "";
        child.stdout?.on("data", (chunk) => {
            printed += chunk;
        });
        child.stderr?.on("data", (chunk) => {
            printed += chunk;
        });
        const keyPipe = child.stdio[3] as NodeJS.WritableStream;
        keyPipe.end(pem);
        const status = await new Promise((done) => child.on("close", done));
        expect(status, printed).toBe(0);
        expect(verifyUpdateList(await readFile(out), [key.trusted]).version).toBe("0.2.0");
        expectNoSecret(printed);
    });

    it("refuses an option it does not take, without repeating what was given", () => {
        const result = run(["--key", pem], pem);
        expect(result.status).toBe(2);
        expectNoSecret(result.stdout + result.stderr);
    });

    it("takes the two keys in either order", () => {
        const args = ["--version", "0.2.0", "--file", `windows-x64=${installerPath}`];
        const result = run(args, mlDsa87Pem + ed25519Pem);
        expect(result.status, result.stderr).toBe(0);
        const list = verifyUpdateList(Buffer.from(result.stdout), [key.trusted]);
        expect(list.version).toBe("0.2.0");
    });

    it("refuses anything but one key of each kind, and repeats none of it", () => {
        const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
        const ec = pemOf(privateKey);
        const level3 = pemOf(generateKeyPairSync("ml-dsa-65").privateKey);
        const args = ["--version", "0.2.0", "--file", `windows-x64=${installerPath}`];
        const broken = ed25519Pem.replace("MC4C", "AAAA");
        expect(broken).not.toBe(ed25519Pem);
        for (const input of [
            "",
            ec,
            ed25519Pem,
            mlDsa87Pem,
            ed25519Pem + ed25519Pem,
            mlDsa87Pem + mlDsa87Pem,
            ed25519Pem + level3,
            ec + mlDsa87Pem,
            pem + ed25519Pem,
            pem + ec,
            `${pem}trailing`,
            `leading${pem}`,
            broken + mlDsa87Pem,
            ed25519Pem + mlDsa87Pem.slice(0, -30),
        ]) {
            const result = run(args, input);
            expect(result.status, result.stderr).toBe(1);
            expect(result.stdout).toBe("");
            expectNoSecret(result.stderr);
        }
    });

    it("writes nothing when a signature is wrong, or was made without the context", async () => {
        const out = join(folder, "upd-unwritten.json");
        const patch = join(folder, "upd-patch.cjs");
        const args = ["--version", "0.2.0", "--file", `windows-x64=${installerPath}`];
        const runPatched = async (body: string) => {
            await writeFile(
                patch,
                `const crypto = require("node:crypto");
                const { sign, verify } = crypto;
                ${body}
                require("node:module").syncBuiltinESMExports();`,
            );
            return spawnSync(
                process.execPath,
                ["--require", patch, SCRIPT, ...args, "--out", out],
                { input: pem, encoding: "utf8" },
            );
        };
        const flip = (kind: string) => `crypto.sign = (hash, message, key) => {
            const signature = sign(hash, message, key);
            if ((key.key ?? key).asymmetricKeyType === "${kind}") signature[0] ^= 1;
            return signature;
        };`;
        // What Node before 24.8 does: the context is not used, and no one says so.
        const noContext = `crypto.sign = (hash, message, key) => sign(hash, message, key.key ?? key);
        crypto.verify = (hash, message, key, signature) =>
            verify(hash, message, key.key ?? key, signature);`;
        for (const body of [flip("ed25519"), flip("ml-dsa-87"), noContext]) {
            const result = await runPatched(body);
            expect(result.status, result.stderr).toBe(1);
            expect(result.stderr).toMatch(/does not verify/);
            expectNoSecret(result.stdout + result.stderr);
            expect(existsSync(out)).toBe(false);
        }
        // The same run with nothing changed works, so the patches are what it stopped on.
        expect((await runPatched("")).status).toBe(0);
        expect(existsSync(out)).toBe(true);
    });

    it("stays well inside the app's limit with as many installers as a list may hold", () => {
        const args = ["--version", `0.2.0-${"a".repeat(58)}`];
        for (let at = 0; at < 16; at++) {
            args.push("--file", `${String(at).padStart(2, "0")}${"p".repeat(30)}=${longestPath}`);
        }
        const result = run(args, pem);
        expect(result.status, result.stderr).toBe(0);
        const bytes = Buffer.from(result.stdout);
        expect(verifyUpdateList(bytes, [key.trusted]).files).toHaveLength(16);
        expect(bytes.length).toBeLessThan(MAX_LIST_BYTES / 2);
    });

    it("keeps to the app's limits on the version and the number of installers", async () => {
        const file = `windows-x64=${installerPath}`;
        const long = `0.2.0-${"a".repeat(59)}`;
        expect(long.length).toBe(65);
        expect(run(["--version", long, "--file", file], pem).status).toBe(2);
        const many: string[] = [];
        for (let at = 0; at < 17; at++) {
            many.push("--file", `p${at}=${installerPath}`);
        }
        expect(run(["--version", "0.2.0", ...many], pem).status).toBe(2);
        expect(run(["--version", "0.2.0", ...many.slice(2)], pem).status).toBe(0);
        const empty = join(folder, "upd-empty.exe");
        await writeFile(empty, "");
        expect(run(["--version", "0.2.0", "--file", `windows-x64=${empty}`], pem).status).toBe(1);
    });

    it("refuses a version, a platform or a file the app would not accept", () => {
        const file = `windows-x64=${installerPath}`;
        expect(run(["--version", "v0.2.0", "--file", file], pem).status).toBe(2);
        expect(run(["--version", "0.2.0", "--file", `Windows=${installerPath}`], pem).status).toBe(
            1,
        );
        expect(run(["--version", "0.2.0", "--file", `windows-x64=${folder}`], pem).status).toBe(1);
        expect(run(["--version", "0.2.0", "--file", file, "--file", file], pem).status).toBe(1);
        expect(run(["--version", "0.2.0"], pem).status).toBe(2);
    });
});
