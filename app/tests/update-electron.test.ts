// The app checks update lists in Electron, whose crypto is BoringSSL, and
// sign.mjs makes them in plain Node, whose crypto is OpenSSL. This runs the
// app's own reader inside the real Electron on a list sign.mjs made.
//
// Electron runs as plain Node here (ELECTRON_RUN_AS_NODE): no app is started
// and no window opens. The keys are throwaway ones made here.

import { spawnSync } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { build } from "vite";
import { afterAll, beforeAll, expect, it } from "vitest";
import type { TrustedKeyPair } from "../src/main/update/keys";
import { verifyUpdateList } from "../src/main/update/list";
import { listBody, makeKey, pemOf, signList } from "./update-harness";

const SCRIPT = resolve(__dirname, "../../packaging/update/sign.mjs");
const LIST = resolve(__dirname, "../src/main/update/list.ts");
// The electron package's main export is the path of its program.
const electron = createRequire(__filename)("electron") as string;
const key = makeKey();
const body = listBody("0.2.0", Buffer.from("not really an installer"));

// Reads { list, pairs } cases on standard input, and prints what came of each.
const RUNNER = `
const { verifyUpdateList } = require("./list.cjs");
let input = "";
process.stdin.on("data", (chunk) => (input += chunk));
process.stdin.on("end", () => {
    const results = JSON.parse(input).map(({ list, pairs }) => {
        try {
            return verifyUpdateList(Buffer.from(list, "base64"), pairs).version;
        } catch (error) {
            return error.name + ": " + error.message;
        }
    });
    console.log(JSON.stringify({ electron: process.versions.electron, results }));
});
`;

let folder: string;

beforeAll(async () => {
    folder = await mkdtemp(join(tmpdir(), "upd-electron-"));
    await build({
        configFile: false,
        logLevel: "silent",
        build: {
            ssr: LIST,
            outDir: folder,
            emptyOutDir: false,
            rollupOptions: { output: { format: "cjs", entryFileNames: "list.cjs" } },
        },
    });
    await writeFile(join(folder, "run.cjs"), RUNNER);
}, 60_000);
afterAll(async () => {
    await rm(folder, { recursive: true, force: true });
});

function verifyInElectron(cases: { list: Buffer; pairs: TrustedKeyPair[] }[]): string[] {
    const input = JSON.stringify(
        cases.map(({ list, pairs }) => ({ list: list.toString("base64"), pairs })),
    );
    const run = spawnSync(electron, [join(folder, "run.cjs")], {
        input,
        encoding: "utf8",
        env: { ...process.env, ELECTRON_RUN_AS_NODE: "1" },
        timeout: 30_000,
        windowsHide: true,
    });
    expect(run.status, run.stderr).toBe(0);
    const answer = JSON.parse(run.stdout);
    expect(answer.electron).toBeTypeOf("string");
    return answer.results;
}

it("accepts in Electron a list signed by sign.mjs in plain Node", async () => {
    const installer = join(folder, "ubc-vpn-setup-0.2.0-x64.exe");
    await writeFile(installer, "a stand-in for the setup program");
    const signed = spawnSync(
        process.execPath,
        [SCRIPT, "--version", "0.2.0", "--file", `windows-x64=${installer}`],
        { input: pemOf(key.ed25519) + pemOf(key.mlDsa87) },
    );
    expect(signed.status, signed.stderr.toString()).toBe(0);
    expect(process.versions.electron).toBeUndefined();
    expect(verifyInElectron([{ list: signed.stdout, pairs: [key.trusted] }])).toEqual(["0.2.0"]);
}, 60_000);

it("refuses in Electron what it refuses in plain Node", () => {
    const stranger = makeKey();
    const claim = { keyId: key.id };
    const theirs = JSON.parse(signList(body, stranger, claim).toString()).signatures;
    const cases = [
        signList(body, key, { signatures: { ed25519: theirs.ed25519 } }),
        signList(body, key, { signatures: { "ml-dsa-87": theirs["ml-dsa-87"] } }),
        signList(body, key, { signatures: { "ml-dsa-87": undefined } }),
        signList(body, key, { signatures: { ed25519: undefined } }),
        signList(body, key, { mlDsaContext: "" }),
        signList(body, key, { context: "" }),
        signList(body, stranger),
    ].map((list) => ({ list, pairs: [key.trusted] }));
    const here = cases.map(({ list, pairs }) => {
        try {
            return verifyUpdateList(list, pairs).version;
        } catch (error) {
            return `${(error as Error).name}: ${(error as Error).message}`;
        }
    });
    expect(here.every((result) => result.startsWith("UpdateRefused: "))).toBe(true);
    expect(verifyInElectron(cases)).toEqual(here);
}, 60_000);
