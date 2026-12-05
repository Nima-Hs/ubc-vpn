// "Restart to update" on macOS, without any prompt: the arguments are checked
// and passed as they are, the helper's ownership is checked with stand-ins, and
// the launcher script is run for real only where /bin/sh is, with stand-ins for
// osascript and open in the test's own folder. Nothing is ever elevated.

import { type spawn, spawnSync } from "node:child_process";
import { EventEmitter } from "node:events";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NOT_STARTED } from "../src/main/update/install";
import {
    ELEVATE,
    type Look,
    launchMacos,
    MACOS_HELPER,
    macosArguments,
    macosLaunch,
    macosScript,
    onlyRootChanges,
    productionMacosScript,
} from "../src/main/update/macos";

const LISTED = { size: 1234, sha256: "ab".repeat(32), version: "0.2.0" };
const COPY = "/Users/someone/Library/Caches/UBC VPN/updates/run-x1/ubc-vpn-0.2.0-arm64.pkg";
const LAUNCHER = {
    app: "/Applications/UBC VPN.app/Contents/MacOS/UBC VPN",
    pid: 4242,
    env: {
        PATH: "/made-up",
        HOME: "/Users/someone",
        USER: "someone",
        LOGNAME: "someone",
        TMPDIR: "/var/folders/xx/",
        ELECTRON_RUN_AS_NODE: "1",
        DYLD_INSERT_LIBRARIES: "/tmp/evil.dylib",
    },
};

describe("the macOS launcher's arguments", () => {
    it("passes every value as its own argument, in the helper's order", () => {
        expect(macosArguments(COPY, LISTED, LAUNCHER)).toEqual([
            ELEVATE,
            MACOS_HELPER,
            COPY,
            "1234",
            LISTED.sha256,
            "4242",
            "/Applications/UBC VPN.app",
            LAUNCHER.app,
            "0.2.0",
        ]);
    });

    it("keeps quotes, spaces and $() in a path as plain text, never in a script", () => {
        const hostile = `/Users/a b/run-it's "q" $(touch pwned) \`id\`; rm -rf ~/x.pkg`;
        const launch = macosLaunch(hostile, LISTED, LAUNCHER);
        expect(launch?.args.slice(0, 5)).toEqual([
            "-c",
            productionMacosScript(),
            "ubc-vpn-update",
            ELEVATE,
            MACOS_HELPER,
        ]);
        expect(launch?.args[5]).toBe(hostile);
        // Neither script ever holds a value.
        expect(ELEVATE).not.toContain("pwned");
        expect(productionMacosScript()).not.toContain("pwned");
    });

    it("refuses anything not shaped as the app makes it", () => {
        const refused: [string, typeof LISTED, Partial<typeof LAUNCHER>][] = [
            [`${COPY.slice(0, -4)}\n.pkg`, LISTED, {}],
            [`${COPY.slice(0, -4)}\r.pkg`, LISTED, {}],
            [`${COPY.slice(0, -4)}\u0000.pkg`, LISTED, {}],
            ["run-x1/ubc-vpn.pkg", LISTED, {}],
            ["/Users/someone/run-x1/../ubc-vpn.pkg", LISTED, {}],
            ["/Users/someone/run-x1/./ubc-vpn.pkg", LISTED, {}],
            ["/Users/someone/run-x1//ubc-vpn.pkg", LISTED, {}],
            ["/Users/someone/other/ubc-vpn.pkg", LISTED, {}],
            ["/Users/someone/run-x1/ubc-vpn.exe", LISTED, {}],
            [COPY, { ...LISTED, size: 0 }, {}],
            [COPY, { ...LISTED, size: -1 }, {}],
            [COPY, { ...LISTED, size: 1.5 }, {}],
            [COPY, { ...LISTED, size: Number.NaN }, {}],
            [COPY, { ...LISTED, size: 2 ** 60 }, {}],
            [COPY, { ...LISTED, sha256: "AB".repeat(32) }, {}],
            [COPY, { ...LISTED, sha256: "ab".repeat(31) }, {}],
            [COPY, { ...LISTED, sha256: `${"ab".repeat(31)}a'` }, {}],
            [COPY, { ...LISTED, version: "0.2" }, {}],
            [COPY, { ...LISTED, version: '0.2.0" & (do shell script "id") & "' }, {}],
            [COPY, { ...LISTED, version: "0.2.0\n" }, {}],
            [COPY, { ...LISTED, version: "v0.2.0" }, {}],
            [COPY, LISTED, { pid: 0 }],
            [COPY, LISTED, { pid: 1 }],
            [COPY, LISTED, { pid: 4.2 }],
            [COPY, LISTED, { pid: 1_000_000 }],
            [COPY, { ...LISTED, size: 512 * 1024 * 1024 + 1 }, {}],
            [COPY, LISTED, { app: "/Applications/UBC VPN" }],
            [COPY, LISTED, { app: "/Applications/UBC VPN.app/Contents/Resources/UBC VPN" }],
            [COPY, LISTED, { app: "/Applications/UBC\nVPN.app/Contents/MacOS/UBC VPN" }],
        ];
        for (const [path, listed, change] of refused) {
            expect(
                macosArguments(path, listed, { ...LAUNCHER, ...change }),
                JSON.stringify([path, listed, change]),
            ).toBeNull();
            expect(macosLaunch(path, listed, { ...LAUNCHER, ...change })).toBeNull();
        }
        expect(macosArguments(COPY, LISTED, { ...LAUNCHER, helper: "update.sh" })).toBeNull();
    });

    it("raises the prompt with a fixed script that quotes every value", () => {
        // Pinned whole: any change to what runs as root, such as a value
        // joined to the command without `quoted form of`, must fail here and
        // be reviewed. Written out, not built like the source, so the two
        // cannot change together.
        expect(ELEVATE).toBe(
            `on run argv
	if (count of argv) is not 6 then return "error 0"
	set command to "/usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin /bin/bash -p"
	repeat with index from 1 to 5
		set command to command & " " & quoted form of (item index of argv)
	end repeat
	set command to command & " </dev/null >/dev/null 2>&1 & echo $!"
	set question to "UBC VPN wants to install version " & (item 6 of argv) & "."
	try
		set helper to do shell script command with administrator privileges with prompt question
	on error errorText number errorNumber
		return "error " & errorNumber
	end try
	return "started " & helper
end run`,
        );
        // The message the launcher shows sits in quotes of both kinds.
        expect(NOT_STARTED).not.toMatch(/["'\\]/);
        expect(productionMacosScript()).toContain(NOT_STARTED);
    });

    it("starts the launcher on its own, with only what macOS programs need", () => {
        const launch = macosLaunch(COPY, LISTED, LAUNCHER);
        expect(launch?.file).toBe("/bin/sh");
        expect(launch?.options).toEqual({
            cwd: "/",
            detached: true,
            stdio: ["ignore", "pipe", "ignore"],
        });
        expect(launch?.env).toEqual({
            PATH: "/usr/bin:/bin:/usr/sbin:/sbin",
            HOME: "/Users/someone",
            USER: "someone",
            LOGNAME: "someone",
            TMPDIR: "/var/folders/xx/",
        });
    });
});

/** A look at a made-up disk where the helper and every folder above it are root's alone. */
function lookAt(
    change: Record<string, { uid?: number; mode?: number; kind?: string; acl?: string }>,
) {
    const lstat = vi.fn(async (path: string) => {
        const one = change[path] ?? {};
        if (one.kind === "missing") {
            throw new Error("ENOENT");
        }
        const kind = one.kind ?? (path === MACOS_HELPER ? "file" : "dir");
        return {
            uid: one.uid ?? 0,
            mode: one.mode ?? (kind === "file" ? 0o100755 : 0o40755),
            isFile: () => kind === "file",
            isDirectory: () => kind === "dir",
            isSymbolicLink: () => kind === "link",
        };
    });
    const acl = vi.fn(async (path: string) => {
        const text = change[path]?.acl ?? `drwxr-xr-x  3 root  wheel  96 Dec  5 10:00 ${path}\n`;
        if (text === "fails") {
            throw new Error("ls failed");
        }
        return text;
    });
    return { lstat, acl } satisfies Look;
}

describe("the helper's ownership, before any prompt", () => {
    it("accepts a helper only root can change, checking every folder up to /", async () => {
        const look = lookAt({});
        await expect(onlyRootChanges(MACOS_HELPER, look)).resolves.toBe(true);
        expect(look.lstat.mock.calls.map(([path]) => path)).toEqual([
            MACOS_HELPER,
            "/Library/PrivilegedHelperTools/io.github.nima-hs.ubc-vpn",
            "/Library/PrivilegedHelperTools",
            "/Library",
            "/",
        ]);
        expect(look.acl).toHaveBeenCalledTimes(5);
    });

    it("fails closed on anything else", async () => {
        const folder = "/Library/PrivilegedHelperTools/io.github.nima-hs.ubc-vpn";
        const wrong = [
            { [MACOS_HELPER]: { kind: "missing" } },
            { [MACOS_HELPER]: { kind: "link" } },
            { [MACOS_HELPER]: { kind: "dir" } },
            { [MACOS_HELPER]: { uid: 501 } },
            { [MACOS_HELPER]: { mode: 0o100775 } },
            { [MACOS_HELPER]: { mode: 0o100757 } },
            { [MACOS_HELPER]: { acl: " 0: user:someone allow write\n" } },
            { [MACOS_HELPER]: { acl: "fails" } },
            { [folder]: { kind: "link" } },
            { [folder]: { kind: "file" } },
            { [folder]: { uid: 501 } },
            { "/Library": { mode: 0o40775 } },
            { "/Library/PrivilegedHelperTools": { mode: 0o41777 } },
            { "/": { uid: 501 } },
            { "/": { acl: "drwxr-xr-x root\n 0: group:everyone allow add_file\n" } },
        ];
        for (const change of wrong) {
            await expect(
                onlyRootChanges(MACOS_HELPER, lookAt(change)),
                JSON.stringify(change),
            ).resolves.toBe(false);
        }
        await expect(onlyRootChanges("relative/update.sh", lookAt({}))).resolves.toBe(false);
    });

    it("never prompts unless the helper passes", async () => {
        const start = vi.fn();
        const launched = launchMacos(
            LAUNCHER,
            start as unknown as typeof spawn,
            lookAt({ "/": { uid: 501 } }),
        );
        await expect(launched(COPY, LISTED)).resolves.toBe("failed");
        expect(start).not.toHaveBeenCalled();
        // Nor with arguments it refuses, whatever the helper.
        const refused = launchMacos(LAUNCHER, start as unknown as typeof spawn, lookAt({}));
        await expect(refused(`${COPY}\n`, LISTED)).resolves.toBe("failed");
        expect(start).not.toHaveBeenCalled();
    });

    it("runs the launcher and reads it as on Windows", async () => {
        for (const [ending, outcome] of [
            ["started", "started"],
            [2, "cancelled"],
            [1, "failed"],
        ] as const) {
            const child = Object.assign(new EventEmitter(), {
                stdout: Object.assign(new EventEmitter(), { destroy: vi.fn() }),
                unref: vi.fn(),
            });
            const start = vi.fn(() => child);
            const launched = launchMacos(
                LAUNCHER,
                start as unknown as typeof spawn,
                lookAt({}),
            )(COPY, LISTED);
            await vi.waitFor(() => expect(start).toHaveBeenCalled());
            const expected = macosLaunch(COPY, LISTED, LAUNCHER);
            expect(start).toHaveBeenCalledWith(expected?.file, expected?.args, {
                ...expected?.options,
                env: expected?.env,
            });
            if (ending === "started") {
                child.stdout.emit("data", "started\n");
            } else {
                child.emit("close", ending);
            }
            await expect(launched).resolves.toBe(outcome);
        }
    });
});

// The script itself, in a real /bin/sh, with stand-ins for osascript and open:
// no prompt is ever raised and nothing is installed.
describe.runIf(process.platform !== "win32")("the macOS launcher script, run for real", () => {
    let root: string;
    let run: string;
    let copy: string;
    let app: string;
    beforeEach(async () => {
        root = await mkdtemp(join(tmpdir(), "upd-macos-"));
        run = join(root, `run-it's "q" $(touch pwned) \`touch pwned2\``);
        mkdirSync(run);
        copy = join(run, "ubc-vpn 0.2.0.pkg");
        writeFileSync(copy, "a stand-in, never installed");
        const program = join(root, "UBC VPN.app", "Contents", "MacOS");
        mkdirSync(program, { recursive: true });
        app = join(program, "UBC VPN");
        writeFileSync(app, "");
        chmodSync(app, 0o755);
    });
    afterEach(async () => {
        await rm(root, { recursive: true, force: true });
    });

    /** A stand-in program that records its arguments, one per line, and does `then`. */
    function standIn(name: string, then: string): string {
        const path = join(root, name);
        writeFileSync(
            path,
            `#!/bin/sh\nfor a in "$@"; do printf '%s\\n' "$a"; done > '${path}.args'\n${then}\n`,
        );
        chmodSync(path, 0o755);
        return path;
    }

    function launch(said: string, openWorks = true) {
        const osascript = standIn("osascript", said);
        const open = standIn("open", openWorks ? "exit 0" : "exit 1");
        const script = macosScript({
            osascript,
            open,
            tell: `printf told > '${join(root, "told")}'`,
            limitMs: 1000,
            fallbackMs: 1000,
            appWaitMs: 1000,
            quitMs: 1000,
        });
        // Process IDs no system gives out, so nothing is waited for.
        const given = macosLaunch(copy, LISTED, { ...LAUNCHER, app, pid: 999_999 }, script);
        if (given === null) {
            throw new Error("refused");
        }
        const result = spawnSync(given.file, given.args, {
            cwd: root,
            env: given.env,
            encoding: "utf8",
            timeout: 20_000,
        });
        return { result, osascript, open };
    }

    it("says cancelled for AppleScript's -128, and failed for any other error", () => {
        expect(launch("echo 'error -128'").result.status).toBe(2);
        expect(launch("echo 'error -128'").result.stdout).toBe("");
        expect(launch("echo 'error -60005'").result.status).toBe(1);
        expect(launch("echo 'error -1280'").result.status).toBe(1);
        expect(launch("exit 1").result.status).toBe(1);
        expect(launch("echo nonsense").result.status).toBe(1);
        // Nothing was started, and the copy is still there for the app to remove.
        expect(existsSync(join(root, "open.args"))).toBe(false);
        expect(existsSync(copy)).toBe(true);
    });

    it("passes the values intact, starts the app again and removes its copy", () => {
        const { result, osascript, open } = launch("echo 'started 999999999'");
        expect(result.status).toBe(0);
        expect(result.stdout).toBe("started\n");
        expect(readFileSync(`${osascript}.args`, "utf8")).toBe(
            `${["-e", ELEVATE, MACOS_HELPER, copy, "1234", LISTED.sha256, "999999", "0.2.0"].join("\n")}\n`,
        );
        expect(readFileSync(`${open}.args`, "utf8")).toBe(`-a\n${join(root, "UBC VPN.app")}\n`);
        expect(existsSync(run)).toBe(false);
        expect(existsSync(join(root, "told"))).toBe(false);
        // No value was ever read as shell.
        expect(existsSync(join(root, "pwned"))).toBe(false);
        expect(existsSync(join(root, "pwned2"))).toBe(false);
    });

    it("tells the user if the app cannot be started", () => {
        const { result } = launch("echo 'started 999999999'", false);
        expect(result.status).toBe(0);
        expect(readFileSync(join(root, "told"), "utf8")).toBe("told");
    });
});
