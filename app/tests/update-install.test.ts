// "Restart to update" with every step it takes passed in: no installer is ever
// started, no administrator prompt shown, and nothing outside a fresh temporary
// folder is touched. The launcher script is run for real only on Windows, without
// elevation, with stand-ins in that temporary folder.

import { type spawn, spawnSync } from "node:child_process";
import { EventEmitter } from "node:events";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import type { ActionResult, LinkState } from "@shared/api";
import type { InstallNotice } from "@shared/updates";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
    createInstall,
    disconnectAndWait,
    type InstallSteps,
    installUpdate,
    type Launched,
    launchedFrom,
    launcherFor,
    launcherScript,
    launchWindows,
    productionScript,
    restartToUpdate,
    SETUP_FALLBACK_MS,
    SETUP_LIMIT_MS,
    stageInstaller,
    tunnelDown,
    tunnelUp,
    whenDown,
    windowsLaunch,
} from "../src/main/update/install";
import { readNote } from "../src/main/update/resume";
import type { ReadyInstaller } from "../src/main/update/updater";
import { sha256 } from "./update-harness";
import {
    checkedScript,
    NO_MESSAGE,
    SETUP_START,
    testScript,
    withoutElevating,
} from "./update-launcher-guard";

const PROFILE = "0123456789abcdef0123456789abcdef";
const LISTED = { size: 1, sha256: "0".repeat(64), version: "0.2.0" };
const NOW = 1_800_000_000_000;
const installer = Buffer.from("a stand-in for the setup program, never run");
let folder: string;
let ready: ReadyInstaller;

beforeEach(async () => {
    folder = join(await mkdtemp(join(tmpdir(), "upd-install-")), "updates");
    await mkdir(folder);
    const name = "ubc-vpn-setup-0.2.0-x64.exe";
    const path = join(folder, name);
    await writeFile(path, installer);
    ready = {
        version: "0.2.0",
        path,
        entry: { platform: "windows-x64", name, size: installer.length, sha256: sha256(installer) },
    };
});
afterEach(async () => {
    await rm(dirname(folder), { recursive: true, force: true });
});

const runFolders = () => readdirSync(folder).filter((name) => name.startsWith("run-"));

/** The steps, recording what was done; `launched` is what starting the setup program comes to. */
function steps(
    options: { connected?: boolean; down?: "down" | "refused" | "late"; launched?: Launched } = {},
) {
    const done: string[] = [];
    const seen: {
        launchedPath?: string;
        launchedBytes?: Buffer;
        listed?: unknown;
        note?: unknown;
        late?: string | null;
        reconnected?: string | null;
    } = {};
    const given: InstallSteps = {
        folder,
        connected: () => options.connected ?? false,
        connectedProfile: () => PROFILE,
        disconnect: async () => {
            done.push("disconnect");
            return options.down ?? "down";
        },
        disconnectRanLate: (profile) => {
            done.push("watch");
            seen.late = profile;
        },
        launch: async (path, listed) => {
            done.push("launch");
            seen.launchedPath = path;
            seen.listed = listed;
            seen.launchedBytes = readFileSync(path);
            seen.note = await readNote(folder);
            return options.launched ?? "started";
        },
        reconnect: (profile) => {
            done.push("reconnect");
            seen.reconnected = profile;
        },
        quit: () => done.push("quit"),
        now: () => NOW,
    };
    return { given, done, seen };
}

describe("restart to update", () => {
    it("disconnects, runs a checked copy in a fresh folder, and quits", async () => {
        const { given, done, seen } = steps({ connected: true });
        await expect(installUpdate(ready, given)).resolves.toBeNull();
        expect(done).toEqual(["disconnect", "launch", "quit"]);
        // A copy, not the downloaded file: in a folder made for this run.
        expect(seen.launchedPath).not.toBe(ready.path);
        expect(dirname(seen.launchedPath ?? "")).toMatch(/[\\/]run-[^\\/]+$/);
        expect(dirname(dirname(seen.launchedPath ?? ""))).toBe(folder);
        expect(seen.launchedBytes).toEqual(installer);
        // What the list says of it, which the macOS helper checks again as root.
        expect(seen.listed).toMatchObject({
            size: installer.length,
            sha256: sha256(installer),
            version: "0.2.0",
        });
    });

    it("makes a new folder for every run", async () => {
        const first = await stageInstaller(ready.path, ready.entry, folder);
        const second = await stageInstaller(ready.path, ready.entry, folder);
        expect(dirname(first)).not.toBe(dirname(second));
        expect(readFileSync(second)).toEqual(installer);
    });

    it("leaves a note of the version, the time and the connection, before it runs", async () => {
        const { given, seen } = steps({ connected: true });
        await installUpdate(ready, given);
        expect(seen.note).toEqual({ target: "0.2.0", at: NOW, connected: true, profile: PROFILE });
    });

    it("leaves a note even with nothing to reconnect, to learn whether the update took", async () => {
        const { given, done, seen } = steps({ connected: false });
        await expect(installUpdate(ready, given)).resolves.toBeNull();
        expect(done).toEqual(["launch", "quit"]);
        expect(seen.note).toEqual({ target: "0.2.0", at: NOW, connected: false, profile: null });
    });

    it("runs nothing that changed since it was downloaded, and keeps no copy of it", async () => {
        const changed = Buffer.from(installer);
        changed[0] = (changed[0] ?? 0) ^ 1;
        await writeFile(ready.path, changed);
        const { given, done, seen } = steps({ connected: true });
        await expect(installUpdate(ready, given)).resolves.toBe("changed");
        expect(done).toEqual(["disconnect", "reconnect"]);
        expect(seen.reconnected).toBe(PROFILE);
        expect(runFolders()).toEqual([]);
        await expect(readNote(folder)).resolves.toBeNull();
    });

    it("runs nothing that grew or shrank since it was downloaded", async () => {
        for (const bytes of [Buffer.concat([installer, Buffer.from("x")]), installer.subarray(1)]) {
            await writeFile(ready.path, bytes);
            const { given, done } = steps();
            await expect(installUpdate(ready, given)).resolves.toBe("changed");
            expect(done).not.toContain("launch");
        }
    });

    it("when the prompt is cancelled, changes nothing and reconnects that profile", async () => {
        for (let round = 0; round < 3; round++) {
            const { given, done, seen } = steps({ connected: true, launched: "cancelled" });
            await expect(installUpdate(ready, given)).resolves.toBe("cancelled");
            expect(done).toEqual(["disconnect", "launch", "reconnect"]);
            expect(seen.reconnected).toBe(PROFILE);
        }
        // Nothing left on disk but the download, however many times.
        expect(existsSync(join(folder, "resume.json"))).toBe(false);
        expect(runFolders()).toEqual([]);
        expect(readFileSync(ready.path)).toEqual(installer);
    });

    it("says when the setup program could not be started, and cleans up", async () => {
        const { given, done } = steps({ connected: true, launched: "failed" });
        await expect(installUpdate(ready, given)).resolves.toBe("failed");
        expect(done).toEqual(["disconnect", "launch", "reconnect"]);
        expect(runFolders()).toEqual([]);
        const throwing = steps({ connected: false });
        throwing.given.launch = async () => {
            throw new Error("spawn failed");
        };
        await expect(installUpdate(ready, throwing.given)).resolves.toBe("failed");
        expect(throwing.done).toEqual([]);
        expect(runFolders()).toEqual([]);
    });

    it("keeps the copy once the setup program may be using it", async () => {
        const { given } = steps({ connected: false });
        await installUpdate(ready, given);
        expect(runFolders()).toHaveLength(1);
    });

    it("reconnects even when cleaning up fails", async () => {
        // A folder where the note should be can't be written: nothing starts.
        await mkdir(join(folder, "resume.json"));
        await writeFile(join(folder, "resume.json", "inside"), "x");
        const { given, done } = steps({ connected: true });
        await expect(installUpdate(ready, given)).resolves.toBe("failed");
        expect(done).toEqual(["disconnect", "reconnect"]);
    });

    it("installs nothing when the service refuses to disconnect, and touches nothing", async () => {
        const { given, done } = steps({ connected: true, down: "refused" });
        await expect(installUpdate(ready, given)).resolves.toBe("not_disconnected");
        expect(done).toEqual(["disconnect"]);
    });

    it("watches a disconnect that ran late, for that profile", async () => {
        const { given, done, seen } = steps({ connected: true, down: "late" });
        await expect(installUpdate(ready, given)).resolves.toBe("not_disconnected");
        expect(done).toEqual(["disconnect", "watch"]);
        expect(seen.late).toBe(PROFILE);
    });

    it("takes over a connection an earlier press took down late", async () => {
        const { given, seen, done } = steps({ connected: false });
        given.carried = { profile: "fedcba9876543210fedcba9876543210" };
        await installUpdate(ready, given);
        expect(done).toEqual(["disconnect", "launch", "quit"]);
        expect(seen.note).toMatchObject({
            connected: true,
            profile: "fedcba9876543210fedcba9876543210",
        });
    });
});

describe("one install at a time, and only of a ready update", () => {
    it("does nothing unless the updater hands over an installer", async () => {
        const { given, done } = steps();
        const ended: (InstallNotice | null)[] = [];
        await restartToUpdate(
            { beginInstall: () => null, endInstall: (n) => ended.push(n) },
            given,
        );
        expect(done).toEqual([]);
        expect(ended).toEqual([]);
    });

    it("tells the updater how it ended", async () => {
        const ended: (InstallNotice | null)[] = [];
        const updater = {
            beginInstall: () => ready,
            endInstall: (n: InstallNotice | null) => ended.push(n),
        };
        await restartToUpdate(updater, steps({ launched: "cancelled" }).given);
        await restartToUpdate(updater, steps().given);
        expect(ended).toEqual(["cancelled", null]);
    });

    it("does nothing in a copy that cannot update, which has no folder", async () => {
        const begin = vi.fn(() => ready);
        const makeSteps = vi.fn(() => steps().given);
        const updater = { beginInstall: begin, endInstall: () => {}, folder: () => null };
        await createInstall(updater, makeSteps, () => () => {})();
        expect(makeSteps).not.toHaveBeenCalled();
        expect(begin).not.toHaveBeenCalled();
        const able = { beginInstall: begin, endInstall: () => {}, folder: () => folder };
        await createInstall(able, makeSteps, () => () => {})();
        expect(makeSteps).toHaveBeenCalledWith(folder);
    });

    it("brings the connection back when a late disconnect finishes", async () => {
        const updater = { beginInstall: () => ready, endInstall: () => {}, folder: () => folder };
        const first = steps({ connected: true, down: "late" });
        let finished = () => {};
        const install = createInstall(
            updater,
            () => first.given,
            (then) => {
                finished = then;
                return () => {};
            },
        );
        await install();
        expect(first.done).toEqual(["disconnect"]);
        finished();
        expect(first.done).toEqual(["disconnect", "reconnect"]);
        expect(first.seen.reconnected).toBe(PROFILE);
    });

    it("stops watching at a second press, which takes that connection over", async () => {
        const updater = { beginInstall: () => ready, endInstall: () => {}, folder: () => folder };
        const first = steps({ connected: true, down: "late" });
        const second = steps({ connected: false });
        const given = [first.given, second.given];
        const stop = vi.fn();
        let finished = () => {};
        const install = createInstall(
            updater,
            () => given.shift() as InstallSteps,
            (then) => {
                finished = then;
                return stop;
            },
        );
        await install();
        expect(stop).not.toHaveBeenCalled();
        await install();
        expect(stop).toHaveBeenCalledTimes(1);
        expect(second.done).toEqual(["disconnect", "launch", "quit"]);
        expect(second.seen.note).toMatchObject({ connected: true, profile: PROFILE });
        // And a third has nothing to take over.
        expect(first.done).not.toContain("reconnect");
        void finished;
    });
});

const LAUNCHER = {
    systemRoot: "C:\\Windows",
    app: "C:\\Program Files\\UBC VPN\\UBC VPN.exe",
    pid: 4242,
    env: {
        PATH: "C:\\made-up",
        USERPROFILE: "C:\\Users\\someone",
        LOCALAPPDATA: "C:\\Users\\someone\\AppData\\Local",
        ELECTRON_RUN_AS_NODE: "1",
        NODE_OPTIONS: "--inspect",
        UBC_VPN_DEV: "1",
    },
};

describe("how the setup program is started on Windows", () => {
    const script = productionScript();

    it("asks for elevation, silently, with no relaunch left to the setup program", () => {
        expect(script).toContain("$start.Verb = 'runas'");
        expect(script).toContain("$start.UseShellExecute = $true");
        expect(script).toContain("$start.Arguments = '/S --updated'");
        expect(script).not.toContain("--force-run");
        expect(script).toContain("[System.Diagnostics.Process]::Start($start)");
    });

    it("gives paths only through the environment", () => {
        const path = "C:\\Users\\someone\\AppData\\Local\\UBC VPN\\updates\\run-x\\a'b;$(c).exe";
        const { file, args, env } = windowsLaunch(path, LAUNCHER);
        expect(file).toBe(
            join("C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
        );
        expect(args.join(" ")).not.toContain(path);
        expect(args.join(" ")).not.toContain(LAUNCHER.app);
        expect(args).toContain("-NoProfile");
        expect(env.UBC_VPN_INSTALLER).toBe(path);
        expect(env.UBC_VPN_APP).toBe(LAUNCHER.app);
        expect(env.UBC_VPN_APP_PID).toBe("4242");
        expect(env.SystemRoot).toBe("C:\\Windows");
    });

    it("passes on what Windows programs need, and nothing of Electron's or the app's", () => {
        const { env } = windowsLaunch("x.exe", LAUNCHER);
        expect(env).toMatchObject({ PATH: "C:\\made-up", USERPROFILE: "C:\\Users\\someone" });
        for (const name of ["ELECTRON_RUN_AS_NODE", "NODE_OPTIONS", "UBC_VPN_DEV"]) {
            expect(env, name).not.toHaveProperty(name);
        }
    });

    it("reads exit 2 as the prompt cancelled, anything else as failed", () => {
        expect(launchedFrom(2)).toBe("cancelled");
        for (const code of [0, 1, 3, null]) {
            expect(launchedFrom(code)).toBe("failed");
        }
    });

    function fakeSpawn() {
        const child = Object.assign(new EventEmitter(), {
            stdout: Object.assign(new EventEmitter(), { destroy: vi.fn() }),
            unref: vi.fn(),
        });
        const start = vi.fn(() => child);
        return { child, start: start as unknown as typeof spawn, calls: start };
    }

    it("runs the launcher with the real options, from the one place they are", async () => {
        const { child, start, calls } = fakeSpawn();
        const launched = launchWindows(LAUNCHER, start)("x.exe", LISTED);
        const [file, args, options] = calls.mock.calls[0] as unknown as [
            string,
            string[],
            Record<string, unknown>,
        ];
        const expected = windowsLaunch("x.exe", LAUNCHER);
        expect([file, args]).toEqual([expected.file, expected.args]);
        expect(options).toEqual({ ...expected.options, env: expected.env });
        // PowerShell started detached exits at once and runs nothing.
        expect(options).not.toHaveProperty("detached");
        child.stdout.emit("data", "started\r\n");
        await expect(launched).resolves.toBe("started");
        expect(child.unref).toHaveBeenCalled();
        expect(child.stdout.destroy).toHaveBeenCalled();
    });

    it("waits as long as the prompt does, then reads how the launcher ended", async () => {
        for (const [code, outcome] of [
            [2, "cancelled"],
            [1, "failed"],
        ] as const) {
            const { child, start } = fakeSpawn();
            const launched = launchWindows(LAUNCHER, start)("x.exe", LISTED);
            child.emit("close", code);
            await expect(launched).resolves.toBe(outcome);
        }
        const { child, start } = fakeSpawn();
        const launched = launchWindows(LAUNCHER, start)("x.exe", LISTED);
        child.emit("error", new Error("no such program"));
        await expect(launched).resolves.toBe("failed");
    });

    it("uses that launcher only on Windows", async () => {
        const windows = fakeSpawn();
        void launcherFor("win32", LAUNCHER, windows.start)("x.exe", LISTED);
        expect(windows.calls).toHaveBeenCalledTimes(1);
        for (const platform of ["darwin", "linux"] as const) {
            const other = fakeSpawn();
            await expect(
                launcherFor(platform, LAUNCHER, other.start)("x.exe", LISTED),
            ).resolves.toBe("failed");
            expect(other.calls).not.toHaveBeenCalled();
        }
    });
});

// The script itself, in real PowerShell. Never elevated: the verb is taken out or
// the start is replaced, and every path is a stand-in in the test's own folder.
describe.runIf(process.platform === "win32")("the launcher script, run for real", () => {
    const POWERSHELL = windowsLaunch("x", { ...LAUNCHER, env: process.env });

    function runScript(script: string, env: Record<string, string>) {
        const result = spawnSync(
            POWERSHELL.file,
            ["-NoProfile", "-NonInteractive", "-Command", checkedScript(script)],
            {
                env: { SystemRoot: process.env.SystemRoot ?? "C:\\Windows", ...env },
                encoding: "utf8",
                windowsHide: true,
                timeout: 60_000,
            },
        );
        return { code: result.status, out: result.stdout };
    }
    const START = SETUP_START;
    const throwing = (code: number) =>
        `throw ([System.Management.Automation.MethodInvocationException]::new('made up', [System.ComponentModel.Win32Exception]::new(${code})))`;

    it("reads the Windows error 1223 as cancelled, and any other as failed", () => {
        expect(runScript(withoutElevating(throwing(1223)), {}).code).toBe(2);
        expect(runScript(withoutElevating(throwing(5)), {}).code).toBe(1);
    }, 60_000);

    it("finds the error code in the exception a failed start really throws", () => {
        // No verb and no such file, so no prompt can appear: Windows says error 2.
        const script = testScript({ verb: "", setupArgs: "", appArgs: "" });
        const env = { UBC_VPN_INSTALLER: join(folder, "no-such-file.exe") };
        expect(runScript(script, env).code).toBe(1);
        expect(runScript(script.replace("-eq 1223", "-eq 2"), env).code).toBe(2);
    }, 60_000);

    async function standIns(
        setupExit: number,
        change: {
            limitMs?: number;
            fallbackMs?: number;
            appWaitMs?: number;
            tell?: string;
            setupBody?: string;
        } = {},
    ) {
        const { setupBody = "", ...timing } = change;
        const run = join(folder, "run-standin");
        await mkdir(run);
        const setupMark = join(folder, "setup-ran");
        const appMark = join(folder, "app-ran");
        const setup = join(run, "setup.cmd");
        await writeFile(
            setup,
            `@echo off\r\necho ran> "${setupMark}"\r\n${setupBody}exit /b ${setupExit}\r\n`,
        );
        const app = join(folder, "app.mjs");
        await writeFile(
            app,
            `import { writeFileSync } from "node:fs";\nwriteFileSync(${JSON.stringify(appMark)}, String(Date.now()));\n`,
        );
        const script = testScript({ verb: "", setupArgs: "", appArgs: `"${app}"`, ...timing });
        const env = {
            UBC_VPN_INSTALLER: setup,
            UBC_VPN_APP: process.execPath,
            // No such process: nothing to wait for.
            UBC_VPN_APP_PID: "1",
        };
        return { script, env, run, setupMark, appMark };
    }

    it.each([0, 3])(
        "says started, waits for setup, starts the app once, and deletes its copy (setup exit %i)",
        async (exit) => {
            const { script, env, run, setupMark, appMark } = await standIns(exit);
            const { code, out } = runScript(script, env);
            expect(code).toBe(0);
            expect(out).toContain("started");
            expect(existsSync(setupMark)).toBe(true);
            await expect.poll(() => existsSync(appMark), { timeout: 15_000 }).toBe(true);
            expect(existsSync(run)).toBe(false);
        },
        60_000,
    );

    const WAIT = `$setup.WaitForExit(${SETUP_LIMIT_MS})`;

    it("waits as long as it should, and no longer, by default", () => {
        const production = productionScript();
        expect(production).toContain(WAIT);
        expect(production).toContain(`Sleep(${SETUP_FALLBACK_MS})`);
        expect(SETUP_LIMIT_MS).toBe(600_000);
        expect(SETUP_FALLBACK_MS).toBe(120_000);
    });

    it("still starts the app when the setup program cannot be waited for, after the fixed time", async () => {
        const { script, env, run, appMark } = await standIns(0, { fallbackMs: 3_000 });
        const broken = script.replace(WAIT, "$setup.NoSuchMethod()");
        expect(broken).not.toBe(script);
        const before = Date.now();
        const { code, out } = runScript(broken, env);
        expect(code).toBe(0);
        expect(out).toContain("started");
        expect(Date.now() - before).toBeGreaterThanOrEqual(3_000);
        await expect.poll(() => existsSync(appMark), { timeout: 15_000 }).toBe(true);
        // Setup may still be using its copy.
        expect(existsSync(run)).toBe(true);
    }, 60_000);

    it("still starts the app when there is no handle to wait on", async () => {
        const { script, env, appMark } = await standIns(0, { fallbackMs: 200 });
        const noHandle = script.replace(START, "$null");
        expect(noHandle).not.toBe(script);
        const { code, out } = runScript(noHandle, env);
        expect(code).toBe(0);
        expect(out).toContain("started");
        await expect.poll(() => existsSync(appMark), { timeout: 15_000 }).toBe(true);
    }, 60_000);

    it("still starts the app when the setup program is running at the limit, and keeps its copy", async () => {
        const { script, env, run, appMark } = await standIns(0, {
            limitMs: 200,
            setupBody: `"%SystemRoot%\\System32\\ping.exe" -n 4 127.0.0.1 >nul\r\n`,
        });
        const { code } = runScript(script, env);
        expect(code).toBe(0);
        await expect.poll(() => existsSync(appMark), { timeout: 15_000 }).toBe(true);
        expect(existsSync(run)).toBe(true);
        // Let the stand-in finish, so its folder can be removed.
        await new Promise((done) => setTimeout(done, 4_000));
    }, 60_000);

    it("tells the user when there is no app left to start", async () => {
        const told = join(folder, "told");
        const { script, env, appMark } = await standIns(3, {
            appWaitMs: 100,
            tell: `[System.IO.File]::WriteAllText('${told}', 'told')`,
        });
        const { code } = runScript(script, { ...env, UBC_VPN_APP: join(folder, "gone.exe") });
        expect(code).toBe(0);
        expect(existsSync(told)).toBe(true);
        expect(existsSync(appMark)).toBe(false);
    }, 60_000);

    it("tells the user nothing when the app starts", async () => {
        const told = join(folder, "told");
        const { script, env, appMark } = await standIns(0, {
            tell: `[System.IO.File]::WriteAllText('${told}', 'told')`,
        });
        runScript(script, env);
        await expect.poll(() => existsSync(appMark), { timeout: 15_000 }).toBe(true);
        expect(existsSync(told)).toBe(false);
    }, 60_000);

    it("has a message for the user in the production script", () => {
        expect(productionScript()).toContain("WScript.Shell).Popup('UBC VPN could not be started");
    });

    it("waits for the program file to arrive, if setup has moved it", async () => {
        const later = join(folder, "arrives.cmd");
        const { script, env, setupMark } = await standIns(0, { appWaitMs: 20_000 });
        const { spawn: start } = await import("node:child_process");
        const running = start(
            POWERSHELL.file,
            ["-NoProfile", "-NonInteractive", "-Command", checkedScript(script)],
            {
                env: {
                    SystemRoot: process.env.SystemRoot ?? "C:\\Windows",
                    ...env,
                    UBC_VPN_APP: later,
                },
                stdio: "ignore",
                windowsHide: true,
            },
        );
        const ended = new Promise((done) => running.on("close", done));
        await expect.poll(() => existsSync(setupMark), { timeout: 15_000 }).toBe(true);
        await new Promise((done) => setTimeout(done, 1_500));
        const arrived = join(folder, "arrived");
        await writeFile(later, `@echo off\r\necho ran> "${arrived}"\r\n`);
        await ended;
        await expect.poll(() => existsSync(arrived), { timeout: 15_000 }).toBe(true);
    }, 60_000);

    it("waits for the app to have quit before starting it again", async () => {
        const { script, env, appMark } = await standIns(0);
        const { spawn: start } = await import("node:child_process");
        const app = start(process.execPath, ["-e", "setTimeout(() => {}, 3000)"], {
            stdio: "ignore",
            windowsHide: true,
        });
        const gone = new Promise<number>((done) => app.on("close", () => done(Date.now())));
        const { code } = runScript(script, { ...env, UBC_VPN_APP_PID: String(app.pid) });
        expect(code).toBe(0);
        const quitAt = await gone;
        await expect.poll(() => existsSync(appMark), { timeout: 15_000 }).toBe(true);
        expect(Number(readFileSync(appMark, "utf8"))).toBeGreaterThanOrEqual(quitAt - 500);
    }, 60_000);
});

describe("what keeps the launcher's tests off the desktop", () => {
    it("refuses to run the production script, which can show a dialog and ask for rights", () => {
        expect(() => checkedScript(productionScript())).toThrow(/dialog/);
        expect(() => checkedScript(launcherScript({ tell: NO_MESSAGE }))).toThrow(/administrator/);
    });

    it("refuses anything that shows a dialog, however it is written", () => {
        for (const script of [
            "(New-Object -ComObject WScript.Shell)",
            "$shell.Popup('x')",
            "[System.Windows.MessageBox]::Show('x')",
            "[System.Windows.Forms.Application]::Run()",
            "Read-Host",
            "[Microsoft.VisualBasic.Interaction]::MsgBox('x')",
            "mshta vbscript:close()",
            "msg.exe * hello",
            "$form.ShowDialog()",
        ]) {
            expect(() => checkedScript(script), script).toThrow(/dialog/);
        }
    });

    it("refuses text that can elevate, however it is written", () => {
        for (const script of [
            `$start.Verb = 'runas'\n$setup = ${SETUP_START}`,
            "$start.Verb = 'RunAs'",
            '$start.Verb = "runas"',
            "Start-Process x.exe -Verb RunAs",
            "$other.Verb = 'RUNAS'",
        ]) {
            expect(() => checkedScript(script), script).toThrow(/administrator/);
        }
        expect(checkedScript(`$start.Verb = ''\n$setup = ${SETUP_START}`)).toContain(SETUP_START);
    });

    it("gives tests a script with no message, and with no elevated start left in it", () => {
        const plain = testScript({ verb: "" });
        expect(plain).not.toMatch(/WScript|Popup/);
        expect(plain).toContain(NO_MESSAGE);
        const replaced = withoutElevating("$null");
        expect(replaced).not.toMatch(/runas/i);
        expect(replaced).not.toContain(SETUP_START);
    });

    it("keeps the Electron parent from showing Electron's own error dialog", () => {
        const parent = readFileSync(join(__dirname, "update-launcher-parent.cjs"), "utf8");
        const handler = parent.indexOf('process.on("uncaughtException"');
        expect(handler).toBeGreaterThanOrEqual(0);
        expect(handler).toBeLessThan(parent.indexOf("require("));
        // And nothing throws out of its top level. Provoking an error while it loads
        // could show that dialog if this failed, so the test that does is CI's.
        const outer = /^try \{$/m.exec(parent);
        expect(outer).not.toBeNull();
        expect(outer?.index).toBeLessThan(parent.indexOf("require("));
        expect(parent).toMatch(/^\} catch \{\n {4}process\.exit\(1\);\n\}\n$/m);
    });

    it("still has the message and the elevated start in production", () => {
        const production = productionScript();
        expect(production).toContain("WScript.Shell).Popup('UBC VPN could not be started");
        expect(production).toContain("$start.Verb = 'runas'");
    });
});

describe("what counts as a connection to take down", () => {
    const up = (state: string): LinkState =>
        ({ link: "ready", conn: { state } }) as unknown as LinkState;

    it("is one that is up or on its way, and those come back afterwards", () => {
        expect(tunnelUp(up("connected"))).toBe(true);
        expect(tunnelUp(up("connecting"))).toBe(true);
        for (const state of ["disconnected", "disconnecting", "failed", "login_needed"]) {
            expect(tunnelUp(up(state)), state).toBe(false);
        }
        expect(tunnelUp({ link: "starting" })).toBe(false);
    });

    it("is gone only when the service says so", () => {
        for (const state of ["disconnected", "failed", "login_needed"]) {
            expect(tunnelDown(up(state)), state).toBe(true);
        }
        for (const state of ["connected", "connecting", "disconnecting"]) {
            expect(tunnelDown(up(state)), state).toBe(false);
        }
        expect(tunnelDown({ link: "unavailable", reason: "not_running" })).toBe(false);
    });
});

describe("disconnecting before an update", () => {
    function link(after: number | null, result: ActionResult = { ok: true }) {
        let disconnected = false;
        const listeners = new Set<() => void>();
        return {
            disconnect: async () => {
                if (after !== null) {
                    setTimeout(() => {
                        disconnected = true;
                        for (const listener of [...listeners]) {
                            listener();
                        }
                    }, after);
                }
                return result;
            },
            isDisconnected: () => disconnected,
            subscribe: (listener: () => void) => {
                listeners.add(listener);
                return () => listeners.delete(listener);
            },
            listeners,
        };
    }

    it("waits until the service says it is disconnected", async () => {
        const fake = link(20);
        await expect(disconnectAndWait(fake, 5_000)).resolves.toBe("down");
        expect(fake.listeners.size).toBe(0);
    });

    it("says it ran late after the limit", async () => {
        const fake = link(null);
        await expect(disconnectAndWait(fake, 50)).resolves.toBe("late");
        expect(fake.listeners.size).toBe(0);
    });

    it("does not wait out the limit when the service refuses at once", async () => {
        const fake = link(null, {
            ok: false,
            error: { kind: "service_unavailable" },
        });
        const started = Date.now();
        await expect(disconnectAndWait(fake, 5_000)).resolves.toBe("refused");
        expect(Date.now() - started).toBeLessThan(2_000);
    });

    it("notices a late disconnect finishing, within its limit, and only once", async () => {
        const fake = link(20);
        await fake.disconnect();
        const then = vi.fn();
        whenDown(fake, then, 5_000);
        await vi.waitFor(() => expect(then).toHaveBeenCalledTimes(1));
        expect(fake.listeners.size).toBe(0);
    });

    it("stops watching after that limit", async () => {
        const fake = link(null);
        const then = vi.fn();
        whenDown(fake, then, 20);
        await vi.waitFor(() => expect(fake.listeners.size).toBe(0));
        expect(then).not.toHaveBeenCalled();
    });
});
