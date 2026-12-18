// "Restart to update" on Linux, without any prompt: which package the app
// asks for, the arguments checked and passed as they are, the root script's
// ownership checked with stand-ins, and the launcher script run for real only
// where /bin/sh is, with a stand-in for pkexec in the test's own folder.
// Nothing is ever elevated.

import { type spawn, spawnSync } from "node:child_process";
import { EventEmitter } from "node:events";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { launcherFor } from "../src/main/update/install";
import {
    hasPkexec,
    installedPackage,
    LINUX_HELPER,
    launchLinux,
    linuxArguments,
    linuxLaunch,
    linuxScript,
    needsOtherPackages,
    PKEXEC,
    productionLinuxScript,
} from "../src/main/update/linux";
import { type Look, onlyRootChanges } from "../src/main/update/macos";
import { updatePlatform } from "../src/main/update/updater";

const LISTED = { size: 1234, sha256: "ab".repeat(32), version: "0.2.0" };
const COPY = "/home/someone/.cache/ubc-vpn/updates/run-x1/ubc-vpn_0.2.0_amd64.deb";
const APP = "/opt/UBC VPN/ubc-vpn-app";
const LAUNCHER = {
    app: APP,
    pid: 4242,
    env: {
        PATH: "/made-up",
        HOME: "/home/someone",
        USER: "someone",
        LOGNAME: "someone",
        DISPLAY: ":0",
        WAYLAND_DISPLAY: "wayland-0",
        XDG_RUNTIME_DIR: "/run/user/1000",
        DBUS_SESSION_BUS_ADDRESS: "unix:path=/run/user/1000/bus",
        ELECTRON_RUN_AS_NODE: "1",
        LD_PRELOAD: "/tmp/evil.so",
        NODE_OPTIONS: "--require /tmp/evil.js",
    },
};

describe("which package the app asks for", () => {
    type Said = { status: number | null; stdout: string } | "throws";
    function asking(deb: Said, rpm: Said) {
        return vi.fn((file: string, _args: string[]) => {
            const said = file === "/usr/bin/dpkg-query" ? deb : rpm;
            if (said === "throws") {
                throw new Error("ENOENT");
            }
            return said;
        });
    }
    const installed = { status: 0, stdout: "installed" };
    const missing = { status: 1, stdout: "" };

    it("asks dpkg and rpm by their full paths, for the package by name", () => {
        const ask = asking(installed, missing);
        expect(installedPackage(ask)).toBe("deb");
        expect(ask.mock.calls.map(([file, args]) => [file, args])).toEqual([
            ["/usr/bin/dpkg-query", ["--show", `--showformat=\${db:Status-Status}`, "ubc-vpn"]],
            ["/usr/bin/rpm", ["--query", "--quiet", "ubc-vpn"]],
        ]);
        expect(installedPackage(asking(missing, { status: 0, stdout: "" }))).toBe("rpm");
        expect(installedPackage(asking("throws", { status: 0, stdout: "" }))).toBe("rpm");
    });

    it("names no package unless exactly one database holds it, installed", () => {
        for (const [deb, rpm] of [
            [missing, missing],
            [installed, { status: 0, stdout: "" }],
            ["throws", "throws"],
            [{ status: 0, stdout: "config-files" }, missing],
            [{ status: 0, stdout: "half-installed" }, missing],
            [{ status: null, stdout: "installed" }, missing],
            [missing, { status: null, stdout: "" }],
        ] as [Said, Said][]) {
            expect(installedPackage(asking(deb, rpm)), JSON.stringify([deb, rpm])).toBeNull();
        }
    });

    it("tells a .deb that needs other packages, by Depends and Pre-Depends", () => {
        // What the new .deb says of each field; the version installed says
        // "libc6 (>= 2.34), zlib1g" and nothing first.
        const fields = (depends: string, pre: string) =>
            vi.fn((file: string, args: string[]) => {
                const deb = file === "/usr/bin/dpkg-deb";
                const first = (deb ? args[2] : args[1])?.includes("Pre-Depends");
                const installed = first ? "" : "libc6 (>= 2.34), zlib1g";
                return { status: 0, stdout: deb ? (first ? pre : depends) : installed };
            });
        const ask = fields("libc6 (>= 2.34), zlib1g", "");
        expect(needsOtherPackages(COPY, ask)).toBe(false);
        expect(ask.mock.calls.map(([file, args]) => [file, args])).toEqual([
            ["/usr/bin/dpkg-deb", ["--field", COPY, "Depends"]],
            ["/usr/bin/dpkg-query", ["--show", `--showformat=\${Depends}`, "ubc-vpn"]],
            ["/usr/bin/dpkg-deb", ["--field", COPY, "Pre-Depends"]],
            ["/usr/bin/dpkg-query", ["--show", `--showformat=\${Pre-Depends}`, "ubc-vpn"]],
        ]);
        expect(needsOtherPackages(COPY, fields("libc6 (>=2.34),\n zlib1g", ""))).toBe(false);
        expect(needsOtherPackages(COPY, fields("libc6 (>= 2.34), zlib1g, libnew1", ""))).toBe(true);
        expect(needsOtherPackages(COPY, fields("libc6 (>= 2.34), zlib1g", "libfirst1"))).toBe(true);
        // A .rpm is rpm's to check, and a tool that cannot answer leaves it to the root script.
        expect(needsOtherPackages(COPY.replace(/deb$/, "rpm"), fields("other", ""))).toBe(false);
        expect(needsOtherPackages(COPY, () => ({ status: 2, stdout: "" }))).toBe(false);
        expect(
            needsOtherPackages(COPY, () => {
                throw new Error("ENOENT");
            }),
        ).toBe(false);
    });

    it("asks whether pkexec is there to run, by its full path", () => {
        const access = vi.fn();
        expect(hasPkexec(access)).toBe(true);
        expect(access).toHaveBeenCalledWith("/usr/bin/pkexec", 1);
        expect(
            hasPkexec(() => {
                throw new Error("ENOENT");
            }),
        ).toBe(false);
    });

    it("names the list's entry for that package, and none without one", () => {
        expect(updatePlatform("linux", "x64", "deb")).toBe("linux-x64-deb");
        expect(updatePlatform("linux", "x64", "rpm")).toBe("linux-x64-rpm");
        expect(updatePlatform("linux", "x64", null)).toBeNull();
        expect(updatePlatform("linux", "x64")).toBeNull();
        expect(updatePlatform("linux", "arm64", "deb")).toBeNull();
        // Only Linux reads it.
        expect(updatePlatform("darwin", "arm64", "deb")).toBe("macos-arm64");
        expect(updatePlatform("win32", "x64", "rpm")).toBe("windows-x64");
    });
});

describe("the Linux launcher's arguments", () => {
    it("passes every value as its own argument, in the root script's order", () => {
        expect(linuxArguments(COPY, LISTED, LAUNCHER)).toEqual([
            LINUX_HELPER,
            COPY,
            "1234",
            LISTED.sha256,
            "4242",
            APP,
        ]);
        const rpm = COPY.replace("ubc-vpn_0.2.0_amd64.deb", "ubc-vpn-0.2.0.x86_64.rpm");
        expect(linuxArguments(rpm, LISTED, LAUNCHER)?.[1]).toBe(rpm);
    });

    it("keeps quotes, spaces and $() in a path as plain text, never in a script", () => {
        const hostile = `/home/a b/run-it's "q" $(touch pwned) \`id\`; rm -rf ~/x.deb`;
        const launch = linuxLaunch(hostile, LISTED, LAUNCHER);
        expect(launch?.args.slice(0, 4)).toEqual([
            "-c",
            productionLinuxScript(),
            "ubc-vpn-update",
            LINUX_HELPER,
        ]);
        expect(launch?.args[4]).toBe(hostile);
        expect(productionLinuxScript()).not.toContain("pwned");
    });

    it("refuses anything not shaped as the app makes it", () => {
        const refused: [string, typeof LISTED, Partial<typeof LAUNCHER & { helper: string }>][] = [
            [`${COPY.slice(0, -4)}\n.deb`, LISTED, {}],
            [`${COPY.slice(0, -4)}\u0000.deb`, LISTED, {}],
            ["run-x1/ubc-vpn.deb", LISTED, {}],
            ["/home/someone/run-x1/../ubc-vpn.deb", LISTED, {}],
            ["/home/someone/run-x1/./ubc-vpn.deb", LISTED, {}],
            ["/home/someone/run-x1/ubc-vpn.pkg", LISTED, {}],
            ["/home/someone/run-x1/ubc-vpn.deb.sh", LISTED, {}],
            ["/home/someone/other/ubc-vpn.deb", LISTED, {}],
            [COPY, { ...LISTED, size: 0 }, {}],
            [COPY, { ...LISTED, size: 1.5 }, {}],
            [COPY, { ...LISTED, size: 512 * 1024 * 1024 + 1 }, {}],
            [COPY, { ...LISTED, sha256: "AB".repeat(32) }, {}],
            [COPY, { ...LISTED, sha256: "ab".repeat(31) }, {}],
            [COPY, LISTED, { pid: 1 }],
            [COPY, LISTED, { pid: 0 }],
            [COPY, LISTED, { pid: 4_194_305 }],
            [COPY, LISTED, { pid: 42.5 }],
            [COPY, LISTED, { app: "ubc-vpn-app" }],
            [COPY, LISTED, { app: "/opt/UBC VPN/../x" }],
            [COPY, LISTED, { helper: "update.sh" }],
            [COPY, LISTED, { helper: "/opt/UBC VPN/resources/bin/update.sh\n" }],
        ];
        for (const [path, listed, change] of refused) {
            expect(
                linuxArguments(path, listed, { ...LAUNCHER, ...change }),
                JSON.stringify([path, listed, change]),
            ).toBeNull();
            expect(linuxLaunch(path, listed, { ...LAUNCHER, ...change })).toBeNull();
        }
    });

    it("starts the launcher on its own, with only what a desktop app needs", () => {
        const launch = linuxLaunch(COPY, LISTED, LAUNCHER);
        expect(launch?.file).toBe("/bin/sh");
        expect(launch?.options).toEqual({
            cwd: "/",
            detached: true,
            stdio: ["ignore", "pipe", "ignore"],
        });
        expect(launch?.env).toEqual({
            PATH: "/usr/bin:/bin",
            HOME: "/home/someone",
            USER: "someone",
            LOGNAME: "someone",
            DISPLAY: ":0",
            WAYLAND_DISPLAY: "wayland-0",
            XDG_RUNTIME_DIR: "/run/user/1000",
            DBUS_SESSION_BUS_ADDRESS: "unix:path=/run/user/1000/bus",
        });
    });

    it("runs pkexec by its full path, without its text agent", () => {
        expect(PKEXEC).toBe("/usr/bin/pkexec");
        expect(productionLinuxScript()).toContain(
            '( /usr/bin/pkexec --disable-internal-agent "$1" "$2" "$3" "$4" "$5" ',
        );
    });
});

/** A look at a made-up disk where the root script and every folder above it are root's alone. */
function lookAt(change: Record<string, { uid?: number; mode?: number; kind?: string }>) {
    const lstat = vi.fn(async (path: string) => {
        const one = change[path] ?? {};
        if (one.kind === "missing") {
            throw new Error("ENOENT");
        }
        const kind = one.kind ?? (path === LINUX_HELPER ? "file" : "dir");
        return {
            uid: one.uid ?? 0,
            mode: one.mode ?? (kind === "file" ? 0o100755 : 0o40755),
            isFile: () => kind === "file",
            isDirectory: () => kind === "dir",
            isSymbolicLink: () => kind === "link",
        };
    });
    return { lstat, acl: async () => "" } satisfies Look;
}

describe("the root script's ownership, before any prompt", () => {
    it("accepts a script only root can change, checking every folder up to /", async () => {
        const look = lookAt({});
        await expect(onlyRootChanges(LINUX_HELPER, look)).resolves.toBe(true);
        expect(look.lstat.mock.calls.map(([path]) => path)).toEqual([
            LINUX_HELPER,
            "/opt/UBC VPN/resources/bin",
            "/opt/UBC VPN/resources",
            "/opt/UBC VPN",
            "/opt",
            "/",
        ]);
    });

    it("fails closed on anything else", async () => {
        const wrong = [
            { [LINUX_HELPER]: { kind: "missing" } },
            { [LINUX_HELPER]: { kind: "link" } },
            { [LINUX_HELPER]: { kind: "dir" } },
            { [LINUX_HELPER]: { uid: 1000 } },
            { [LINUX_HELPER]: { mode: 0o100775 } },
            { [LINUX_HELPER]: { mode: 0o100757 } },
            { "/opt/UBC VPN/resources/bin": { kind: "link" } },
            { "/opt/UBC VPN/resources/bin": { uid: 1000 } },
            { "/opt/UBC VPN": { mode: 0o40775 } },
            // GitHub's runner image leaves /opt open to everyone.
            { "/opt": { mode: 0o40777 } },
            { "/": { uid: 1000 } },
        ];
        for (const change of wrong) {
            await expect(
                onlyRootChanges(LINUX_HELPER, lookAt(change)),
                JSON.stringify(change),
            ).resolves.toBe(false);
        }
    });

    it("says to install by hand, without a prompt, a .deb that needs other packages", async () => {
        const start = vi.fn();
        const ask = vi.fn((file: string, args: string[]) => ({
            status: 0,
            stdout:
                file === "/usr/bin/dpkg-deb" && args[2] === "Depends" ? "libc6, libnew1" : "libc6",
        }));
        const launched = launchLinux(LAUNCHER, start as unknown as typeof spawn, lookAt({}), ask);
        await expect(launched(COPY, LISTED)).resolves.toBe("by_hand");
        expect(start).not.toHaveBeenCalled();
    });

    it("never prompts unless the script passes", async () => {
        const start = vi.fn();
        const launched = launchLinux(
            LAUNCHER,
            start as unknown as typeof spawn,
            lookAt({ "/opt": { mode: 0o40777 } }),
        );
        await expect(launched(COPY, LISTED)).resolves.toBe("failed");
        expect(start).not.toHaveBeenCalled();
        // Nor with arguments it refuses, whatever the script.
        const refused = launchLinux(LAUNCHER, start as unknown as typeof spawn, lookAt({}));
        await expect(refused(`${COPY}\n`, LISTED)).resolves.toBe("failed");
        expect(start).not.toHaveBeenCalled();
    });

    it("runs the launcher and reads it as on the other systems", async () => {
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
            const launched = launchLinux(
                LAUNCHER,
                start as unknown as typeof spawn,
                lookAt({}),
                () => ({ status: 0, stdout: "libc6" }),
            )(COPY, LISTED);
            await vi.waitFor(() => expect(start).toHaveBeenCalled());
            const expected = linuxLaunch(COPY, LISTED, LAUNCHER);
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

    it("is the launcher the app uses on Linux", async () => {
        // A copy it refuses, so nothing is ever started.
        const start = vi.fn();
        const launcher = launcherFor(
            "linux",
            { systemRoot: "", app: APP, pid: 4242, env: {} },
            start as unknown as typeof spawn,
        );
        await expect(launcher("x.deb", LISTED)).resolves.toBe("failed");
        expect(start).not.toHaveBeenCalled();
    });
});

// The script itself, in a real /bin/sh, with a stand-in for pkexec: no prompt
// is ever raised and nothing is installed.
describe.runIf(process.platform !== "win32")("the Linux launcher script, run for real", () => {
    let root: string;
    let run: string;
    let copy: string;
    let app: string;
    beforeEach(async () => {
        root = await mkdtemp(join(tmpdir(), "upd-linux-"));
        run = join(root, `run-it's "q" $(touch pwned) \`touch pwned2\``);
        mkdirSync(run);
        copy = join(run, "ubc-vpn 0.2.0.deb");
        writeFileSync(copy, "a stand-in, never installed");
        app = join(root, "UBC VPN", "ubc-vpn-app");
        mkdirSync(join(root, "UBC VPN"));
        // The app, started again: it notes that it was.
        writeFileSync(app, `#!/bin/sh\n: > '${join(root, "restarted")}'\n`);
        chmodSync(app, 0o755);
    });
    afterEach(async () => {
        await rm(root, { recursive: true, force: true });
    });

    /** A stand-in pkexec that records its arguments, one per line, and does `then`. */
    function pkexec(then: string): string {
        const path = join(root, "pkexec");
        writeFileSync(
            path,
            `#!/bin/sh\nfor a in "$@"; do printf '%s\\n' "$a"; done > '${path}.args'\n${then}\n`,
        );
        chmodSync(path, 0o755);
        return path;
    }

    function launch(then: string, program = app) {
        const stand = pkexec(then);
        const script = linuxScript({
            pkexec: `'${stand}'`,
            tell: `printf told > '${join(root, "told")}'`,
            limitMs: 3000,
            appWaitMs: 1000,
            quitMs: 1000,
        });
        // A process ID Linux never gives out, so nothing is waited for.
        const given = linuxLaunch(
            copy,
            LISTED,
            { ...LAUNCHER, app: program, pid: 4_194_304 },
            script,
        );
        if (given === null) {
            throw new Error("refused");
        }
        const result = spawnSync(given.file, given.args, {
            cwd: root,
            env: given.env,
            encoding: "utf8",
            timeout: 20_000,
        });
        return { result, stand };
    }

    /** Waits for the started app, which runs in the background. */
    async function restarted(): Promise<boolean> {
        for (let tries = 0; tries < 50; tries++) {
            if (existsSync(join(root, "restarted"))) {
                return true;
            }
            await new Promise((done) => setTimeout(done, 100));
        }
        return false;
    }

    // The launcher looks for pkexec's answer once a second, so each run takes
    // a second or more: these tests get longer than vitest's 5 seconds.
    it("says cancelled for a dismissed prompt, and failed for any other end", () => {
        expect(launch("exit 126").result.status).toBe(2);
        expect(launch("exit 126").result.stdout).toBe("");
        expect(launch("exit 127").result.status).toBe(1);
        expect(launch("exit 1").result.status).toBe(1);
        expect(launch("exit 0").result.status).toBe(1);
        expect(launch("echo nonsense; exit 0").result.status).toBe(1);
        // Nothing was started, and the copy is still there for the app to remove.
        expect(existsSync(join(root, "restarted"))).toBe(false);
        expect(existsSync(copy)).toBe(true);
    }, 30_000);

    it("passes the values intact, starts the app again and removes its copy", async () => {
        const { result, stand } = launch("echo approved; exit 0");
        expect(result.status).toBe(0);
        expect(result.stdout).toBe("started\n");
        expect(readFileSync(`${stand}.args`, "utf8")).toBe(
            `${["--disable-internal-agent", LINUX_HELPER, copy, "1234", LISTED.sha256, "4194304"].join("\n")}\n`,
        );
        expect(await restarted()).toBe(true);
        expect(existsSync(run)).toBe(false);
        expect(existsSync(join(root, "told"))).toBe(false);
        // No value was ever read as shell.
        expect(existsSync(join(root, "pwned"))).toBe(false);
        expect(existsSync(join(root, "pwned2"))).toBe(false);
    }, 30_000);

    it("starts the app again even when the install failed", async () => {
        const { result } = launch("echo approved; exit 6");
        expect(result.status).toBe(0);
        expect(await restarted()).toBe(true);
        expect(existsSync(run)).toBe(false);
    }, 30_000);

    it("keeps its copy while the root script has not ended", async () => {
        const { result } = launch("echo approved; sleep 8");
        expect(result.status).toBe(0);
        expect(await restarted()).toBe(true);
        expect(existsSync(copy)).toBe(true);
    }, 30_000);

    it("tells the user if the app cannot be started", () => {
        const { result } = launch("echo approved; exit 0", join(root, "gone", "ubc-vpn-app"));
        expect(result.status).toBe(0);
        expect(readFileSync(join(root, "told"), "utf8")).toBe("told");
    }, 30_000);
});
