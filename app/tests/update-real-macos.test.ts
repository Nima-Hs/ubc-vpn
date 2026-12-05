// A real update on macOS, on a disposable CI runner only: from an installed app,
// through the launcher as the app starts it, the real root helper `update.sh`
// and `installer(8)`, to the new app started again. It installs packages as
// root and changes /Applications and /Library, so it runs only in the "update
// end to end (macos)" job of .github/workflows/installer-macos.yml, which sets
// the variable below on a GitHub runner. Everywhere else it is skipped.
//
// What it shows: the helper is one only root can change, as the app checks
// before the prompt; the launcher outlives an Electron parent; the helper
// waits for the app to quit, copies and checks the package as root, and
// installs it; the launcher starts the new app with `open -a`; and the new app
// finds its note. Those builds carry a throwaway key, made in that job and
// thrown away, because a build with the placeholder never reads a note.
//
// What it cannot show: the real administrator prompt, which nobody is there to
// answer. The production launcher runs with a stand-in for `osascript` that
// does what the fixed AppleScript does once the prompt is approved, with
// `sudo -n` in place of the prompt: the same command, the same arguments, in
// the background, and "started <pid>". Not a real signed list, or the
// download. `installUpdate`, `stageInstaller` and the IPC: the note and the
// copy are made here, and the app is told to quit by this test, as the app
// tells itself. No connection is brought back: the note names a made-up
// profile, so only `profile_gone` runs.

import { execFileSync, spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
    chmodSync,
    copyFileSync,
    existsSync,
    mkdirSync,
    readFileSync,
    statSync,
    writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { basename, join, resolve } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { MACOS_HELPER, macosLaunch, macosScript, onlyRootChanges } from "../src/main/update/macos";
import { leaveNote, RESUME_NOTE } from "../src/main/update/resume";

const REAL =
    process.env.UBC_VPN_TEST_REAL_UPDATE === "1" &&
    process.env.GITHUB_ACTIONS === "true" &&
    process.platform === "darwin";
const BUNDLE = "/Applications/UBC VPN.app";
const PROGRAM = `${BUNDLE}/Contents/MacOS/UBC VPN`;
const PACKAGE_ID = "io.github.nima-hs.ubc-vpn";
const MADE_UP_PROFILE = "0123456789abcdef0123456789abcdef";

const pkgVersion = (): string =>
    spawnSync("pkgutil", ["--pkg-info", PACKAGE_ID], { encoding: "utf8" }).stdout.match(
        /^version: (.*)$/m,
    )?.[1] ?? "";

const appVersion = (): string =>
    spawnSync(
        "/usr/libexec/PlistBuddy",
        ["-c", "Print :CFBundleShortVersionString", `${BUNDLE}/Contents/Info.plist`],
        { encoding: "utf8" },
    ).stdout.trim();

/** The app's main process: by its exact name, so not its helpers. */
const appProcesses = (): number[] =>
    spawnSync("pgrep", ["-x", "UBC VPN"], { encoding: "utf8" })
        .stdout.split("\n")
        .filter((line) => /^\d+$/.test(line))
        .map(Number);

describe.runIf(REAL)("a real update on a macOS runner", () => {
    // The app it started outlives the test otherwise, and can hold up the job.
    afterAll(() => {
        spawnSync("pkill", ["-x", "UBC VPN"], { stdio: "ignore" });
    });

    it("installs through the root helper, starts the new app, and the new app finds its note", async () => {
        const installer = process.env.UBC_VPN_TEST_NEW_INSTALLER as string;
        const version = process.env.UBC_VPN_TEST_NEW_VERSION as string;
        expect(existsSync(installer)).toBe(true);
        expect(pkgVersion()).not.toBe(version);
        expect(appVersion()).not.toBe(version);
        // What the app checks before it shows the prompt, on the real disk.
        await expect(onlyRootChanges(MACOS_HELPER)).resolves.toBe(true);

        // The old app, running, as it is when the user presses the button.
        spawn(PROGRAM, [], { detached: true, stdio: "ignore" }).unref();
        await expect.poll(() => appProcesses().length, { timeout: 30_000 }).toBe(1);
        const [pid] = appProcesses();
        await new Promise((done) => setTimeout(done, 10_000));

        const folder = join(homedir(), "Library", "Caches", "UBC VPN", "updates");
        const run = join(folder, "run-end-to-end");
        mkdirSync(run, { recursive: true });
        const copy = join(run, basename(installer));
        copyFileSync(installer, copy);
        const bytes = readFileSync(copy);
        // A profile that does not exist: the note is used up, and no login starts.
        await leaveNote(folder, {
            target: version,
            at: Date.now(),
            connected: true,
            profile: MADE_UP_PROFILE,
        });

        // The approved prompt, in place of osascript: what the fixed AppleScript
        // runs, with `sudo -n` for "with administrator privileges".
        const temp = process.env.RUNNER_TEMP as string;
        const approve = resolve(temp, "approve.sh");
        writeFileSync(
            approve,
            [
                "#!/bin/sh",
                '[ "$1" = -e ] && [ $# -eq 8 ] || { echo "error 0"; exit 0; }',
                "shift 2",
                '/usr/bin/sudo -n /usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin /bin/bash -p "$1" "$2" "$3" "$4" "$5" </dev/null >/dev/null 2>&1 &',
                'echo "started $!"',
                "",
            ].join("\n"),
        );
        chmodSync(approve, 0o755);
        const told = resolve(temp, "told");
        const launch = macosLaunch(
            copy,
            {
                size: statSync(copy).size,
                sha256: createHash("sha256").update(bytes).digest("hex"),
                version,
            },
            { app: PROGRAM, pid: pid as number, env: process.env },
            macosScript({ osascript: approve, tell: `echo told > '${told}'` }),
        );
        expect(launch).not.toBeNull();
        const out = resolve(temp, "launched.json");
        const spec = resolve(temp, "launch.json");
        writeFileSync(spec, JSON.stringify({ ...launch, out }));
        const { ELECTRON_RUN_AS_NODE: _, ...clean } = process.env;
        const parent = spawn(
            resolve(
                __dirname,
                "../node_modules/electron/dist/Electron.app/Contents/MacOS/Electron",
            ),
            [resolve(__dirname, "update-launcher-parent.cjs")],
            { stdio: "ignore", env: { ...clean, UBC_VPN_TEST_LAUNCH: spec } },
        );
        await new Promise((done) => parent.on("close", done));
        expect(JSON.parse(readFileSync(out, "utf8")).outcome).toBe("started");

        // The app quits, as it does once the launcher says "started". The
        // helper has taken its user first: it waits a moment for that.
        await new Promise((done) => setTimeout(done, 5_000));
        process.kill(pid as number, "SIGTERM");

        // The new package installed, the new app running, its note used up
        // and the copy gone.
        await expect.poll(() => pkgVersion(), { timeout: 480_000, interval: 5_000 }).toBe(version);
        expect(appVersion()).toBe(version);
        await expect
            .poll(() => appProcesses().filter((one) => one !== pid).length, { timeout: 180_000 })
            .toBe(1);
        await expect
            .poll(() => existsSync(join(folder, RESUME_NOTE)), {
                timeout: 120_000,
                interval: 2_000,
            })
            .toBe(false);
        await expect.poll(() => existsSync(run), { timeout: 30_000 }).toBe(false);
        expect(existsSync(told)).toBe(false);
        // The helper's own folders are gone.
        const left = execFileSync(
            "sudo",
            [
                "-n",
                "find",
                "/Library/Application Support/UBC VPN",
                "-maxdepth",
                "1",
                "-name",
                "update.*",
            ],
            { encoding: "utf8" },
        );
        expect(left.trim()).toBe("");
    }, 720_000);
});
