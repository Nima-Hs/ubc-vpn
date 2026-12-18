// "Restart to update" on macOS: how the package is started. Everything before
// it (the download, the checks, the note, the disconnect) is the same code as on
// Windows, in install.ts. After one administrator prompt, a fixed helper that
// ships with the service, `update.sh`, runs as root: it waits for the app to
// quit, copies the package into a folder only root can write, checks its size
// and SHA-256 there against what the list says, and runs installer(8). A small
// launcher, run as the user, raises the prompt, outlives the app, waits for the
// helper and starts the app again.

import { execFile, spawn } from "node:child_process";
import type { Stats } from "node:fs";
import { lstat } from "node:fs/promises";
import { posix } from "node:path";
import { promisify } from "node:util";
import {
    APP_FILE_WAIT_MS,
    type Launcher,
    type ListedInstaller,
    NOT_STARTED,
    SETUP_FALLBACK_MS,
    SETUP_LIMIT_MS,
    STARTED_LINE,
    untilStarted,
} from "./install";
import { MAX_INSTALLER_BYTES } from "./list";

/** The root helper, put in the service's folder by the package. */
export const MACOS_HELPER = "/Library/PrivilegedHelperTools/io.github.nima-hs.ubc-vpn/update.sh";

/**
 * The AppleScript that raises the prompt. It is fixed: the helper and its
 * arguments (the package, its size, its SHA-256 and the app's process ID, in
 * the order the helper takes them) come as items 1 to 5 of `argv`, and each is
 * made one shell word with `quoted form of`. Item 6, the version, goes only into
 * the prompt's text, never into the command. Nothing is ever pasted into this
 * text. The helper is put in the background, so the prompt returns once it is
 * approved, with the helper's process ID. It always returns a line:
 * `started <pid>`, or `error <number>`, where -128 is the user's Cancel.
 */
export const ELEVATE = [
    "on run argv",
    '\tif (count of argv) is not 6 then return "error 0"',
    '\tset command to "/usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin /bin/bash -p"',
    "\trepeat with index from 1 to 5",
    '\t\tset command to command & " " & quoted form of (item index of argv)',
    "\tend repeat",
    '\tset command to command & " </dev/null >/dev/null 2>&1 & echo $!"',
    '\tset question to "UBC VPN wants to install version " & (item 6 of argv) & "."',
    "\ttry",
    "\t\tset helper to do shell script command with administrator privileges with prompt question",
    "\ton error errorText number errorNumber",
    '\t\treturn "error " & errorNumber',
    "\tend try",
    '\treturn "started " & helper',
    "end run",
].join("\n");

/**
 * How it tells the user if it cannot start the app. A function, not a constant:
 * install.ts and this file import each other, so nothing of install.ts is read
 * while this file loads.
 */
function tellUser(): string {
    return `/usr/bin/osascript -e 'display alert "UBC VPN" message "${NOT_STARTED}" as warning'`;
}

/** Whole seconds, for `sleep` and counting, never less than one. */
function seconds(ms: number): number {
    return Math.max(1, Math.ceil(ms / 1000));
}

/**
 * The launcher, as a `/bin/sh` script. Every value is one of its arguments,
 * never part of its text: `$1` the AppleScript, `$2` the helper, `$3` the
 * package, `$4` its size, `$5` its SHA-256, `$6` the app's process ID, `$7` the
 * app's bundle, `$8` its program and `$9` the version, for the prompt. `options` exist so that a test can run it
 * with stand-ins for osascript and open, and short waits.
 *
 * - **Exit 2** is AppleScript's -128, the user's Cancel: the same "cancelled"
 *   as Windows' 1223. Any other failure before the prompt is approved is exit 1.
 * - **After "started"** it outlives the app, waits for the helper, then for the
 *   app to have quit, and starts it again with `open`, as the user, whatever the
 *   install came to. The new app compares its version with the note to learn
 *   whether the update took. If the helper cannot be waited for, it waits a
 *   fixed time instead.
 * - **If there is no program to start,** it waits a little in case it is on its
 *   way, and if `open` fails it shows the same message as on Windows.
 * - **It deletes its copy of the package** only once the helper has ended. The
 *   helper installs from its own copy, never from this one.
 */
export function macosScript(change: {
    /** What to do if the app cannot be started. No default: see `productionMacosScript`. */
    tell: string;
    osascript?: string;
    open?: string;
    limitMs?: number;
    fallbackMs?: number;
    appWaitMs?: number;
    quitMs?: number;
}): string {
    const options = {
        osascript: "/usr/bin/osascript",
        open: "/usr/bin/open",
        limitMs: SETUP_LIMIT_MS,
        fallbackMs: SETUP_FALLBACK_MS,
        appWaitMs: APP_FILE_WAIT_MS,
        quitMs: 30_000,
        ...change,
    };
    return [
        `said=$(${options.osascript} -e "$1" "$2" "$3" "$4" "$5" "$6" "$9" 2>/dev/null) || exit 1`,
        "case $said in",
        '"error -128") exit 2 ;;',
        `"started "*) helper=\${said#started } ;;`,
        "*) exit 1 ;;",
        "esac",
        // From here the prompt has been approved: nothing stops the app being started.
        `printf '%s\\n' ${STARTED_LINE}`,
        "exec >/dev/null 2>&1 </dev/null",
        "ended=0",
        "case $helper in",
        `"" | *[!0-9]*) sleep ${seconds(options.fallbackMs)} ;;`,
        "*)",
        "  waited=0",
        `  while ps -p "$helper" >/dev/null && [ "$waited" -lt ${seconds(options.limitMs)} ]; do sleep 1; waited=$((waited + 1)); done`,
        '  ps -p "$helper" >/dev/null || ended=1 ;;',
        "esac",
        "waited=0",
        `while kill -0 "$6" 2>/dev/null && [ "$waited" -lt ${seconds(options.quitMs)} ]; do sleep 1; waited=$((waited + 1)); done`,
        // The package may have taken the app away and not yet put the new one there.
        "waited=0",
        `while [ ! -x "$8" ] && [ "$waited" -lt ${seconds(options.appWaitMs)} ]; do sleep 1; waited=$((waited + 1)); done`,
        // The one thing left that can tell the user: the app is not there to.
        `${options.open} -a "$7" || ${options.tell}`,
        `if [ "$ended" = 1 ]; then rm -rf -- "\${3%/*}"; fi`,
        "exit 0",
    ].join("\n");
}

/** The launcher as the app runs it: the only script with the real message. */
export function productionMacosScript(): string {
    return macosScript({ tell: tellUser() });
}

export interface MacosLauncher {
    /** The app's program, inside its bundle: started again after the update. */
    app: string;
    /** This process, which the helper and the launcher wait for. */
    pid: number;
    env: NodeJS.ProcessEnv;
    /** The root helper. Only tests give another. */
    helper?: string;
}

export const SHA256 = /^[0-9a-f]{64}$/;
/** A plain version number, as the list gives it: no quotes, spaces or other characters. */
const VERSION = /^[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}(?:-[0-9A-Za-z.-]{1,64})?$/;

/** Whether `text` has a control character, such as a newline, which no path the app makes has. */
function hasControl(text: string): boolean {
    return [...text].some((char) => {
        const code = char.charCodeAt(0);
        return code < 0x20 || code === 0x7f;
    });
}

/** Whether `path` is an absolute path in its plainest form, with no control characters. */
export function plainPath(path: string): boolean {
    return (
        posix.isAbsolute(path) &&
        posix.normalize(path) === path &&
        !path.endsWith("/") &&
        !hasControl(path)
    );
}

/**
 * The launcher's arguments after the script, each checked by its shape, or
 * `null` if any is not as the app makes it. Quotes, spaces and `$` are allowed
 * in paths: they are passed as separate arguments and quoted by AppleScript,
 * never read as shell.
 */
export function macosArguments(
    path: string,
    listed: ListedInstaller,
    launcher: MacosLauncher,
): string[] | null {
    const helper = launcher.helper ?? MACOS_HELPER;
    const run = posix.dirname(path);
    const bundle = posix.dirname(posix.dirname(posix.dirname(launcher.app)));
    const fine =
        plainPath(path) &&
        path.endsWith(".pkg") &&
        posix.basename(run).startsWith("run-") &&
        Number.isSafeInteger(listed.size) &&
        listed.size > 0 &&
        listed.size <= MAX_INSTALLER_BYTES &&
        SHA256.test(listed.sha256) &&
        VERSION.test(listed.version) &&
        Number.isSafeInteger(launcher.pid) &&
        launcher.pid > 1 &&
        // update.sh takes at most six digits, as macOS gives out.
        launcher.pid <= 999_999 &&
        plainPath(helper) &&
        plainPath(launcher.app) &&
        posix.basename(posix.dirname(launcher.app)) === "MacOS" &&
        bundle.endsWith(".app");
    if (!fine) {
        return null;
    }
    return [
        ELEVATE,
        helper,
        path,
        String(listed.size),
        listed.sha256,
        String(launcher.pid),
        bundle,
        launcher.app,
        listed.version,
    ];
}

/** The command that starts the launcher for the package at `path`, and how, or `null`. */
export function macosLaunch(
    path: string,
    listed: ListedInstaller,
    launcher: MacosLauncher,
    script = productionMacosScript(),
) {
    const values = macosArguments(path, listed, launcher);
    if (values === null) {
        return null;
    }
    // What macOS programs need, and nothing of Electron's or the app's own.
    const env: Record<string, string> = { PATH: "/usr/bin:/bin:/usr/sbin:/sbin" };
    for (const name of ["HOME", "USER", "LOGNAME", "TMPDIR"]) {
        const value = launcher.env[name];
        if (value !== undefined) {
            env[name] = value;
        }
    }
    return {
        file: "/bin/sh",
        args: ["-c", script, "ubc-vpn-update", ...values],
        options: {
            // Not the app's folder, which the package replaces.
            cwd: "/",
            // Its own session: it outlives the app.
            detached: true,
            stdio: ["ignore", "pipe", "ignore"] as ["ignore", "pipe", "ignore"],
        },
        env,
    };
}

/** How the ownership check looks at a path. Tests pass stand-ins. */
export interface Look {
    lstat(
        path: string,
    ): Promise<Pick<Stats, "uid" | "mode" | "isFile" | "isDirectory" | "isSymbolicLink">>;
    /** `ls -lde` of the path, whose lines show any access list entries. */
    acl(path: string): Promise<string>;
}

const run = promisify(execFile);

export const SYSTEM_LOOK: Look = {
    lstat: (path) => lstat(path),
    acl: async (path) => (await run("/bin/ls", ["-lde", path])).stdout,
};

/**
 * Whether only root can change the helper: it is a real file, and it and
 * every folder above it are root's, not a link, not writable by group or
 * others, with no access list entry that allows anything. The same rules as
 * `only_root_changes` in packaging/macos/ownership.sh. Anything that cannot be
 * told is a no, and then no prompt is shown.
 */
export async function onlyRootChanges(path: string, look: Look = SYSTEM_LOOK): Promise<boolean> {
    if (!plainPath(path)) {
        return false;
    }
    try {
        let current = path;
        for (let file = true; ; file = false) {
            const info = await look.lstat(current);
            const kind = file ? info.isFile() : info.isDirectory();
            if (info.isSymbolicLink() || !kind || info.uid !== 0 || (info.mode & 0o022) !== 0) {
                return false;
            }
            if (/^ *[0-9]+: .* allow /m.test(await look.acl(current))) {
                return false;
            }
            if (current === "/") {
                return true;
            }
            current = posix.dirname(current);
        }
    } catch {
        return false;
    }
}

/**
 * Starts the launcher on macOS, once the helper is checked. `start` and `look`
 * are passed in by tests; none starts a real one.
 */
export function launchMacos(
    launcher: MacosLauncher,
    start: typeof spawn = spawn,
    look: Look = SYSTEM_LOOK,
): Launcher {
    return async (path, listed) => {
        const launch = macosLaunch(path, listed, launcher);
        if (launch === null || !(await onlyRootChanges(launcher.helper ?? MACOS_HELPER, look))) {
            return "failed";
        }
        return untilStarted(
            start(launch.file, launch.args, { ...launch.options, env: launch.env }),
        );
    };
}
