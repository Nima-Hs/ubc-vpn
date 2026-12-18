// "Restart to update" on Linux: how the package is installed. Everything before
// it (the download, the checks, the note, the disconnect) is the same code as on
// Windows and macOS, in install.ts. After one administrator prompt, through
// pkexec and the desktop's polkit agent, a fixed script that ships with the
// service, `update.sh`, runs as root: it waits for the app to quit, copies the
// package into a folder only root can write, checks its size and SHA-256 there
// against what the list says, and installs it with dpkg or rpm, whichever this
// system installed UBC VPN with, only if it is newer. A small launcher, run as
// the user, starts pkexec, outlives the app, waits for the script and starts
// the app again.

import { type SpawnSyncReturns, spawn, spawnSync } from "node:child_process";
import { accessSync, constants } from "node:fs";
import { posix } from "node:path";
import {
    APP_FILE_WAIT_MS,
    type Launcher,
    type ListedInstaller,
    NOT_STARTED,
    SETUP_LIMIT_MS,
    STARTED_LINE,
    untilStarted,
} from "./install";
import { MAX_INSTALLER_BYTES } from "./list";
import { type Look, onlyRootChanges, plainPath, SHA256, SYSTEM_LOOK } from "./macos";

/** The root script, beside the service, in the folder the packages install. */
export const LINUX_HELPER = "/opt/UBC VPN/resources/bin/update.sh";
/** What raises the prompt and runs the script as root. */
export const PKEXEC = "/usr/bin/pkexec";
/** The packages' name, in dpkg's and rpm's databases alike. */
export const LINUX_PACKAGE = "ubc-vpn";
/** The largest process number Linux gives out (PID_MAX_LIMIT). */
const MAX_PID = 4_194_304;
/** pkexec's exit code when the user dismissed the prompt. */
export const PKEXEC_DISMISSED = 126;

/** The kinds of package an update list has for Linux. */
export type LinuxPackage = "deb" | "rpm";

type Ask = (
    file: string,
    args: string[],
    options: { encoding: "utf8"; timeout: number; env: NodeJS.ProcessEnv },
) => Pick<SpawnSyncReturns<string>, "status" | "stdout">;

/**
 * Which kind of package this system installed UBC VPN from: `deb` if dpkg
 * lists it as installed, `rpm` if rpm does, and `null` if neither or both
 * do, or a tool cannot be asked. Then this copy cannot update itself. The
 * root script asks the same again before it installs anything.
 */
export function installedPackage(ask: Ask = spawnSync): LinuxPackage | null {
    const options = {
        encoding: "utf8" as const,
        timeout: 5_000,
        env: { PATH: "/usr/bin:/bin", LC_ALL: "C" },
    };
    const said = (file: string, args: string[]) => {
        try {
            return ask(file, args, options);
        } catch {
            return { status: null, stdout: "" };
        }
    };
    const deb = said("/usr/bin/dpkg-query", [
        "--show",
        `--showformat=\${db:Status-Status}`,
        LINUX_PACKAGE,
    ]);
    const rpm = said("/usr/bin/rpm", ["--query", "--quiet", LINUX_PACKAGE]);
    const isDeb = deb.status === 0 && deb.stdout === "installed";
    const isRpm = rpm.status === 0;
    if (isDeb === isRpm) {
        return null;
    }
    return isDeb ? "deb" : "rpm";
}

/**
 * Whether the .deb at `path` needs other packages than the version installed:
 * its Depends or Pre-Depends differ, apart from spacing. dpkg installs without
 * fetching anything, so the root script refuses such a package, and the app
 * says to install it by hand instead of asking for an administrator first.
 * `false` for a .rpm, which rpm checks itself, and whenever a tool cannot
 * answer: the root script still checks.
 */
export function needsOtherPackages(path: string, ask: Ask = spawnSync): boolean {
    if (!path.endsWith(".deb")) {
        return false;
    }
    const options = {
        encoding: "utf8" as const,
        timeout: 5_000,
        env: { PATH: "/usr/bin:/bin", LC_ALL: "C" },
    };
    const said = (file: string, args: string[]): string | null => {
        try {
            const answer = ask(file, args, options);
            return answer.status === 0 ? answer.stdout.replace(/\s/g, "") : null;
        } catch {
            return null;
        }
    };
    return ["Depends", "Pre-Depends"].some((field) => {
        const wanted = said("/usr/bin/dpkg-deb", ["--field", path, field]);
        const installed = said("/usr/bin/dpkg-query", [
            "--show",
            `--showformat=\${${field}}`,
            LINUX_PACKAGE,
        ]);
        return wanted !== null && installed !== null && wanted !== installed;
    });
}

/**
 * Whether pkexec is there to raise the administrator prompt. The packages
 * only recommend it: some systems leave it out on purpose. Without it this
 * copy does not check, and Settings says how to install an update by hand,
 * rather than prompting and then failing.
 */
export function hasPkexec(access: (path: string, mode: number) => void = accessSync): boolean {
    try {
        access(PKEXEC, constants.X_OK);
        return true;
    } catch {
        return false;
    }
}

/** Whole seconds, for `sleep` and counting, never less than one. */
function seconds(ms: number): number {
    return Math.max(1, Math.ceil(ms / 1000));
}

/** How it tells the user if it cannot start the app, where the desktop can show a notice. */
function tellUser(): string {
    return `if [ -x /usr/bin/notify-send ]; then /usr/bin/notify-send --urgency=critical "UBC VPN" "${NOT_STARTED}"; fi`;
}

/**
 * The launcher, as a `/bin/sh` script. Every value is one of its arguments,
 * never part of its text: `$1` the root script, `$2` the package, `$3` its
 * size, `$4` its SHA-256, `$5` the app's process ID and `$6` the app's
 * program. `options` exist so that a test can run it with a stand-in for
 * pkexec, and short waits.
 *
 * - **pkexec** runs in the background, with its standard output in a file
 *   beside the package, `said`, and the launcher waits for that file. The
 *   root script's first line there is `approved`, which pkexec runs it only
 *   to say; when pkexec ends, the launcher's own line `ended <code>`
 *   follows.
 * - **Exit 2** is pkexec's 126, the user dismissing the prompt: the same
 *   "cancelled" as Windows' 1223 and macOS's -128. Any other end before
 *   `approved` is exit 1.
 * - **After "started"** it outlives the app, waits for the root script to end,
 *   up to the same limit as on the other systems, then for the app to have
 *   quit, and starts it again, as the user, whatever the install came to.
 * - **If there is no program to start,** it waits a little in case it is on its
 *   way, and then says so with a desktop notice, if it can.
 * - **It deletes its copy of the package** only once the root script has
 *   ended. The script installs from its own copy, never from this one.
 */
export function linuxScript(change: {
    /** What to do if the app cannot be started. No default: see `productionLinuxScript`. */
    tell: string;
    pkexec?: string;
    limitMs?: number;
    appWaitMs?: number;
    quitMs?: number;
}): string {
    const options = {
        pkexec: PKEXEC,
        limitMs: SETUP_LIMIT_MS,
        appWaitMs: APP_FILE_WAIT_MS,
        quitMs: 30_000,
        ...change,
    };
    return [
        `run=\${2%/*}`,
        'said="$run/said"',
        ': > "$said" || exit 1',
        `( ${options.pkexec} --disable-internal-agent "$1" "$2" "$3" "$4" "$5" </dev/null 2>/dev/null; echo "ended $?" ) > "$said" 2>/dev/null &`,
        "while :; do",
        '  case $(cat "$said") in',
        "  approved*) break ;;",
        // pkexec may have said something else first: "ended" is always the last line.
        `  *"ended ${PKEXEC_DISMISSED}") exit 2 ;;`,
        '  *"ended "*) exit 1 ;;',
        "  esac",
        "  sleep 1",
        "done",
        // From here the prompt has been approved: nothing stops the app being started.
        `printf '%s\\n' ${STARTED_LINE}`,
        "exec >/dev/null 2>&1 </dev/null",
        "ended=0",
        "waited=0",
        `while [ "$ended" = 0 ] && [ "$waited" -lt ${seconds(options.limitMs)} ]; do`,
        '  case $(cat "$said") in *"ended "*) ended=1 ;; *) sleep 1; waited=$((waited + 1)) ;; esac',
        "done",
        "waited=0",
        `while kill -0 "$5" 2>/dev/null && [ "$waited" -lt ${seconds(options.quitMs)} ]; do sleep 1; waited=$((waited + 1)); done`,
        // The package may have taken the app away and not yet put the new one there.
        "waited=0",
        `while [ ! -x "$6" ] && [ "$waited" -lt ${seconds(options.appWaitMs)} ]; do sleep 1; waited=$((waited + 1)); done`,
        // The one thing left that can tell the user: the app is not there to.
        `if [ -x "$6" ]; then "$6" & else ${options.tell}; fi`,
        `if [ "$ended" = 1 ]; then rm -rf -- "$run"; fi`,
        "exit 0",
    ].join("\n");
}

/** The launcher as the app runs it: the only script with the real message. */
export function productionLinuxScript(): string {
    return linuxScript({ tell: tellUser() });
}

export interface LinuxLauncher {
    /** The app's program: started again after the update. */
    app: string;
    /** This process, which the root script and the launcher wait for. */
    pid: number;
    env: NodeJS.ProcessEnv;
    /** The root script. Only tests give another. */
    helper?: string;
}

/**
 * The launcher's arguments after the script, each checked by its shape, or
 * `null` if any is not as the app makes it. Quotes, spaces and `$` are allowed
 * in paths: they are passed as separate arguments, never read as shell.
 */
export function linuxArguments(
    path: string,
    listed: ListedInstaller,
    launcher: LinuxLauncher,
): string[] | null {
    const helper = launcher.helper ?? LINUX_HELPER;
    const fine =
        plainPath(path) &&
        (path.endsWith(".deb") || path.endsWith(".rpm")) &&
        posix.basename(posix.dirname(path)).startsWith("run-") &&
        Number.isSafeInteger(listed.size) &&
        listed.size > 0 &&
        listed.size <= MAX_INSTALLER_BYTES &&
        SHA256.test(listed.sha256) &&
        Number.isSafeInteger(launcher.pid) &&
        launcher.pid > 1 &&
        launcher.pid <= MAX_PID &&
        plainPath(helper) &&
        plainPath(launcher.app);
    if (!fine) {
        return null;
    }
    return [helper, path, String(listed.size), listed.sha256, String(launcher.pid), launcher.app];
}

/**
 * What the launcher, and through it the started app, is given of the app's
 * environment: what a desktop app needs to start in this session, and
 * nothing of Electron's or the app's own, which is not meant for a new start.
 */
const KEPT_ENVIRONMENT = [
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LANGUAGE",
    "LC_ALL",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "XDG_RUNTIME_DIR",
    "XDG_SESSION_TYPE",
    "XDG_CURRENT_DESKTOP",
    "XDG_SESSION_DESKTOP",
    "DESKTOP_SESSION",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_DATA_HOME",
    "XDG_CONFIG_DIRS",
    "XDG_DATA_DIRS",
    "DBUS_SESSION_BUS_ADDRESS",
] as const;

/** The command that starts the launcher for the package at `path`, and how, or `null`. */
export function linuxLaunch(
    path: string,
    listed: ListedInstaller,
    launcher: LinuxLauncher,
    script = productionLinuxScript(),
) {
    const values = linuxArguments(path, listed, launcher);
    if (values === null) {
        return null;
    }
    const env: Record<string, string> = { PATH: "/usr/bin:/bin" };
    for (const name of KEPT_ENVIRONMENT) {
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

/**
 * How the ownership check looks at a path on Linux. An access list's named
 * entries are capped by its mask, which `stat` gives as the group's bits, so
 * the mode alone tells whether anyone but root can write: there is no list
 * to read beside it.
 */
export const LINUX_LOOK: Look = {
    // Read when called: install.ts, macos.ts and this file import each other.
    lstat: (path) => SYSTEM_LOOK.lstat(path),
    acl: async () => "",
};

/**
 * Starts the launcher on Linux, once the root script is checked: it and every
 * folder above it must be root's and changeable by root alone, or there is
 * no prompt. `start` and `look` are passed in by tests; none starts a real one.
 */
export function launchLinux(
    launcher: LinuxLauncher,
    start: typeof spawn = spawn,
    look: Look = LINUX_LOOK,
    ask: Ask = spawnSync,
): Launcher {
    return async (path, listed) => {
        const launch = linuxLaunch(path, listed, launcher);
        if (launch === null || !(await onlyRootChanges(launcher.helper ?? LINUX_HELPER, look))) {
            return "failed";
        }
        if (needsOtherPackages(path, ask)) {
            return "by_hand";
        }
        return untilStarted(
            start(launch.file, launch.args, { ...launch.options, env: launch.env }),
        );
    };
}
