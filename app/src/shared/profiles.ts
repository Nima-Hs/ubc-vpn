// What the interface and the main process share about the user's profiles
// and the settings every profile shares: how UBC VPN starts, whether it
// connects by itself, and the saved password. Only builds with the Settings
// screen have any of it: see `__SETTINGS__` in `electron.vite.config.ts`.
//
// The main process gets all of it from the command-line client (`profiles`,
// `settings set-startup`, `settings set-updates` and `password forget`, `crates/cli/src/profiles.rs`);
// the lines are the types in `protocol/`. A saved password never crosses:
// only whether one is saved.

import type { SettingsError } from "./api";
import type { DuoMethod } from "./protocol/DuoMethod";
import type { ProfileFailureCode } from "./protocol/ProfileFailureCode";
import type { ProfileId } from "./protocol/ProfileId";
import type { ProfilesView } from "./protocol/ProfilesView";
import type { StartMode } from "./protocol/StartMode";

/** Why a change to the profiles or the shared settings was not made. Nothing was changed. */
export type ProfilesError = SettingsError | ProfileFailureCode;

/** A change to the profiles or the shared settings that was not made. */
export type ProfilesFailed = { ok: false; error: ProfilesError };

export type ProfilesResult = { ok: true; value: ProfilesView } | ProfilesFailed;

/** What the Settings screen can ask for. */
export interface ProfilesApi {
    list(): Promise<ProfilesResult>;
    /** How UBC VPN starts when the user signs in, and whether it then connects. */
    setStartup(start: StartMode, autoConnect: boolean): Promise<ProfilesResult>;
    /** Whether the app downloads updates by itself and offers to install them. */
    setUpdates(autoUpdate: boolean): Promise<ProfilesResult>;
    /** Forgets a profile's saved password; the active profile's when `id` is `null`. */
    forgetPassword(id: ProfileId | null): Promise<ProfilesResult>;
    /** A new profile with this name and nothing else yet. */
    create(name: string): Promise<ProfilesResult>;
    rename(id: ProfileId, name: string): Promise<ProfilesResult>;
    /**
     * Changes the username, the Duo method, whether the password is saved, or
     * any of them. A new username, or saving turned off, forgets a saved
     * password; a new method keeps it.
     */
    update(id: ProfileId, change: ProfileChange): Promise<ProfilesResult>;
    /** Deletes a profile, and its saved password. The last one cannot be deleted. */
    remove(id: ProfileId): Promise<ProfilesResult>;
    /** Makes a profile the one the next connect uses. */
    switchTo(id: ProfileId): Promise<ProfilesResult>;
    /** Calls `listener` whenever the profiles change, here or from the tray. */
    onChange(listener: (view: ProfilesView) => void): () => void;
}

/** What `update` may change. A field left out is not changed. */
export interface ProfileChange {
    username?: string | null;
    /** `null` sends the username as typed. */
    duo_method?: DuoMethod | null;
    save_password?: boolean;
}

export const PROFILES_IPC = {
    list: "profiles:list",
    setStartup: "profiles:set-startup",
    setUpdates: "profiles:set-updates",
    forgetPassword: "profiles:forget-password",
    create: "profiles:create",
    rename: "profiles:rename",
    update: "profiles:update",
    remove: "profiles:delete",
    switchTo: "profiles:switch",
    /** From the main process: the profiles as they now are. */
    changed: "profiles:changed",
} as const;

/** The most profiles a user may have; the client refuses more (`too_many_profiles`). */
export const MAX_PROFILES = 32;
/** The longest a profile's name may be, in characters; the client refuses longer (`bad_name`). */
export const MAX_NAME_CHARS = 64;

export const START_MODES: readonly StartMode[] = ["off", "window", "tray"];

/**
 * Whether this OS can start the app at sign-in through Electron. Linux has
 * no such call: its desktops read autostart files, which are not written yet.
 */
export function startupSupported(platform: string): boolean {
    return platform === "win32" || platform === "darwin";
}

/**
 * The argument a login-item start passes, so that the app starts in the tray.
 * Honoured only by an installed app: see `startsInTray` in `src/main/startup.ts`.
 */
export const HIDDEN_ARG = "--hidden";

/** Demo builds only: what the app would have asked the OS to start at sign-in. */
export interface LoginItemRecord {
    openAtLogin: boolean;
    args: string[];
}

export const DEMO_PROFILES_IPC = {
    loginItem: "demo:login-item",
} as const;

/**
 * Whether the profile Connect would use has no subnets chosen yet. A new
 * install starts that way on purpose: the user adds their own. Connect then
 * waits for them, and the screens say how, instead of letting the client
 * refuse the connect as a failure. Full tunnel carries everything, so it
 * needs none. `false` while the profiles are unknown: the client still
 * checks the routes at every connect.
 */
export function needsSubnets(view: ProfilesView | null | undefined): boolean {
    if (view === null || view === undefined || view.global.tunnel === "full") {
        return false;
    }
    const active = view.profiles.find((profile) => profile.id === view.global.active_profile);
    return active !== undefined && active.routes.subnets.length === 0;
}
