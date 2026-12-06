// Checks that a parsed line has the shape the protocol promises before the
// rest of the app trusts it. The types are the generated ones; this file only
// confirms that a value really is one of them.

import type { BridgeLine } from "@shared/protocol/BridgeLine";
import type { CliMessage } from "@shared/protocol/CliMessage";
import type { ConnState } from "@shared/protocol/ConnState";
import type { DuoMethod } from "@shared/protocol/DuoMethod";
import type { ErrorCode } from "@shared/protocol/ErrorCode";
import type { ErrorInfo } from "@shared/protocol/ErrorInfo";
import type { LiveRoutes } from "@shared/protocol/LiveRoutes";
import type { LoginErrorCode } from "@shared/protocol/LoginErrorCode";
import type { Outcome } from "@shared/protocol/Outcome";
import type { ProfileFailureCode } from "@shared/protocol/ProfileFailureCode";
import type { ProfilesView } from "@shared/protocol/ProfilesView";
import type { ProfileView } from "@shared/protocol/ProfileView";
import type { PromptKind } from "@shared/protocol/PromptKind";
import type { ResponseBody } from "@shared/protocol/ResponseBody";
import type { RouteList } from "@shared/protocol/RouteList";
import type { RouteProblem } from "@shared/protocol/RouteProblem";
import type { RouteProblemCode } from "@shared/protocol/RouteProblemCode";
import type { RouteSet } from "@shared/protocol/RouteSet";
import type { RoutesReply } from "@shared/protocol/RoutesReply";
import type { ServerMessage } from "@shared/protocol/ServerMessage";
import type { SettingsFailure } from "@shared/protocol/SettingsFailure";
import type { SettingsFailureCode } from "@shared/protocol/SettingsFailureCode";
import type { SettingsView } from "@shared/protocol/SettingsView";
import type { StartMode } from "@shared/protocol/StartMode";
import type { TunnelInfo } from "@shared/protocol/TunnelInfo";
import type { TunnelMode } from "@shared/protocol/TunnelMode";
import type { TunnelReply } from "@shared/protocol/TunnelReply";

// Typed against `ErrorCode`, so a code added to the protocol fails the type
// check here until it is listed.
const ERROR_CODES: Record<ErrorCode, true> = {
    not_owner: true,
    not_claimed: true,
    protocol_mismatch: true,
    bad_request: true,
    route_refused: true,
    pin_mismatch: true,
    login_needed: true,
    gateway_unreachable: true,
    engine_failed: true,
    verification_failed: true,
    busy: true,
    not_connected: true,
    policy_invalid: true,
    internal: true,
};

type Json = Record<string, unknown>;

function isObject(value: unknown): value is Json {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isStringArray(value: unknown): value is string[] {
    return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function isU32(value: unknown): value is number {
    return (
        typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= 0xffffffff
    );
}

function isErrorCode(value: unknown): value is ErrorCode {
    return typeof value === "string" && Object.hasOwn(ERROR_CODES, value);
}

const TUNNEL_MODES: Record<TunnelMode, true> = { split: true, full: true };

/** Whether a value is one of the two tunnel modes, and nothing else. */
export function isTunnelMode(value: unknown): value is TunnelMode {
    return typeof value === "string" && Object.hasOwn(TUNNEL_MODES, value);
}

function isTunnelInfo(value: unknown): value is TunnelInfo {
    return (
        isObject(value) &&
        typeof value.interface === "string" &&
        typeof value.address === "string" &&
        isStringArray(value.subnets) &&
        isStringArray(value.dns_domains) &&
        isTunnelMode(value.mode) &&
        typeof value.forwarded_dns_open === "boolean"
    );
}

export function isConnState(value: unknown): value is ConnState {
    if (!isObject(value)) {
        return false;
    }
    switch (value.state) {
        case "disconnected":
        case "connecting":
        case "disconnecting":
        case "login_needed":
            return true;
        case "connected":
            return isTunnelInfo(value.tunnel);
        case "failed":
            return isErrorCode(value.code) && typeof value.message === "string";
        default:
            return false;
    }
}

export function isErrorInfo(value: unknown): value is ErrorInfo {
    return isObject(value) && isErrorCode(value.code) && typeof value.message === "string";
}

function isResponseBody(value: unknown): value is ResponseBody {
    if (!isObject(value)) {
        return false;
    }
    switch (value.kind) {
        case "claimed":
        case "accepted":
            return true;
        case "status":
            return isConnState(value.value);
        default:
            return false;
    }
}

function isOutcome(value: unknown): value is Outcome {
    if (!isObject(value)) {
        return false;
    }
    switch (value.status) {
        case "ok":
            return isResponseBody(value.value);
        case "error":
            return isErrorInfo(value.value);
        default:
            return false;
    }
}

export function isServerMessage(value: unknown): value is ServerMessage {
    if (!isObject(value) || !isObject(value.data)) {
        return false;
    }
    switch (value.type) {
        case "response":
            return isU32(value.data.id) && isOutcome(value.data.outcome);
        case "event":
            // An event says what kind it is. A kind this app knows is checked
            // in full. One it does not know is still an event, and is let
            // through for its reader to ignore: a newer service may say
            // things an older app has no use for, and that is no fault.
            if (typeof value.data.kind !== "string") {
                return false;
            }
            return value.data.kind !== "state_changed" || isConnState(value.data.value);
        default:
            return false;
    }
}

/** Whether a parsed line from the bridge is one the contract allows. */
export function isBridgeLine(value: unknown): value is BridgeLine {
    if (!isObject(value)) {
        return false;
    }
    switch (value.type) {
        case "ready":
            return (
                typeof value.service_version === "string" &&
                typeof value.owner_claimed === "boolean"
            );
        case "update_needed":
            return typeof value.service_version === "string";
        case "service_unavailable":
        case "untrusted_service":
        case "not_owner":
        case "bad_line":
            return true;
        case "server":
            return isServerMessage(value.message);
        default:
            return false;
    }
}

// Typed against the generated unions, so a kind or code added to the protocol
// fails the type check here until it is listed.
const PROMPT_KINDS: Record<PromptKind, true> = {
    username: true,
    password: true,
    code: true,
    text: true,
};

const LOGIN_ERROR_CODES: Record<LoginErrorCode, true> = {
    wrong_password: true,
    check_username: true,
    pin_mismatch: true,
    cancelled: true,
    gateway_unreachable: true,
    route_refused: true,
    service_unavailable: true,
    busy: true,
    not_owner: true,
    internal: true,
};

/** Whether a parsed line from `ubc-vpn connect --json` is one the contract allows. */
export function isCliMessage(value: unknown): value is CliMessage {
    if (!isObject(value)) {
        return false;
    }
    switch (value.type) {
        case "prompt":
            return (
                isU32(value.id) &&
                typeof value.kind === "string" &&
                Object.hasOwn(PROMPT_KINDS, value.kind) &&
                typeof value.label === "string" &&
                (value.message === undefined || typeof value.message === "string")
            );
        case "password_not_saved":
        case "done":
            return true;
        case "error":
            return (
                typeof value.code === "string" &&
                Object.hasOwn(LOGIN_ERROR_CODES, value.code) &&
                typeof value.message === "string"
            );
        default:
            return false;
    }
}

const ROUTE_PROBLEM_CODES: Record<RouteProblemCode, true> = {
    no_subnets: true,
    too_many: true,
    bad_subnet: true,
    too_wide: true,
    reserved: true,
    not_allowed: true,
    bad_domain: true,
};

const ROUTE_LISTS: Record<RouteList, true> = { subnets: true, dns_domains: true };

const SETTINGS_FAILURE_CODES: Record<SettingsFailureCode, true> = {
    bad_input: true,
    unreadable: true,
    unwritable: true,
};

function isRouteSet(value: unknown): value is RouteSet {
    return isObject(value) && isStringArray(value.subnets) && isStringArray(value.dns_domains);
}

function isRouteProblem(value: unknown): value is RouteProblem {
    return (
        isObject(value) &&
        typeof value.code === "string" &&
        Object.hasOwn(ROUTE_PROBLEM_CODES, value.code) &&
        (value.list === null ||
            (typeof value.list === "string" && Object.hasOwn(ROUTE_LISTS, value.list))) &&
        (value.index === null || isU32(value.index))
    );
}

/** Whether a parsed line is the answer to `settings get`. */
export function isSettingsView(value: unknown): value is SettingsView {
    if (!isObject(value) || !isObject(value.settings)) {
        return false;
    }
    const settings = value.settings;
    return (
        (settings.username === null || typeof settings.username === "string") &&
        isRouteSet(settings.routes) &&
        typeof settings.save_password === "boolean" &&
        typeof value.policy_readable === "boolean" &&
        (value.allowed_routes === null || isStringArray(value.allowed_routes)) &&
        isU32(value.min_prefix_len) &&
        value.min_prefix_len <= 32 &&
        isU32(value.max_routes)
    );
}

/** Whether a parsed line is the answer to `check-routes` or `set-routes`. */
export function isRoutesReply(value: unknown): value is RoutesReply {
    if (!isObject(value)) {
        return false;
    }
    switch (value.type) {
        case "ok":
            return isRouteSet(value.routes);
        case "invalid":
            // "At least one entry is not acceptable."
            return (
                Array.isArray(value.problems) &&
                value.problems.length > 0 &&
                value.problems.every(isRouteProblem)
            );
        default:
            return false;
    }
}

/** Whether a parsed line says a `settings` command could not do its work. */
export function isSettingsFailure(value: unknown): value is SettingsFailure {
    return (
        isObject(value) &&
        typeof value.error === "string" &&
        Object.hasOwn(SETTINGS_FAILURE_CODES, value.error)
    );
}

const PROFILE_FAILURE_CODES: Record<ProfileFailureCode, true> = {
    unknown_profile: true,
    bad_name: true,
    name_taken: true,
    too_many_profiles: true,
    last_profile: true,
    bad_username: true,
    id_taken: true,
    username_has_method: true,
    keyring_not_cleared: true,
};

const DUO_METHODS: Record<DuoMethod, true> = { push: true, call: true, sms: true, passcode: true };

/** Whether a value is a Duo method, or `null` for a username sent as typed. */
export function isDuoMethod(value: unknown): value is DuoMethod | null {
    return value === null || (typeof value === "string" && Object.hasOwn(DUO_METHODS, value));
}

const START_MODES: Record<StartMode, true> = { off: true, window: true, tray: true };

/** A profile id: 32 lowercase hex digits, as `crates/core/src/profiles.rs` makes them. */
export function isProfileId(value: unknown): value is string {
    return typeof value === "string" && /^[0-9a-f]{32}$/.test(value);
}

function isProfileView(value: unknown): value is ProfileView {
    return (
        isObject(value) &&
        isProfileId(value.id) &&
        typeof value.name === "string" &&
        (value.username === null || typeof value.username === "string") &&
        isDuoMethod(value.duo_method) &&
        isRouteSet(value.routes) &&
        typeof value.save_password === "boolean" &&
        typeof value.password_saved === "boolean"
    );
}

/** Whether a parsed line is the answer to a `profiles` command, `set-startup`, `set-updates` or `password forget`. */
export function isProfilesView(value: unknown): value is ProfilesView {
    if (!isObject(value) || !isObject(value.global) || !Array.isArray(value.profiles)) {
        return false;
    }
    const global = value.global;
    const profiles: unknown[] = value.profiles;
    return (
        typeof global.start === "string" &&
        Object.hasOwn(START_MODES, global.start) &&
        typeof global.auto_connect === "boolean" &&
        typeof global.auto_update === "boolean" &&
        isProfileId(global.active_profile) &&
        isTunnelMode(global.tunnel) &&
        profiles.length > 0 &&
        profiles.every(isProfileView) &&
        // The active profile is one of them, and no id is there twice.
        profiles.some((profile) => (profile as ProfileView).id === global.active_profile) &&
        new Set(profiles.map((profile) => (profile as ProfileView).id)).size === profiles.length &&
        (value.keyring === "available" || value.keyring === "unavailable") &&
        typeof value.policy_readable === "boolean" &&
        (value.allowed_routes === null || isStringArray(value.allowed_routes)) &&
        (value.full_tunnel === "allowed" || value.full_tunnel === "forbidden")
    );
}

/** Whether a value says what saving did to the live connection. */
function isLiveRoutes(value: unknown): value is LiveRoutes {
    if (!isObject(value)) {
        return false;
    }
    switch (value.result) {
        case "applied":
        case "next_connect":
            return true;
        case "refused":
        case "failed":
            return isErrorCode(value.code) && typeof value.message === "string";
        case "unknown":
            return typeof value.message === "string";
        default:
            return false;
    }
}

/** Whether a parsed line is the answer to `settings set-tunnel`. */
export function isTunnelReply(value: unknown): value is TunnelReply {
    if (!isObject(value)) {
        return false;
    }
    switch (value.type) {
        case "ok":
            return isTunnelMode(value.tunnel) && isLiveRoutes(value.live);
        case "forbidden":
            return true;
        default:
            return false;
    }
}

/** Whether a parsed line says a profiles command refused a change, or could not do its work. */
export function isProfileFailure(
    value: unknown,
): value is { error: ProfileFailureCode | SettingsFailureCode } {
    return (
        isObject(value) &&
        typeof value.error === "string" &&
        (Object.hasOwn(PROFILE_FAILURE_CODES, value.error) ||
            Object.hasOwn(SETTINGS_FAILURE_CODES, value.error))
    );
}
