import { join } from "node:path";
import type { LinkState } from "@shared/api";
import { needsSubnets, PROFILES_IPC } from "@shared/profiles";
import type { ProfilesView } from "@shared/protocol/ProfilesView";
import { app, type BrowserWindow, clipboard, Menu, protocol, session } from "electron";
import { bridgeCommand, connectCommand, settingsCommand } from "./channel/cli";
import { ProfilesRunner, type ProfilesService } from "./channel/profiles";
import { SettingsRunner, type SettingsService } from "./channel/settings";
import { Controller, type LoginFactory } from "./controller";
import { registerIpc } from "./ipc";
import { createServiceLink, type ServiceLink } from "./link";
import { clientLogin } from "./login";
import type { LogFeed } from "./logs/book";
import type { LoginItems } from "./profiles/ipc";
import { holdQuitForCancel, stopForQuit } from "./quit";
import {
    allowsRemoteDebugging,
    applicationMenu,
    devServerUrlFor,
    refuseRemoteDebugging,
    registerAppScheme,
    secureSession,
} from "./security";
import {
    asksTheUser,
    connectsAtStart,
    type LoginItem,
    loginItemFor,
    showsAfterSettings,
    startsInTray,
    startupSupported,
} from "./startup";
import { closeHidesWindow, connectFromTray, createStateIcons, trayKind } from "./tray/icon";
import { appImage, createTray, followStateOnTaskbar } from "./tray/tray";
import { TunnelSwitch } from "./tunnel-switch";
import {
    createInstall,
    disconnectAndWait,
    launcherFor,
    tunnelDown,
    tunnelUp,
    whenDown,
} from "./update/install";
import { createUpdater, mayUpdate, registerUpdates } from "./update/ipc";
import {
    connectAtStart,
    knownProfile,
    type ReconnectSteps,
    reconnectTo,
    resumeAtStart,
} from "./update/resume";
import { profileFolder } from "./user-data";
import { createWindow, keepHidden, showWindow } from "./window";

// First of all, before the profile is read or anything is written to it.
// Electron's own choice is the folder that holds the user's settings file,
// which belongs to the command-line client.
app.setPath("userData", profileFolder(app, process));

// How the client is started, and with it whether this run is in dev mode.
// Decided once, and everything that depends on dev mode takes it from here:
// what the client is told, the mark in the window, and whether the run may
// be debugged. They cannot then disagree, and a run that may be debugged is
// never one whose client talks to the real service.
const bridge = bridgeCommand(app, process);

registerAppScheme(protocol);
// Before anything else reads the command line: no fuse turns these switches
// off, so the app takes them off itself.
refuseRemoteDebugging(
    app.commandLine,
    allowsRemoteDebugging({
        isPackaged: app.isPackaged,
        demo: __DEMO__,
        development: import.meta.env.DEV,
        devMode: bridge.dev,
    }),
);

// One copy of the app at a time: a second launch brings the first one's
// window forward and exits.
if (app.requestSingleInstanceLock()) {
    void app.whenReady().then(start);
} else {
    app.quit();
}

async function start(): Promise<void> {
    // Set only by `electron-vite dev`, and read only in development builds.
    // Decided once, here. Everything that differs in development takes
    // this one value: the dev server, the menu and developer tools.
    const developmentBuild = import.meta.env.DEV;
    const devServerUrl = devServerUrlFor(developmentBuild, process.env);
    const entryUrl = secureSession(
        { app, protocol, session: session.defaultSession },
        join(__dirname, "../renderer"),
        devServerUrl,
    );

    // Whichever kind of build this is, it has a service to follow and a way
    // to log in, and both go to the one controller below.
    let link: ServiceLink;
    let login: LoginFactory;
    let demoSettings: SettingsService | undefined;
    let demoProfiles: ProfilesService | undefined;
    let logFeed: LogFeed | undefined;
    let registerDemo: ((window: BrowserWindow) => void) | null = null;
    // Where a choice of starting at sign-in goes. Only an installed app asks
    // the OS; any other run keeps the last request, for the tests to read.
    let loginItemAsked: LoginItem | null = null;
    const loginItems: LoginItems = app.isPackaged
        ? { apply: (item) => app.setLoginItemSettings(item) }
        : {
              apply: (item) => {
                  loginItemAsked = item;
              },
          };
    if (__DEMO__) {
        const { createDemo } = await import("./demo");
        const demo = createDemo({
            devServerUrl,
            profiles: () => profiles,
            tunnelSwitch: () => tunnelSwitch,
            saySomethingAboutAnUpdate: (notices) => {
                updater.clearSaid();
                for (const notice of notices) {
                    updater.say(notice);
                }
            },
            loginItem: () => loginItemAsked,
        });
        link = demo.link;
        login = demo.login;
        demoSettings = demo.settings;
        demoProfiles = demo.profiles;
        logFeed = demo.logs;
        registerDemo = demo.register;
    } else {
        // A login given up after the service accepted it is undone through
        // the link, which is made just below and is there before any login.
        login = clientLogin(
            {
                disconnect: () => link.disconnect(),
                getState: () => link.getState(),
                subscribe: (listener) => link.subscribe(listener),
            },
            connectCommand(app, process),
        );
        link = createServiceLink({
            ...bridge,
            appVersion: app.getVersion(),
            // The text is fixed and holds nothing that was sent or received.
            // biome-ignore lint/suspicious/noConsole: the app's only log line, for a bug in the app itself.
            onFault: (fault) => console.error(`ubc-vpn: ${fault}`),
        });
    }
    // Shown in the window for as long as it is on, so that a session with a
    // pretend service is never taken for a real one.
    const controller = new Controller(link, login, bridge.dev);
    // The user's settings are read and written by the command-line client.
    // A demo build has a fake of its own, made above.
    const settings: SettingsService =
        demoSettings ?? new SettingsRunner(settingsCommand(app, process));

    // The default menu offers reload, zoom and developer tools. A built app
    // has no use for them; macOS keeps the entries every Mac app has.
    const menu = applicationMenu(process.platform, developmentBuild);
    if (menu !== undefined) {
        Menu.setApplicationMenu(menu === null ? null : Menu.buildFromTemplate(menu));
    }

    // Only for the end-to-end tests: the window is never put on screen.
    const hidden = keepHidden(app, process);
    // Started at sign-in to sit in the tray (an installed app only). If no
    // tray can be made after all, the window is shown below.
    const inTray = startsInTray({
        packaged: app.isPackaged,
        argv: process.argv,
        openedAtLogin:
            app.isPackaged &&
            process.platform === "darwin" &&
            app.getLoginItemSettings().wasOpenedAtLogin,
        platform: process.platform,
        trayCreated: true,
    });
    const window = createWindow(entryUrl, appImage(), developmentBuild, hidden, inTray);
    // Split or full: one switch for the window and the tray, made below
    // once the profiles it saves into are there.
    let tunnelSwitch: TunnelSwitch | undefined;
    // Routes saved change the profile in use: the profiles are read again,
    // so the window, the tray and Connect all see the subnets now chosen.
    const routesSaved: SettingsService = {
        getSettings: () => settings.getSettings(),
        checkRoutes: (input) => settings.checkRoutes(input),
        stop: () => settings.stop(),
        saveRoutes: async (input) => {
            const result = await settings.saveRoutes(input);
            if (result.ok && result.value.type === "ok") {
                void profiles?.list();
            }
            return result;
        },
    };
    registerIpc(window, controller, routesSaved, devServerUrl, (mode) => {
        void tunnelSwitch?.request(mode);
    });
    // The log screen: in no production build until its contract is on main.
    // Until then the only service that can be asked for its log is the
    // demo's pretend one.
    if (__LOGS__ && logFeed !== undefined) {
        const { registerLogs } = await import("./logs/ipc");
        registerLogs(window, devServerUrl, logFeed, {
            appVersion: app.getVersion(),
            platform: process.platform,
            arch: process.arch,
            link: () => controller.getSnapshot().state,
            // Only reached through the gate in `logs/ipc.ts`.
            copy: (text) => clipboard.writeText(text),
            focused: () => window.isFocused(),
        });
    }
    registerDemo?.(window);
    // Updates: only an installed app checks, downloads or reaches the
    // network for them; a demo or test run shows that it cannot update.
    const updater = createUpdater(
        app.getVersion(),
        mayUpdate({ packaged: app.isPackaged, release: __RELEASE__, demo: __DEMO__ }),
    );
    // How a connection comes back after an update, or after one that did not
    // happen. The same for both: the window first, as a login may ask something.
    const reconnectSteps: ReconnectSteps = {
        profileIds: async () => {
            const listed = await profiles?.list();
            return listed?.ok === true ? listed.value.profiles.map((one) => one.id) : null;
        },
        show: () => show(),
        connect: (profile) => controller.connectTo(profile),
        say: (notice) => updater.say(notice),
    };
    const linkDown = {
        isDisconnected: () => tunnelDown(link.getState()),
        subscribe: (listener: () => void) => controller.subscribe(listener),
    };
    registerUpdates(
        window,
        devServerUrl,
        updater,
        createInstall(
            updater,
            (folder) => ({
                folder,
                connected: () => tunnelUp(link.getState()),
                connectedProfile: () =>
                    knownProfile(
                        controller.connectionProfile(),
                        latestProfiles?.profiles.map((one) => one.id) ?? null,
                    ),
                disconnect: () =>
                    disconnectAndWait({ ...linkDown, disconnect: () => link.disconnect() }),
                // Windows and macOS can install; on Linux no update is ever ready.
                launch: launcherFor(process.platform, {
                    systemRoot: process.env.SystemRoot ?? "C:\\Windows",
                    app: process.execPath,
                    pid: process.pid,
                    env: process.env,
                }),
                reconnect: (profile) => void reconnectTo(profile, reconnectSteps),
                quit,
                now: () => Date.now(),
            }),
            (then) => whenDown(linkDown, then),
        ),
    );
    // Why the app did not reconnect is out of date once connected.
    controller.subscribe((snapshot) => {
        if (snapshot.state.link === "ready" && snapshot.state.conn.state === "connected") {
            updater.connectionMade();
        }
    });
    updater.start();
    // The Settings screen and the profiles. Every view of the profiles that a
    // change answers with goes to the window and to the tray menu, so both
    // show them as they are, whichever made the change. Only an installed
    // app ever asks the OS to start it at sign-in; anything else records the
    // request instead.
    let profiles: ProfilesService | undefined;
    let onProfiles: (view: ProfilesView) => void = () => {};
    // The profiles as last seen, for the profile a login is bound to.
    let latestProfiles: ProfilesView | null = null;
    controller.setProfileForLogin(() => latestProfiles?.global.active_profile ?? null);
    // From the window, the tray or a connect at start: none starts a login
    // the client would refuse for want of subnets.
    controller.setConnectWaits(() => needsSubnets(latestProfiles));
    if (__SETTINGS__) {
        const { registerProfiles, watchProfiles } = await import("./profiles/ipc");
        profiles = watchProfiles(
            demoProfiles ?? new ProfilesRunner(settingsCommand(app, process)),
            (view) => {
                latestProfiles = view;
                updater.setAutomatic(view.global.auto_update);
                tunnelSwitch?.fromProfiles(view);
                if (!window.isDestroyed()) {
                    window.webContents.send(PROFILES_IPC.changed, view);
                }
                onProfiles(view);
            },
        );
        registerProfiles(window, devServerUrl, profiles, loginItems, process.platform);
        const watched = profiles;
        tunnelSwitch = new TunnelSwitch({
            save: (mode) => watched.setTunnel(mode),
            reread: () => void watched.list(),
            state: () => link.getState(),
            subscribe: (listener) => link.subscribe(listener),
            loggingIn: () => controller.getSnapshot().login.phase !== "idle",
            publish: (status) => controller.setTunnel(status),
        });
    }

    let quitting = false;
    const quit = () => {
        quitting = true;
        app.quit();
    };
    const show = () => {
        if (!hidden) {
            showWindow(window);
        }
    };

    // The state icon, which the tray and the taskbar button share: one state,
    // one working frame, one timer.
    const icons = createStateIcons();
    icons.show(trayKind(controller.getSnapshot().state, controller.getSnapshot().tunnel));
    followStateOnTaskbar(window, icons);

    // Kept off the screen for a test run, the tray icon included. Without a
    // tray, closing the window quits, as on a desktop that has none.
    const tray = hidden
        ? null
        : createTray(
              {
                  showWindow: show,
                  connect: () => connectFromTray(show, () => controller.connect()),
                  // An action that does not start explains itself in the window.
                  disconnect: () => void controller.disconnect().then(showIfNotice),
                  retry: () => controller.retry(),
                  quit,
                  // The tray's profile list: the same change as Settings makes.
                  switchProfile: (id) => void profiles?.switchTo(id),
                  // The same switch as the window's.
                  setTunnel: (mode) => void tunnelSwitch?.request(mode),
              },
              controller.getSnapshot().state,
              icons,
          );
    onProfiles = (view) => tray?.setProfiles(view);
    function showIfNotice(): void {
        if (controller.getSnapshot().notice !== null) {
            show();
        }
    }
    // A question at a login comes forward, whoever started the login.
    let phase = controller.getSnapshot().login.phase;
    controller.subscribe((snapshot) => {
        if (asksTheUser(phase, snapshot.login.phase)) {
            show();
        }
        phase = snapshot.login.phase;
        icons.show(trayKind(snapshot.state, snapshot.tunnel));
        tray?.update(snapshot.state, snapshot.login.phase !== "idle", snapshot.tunnel);
    });
    // Put away at start, with nowhere to come back from, or on macOS with no
    // settings to say it belongs in the tray: shown after all.
    if (
        inTray &&
        (tray === null || (!__SETTINGS__ && showsAfterSettings(process.platform, null)))
    ) {
        show();
    }

    // As the app starts: the OS's record of starting at sign-in is made to
    // match the settings, in case they were changed elsewhere, and the app
    // connects if the user asked it to. It connects as the tray does, with
    // the window shown first, because a login may have a question to ask.
    if (__SETTINGS__ && profiles !== undefined) {
        void profiles.list().then(async (result) => {
            // macOS waits for the settings to say whether the window belongs in the tray.
            if (
                inTray &&
                showsAfterSettings(process.platform, result.ok ? result.value.global.start : null)
            ) {
                show();
            }
            if (!result.ok) {
                // Said where the tunnel is chosen, instead of reading for ever.
                tunnelSwitch?.readFailed();
            }
            const global = result.ok ? result.value.global : null;
            if (global !== null && app.isPackaged && startupSupported(process.platform)) {
                loginItems.apply(loginItemFor(global.start, process.platform));
            }
            // Back from an update: says how it went, and brings back the
            // connection it took down, which then is the only one started.
            await connectAtStart({
                folder: updater.folder(),
                resume: (folder) =>
                    resumeAtStart({
                        ...reconnectSteps,
                        folder,
                        version: app.getVersion(),
                        now: () => Date.now(),
                        state: () => link.getState(),
                        subscribe: (listener) => controller.subscribe(listener),
                    }),
                connectIfAsked: () => {
                    if (global === null || !global.auto_connect) {
                        return;
                    }
                    const once = (state: LinkState): boolean => {
                        if (state.link === "starting") {
                            return false;
                        }
                        if (connectsAtStart(global, state.link === "ready" ? state.conn : null)) {
                            connectFromTray(show, () => controller.connect());
                        }
                        return true;
                    };
                    if (!once(controller.getSnapshot().state)) {
                        const stop = controller.subscribe((snapshot) => {
                            if (once(snapshot.state)) {
                                stop();
                            }
                        });
                    }
                },
            });
        });
    }

    // Closing the window leaves the app running in the tray, but only where
    // there is a way back to a hidden window. Elsewhere closing quits.
    const closeHides = closeHidesWindow(process.platform, process.env, tray !== null);
    controller.setCloseHides(closeHides);
    // A login does not carry on behind a window the user has put away:
    // nobody would be there to answer it.
    window.on("hide", () => controller.cancelLogin());
    window.on("close", (event) => {
        if (!quitting && closeHides) {
            event.preventDefault();
            window.hide();
        }
    });
    // A login the user gave up is wound up before the app goes.
    const holdQuit = holdQuitForCancel(controller, () => app.quit());
    app.on("before-quit", (event) => {
        quitting = true;
        holdQuit(event);
    });
    app.on("second-instance", show);
    app.on("activate", show);
    app.on("window-all-closed", () => app.quit());
    app.on("will-quit", () => {
        stopForQuit(controller, settings, tray);
        icons.dispose();
        profiles?.stop();
        tunnelSwitch?.dispose();
        updater.dispose();
    });

    // If the interface's process dies, start it again, but not in a loop.
    let restarts = 0;
    window.webContents.on("render-process-gone", () => {
        if (!quitting && restarts++ < 3) {
            window.reload();
        }
    });
}
