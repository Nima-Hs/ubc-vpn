# Architecture

Status: agreed design, 2026-10-11, kept up to date as the code is built. The app, the command-line client and the service exist and talk to each other. Routes and DNS are applied on Windows; on macOS and Linux they are not yet, and connecting there fails with a reason.

## What we are building

A desktop VPN client for UBC's myVPN (a Cisco gateway that speaks the AnyConnect protocol) that does split tunnelling: only the UBC subnets the user chooses go through the VPN, and everything else stays on the normal connection. UBC's official client sends all traffic through the tunnel and cannot be configured otherwise. Sending everything through the tunnel is still available here, as an option (see "Full tunnel").

It is an open-source app with a GUI, installed from a release file, for Windows, macOS and Linux.

## Decisions at a glance

| Area | Decision |
| --- | --- |
| Routing | Transparent: once connected, every program reaches the chosen subnets with no per-program setup |
| GUI | Electron |
| Privilege | A small installed service holds the admin rights; the GUI and CLI run as the user |
| Control | Only the owner, the first user to run the app or the CLI after install, may control the service |
| Channel | Named pipe (Windows) or Unix socket (macOS, Linux), JSON messages |
| Login | Done by an unprivileged program; the service receives only a session cookie |
| CLI | A small one: `login`, `connect`, `disconnect`, `status` |
| VPN engine | `libopenconnect`, linked as a library, built by us from a pinned source tag |
| Install | System-wide on all three OSes, one admin prompt |
| Updates | The app downloads the next installer from GitHub Releases, trusts it only through an update list signed with our own two keys, and runs it with one admin prompt; nothing privileged updates itself |
| Signing | None for now; checksums and build attestations instead |
| Licence | `MIT OR Apache-2.0`; LGPL libraries bundled as separate, replaceable files |
| Releases | One version, one tag, one generated changelog; prepared as a pull request, published by hand |

## Components

```mermaid
flowchart LR
    subgraph user["Runs as the user"]
        GUI["Electron app"]
        CLI["Command-line client"]
    end
    subgraph admin["Runs with admin rights"]
        SVC["Service"]
    end
    GUI -- "login, bridge" --> CLI
    CLI -- "channel" --> SVC
    CLI -- "password, MFA" --> GW["UBC gateway"]
    SVC -- "session cookie, tunnel" --> GW
    SVC --> OS["Routes, DNS, tunnel device"]
```

- **Electron app.** Tray icon and window. It shows state and sends commands. It makes no security decisions, and it never opens the channel itself: it runs the command-line client and talks to that.
- **Command-line client.** Logs in and talks to the service. The GUI calls it to log in, so login exists in one place.
- **Service.** Opens the tunnel, applies routes and DNS, checks they took effect, and cleans up. It outlives the GUI, so it can always clean up.

### Connecting, step by step

1. The user presses Connect. The app asks the command-line client to log in.
2. The client reads the gateway address and certificate pin from the service's policy file, sends the username and password to that gateway only, and completes MFA.
3. The gateway returns a session cookie. The client passes it to the service over the channel.
4. The service connects with the cookie, checking the gateway against its own copy of the pin.
5. The service creates the tunnel device, pins a route to the gateway through the physical network, adds routes for the chosen subnets only, and sets DNS for the chosen domains only.
6. The service verifies the result and reports "connected". If it cannot confirm the routes are right, it reports failure and tears everything down.

Taking a connection down, the service clears DNS before it removes the tunnel's routes, at start-up as well. So no rule sends a name to the gateway's DNS servers once the tunnel no longer routes them; in the other order, a lookup would leave by the normal route and show the name and the server's address to the local network. A clear that fails does not stop the routes going: the service reports that it could not clean up, and connects nothing until it has. Two gaps remain, neither measured. Each system's resolver takes in a clear in its own time, so a lookup made just after the clear can still follow the old rule. And after a clear that failed, the rule stays with no route behind it until a later clean-up succeeds.

What a run applied can outlive it: after a crash, the next start removes it. A service manager restarts a failed service only so many times, so a crash at every start would leave it until someone starts the service again. In full mode that would be an IPv6 block and a catch-all that lead nowhere. So the same removal also runs as `ubc-vpn-service clean-up` once the service has stopped:

- **Linux:** the unit's `ExecStopPost=`, after every stop. The installed unit's test kills the service until systemd stops restarting it, and checks that the route left before the last kill is gone.
- **Windows:** the last failure action, which the service manager runs as SYSTEM after the third failure in a day, when it restarts the service no more. The installer's test makes a service fail three times and checks that its clean-up ran once it was not restarted. An ordinary stop needs none: the service removes everything itself before it stops.
- **macOS:** none is needed. launchd restarts a failed job every 5 seconds, with no limit, and each start removes what is left.

## Security model

- **The service trusts only its own policy file.** The gateway's name and the certificate pins live in a file only an admin can write, and no message from the GUI or CLI can change them. A client may say which of the gateway's addresses issued its session, but the service sends nothing to that address until it presents a key matching a pin in the policy.
- **The password never reaches privileged code.** It goes from the user to the command-line client through standard input or the OS keyring, and from there only to the pinned gateway. It is never written to disk, a log, or a command line. On Linux the one gap is that whoever can set the app's environment can name a session bus of their own, and so a fake Secret Service that would be given a password saved after a login; they already run as the user, so can read the real keyring and change what the app itself loads.
- **Several certificate pins are allowed.** The policy holds a list, so a planned certificate change on UBC's side does not lock users out. Pins are full-length hashes of the gateway's public key.
- **Checks fail closed.** An answer of "could not tell" counts as failure. One exception: Windows cannot show which split DNS rules its resolver took in. When our rules read back exactly and no rules from group policy exist, the check answers "cannot be observed", and the service connects and logs that split DNS could not be confirmed. Only the DNS check may give that answer; every route check must answer "yes".
- **No blind retries.** A wrong password or a pin mismatch stops at once. Retrying only wastes MFA pushes.
- **Logs are filtered.** `libopenconnect` prints the session cookie at debug level, so the service redacts its output before storing it.
- **The channel is local only.** The OS tells the service which user is calling, and the service refuses anyone but the owner. Once an owner exists, the pipe or socket permissions are narrowed to that user as well, so the OS refuses others before our code runs. The service claims its pipe or socket name exclusively and rejects remote clients.
- **Other users cannot take the channel's name.** On macOS and Linux the socket lives in a folder only root can change. On Windows the installed service's pipe is `\\.\pipe\ProtectedPrefix\Administrators\UBC VPN\service`, and Windows refuses to create a pipe under `ProtectedPrefix\Administrators` for a process that does not hold the Administrators group: another user, or an administrator's program without the admin prompt. Tailscale's Windows service does the same by default. So nobody but an administrator can hold the name while the service is stopped, and keep it from starting.

  Microsoft does not document this prefix, so a later Windows could change what it does. Nothing but the name relies on it. A client still refuses any pipe not owned by SYSTEM or the Administrators group, and sends it nothing, and the service still creates its first instance exclusively, so it never shares a pipe with anyone. If the prefix stopped working, those checks would still stop anyone taking the service's place, and the cost would be what it was before: another user could hold the name, the client would say so, and the service would stop after waiting a minute for it.

  Dev mode keeps a name of its own, `ubc-vpn-dev-<SID>`, since it runs unprivileged and could not create one under the prefix.

What a rogue program running as the same user could still do: connect, disconnect, and read status. It could not redirect the tunnel or read the password.

## The channel

- **Transport:** a named pipe on Windows, a Unix socket on macOS and Linux.
- **Messages:** JSON requests and responses, plus events pushed by the service when state changes.
- **Types:** defined once in Rust. The TypeScript types are generated from them and committed; CI fails if they drift.
- **Version handshake:** the first message each way states the protocol version, so a mismatched app and service produce a clear "please update" message.
- **When the name changes:** the handshake cannot help, because the two sides never meet. The installed pipe on Windows was once `\\.\pipe\ubc-vpn`. The app and the service are updated together, so this shows only during an update, or after one that failed part-way. A client that has the old name, facing a service that has the new one, or the other way round, finds no pipe and reports the service as not running. It connects to nothing and sends nothing. If another user holds the old name, an old client refuses it by its owner, and the service is unaffected. A new client never tries the old name, since that would give another user something to offer it.

### Who opens the channel

Only our Rust code opens the pipe or socket. The command-line client does it, and the app reaches the service through the client: it starts `ubc-vpn bridge` and exchanges JSON lines with it over standard input and output.

The reason is what a safe client has to do, which the platform crate's `connect` does and a general-purpose networking library does not:

- **Check who is listening before sending anything.** The name is meant to be out of other users' reach (see [Security model](#security-model)), but the client relies on this check and not on that. It refuses anything not owned by the system.
- **Not hand over its identity.** On Windows a pipe server can act as a client that connects without asking for identification-only access. Node's networking does not ask for it. This was tested with Node 24: a test server opened a file as the connecting user. The experiment is recorded in pull request 20.
- **Connect with the least access.** The service's pipe grants ordinary users only what a client needs. Node asks for more and is refused.

So the bridge keeps all of this in one tested place, and the app's TypeScript needs no knowledge of pipes, sockets or permissions.

The bridge forwards everything except `connect`, which carries the session cookie; the app must never hold one. It sends nothing of its own, so the app still claims ownership itself. It tells the app apart the cases the app must not retry: something other than the service is listening, or the service belongs to another user of the computer. The exact lines and the rules for every edge case are defined in `crates/core/src/bridge.rs`.

## Keeping OS-specific code small

Everything that touches the operating system sits behind one interface in one crate, with a real implementation per OS and a fake one for tests. The rest of the code does not know which OS it runs on.

OS-specific code lives in three places only: `crates/platform/`, `native/` and `packaging/`.

Route and network changes are observed through OS notifications, not polling. The previous client polled every ten seconds, mistook the tunnel's own route for the physical one, and caused connections to stall.

## VPN engine

`libopenconnect` is the only maintained open implementation of the AnyConnect protocol. We call it directly from Rust and pass it no script, so routing and DNS are done by our own code in one place.

Validated on 2026-10-11 by a throwaway test on GitHub's build machines:

| OS | Result |
| --- | --- |
| Windows | An MSVC Rust program loaded a MinGW-built library, logged in, connected, and created a Wintun adapter |
| macOS (Apple silicon) | Logged in, connected, and created a `utun` device |
| Linux | Same, including against a real `ocserv` test server |

What that test did not cover: sending traffic through the tunnel, a real UBC login, macOS on Intel, and signed builds.

Consequences we accept:

- **We build the library ourselves** on every OS, from a pinned tag. Windows has no packaged build, and Ubuntu ships a version with known bugs.
- **Many libraries are bundled.** Nine DLLs on Windows, plus Wintun.
- **Wintun support is marked experimental** by the library, with the older TAP driver as the fallback.

## GUI

TypeScript, React, Vite (through `electron-vite`), Tailwind CSS with shadcn/ui components, Motion for animation, zustand for state, pnpm for packages. Tests use Vitest and Playwright; Biome lints and formats.

The interface runs sandboxed, loads only local files, and reaches the service through a small fixed set of functions. Fonts and icons are bundled so the app looks the same everywhere.

The look is a clean dark theme, and dark is the default. Every colour, size, radius and motion value comes from one set of design tokens, and every screen is built from one shared set of components, so buttons, inputs and panels look and behave the same everywhere. A screen never styles a control by hand.

## Install, updates and releases

- **Installers:** built with `electron-builder`. A setup `.exe` on Windows, a `.pkg` on macOS, a `.deb` and `.rpm` on Linux. Each installs the app and the service together.
- **User data:** settings and the saved password stay in the user's profile and keyring.
- **Updates:** a new installer, with one admin prompt. The app finds, checks and runs it; see [Updates](#updates).
- **Releases:** the version and changelog are computed from commit messages with `git-cliff`. A workflow prepares the release as a branch, the maintainer opens it as a pull request, and after merging starts the publish workflow by hand. That workflow builds on three OSes with no write access, then a separate final step creates the tag, checksums, build attestations and the GitHub release. No bot credential is stored. See [Releases](#releases).

### Releases

Status: built. A release needs the owner's keys first: the public pair in `app/src/main/update/keys.ts` and the private pair as the `release` environment's secret (`CONTRIBUTING.md`, "Release keys").

**Preparing.** The maintainer starts Release (prepare) (`.github/workflows/release-prepare.yml`) on `main`. It runs `packaging/release/prepare.sh`, which:

1. requires a clean checkout with its whole history, and that `Cargo.toml`'s workspace version and `app/package.json`'s agree with each other and with the last `vX.Y.Z` tag (`0.1.0` before the first release), so a version changed by hand stops it. The one exception is a release that was prepared and merged but not published, below;
2. asks `git-cliff` (settings in `cliff.toml`) for the commits since that tag that release something. With none, it says there is nothing to release and changes nothing;
3. asks `git-cliff` for the next version. `cliff.toml` puts the table in `.claude/rules/workflow.md` into its terms: only `feat`, `fix`, `perf`, `refactor` and breaking changes of any type are kept; before 1.0.0 a breaking change bumps the minor version and everything else the patch; from 1.0.0 a breaking change bumps the major and `feat` the minor. The first release is 0.1.0;
4. sets the version in `Cargo.toml` (every crate takes it from there), in `Cargo.lock` with `cargo update --workspace`, and in `app/package.json`, and checks nothing else changed;
5. writes `CHANGELOG.md` again from the whole history: Keep a Changelog 1.1.0, with Added (`feat`), Changed (`perf`, `refactor`, and breaking changes of other types) and Fixed (`fix`), each breaking change marked, pull request numbers linked, and a link to each release.

The workflow then commits `chore(release): vX.Y.Z` on a new branch, `chore/release-vX.Y.Z`, and pushes that branch only, with the run's own token. It stops if the branch or the tag exists. The maintainer opens the pull request from the link it gives, CI runs on it like any other, and it is squash-merged. A `chore` commit releases nothing, so the next release starts after it.

Nothing else changes a version or the changelog. `git-cliff` is pinned by version and by the SHA-256 of its release files (`packaging/release/git-cliff.pin`, `install-git-cliff.sh`). It was chosen over release-please, which needs a token that can open pull requests and keeps its own state files, and over semantic-release, which publishes as it computes and brings a tree of npm plugins: `git-cliff` is one program that only reads the history.

**Publishing.** Once the release pull request is merged, the maintainer starts Release (`.github/workflows/release-publish.yml`) on `main` with "dry run" off:

1. **plan** (`packaging/release/plan.sh`) checks that the run is on `main`, that the `chore(release): vX.Y.Z` commit is on `main` since the last tag and every commit merged after it is of a type that releases nothing (`packaging/release/unpublished.sh`), so the changelog still says everything the release holds; main is then released as it is, that `Cargo.toml`, `app/package.json` and `CHANGELOG.md` name that version, that no tag `vX.Y.Z` is at another commit, and that the app trusts a real pair of update keys (`pnpm check:release`'s script), so the release can update itself. It keeps the version's changelog section as the release notes.
2. The three installer workflows (`installer-windows.yml`, `installer-macos.yml`, `installer-linux.yml`) are called as they are, on that commit: each builds its installers and the source of its LGPL libraries, and runs every install, update and removal test it runs on `main`. They have read access only. Their concurrency group carries the calling workflow's name, so a release and a push to `main` never cancel each other.
3. **assemble** (`packaging/release/assemble.sh`) takes exactly the expected artifacts, the setup `.exe`, the `.pkg`, the `.deb`, the `.rpm` and the three source bundles, each named for the version and matched against the SHA-256 its build recorded, and writes `SHA256SUMS`. The files go on as the artifact `release-draft`, and the SHA-256 of `SHA256SUMS` as a job output.
4. **sign** waits for the owner to approve the `release` environment; it is the only job that can read the environment's secret, `UPDATE_SIGNING_KEYS`, and it can write nothing. It checks every file against `SHA256SUMS` and `SHA256SUMS` against assemble's output (`packaging/release/check-files.sh`), then `packaging/release/sign-list.sh` gives the keys to `packaging/update/sign.mjs` on its standard input, never as an argument, and writes `update-list.json` for the `windows-x64` setup program and the `macos-arm64` package. Linux joins the list when its updates are built (issue #523). A missing secret stops it with a message naming the secret and the environment.
5. **check-list** reads the list with the app's own reader, `verifyUpdateList`, against the pairs the released app trusts (`app/tests/release-list.test.ts`, which skips itself unless the workflow names a list), and checks it names this version and exactly these installers at their sizes and SHA-256. It has no secret.
6. **publish** runs only after those, so only after approval, and has no secret. It checks the files again, records a build attestation for each (`actions/attest-build-provenance`), and runs `packaging/release/publish.sh`: it makes the tag at the built commit through the API, creates the release as a draft, uploads every file, `SHA256SUMS` and `update-list.json`, checks the draft holds exactly those files at their sizes, and only then publishes it as the latest release, so the app never sees a release with its list but not its installers. A run that stopped part way is resumed with "Re-run failed jobs" on that same run, which keeps the files it built and checked: it takes up a tag at the same commit and a draft, and refuses a tag at another commit or a release already published. A new run would build the installers again. Only this job can write.

A dry run, the default, does steps 1 to 3 on any branch, without the release commit or the keys, and keeps `release-draft` as an unsigned draft to try by hand. It signs, tags and publishes nothing.

**A release merged but not published.** Other pull requests may be merged between the release pull request and publishing. If all of them are of types that release nothing, Release publishes `main` as it is: by the rules they would not be in the changelog anyway. If any releases something or is a revert (`revert:` or git's `Revert "..."`), or if `CHANGELOG.md` changed after the release commit, Release refuses, and says to start Release (prepare) again. `prepare.sh` then finds the unpublished `chore(release)` commit for the version the files hold, works out the version again from the last tag over everything merged since, keeps the higher of that and the files' version, so it never goes down, and writes the changelog again with the new entries. A change reverted since the last release is left out of both, so the changelog never lists it: `prepare.sh` passes git-cliff `--skip-commit` for each commit a revert names on its `This reverts commit <sha>.` line, if that commit is also since the last release; the line counts only in a commit whose subject is a revert. Reverting the revert puts the change back in the code but not in the changelog. A revert of an older release's change leaves that release's section as it was. The result is a new release pull request, for the same version or a higher one, and publishing goes on from there. Release (prepare) run while only types that release nothing were merged since says the release is ready to publish, and changes nothing. A version in the files with no such commit still stops it. No merges need to be paused.

**Checked by CI.** Release (check) (`.github/workflows/release-check.yml`) runs on a pull request that changes `cliff.toml`, `CHANGELOG.md`, `packaging/release/`, `packaging/update/`, the list's reader or keys, or a release workflow. It runs `packaging/release/tests/version.sh`, which builds small repositories with made-up commits and checks each row of the table, the sections and what `prepare.sh` refuses, and `packaging/release/tests/publish.sh`, which checks what `plan.sh`, `assemble.sh` and `publish.sh` refuse, the last against a stand-in for `gh`, and `packaging/release/tests/update-list.sh`, which makes a throwaway pair with `packaging/update/make-keys.mjs`, signs stand-in installers with `sign-list.sh`, and checks the list with the app's reader, including that a changed installer, another version, and the app's own keys refuse it. The throwaway keys exist only in that job. It then prepares a release from the real history and shows its changelog section. It pushes and builds nothing.

## Updates

Status: being built, Windows first. The update list, its checks, checking, downloading, and installing on Windows exist (`app/src/main/update/`). macOS and Linux get the same flow and the same setting, with their own admin prompt and installer (issue #330). How macOS installs an update is decided ([Decision 0002](decisions/0002-macos-update-install.md)) and described below. The macOS app checks for its `macos-arm64` entry and has its launcher (`app/src/main/update/macos.ts`); until the package ships the root script, the app does not prompt and says the update was not installed. The Linux app checks for the entry of the kind of package it was installed from, and installs it through pkexec (`app/src/main/update/linux.ts`, `packaging/linux/update.sh`), as described below.

Only a run that is an installed app and a release build (`__RELEASE__`, set only by `pnpm build:release`, which `pnpm package:win`, `package:mac` and `package:linux` all use) ever checks. `scripts/check-package.mjs` fails on a packaged app that is not a release build, on all three systems: the build marks the first line of the main process's code (`scripts/release-build.mjs`), and the check reads it from the app's archive. `ELECTRON_FORCE_IS_PACKAGED` makes any run look installed, so that alone never lets a test or development run reach GitHub or the updates folder.

The app updates itself through the installer, as a person would, with no code signing and at no cost. Nothing privileged updates itself, and the service plays no part beyond disconnecting.

### The flow

1. **Checking.** At start and every four hours, the app asks GitHub for the latest release of this repository (`Nima-Hs/ubc-vpn`), over HTTPS. It talks to GitHub's own hosts only (`api.github.com`, `github.com`, and the hosts GitHub sends release downloads to), and checks every redirect against the same rules before following it. A check has a minute to finish, a download half an hour, and any body that goes quiet for a minute is dropped, so a slow answer cannot hold the updater up.
2. **Trusting the list.** The release carries `update-list.json`. The app downloads it, refuses one over 64 KiB, and checks both its signatures against a pair of public keys built into it. Only then does it read what the list says: it must be for this app, name a version newer than the app's own, and name the same version as the release's tag.
3. **Downloading.** The app takes the installer the list names for its system, and downloads that release asset into a folder of its own that only the user can write (`%LOCALAPPDATA%\UBC VPN\updates` on Windows, `~/Library/Caches/UBC VPN/updates` on macOS, `$XDG_CACHE_HOME/ubc-vpn/updates` or `~/.cache/ubc-vpn/updates` on Linux), emptied before each download. On macOS and Linux the app refuses the folder unless it is a real folder the user owns that no one else can write; on Windows the user's local profile is already the user's alone. The release must carry the installer the list names, at the size the list gives. It stops at the size the list gives, and keeps the file only if its size and SHA-256 match the list.
4. **Offering.** With "Automatic updates" on, the default, all of this happens in the background and the app then offers "Restart to update". With it off, the app checks but downloads nothing, and only says an update exists. Until the settings have been read it counts as off, so a setting that cannot be read never starts a download. A download that fails is tried again at the next check, not sooner. The setting is `global.auto_update` in the settings file, shared by every profile and on when left out; like every setting, the app saves it through the command-line client (`ubc-vpn settings set-updates`). "Check for updates now" in Settings checks at once, and Settings shows when the app last checked.
5. **Installing.** "Restart to update" takes down a connection that is up or on its way, through the service, and waits up to 30 seconds. A service that refuses is said at once, and nothing changes. If the disconnect runs late, nothing is installed and the app says so; if it then finishes within five minutes, the connection is brought back. The app copies the installer into a fresh folder made for this run, checks its size and SHA-256 again there, and leaves a note, `resume.json`, in the updates folder. It then starts the install silently behind one admin prompt, and quits. The prompt is the system's own: UAC on Windows, which says "Unknown publisher" because nothing is signed; on macOS, the system's dialog for an administrator's name and password, which comes from a system tool and not from a named developer, for the same reason; on Linux, the desktop's polkit agent asking for an administrator's password, with the message of the app's own polkit action. Everything else in this step, and every notice, is the same on each system.
   - **On Windows** a small PowerShell launcher, started on its own so that it outlives the app, calls `[System.Diagnostics.Process]::Start` with the `runas` verb on the copy, with `/S --updated`. It uses .NET directly because `Start-Process` loses the Windows error code. The paths are passed in the environment, never inside the script, and it runs `powershell.exe` by its full path under `%SystemRoot%`. Error 1223 (`ERROR_CANCELLED`) means the user said no at the prompt.
   - **On Windows, after the prompt is approved,** the launcher waits up to ten minutes for the setup program, waits for the app to have quit, and starts the installed app again as the user, then deletes its copy of the installer. It does this whatever the setup program's exit code says: some of electron-builder's failure paths end with no exit code set, so the code cannot be trusted. The setup program is not given `--force-run`, so the launcher is the only thing that starts the app, and the app's single-instance lock would stop a second one anyway. The app is started on every path after the prompt is approved: if the setup program cannot be waited for, the launcher waits two minutes instead, and if it is still running at the ten-minute limit, the app is started anyway and the copy kept for a later start to clear. Only if an install failed and took the program with it is there no app to start; the setup program's own undo leaves this state. The launcher then shows a message saying to install again, as nothing else is left to say so.
   - **How the launcher outlives the app on Windows.** Node cannot start it directly: PowerShell started with `detached` has no console and exits at once, running nothing, and one started without it is in a job that ends with the app. So the app starts a first PowerShell, which starts the launcher, outside that job, and passes on its exit code while the app is there to read it. Its working folder is System32, so it holds no folder the setup program must remove. A test in CI runs this from a real Electron parent that exits.
   - **Unproven on Windows until the first real update:** waiting on the elevated setup program through the handle the launcher gets across the prompt has not been seen working, because that needs a real admin prompt, and the test runners do not cross that boundary. The two-minute wait is there in case it does not work. If that happens, a setup program that takes longer than two minutes would have the app started while it runs. Read from the templates, not seen: setup closes the app only at its own start, so nothing closes it then. If the old files are still being moved, the app can hold one, the update aborts with "File is busy", and the app says "unfinished". If the program file has been moved and the new one is not there yet, the launcher waits up to two minutes for it. Once the files are in place, the app runs and waits for the service as usual.
   - **On macOS** a small launcher, `/bin/sh` with a fixed script, is started detached, in a session of its own, so it outlives the app. It gets only the environment macOS programs need (`HOME`, `USER`, `LOGNAME`, `TMPDIR`, and `PATH=/usr/bin:/bin:/usr/sbin:/sbin`), and `/` as its working folder. It runs `/usr/bin/osascript` by its full path with a fixed AppleScript (`on run argv`), which uses `do shell script` `with administrator privileges` and a `with prompt` text that names the version. The values are the root script, the copy's path, its size, its SHA-256 and the app's process id, and the version for the prompt. Each is passed to `osascript` as an argument and made into a shell word with `quoted form of`; the version goes only into the prompt text. No value is ever put into the script text, the same rule as Windows passing paths in the environment. The app checks each value's shape first: the SHA-256 is 64 lowercase hex digits, the size and process id are decimal integers, and the version is a plain version number. AppleScript error -128 ("User canceled") means the user said no at the prompt, as error 1223 does on Windows.
   - **What runs as root on macOS** is one fixed script, `update.sh`, in the service's folder, `/Library/PrivilegedHelperTools/io.github.nima-hs.ubc-vpn`, which only root can change. The package's install script puts it there with the service. Before the prompt the app checks that the script and every folder above it are root's, not writable by group or others, and not links. If they are not, the app does not prompt, and says the update was not installed. The command run as root is `/usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin /bin/bash -p update.sh <copy> <size> <sha256> <pid>`, put in the background, so the prompt returns as soon as it is approved and the script runs on as root without the app. The script:
     1. checks its arguments' shape, and that only root can change `/`, `/Library`, its own folder and the data folder. It uses `packaging/macos/ownership.sh`, which it sources from its own folder as `uninstall.sh` does, so an access list entry that allows anything also fails;
     2. waits up to 30 seconds for the app's process to end. Electron starts its helper processes from the app's bundle while it runs, so the bundle must not be replaced under a running app. This is what setup closing the app does on Windows;
     3. makes a fresh folder that only root can read or write, `/Library/Application Support/UBC VPN/update.XXXXXX` (`mktemp -d`), and copies the user's file into it. It reads at most one byte more than the size, so a huge or endless file cannot fill the disk, and it refuses a source that is not a regular file;
     4. checks the size and SHA-256 of its own copy against its arguments. If either differs, it deletes the copy, installs nothing and stops. From here no program of the user's can change the file;
     5. runs `/usr/sbin/installer -pkg <copy> -target /`. The package's install script does the rest: it replaces the service and starts it again, and puts the old service back if the new one cannot be installed;
     6. deletes its folder. Its messages go to `/var/log/install.log`, each starting with `ubc-vpn update:`.
   - **On macOS, after the prompt is approved,** the launcher prints the same "started" line as on Windows, and the app quits. The launcher waits for the app to have quit, then for the root script to end, up to ten minutes. It uses `ps` for this, because a check with `kill -0` fails on a root process. If it cannot see the process, it waits two minutes instead. It then waits up to two minutes for the app's program file, and starts the app as the user with `/usr/bin/open -a "/Applications/UBC VPN.app"`. If that fails, it shows the same message as on Windows, with `osascript`'s `display alert`. Last, it deletes its copy of the installer. If the root script refused the copy, nothing was installed, and the next start says the update did not finish.
   - **Gatekeeper on macOS.** `installer` run as root from the command line does not ask Gatekeeper and shows no notice. The package's CI test shows this for our unsigned package, also with the quarantine mark on it, and the mark reaches nothing installed. So an update shows no Gatekeeper text. That text stays in the install guide, for the first package, downloaded with a browser. Not confirmed yet: whether the app's own download gets the quarantine mark at all. It should not, because the app is not sandboxed, does not set `LSFileQuarantineEnabled`, and downloads with Node, not with Chromium's download manager. The result is the same either way. The CI test of the update records which is true.
   - **Unproven on macOS until the owner's Mac:** CI cannot answer the dialog, so the macOS test runs the root command with `sudo` in place of `osascript`, and everything after the prompt is real. Only a real Mac can show the dialog's exact words, whether it names `osascript`, whether it offers Touch ID, a non-admin account typing an administrator's name and password, Cancel, and `open -a` starting the app in a real session.
   - **On Linux** the platform name says which kind of package the app takes: `linux-x64-deb` or `linux-x64-rpm`. At start, an installed release build asks, as the user, `/usr/bin/dpkg-query --show --showformat='${db:Status-Status}' ubc-vpn` and `/usr/bin/rpm --query --quiet ubc-vpn`. Only if exactly one of them holds the package as installed does the app check, for that entry; otherwise (neither, both, or a tool that cannot answer within five seconds) that copy cannot update itself, and Settings says so, as for any copy without update lists.
   - **On Linux** a small launcher, `/bin/sh` with a fixed script, is started detached, in a session of its own, so it outlives the app. It gets only what a desktop app needs to start in the user's session (`HOME`, `USER`, `LOGNAME`, the locale, `DISPLAY`, `WAYLAND_DISPLAY`, `XAUTHORITY`, `DBUS_SESSION_BUS_ADDRESS`, the `XDG_` folders and session names, and `PATH=/usr/bin:/bin`), and `/` as its working folder. It runs `/usr/bin/pkexec --disable-internal-agent <root script> <copy> <size> <sha256> <pid>` in the background, with pkexec's standard output in a file beside the copy. The values are its arguments, never part of its text, and the app checks each one's shape first, as on macOS. pkexec raises the prompt through the desktop's polkit agent, under the action `io.github.nima-hs.ubc-vpn.update`, which the packages install in `/usr/share/polkit-1/actions`. That action is for the root script's exact path only, asks for an administrator every time (`auth_admin`, never kept), and shows "UBC VPN wants to install an update." pkexec runs the script only once the prompt is approved, with an environment of its own making, and the script's first line, `approved`, is how the launcher knows. pkexec's exit code 126 means the user dismissed the prompt, as 1223 does on Windows; any other end before `approved` means the install could not be started. Without a polkit agent in the session pkexec cannot ask, and the app says the update was not installed. The packages only recommend pkexec (`pkexec | policykit-1` for the `.deb`, `polkit` for the `.rpm`): it is setuid root, some systems leave it out on purpose, and the VPN does not need it. So the app looks for `/usr/bin/pkexec` at start; without it, this copy does not check for updates, and Settings says it cannot update itself and to install new versions by hand, or install pkexec, rather than prompting and then failing. The `.rpm` requires `/usr/bin/setpriv`, which the root script runs; on Debian and Ubuntu it is in `util-linux`, which is Essential.
   - **What runs as root on Linux** is one fixed script, `update.sh`, in the service's folder, `/opt/UBC VPN/resources/bin`, which only root can change; the packages install it with the service. Before the prompt the app checks that the script and every folder above it are root's, not writable by group or others, and not links. On Linux an access list's named entries are capped by its mask, which the mode's group bits show, so the mode alone is enough. If they are not, the app does not prompt, and says the update was not installed. The script, with `bash -p` and a fixed `PATH`:
     1. says `approved` and nothing else on its standard output, then checks its arguments' shape, and that only root can change `/`, every folder up to its own, and the service's state folder, `/var/lib/ubc-vpn`;
     2. asks dpkg and rpm, as the app did, which of them holds `ubc-vpn`, and refuses a copy of the other kind, or any copy if neither or both do;
     3. waits up to 30 seconds for the app's process to end, so the app's files are not replaced under a running app;
     4. makes a fresh folder that only root can read or write, `/var/lib/ubc-vpn/update.XXXXXX` (`mktemp -d`), and copies the user's file into it, reading it as the app's user with `setpriv`, at most one byte more than the size, and only from a regular file, as on macOS;
     5. checks the size and SHA-256 of its own copy against its arguments. From here no program of the user's can change the file;
     6. refuses a package that is not `ubc-vpn`, and one that is not newer than the version installed: for a `.deb`, `dpkg --compare-versions` against `dpkg-query`'s version, and dpkg is run with `--refuse-downgrade`; for a `.rpm`, `rpm --upgrade --test`, since `rpm --upgrade` refuses the same or an older version unless given `--oldpackage` or `--replacepkgs`, which it never is;
     7. runs `dpkg --refuse-downgrade --install <copy>` or `rpm --upgrade <copy>`. The package's own scripts do the rest, as for any update: they stop the service, bring the unit up to date and start it again, and keep the state and the owner;
     8. deletes its folder. Its messages, and everything dpkg and rpm print, go to the system log, tagged `ubc-vpn-update` (`journalctl -t ubc-vpn-update`), so a failed install is explained there; the launcher throws away the script's own output. It runs with `LC_ALL=C`, so its checks and what the tools print do not depend on the locale.
   - **On Linux, after the prompt is approved,** the launcher prints the same "started" line, and the app quits. The launcher waits for the root script to end, up to ten minutes, then for the app to have quit, then up to two minutes for the app's program file, and starts `/opt/UBC VPN/ubc-vpn-app` again as the user. If there is no program to start, it shows the same message as on the other systems with `notify-send`, where the desktop has it. Last, it deletes its copy of the package. If the root script refused the copy, nothing was installed, and the next start says the update did not finish.
   - **dpkg and new dependencies on Linux.** `dpkg --install` does not fetch packages. A `.deb` that needs a package the system lacks is unpacked and left unconfigured, and the app says the update did not finish; `sudo apt-get --fix-broken install` finishes it. rpm checks this before it changes anything. A release that adds a Linux dependency says so in its notes.
   - **Unproven on Linux until the owner's machines:** CI cannot answer the prompt, so the installer workflow runs the installed root script as root without pkexec, and everything after the prompt is real: it refuses the same version and a `.rpm`, and installs a higher `.deb` with dpkg. Only a real desktop can show the polkit agent's dialog and its words on GNOME and KDE, Cancel, a user who is not an administrator, and the app started again in a real session.
   - **The note** holds the version being installed, the time, whether a connection was taken down, and for which profile. The next start reads it through a size limit, and takes only that exact shape from a regular file; anything else is cleared.
     - On the version it names, or a newer one, the update took. On an older version, the app says the update did not finish, and that stays until it is dismissed or the next update, whether or not a connection comes back.
     - Either way it brings back the connection that was taken down, for the profile it was for and no other, with the window forward because a login may have a question. If that profile no longer exists, or the app does not know which it was (the connection was not started from this run of the app, and there is more than one profile), it connects nothing and says so.
     - It waits up to a minute for the service. If the service stays out of reach, it says so and keeps the note for a later start.
     - A note over a day old connects nothing. It is cleared, and the app says that it did nothing.
   - **If the user cancels the prompt** (error 1223 on Windows, -128 on macOS, pkexec's 126 on Linux), or the install cannot be started, the copy and the note are removed, the app brings back that profile's connection, and it says the update was not installed. Copies older than fifteen minutes are also cleared at start; Windows refuses to delete a program that is still running, so a copy in use is not removed.

### The update list

The release workflow writes the list with `packaging/update/sign.mjs`, which works out each installer's size and SHA-256 from the file itself. The list is JSON:

```json
{
  "format": 2,
  "key": "<the pair's id: the SHA-256 of the two raw public keys, Ed25519 first, in hex>",
  "list": "<base64 of the signed bytes>",
  "signatures": {
    "ed25519": "<base64 of the 64-byte Ed25519 signature>",
    "ml-dsa-87": "<base64 of the 4627-byte ML-DSA-87 signature>"
  }
}
```

The signed bytes are JSON too:

```json
{
  "format": 2,
  "app": "io.github.nima-hs.ubc-vpn",
  "version": "0.2.0",
  "files": [
    { "platform": "windows-x64", "name": "ubc-vpn-setup-0.2.0-x64.exe", "size": 104857600, "sha256": "<64 lowercase hex digits>" }
  ]
}
```

- **What is signed:** the text `ubc-vpn update list v2` and a newline, the pair's id and a newline, followed by the signed bytes exactly as they appear in the list. Both keys sign these same bytes. Nothing is re-encoded before checking, so no two programs can disagree on what was signed, and a signature either key makes for any other purpose, or as part of another pair, cannot pass as one. ML-DSA-87 is used in FIPS 204's pure mode, with the same first line as its context string.
- **Both signatures must be valid.** A list with one missing, one it does not know, an extra one, or one that is malformed is refused, and there is no fallback to one signature. Each must be exactly its length, in base64 that re-encodes to the same text.
- **What the app checks, in order:** the size; the format; that the key id names a pair it trusts; that there are exactly the two signatures, well formed; the Ed25519 signature and the ML-DSA-87 signature; and only then the contents. Crypto that fails counts as a signature that is not valid. `app` must be this app's id, the `appId` the installer is built with, so a list for another product signed with the same keys is refused. `version` must be a Semantic Versioning version. Each file needs a platform name, a plain file name (never a path), a size from 1 byte to 512 MiB, and a SHA-256; a platform appears at most once.
- **Versions:** the app takes a list only if its version is newer than its own, in Semantic Versioning order, with pre-releases before their release (`0.2.0-rc.1` < `0.2.0`). The same version, an older one, or one that differs only in build metadata is not an update.
- **Fields the app does not know are ignored,** so a later version of the format can add some. A change old apps must not misread gets a new `format`.
- **Platform names:** `windows-x64`, `macos-arm64`, and on Linux one for each kind of package, `linux-x64-deb` and `linux-x64-rpm`. The app on Linux takes the one for the kind it was installed from.

### The keys

- **Why two.** Ed25519 falls to a large quantum computer, and ML-DSA-87 is young. A forger must break both. [Decision 0001](decisions/0001-hybrid-update-signatures.md) compares this with a composite signature.
- **A pair** is one Ed25519 key and one ML-DSA-87 key made together, with one id. Two halves of two trusted pairs never count as one. A key belongs to one pair only and signs nothing else.
- **The private keys** are generated by the owner on their own machine. They live only as a secret of a GitHub Environment that the release workflow alone uses, limited to `main` and release tags, with the owner's approval required for every run, and in the owner's offline backup. They are never in the repository, a pull request, a fork, an issue, a log or a command line. The workflow passes both, as PKCS#8 PEM one after the other, to `sign.mjs` on standard input, or an open file descriptor, and the script prints nothing secret. It must run on the Node version in `app/.node-version`; ML-DSA with a context string needs 24.8 or later.
- **The public keys** are built into the app, in `app/src/main/update/keys.ts`, as their raw bytes in base64. The list names the pair that signed it, so several can be trusted at once.
- **Rotating** replaces the whole pair, whichever half is the reason: add a new pair, both keys new, and release; once that version is out, sign with the new pair; later, remove the old one. `pnpm check:release` fails if any key is listed twice, even in different pairs.
- **The placeholder:** until the owner adds the real public keys, `keys.ts` holds a placeholder for each half that verifies nothing. `pnpm check:release` fails while either is there, and the Release workflow's plan job runs the same check before it builds. A build with the placeholder never checks, like any copy that is not installed or runs on a system without update lists yet; Settings says it cannot update itself.

### Threat model

| Threat | What stops it |
| --- | --- |
| A forged installer or list on the release page, from a stolen GitHub token or a mistaken upload | The signatures: only the owner's keys sign lists, and a workflow can use them only with the owner's approval |
| A quantum computer, or a flaw in either signature scheme or its code | Both signatures are required, so one that still holds is enough |
| A list signed by halves of two pairs, or with a half taken away | The pair's id, which both halves sign, and the rule that exactly both are there |
| Someone between the app and GitHub | HTTPS to GitHub's hosts only, redirects included; the signatures even so |
| An older release, or its list, served again | The app refuses a version that is not newer than its own. On macOS this is the only version check: the package is built with `isVersionChecked: false`, so `installer` installs an older package too. The root script on macOS installs only the file whose SHA-256 it was given. On Linux the root script itself refuses a package that is not newer than the one installed, and dpkg and rpm are run so that they refuse it too |
| A list signed with the same keys for another product or purpose | The `app` field, and the text signed in front of the list |
| An installer swapped for another, or cut short, before the restart | Its size and SHA-256 against the list, after downloading and again when the restart begins |
| An installer swapped during the admin prompt, or before the installer opens it | On macOS and Linux, the root script's own copy, in a folder only root can read or write, and its size and SHA-256 checked there; nothing the user can write is read after that check. On Windows, nothing: see below |
| Files put beside the installer for it to load | On macOS and Linux, `installer`, dpkg and rpm load nothing from beside the package, and the root script's folder holds only its copy. On Windows, nothing: see below |
| The root update script on macOS replaced, or tricks in its environment | The script is in the service's folder, which only root can change; the app checks that before the prompt, and the script checks it again with `packaging/macos/ownership.sh`. `env -i` with a fixed `PATH`, `bash -p`, and every value passed as an argument and checked for shape, in the app and in the script |
| The root update script on Linux replaced, run for another file, or tricks in its environment | The script is in the service's folder, which only root can change; the app checks that before the prompt, and the script checks it again. The polkit action covers that one path. pkexec gives it a fixed environment, it runs with `bash -p` and a fixed `PATH`, and every value is an argument checked for shape, in the app and in the script. It installs only `ubc-vpn`, of the kind already installed, and only a newer version |
| A download that never ends, or a huge list | The list's 64 KiB limit and the size the list gives |
| A fork's releases | The app asks for this repository's releases only |
| One leaked private key | The other half of its pair; the owner rotates the pair as above |

What it does not stop:

- **Both private keys leaking together.** They are kept in one place and used in one run, so a theft there takes both: two keys guard against broken mathematics or code, not against a stolen secret. The owner rotates the pair; until then, whoever has them can forge an installer.
- **On Windows, a program already running as the user replacing the installer.** This applies to Windows only; on macOS the root script's copy and check close it. The second check catches a file changed before "Restart to update" was pressed. It does nothing about one changed after it: the copy sits in a folder the user can write, from the end of that check until the setup program opens it, and that time includes the whole admin prompt, which waits for a person with no time limit. Such a program can replace the copy, or put a library beside it for the setup program to load, and the prompt would then run its code as an administrator. Only a signature checked at elevation would stop this. It is an accepted risk for v0.1.0, until code signing: such a program could as well start its own program behind its own admin prompt, which looks the same while nothing is signed.
- **On macOS and Linux, a program already running as the user changing what the app passes to the root script.** It could pass another file and that file's SHA-256. It could as well start its own `osascript` or pkexec prompt, which looks the same while nothing is signed. On Linux the file must at least be a package named `ubc-vpn`, newer than the one installed, but its contents are not checked against the list there. The root script still installs exactly the bytes whose SHA-256 it was given, never a link's target and never a file changed after its check. It is an accepted risk for v0.1.0, until code signing.
- **Withholding updates (a freeze).** Lists do not expire, by design. Someone who can block GitHub can keep the app on its version; Settings shows when it last checked. Someone with a token that can change this repository's releases can do the same without the app noticing: replace `update-list.json` with an older, validly signed list, which the app refuses as not newer, or delete the release. The check succeeds and finds nothing new. They still cannot make the app install anything the owner did not sign.
- **An installer that is not signed.** Windows shows "Unknown publisher", and on macOS the admin prompt comes from a system tool, not from a named developer. Signing is reconsidered after v0.1.0 (see "Open points").

### Package managers, after v0.1.0

Installing with a package manager comes after v0.1.0, on all three systems: Homebrew on macOS (issue #409), winget on Windows (issue #410), and an apt and dnf repository on Linux (issue #411). Each installs the same installer the update list names, so the result is the same as the app's own update.

There must be one updater, not two. Homebrew's cask says `auto_updates true`, so `brew upgrade` skips it unless the user asks with `--greedy` or `--greedy-auto-updates`, and the app's own updater stays the only one. With "Automatic updates" off, a Homebrew user can run `brew upgrade --greedy-auto-updates ubc-vpn`. Homebrew compares its cask's version with the version it installed, not with the app, so a greedy upgrade can install an older version if the cask is behind the app; the cask must follow each release closely. On Linux a repository makes `apt upgrade` and `dnf upgrade` a second updater, so the app's updater must give way to it when the app came from the repository; that choice is for the owner, in issue #411.

## Development and testing

Most work needs no admin rights.

| Layer | What runs | Admin needed |
| --- | --- | --- |
| Logic tests | The service's logic against the fake OS layer | No |
| Dev mode | The real service as a normal process with fake routing and a fake engine; the GUI connects as usual | No |
| System tests | Real routes, DNS and tunnel against a local `ocserv` | Yes; runs in CI |
| Real UBC connection | The installed app against UBC | Yes, plus the maintainer's MFA |

Dev mode is compiled out of release builds, and a test fails if a release build accepts it.

## Repository layout

```
Cargo.toml          workspace; holds the one version number
crates/
  core/             shared logic and channel message types; no OS code
  engine/           wrapper around libopenconnect, with its C helper
  platform/         the OS seam: routes, DNS, tunnel, service setup; real and fake
  service/          the privileged service program
  cli/              the command-line client
  test-lines/       writes the lines CI requires from a test's output; tests only
app/                Electron app
native/             pinned build recipes and patches for libopenconnect, per OS
packaging/          installer scripts and service definitions, per OS
docs/               this document and user docs
```

## Details agents need

These were settled on 2026-10-11, after the first version of this document, to remove ambiguity before development.

### Supported systems for v0.1.0

- Windows 10 and 11 on x64.
- macOS 14 or later on Apple silicon.
- Ubuntu 22.04 or later and Debian 12 or later (`.deb`), and current Fedora (`.rpm`), on x64.

Only IPv4 subnets are routed. IPv6 routes the user chooses are refused, and in split mode the system's IPv6 setup is left untouched. The one exception is full mode: the service adds the two halves `::/1` and `8000::/1` on the tunnel, to block IPv6 rather than carry it (see "Full tunnel").

### Files and where they live

| File | Holds | Written by | Readable by |
| --- | --- | --- | --- |
| `policy.json` | Gateway host name, certificate pins, optional route allow-list | The installer; admin only | Every user |
| `state.json` | The owner | The service; admin only | Admin only |
| `settings.json` | Username, chosen subnets and DNS domains, preferences | The user | The user |

All three are JSON. Only the CLI reads and writes settings, through `crates/core`; the app asks the CLI.

| | Policy | State | Settings |
| --- | --- | --- | --- |
| Windows | `%ProgramData%\UBC VPN\` | `%ProgramData%\UBC VPN\` | `%APPDATA%\UBC VPN\` |
| macOS | `/Library/Application Support/UBC VPN/` | `/Library/Application Support/UBC VPN/` | `~/Library/Application Support/UBC VPN/` |
| Linux | `/etc/ubc-vpn/` | `/var/lib/ubc-vpn/` | `$XDG_CONFIG_HOME/ubc-vpn/`, or `~/.config/ubc-vpn/` |

An update replaces `policy.json` and never touches `state.json` or `settings.json`. Uninstalling removes the policy and the state.

The settings folder belongs to the CLI. Beside `settings.json` it holds:

- `settings.json.lock`, which a command holds from reading the settings to saving them, so one change cannot undo another. Where the file system cannot give the lock, the change goes ahead without it and says so.
- `settings.json.damaged-1` to `-3`, earlier settings files that `ubc-vpn settings reset` moved aside. A reset never replaces one of them.
- `app/`, the app's own profile (Electron's data). The app keeps nothing else there and never opens `settings.json`.

On macOS and Linux the CLI creates the folder for the user alone and refuses to use one that the group or others can write to.

The app does not open `settings.json` or `policy.json` itself. It runs `ubc-vpn settings`, which reads the settings, checks routes the user typed, and saves them, so the rules for routes exist once, in `crates/core`, and are the ones the service applies when connecting. The lines exchanged are defined in `crates/core/src/settings_cli.rs`. Saved routes are used by the next connection. When the VPN is up, `set-routes` also sends the routes it has just saved to the service in an `update_routes` request, and `set-tunnel` sends the mode it has just saved in a `set_tunnel` request (see [Full tunnel](#full-tunnel)). Each reply says what came of that. The points below are for routes.
- **Checks:** the service checks the change as it checks a connect, against the policy and the network the connection was set up on. When the change adds DNS domains to a connection that has none, it also checks the DNS servers the gateway assigned. A change it refuses leaves the connection as it was.
- **No change:** a change to the routes the tunnel carries already is answered at once and does nothing. Each change is logged in one line under the repeat rule, so asking for changes again and again cannot fill the log.
- **Applying:** it adds the new routes, then sets split DNS for the new domains, then removes the dropped routes. It removes only routes it added itself, and keeps the routes to the gateway's DNS servers until the connection ends.
- **Verifying:** it checks the result, including that each dropped network no longer goes through the tunnel, unless a remaining route still holds it.
- **Failing closed:** if any step or check fails, the connection is closed and everything it applied is removed.
- **The bridge:** it refuses `update_routes` from the app, as it refuses `connect`, so a tunnel only ever carries routes from the user's saved settings.

### Which routes the service accepts

The user chooses the subnets, but the service does not apply them blindly. A new install has none: the user adds their own. Split mode needs at least one, so a connect in split with none is refused before anything is sent, and the client and the app say it as the step to take ("No UBC networks are chosen yet"), not as a fault. Full mode carries all traffic, so it needs none: a connect in full with an empty list is accepted, and every other rule below, the allow-list among them, still applies to whatever subnets and domains there are. A full tunnel with no subnets is not switched to split, which would carry nothing; the switch is refused with that guidance and the connection stays full. The rule is the same on every system. Beyond that, the service refuses:

- any route wider than `/8`, which rules out a default route and the usual ways of splitting one in two. This guards against mistakes; it does not cap how much a long list of routes covers in total;
- any IPv6 route;
- any route that touches a loopback, link-local, multicast or reserved range;
- more than 256 subnets or 256 DNS domains;
- anything outside the policy's allow-list, when the policy has one;
- a route the networks the machine is directly on cover entirely between them: their routes are more specific, so the tunnel would carry none of it;
- a route that is one of those networks, or that would take what the machine needs on one into the tunnel (below).

A refused route fails the connection with a clear reason. Nothing is applied partially.

**A route inside a network the machine is on** is judged by what it would take, not by where it lies: the longest prefix wins, so it takes the addresses it holds and nothing else. It is accepted when it is narrower than that network, whatever the size of either. What the user chose then goes through the tunnel rather than to whoever has those addresses on the local network. **While connected, other devices on that network with addresses in the subnet cannot be reached.** The rest of it stays direct. The rule is the same on every system and in both modes. Such a route is refused when it would take one of these (one that a smaller local network inside the route holds is not taken):

- the router;
- an address of this computer's own, on any adapter;
- the gateway's address;
- an IPv4 DNS server this computer uses without the VPN. In split mode every other name would otherwise be asked through the tunnel, where nothing answers. Windows lists the servers of every adapter that is up. An adapter with a default route and no server means they are not known. macOS lists those of its primary network, and of any other program's resolver for every name, as `scutil --dns` shows them, but never full tunnel's own. Linux lists those in `/etc/resolv.conf`, or, behind systemd-resolved's own resolver, in `/run/systemd/resolve/resolv.conf`. Any other resolver on this computer, at a loopback address or one of its own, is not explained by any list. When the servers are not known, the route is refused too; a route outside every local network is not.

While connected, the service looks at the DNS servers every 10 seconds when the tunnel carries part of a local network. A server that has moved into a route, as a DHCP renewal can make it, closes the connection; so do servers that cannot be found at two looks in a row. A change of routes is judged by the servers of that moment, and refused, with the connection as it was, when they forbid it.

**What a later change of the network can do.** A change of this computer's addresses, the lengths of their networks or its router closes the connection, so one that lands inside an accepted route does.

**DHCP servers are not checked.** This was decided for now; no system but Windows and macOS says in one place which server it is. A renewal sent to a server inside the route gets no answer. A client that follows RFC 2131 (4.4.5) then asks by broadcast, which no route takes, before its lease ends. What remains: the lease is renewed late; and with a client, or a network, where that broadcast does not work, the lease ends and the connection closes with the address.

The gateway is held to a stricter rule than the user: a DNS server it assigns may not be in a network the machine is on at all, and the tunnel address may not be that of a DNS server the machine uses.

Each route is checked, after it is applied, at an address it alone decides: outside every network the machine is directly on that lies inside it (their routes are more specific, so `10.0.0.0/8` from a home network on `10.0.0.0/24` is checked at an address outside the home network), never the gateway's, and a DNS server's only when nothing else is left. When a route is inside a wider local network, the rest of that network is checked too: the addresses just before and after the route, one in each quarter of the network, the router, the computer's own addresses there and its DNS servers must not use the tunnel.

A chosen subnet may contain the gateway itself; UBC's gateway sits inside a campus range users will want. So that traffic to the gateway never loops into its own tunnel, the service first adds a route for the one address the tunnel is connected to, through the physical network, and keeps it there for the life of the connection. It decides which network is physical when the tunnel is created and never re-derives it from a table that already contains the tunnel. When the physical network changes, the tunnel is no longer usable: the service tears everything down and reconnects from a clean state.

### Full tunnel

**Where it is available.** Full mode needs the operating system to do it and to report every IPv6 change (`NetworkEvents::reports_ipv6_changes`). Windows, macOS and Linux all do.

Split tunnel is the default and the reason this client exists. A user may instead send everything through the VPN: one global setting, `global.tunnel` in the settings file, `split` or `full`, shared by every profile. The policy file may forbid full mode (`"full_tunnel": "forbidden"`); left out, it is allowed. Full mode is not a route the user chooses: the rules above for routes still apply to the user's own subnets, and full mode is modelled and checked on its own.

**What full mode does:**

- **All IPv4 traffic goes through the tunnel.** The service adds `0.0.0.0/1` and `128.0.0.0/1` through the tunnel. It never touches the default route. The halves are more specific than any default route, so they win whatever its metric, and a default route renewed by DHCP changes nothing.
- **IPv6 is blocked.** The service adds `::/1` and `8000::/1` through the tunnel, which has no IPv6 address, so every IPv6 connection that no more specific route takes elsewhere (the local network's link-local and on-link prefixes, or another interface's) fails at once, and programs fall back to IPv4. Linux would instead send it into the tunnel from another interface's IPv6 address, and the program would wait for an answer that never comes. So there an `unreachable` route of the product's, at a lower metric, stands in front of each IPv6 half and refuses at once. It is on no interface, so it outlives a killed service's tunnel: IPv6 then stays blocked until systemd starts the service again, which removes it. Teredo and 6to4 cannot get round this: they carry IPv6 inside IPv4, and that IPv4 follows the halves. Where the tunnel adapter has no IPv6 at all, the halves cannot be added. Full mode is then refused, before anything is changed, if there is an IPv6 leak path: a unicast IPv6 route on any interface other than the tunnel, whether that interface is up or down, other than `fe80::/10` (link-local), `::1/128` (loopback) and `ff00::/8` (multicast); Teredo's `2001::/32` counts. With no leak path it goes ahead without the IPv6 halves, since nothing can leak. That is a snapshot: while connected, the service checks again whenever an IPv6 route or address changes on any interface (`Ipv6Changed`), and fails closed if a leak path has appeared. macOS refuses an IPv6 route onto a device with no IPv6 address, so there the service gives the tunnel a link-local anycast address, which nothing is ever sent from, while it adds the halves, and takes it off again. A macOS tunnel has no IPv6 only when an administrator turned it off for the device. A route that macOS scopes to one interface is not a leak path, since the halves could not take its traffic (see "What it cannot do").
- **All DNS goes to UBC's DNS servers, through the tunnel.** On Windows a catch-all name-resolution rule (NRPT namespace `.`) names the tunnel's DNS servers, beside the split-DNS rules for the user's domains. It takes precedence over Windows' habit of asking every network's DNS server at once: queries go only to the tunnel's servers, over IPv4 and IPv6 alike. A single-label name is sent to UBC's servers with the local network's suffix added. The rules this product writes are volatile, so a restart of the computer removes them. After a crash the service clears them when it starts again, and once the service manager restarts it no more, its clean-up does (see "Connecting, step by step"). On Linux the catch-all is the routing domain `~.` on the tunnel's link in systemd-resolved, with the link's default route on (see "DNS on Linux"). It goes with the tunnel device. On macOS the `.` rule is a supplemental resolver entry for the empty name, beside the split-DNS entry. It is in effect only when it is the one such entry and comes before the network's own resolver in the order macOS asks them. macOS removes both entries when the service's process ends, even killed. Another program's DNS for domains of its own still answers for those domains on every system.
- **DNS outside the tunnel is blocked.** Before the halves go in, the service blocks DNS (TCP and UDP to ports 53 and 853) that would leave by anything but the tunnel or another software tunnel, so a program or resolver that asks a server of the local network itself gets no answer instead of leaking the name. The block is recorded before it is made, and the local network's own domains are claimed for the tunnel's servers once the `.` rule is in. It is read back with the other checks; while connected it is renewed and read back every 10 seconds, on every change of the network, and on a change of routes, and anything but "in effect", "could not tell" included, closes the connection. It is removed last: on a switch to split once the halves are gone, and at teardown once the tunnel is closed, whether this connection made it or an earlier run did. One that cannot be removed stays, so nothing leaks, and the teardown reports it is not clean; it is removed before the next connect, at start-up, and by the clean-up. Where the block holds for this computer but not for what it forwards for virtual machines and containers, as on Windows 10 and Windows 11 before 22H2, full mode goes ahead, the log says so, and the app's connection details and `status` show "Forwarded DNS: not blocked" for as long as full mode is on, the same on every system.
- **The local network stays reachable directly:** every network the machine is on, on any adapter (a virtual machine program's host-only network is on an adapter of its own), and the router. Their routes are more specific than the halves. The user's own subnets inside one of them are the exception (see above). The gateway keeps its own route through the physical network, as in split mode. A network counts only through an address in use, on an interface that is up: on Windows, one whose duplicate-address check finished (preferred, or deprecated but still valid). An adapter that is not connected, such as unplugged Ethernet, Bluetooth or an idle VPN adapter, has a tentative `169.254.x.x` address with no route, so it puts the machine on no network, and that range goes through the tunnel like any other. A `169.254.x.x` address in use, such as on a cable with no DHCP, has a route and stays direct.
- **The user's own subnets and domains stay applied.** Full mode adds to them, so switching is only adding or removing the halves and the `.` rule, and routing the gateway's DNS servers when the connection had not. A route change in full mode keeps the halves and the `.` rule. When it drops every DNS domain, the split-DNS rules stay until the mode or the connection ends: clearing them on Windows takes the `.` rule with it, and names would go to the local network's resolver until it was set again. They name the same servers as the `.` rule, so nothing changes for the user.

**What it refuses**, before anything is changed, with `route_refused` and a reason the user can read. At `connect`, the policy and the OS are checked before anything is done, the network before the gateway is contacted, and the rest once the tunnel is open and before anything is applied to it. On `set_tunnel`, all of it is checked before the switch is admitted, so the connection is kept as it was:

- the policy forbids it;
- the gateway assigned no DNS server, so DNS could not go to UBC (one it assigned that cannot be used fails the connect as in split mode);
- another program already sends all traffic somewhere, such as another VPN's own `/1` halves, or already resolves all names, such as a foreign `.` rule from Tailscale's "override local DNS" or exit node, or on Linux `~.` on another link or in `resolved.conf`. On Linux it also includes policy routing: a routing rule other than the kernel's own three that sends packets to a table with a default route or a half, as WireGuard's `wg-quick`, Mullvad and a Tailscale exit node set up, whichever packets the rule is for. The kernel's own `local` and `default` tables count when such a rule asks them, so `default` put before `main` is refused too. Since the DNS block lets other VPNs' tunnels through, a default route on another tunnel (kind `tun` or `wireguard`) is refused in any table, asked by a rule or not. So is a default route whose next hops are not named one by one, such as one with several next hops, while any other tunnel exists: a machine with such a default route and Tailscale installed is refused full mode;
- the router is not inside a network the physical interface is on, such as with a `/32` or point-to-point address, or a router given by DHCP option 121, so it could not be kept reachable directly;
- the tunnel has no IPv6 and there is an IPv6 leak path, as above;
- DNS outside the tunnel cannot be blocked here: a resolver outside the tunnel is asked on another port, or the Hyper-V firewall of WSL or of another program that makes virtual machines or containers is off (named, with how to turn it back on), or whether it can be blocked could not be checked;
- the operating system cannot do it, or cannot report IPv6 changes, which full mode must watch.

**What it cannot do**, said to the user:

- **Programs that resolve names themselves,** such as a browser using DNS over HTTPS or a program with its own resolver, are not sent to UBC's DNS servers. Their traffic still goes through the tunnel, so nothing leaks onto the local network.
- **Names only the local network knows** (`.lan`, `.home`) and captive portals do not resolve. On Linux systemd-resolved still prefers the local network's link for a name under a domain that network announced (by DHCP, set as the link's search domain by NetworkManager), for a single-label name, and for the reverse lookup of an address on the local network, and has no setting to change that. Those questions do not leave all the same: the block refuses DNS to the local network's servers, so such a name fails, or resolves through the tunnel where its domain was claimed there beside `~.`. `packaging/linux/tests/systemd.sh` shows that neither kind is seen on the runner's network. mDNS, LLMNR and NetBIOS names still work: they never go to a DNS server, and their multicast questions on the local network are the gap that remains.
- **More specific routes of other interfaces still win.** Examples are a second network adapter, a virtual switch for virtual machines, or Tailscale's `100.64.0.0/10`. Traffic to them goes there, not through the tunnel. macOS itself routes `169.254.0.0/16` and multicast to the local network.
- **On macOS, programs that choose a network themselves** are not all sent through the tunnel, as some of Apple's own services and other VPNs' own connections are not. On the network macOS uses first, such a program reaches nothing outside the local network: one that binds to the interface (`IP_BOUND_IF`), to the interface's address, or connected before full mode, fails at once, and nothing of it is seen on the wire (tested on macOS 15 and 26). Two ways out remain. It still reaches the local network, as every program does in full mode, the router included, and so a DNS server there. And on any other network that is up, for which macOS keeps a default route scoped to that interface, it leaves by that network: tested for a program bound to the address, and expected from that route, not tested, for one bound to the interface. The DNS block rejects their DNS both ways; their other traffic is not blocked. Programs that let macOS choose, as almost all do, always follow the tunnel.
- **On macOS, encrypted DNS set by a configuration profile, and iCloud Private Relay,** have not been tested with full mode. What they send follows the routes, so it goes through the tunnel unless it binds to a network as above.
- **A virtual machine on a bridged network,** such as one on a Hyper-V external switch or in macOS's bridged mode, on every system: its frames go straight onto the network card, as another computer's on the local network would, and never pass this computer's routes, DNS or block. Full mode covers this computer and what it forwards, not such a machine. "Forwarded DNS is not blocked" never claims it.

**The DNS block on Windows** blocks TCP and UDP to ports 53 and 853, over IPv4 and IPv6, from leaving by anything but loopback, our tunnel or another software layer-3 tunnel. It uses the Windows Filtering Platform:

- **Where.** Filters at `ALE_AUTH_CONNECT` refuse a new connection, and judge the open ones again when a filter changes. The same ones at `OUTBOUND_TRANSPORT` judge each packet. They are in a sublayer of our own of the highest weight. Our blocks are final; our permits leave Windows Defender Firewall free to block.
- **Other tunnels.** An interface is let through when the kernel says it is virtual (type 53), carries IP packets (NDIS medium 19), and is not hardware, a filter over another interface or an encapsulation, as Wintun's and OpenVPN's are. Only an administrator can install such a driver. TAP devices, Windows' own VPNs, mobile broadband and kinds we do not know are blocked. The filters name each interface, so one made later stays blocked until the block is refreshed.
- **How long.** The objects belong to a dynamic session of the service, so Windows removes them when the service ends, even when it is killed, and there is nothing to remove at start-up. Between a crash and the service's restart DNS is not blocked.
- **What is read back.** The block is in effect only while Windows lists our session, and our provider, sublayer and filters are there exactly, with nothing else under our identifiers. A hard permit of another program in a sublayer of the same weight at `OUTBOUND_TRANSPORT`, which could let DNS out by an interface we block, means it is not. Callout drivers decide in code of their own, which cannot be read, so one could let DNS out unseen.
- **DNS over HTTPS.** Port 443 is not blocked. Windows asks a server over HTTPS only if it is in its list of known ones, and the `.` rule sends every name to UBC's servers but those that a more specific rule of another program takes. When such a rule names a known server that a route more specific than the halves could reach, the block is refused.
- **Forwarded for a virtual machine or a container** (WSL, Docker Desktop's WSL engine, Hyper-V containers): the filtering platform sees these packets only where they are forwarded, without ports, so Hyper-V firewall rules block them instead. Two rules, for TCP and UDP, apply to every VM creator and block ports 53 and 853 of every address that a route more specific than the halves takes by an interface that is not let through; this computer's own addresses are left out, since DNS to them is answered here under the filters. They are stored, not a session's, so they outlive a crash: unblocking deletes them by name, as the service does at start-up. A new list is written before the old one goes. The block is in effect only while they read back exactly, no VM creator's firewall is off, policy applies local rules, and no other allow rule is evaluated before them for DNS. Windows' own allow rules for constrained interfaces (`MPSSVC_CONSTRAINED_INTERFACE_RULE_*`) are not counted: they apply to no other interface. If a VM creator's firewall is off, such as WSL's with `firewall=false` in `.wslconfig`, full mode is refused, naming it and how to turn it back on. Windows before 11 version 22H2 has no Hyper-V firewall: full mode goes ahead there, and the service's log, the app and `status` say forwarded DNS is not blocked for as long as full mode is on. WSL's default DNS tunnelling answers its lookups through Windows itself, under the `.` rule; the rules are for a program in the VM that asks a server itself. GitHub's runners cannot run a VM, so what the rules block is tested by hand, from a program in WSL and in a Hyper-V VM that asks a server on ports 53 and 853 itself. Last tested by hand: never (date: —).
- **Not covered.** Raw frames, which need an administrator. The shared check runs on a runner with Wintun adapters shown as a card, a TAP device and an unknown type; a bridge, Windows' own VPN interface and packets from a virtual machine cannot be made there. Virtual machines that Windows' Hyper-V firewall does not cover, if any: the list of VM creators is read on the runner. If an interface that was let through is removed and another gets the same identifier, it is let through until the next check, at most 10 seconds later.

**The DNS block on macOS** blocks the same ports with pf, the packet filter. It applies to what the computer forwards too, so `ForwardedNotBlocked`, which until [#481](https://github.com/Nima-Hs/ubc-vpn/issues/481) only the log reports, does not arise here:

- **Where.** The rules are in pf anchor `com.apple/000.io.github.nima-hs.ubc-vpn`, which macOS's own `/etc/pf.conf` evaluates and whose name sorts before Apple's own anchors. The system's ruleset is never changed. One rule passes DNS out by each interface let through, and the last rejects it by every other, for both families, as a packet leaves, forwarded ones included.
- **Other tunnels.** An interface is let through when the kernel made it as a program's software tunnel: point-to-point, of the utun type and family. The OS's own IPsec tunnels and every other kind are blocked. Names are not trusted, and one made later stays blocked until the block is refreshed.
- **How long.** pf rules outlive the process, so after a crash DNS stays blocked until the service clears them as it starts again. Uninstalling clears them too, whether the service was running or not ([#489](https://github.com/Nima-Hs/ubc-vpn/pull/489)). launchd runs nothing when a job stops, so a service that crashes over and over before its start-up clean-up keeps DNS blocked until the computer restarts. That fails closed, not open ([#490](https://github.com/Nima-Hs/ubc-vpn/issues/490)). pf is turned on with a reference of the service's own and given back when it unblocks.
- **What is read back.** The block is in effect only while the anchor holds exactly our rules for this tunnel, every interface let through is still a software tunnel, pf is on, and pf reaches the anchor. For that, every ruleset pf evaluates first is read, and the block counts as not in effect if any of these holds:
  - a pass there could end the evaluation for DNS first;
  - a translation rule passes;
  - an anchor rule on the way to ours has conditions;
  - there is too much to read.
- **Not covered on the runners.** A bridge with a real member, a gif tunnel carrying IPv4, and the OS's IPsec tunnels are checked on a real Mac ([#456](https://github.com/Nima-Hs/ubc-vpn/issues/456)). Neither macOS 14 nor a real gateway has been tested with full mode.

**Checks.** Every one must answer yes, or the connection fails closed:

- an address in each IPv4 half, outside the user's subnets and the local network, uses the tunnel;
- an address in each IPv6 half uses the tunnel, unless there was nothing to block as above; the IPv6 check answers yes only when every route of the longest matching prefix goes through the tunnel;
- the gateway, the router and every network the machine is on, outside the user's subnets, do not use the tunnel. The check is "not the tunnel", not "the physical interface": a host-only network rightly uses its own adapter;
- each DNS server uses the tunnel;
- the DNS rules read back exactly. Windows cannot show which server a query really went to, so DNS answers "cannot be observed" there, as for split DNS; issue #214 is the end-to-end test of it. On Linux systemd-resolved's own state is read back, and `packaging/linux/tests/systemd.sh` shows end to end which way a name goes. macOS shows the resolvers in effect (`scutil --dns`), so there the answer is yes or no.

**Switching while connected** goes the way of a live route change, with `set_tunnel`, and never reconnects:

- **To full:** route the DNS servers if the connection had not, add the halves, then the `.` rule, then check.
- **To split:** remove the `.` rule, then the halves, then check that addresses outside the user's subnets no longer use the tunnel, IPv6 included, and that the `.` rule is gone.
- **Teardown** removes the halves, then the `.` rule, while the routes to the DNS servers still carry every name, then goes on as for a split connection: split DNS, then the tunnel's routes, then the rest.
- **A switch that fails its checks is undone:** switching must not break the connection. When every step of a switch worked but its checks failed, the service undoes it, removing what it added and putting back what it removed, each change recorded as for the switch. It then checks the mode it had in full, as a switch to that mode is checked: for split, the subnets and split DNS, and that the halves, the IPv6 halves and the `.` rule are gone; for full, everything full mode checks. Only when the undoing and its checks both pass does the connection stay up, in the mode it had. The channel then sends `switch_undone` with the reason (`verification_failed`), just before the state. `ubc-vpn settings set-tunnel` reports it as refused, and the app shows "Still on split tunnel" (or full) with the reason and saves the mode back. The DNS servers' routes that a switch to full added stay: a change never removes them. Split DNS for domains a route change dropped in full mode is not put back when a switch to split is undone: it was kept only because clearing it takes the `.` rule with it.
- **Failing closed:** a step of a switch that fails, or an undoing that fails or whose checks fail or cannot tell, closes the connection and removes everything, as for a route change. A connect that fails its checks is never undone this way: it fails and removes everything. So does a change detected while connected (`Ipv6Changed`, a change of the physical network).
- **What the user sees:** the VPN never drops, UBC traffic is never interrupted, and nothing leaks, but connections to non-UBC sites may reset on a switch. A connection that was open to such a site starts sending its packets another way, from another address.
- **The bridge** refuses `set_tunnel` from the app, as it refuses `update_routes`. The mode comes from the user's saved setting, which `ubc-vpn settings set-tunnel` saves and then applies.

### Who the owner is

The owner is the only user the service takes commands from.

- **Before anyone has claimed it,** the service accepts one request, `claim`, from any local user, and nothing else. The app and the CLI both send it automatically on first use, so whichever the user runs first makes them the owner.
- **Once claimed,** the service writes the owner to `state.json`, narrows the pipe or socket permissions to that user, and refuses everyone else.
- **Changing the owner** needs admin rights: an admin deletes `state.json` or runs the service's reset command.
- **Updates keep the owner,** because they do not touch `state.json`.

This works the same way on all three OSes, and does not depend on which account typed the admin password during install. The cost is a window between install and first use in which any local user could claim the service.

### How the app drives login

The app never handles the cookie, and never talks to the gateway. It runs the CLI and relays prompts:

1. The app starts `ubc-vpn connect --json`.
2. The CLI takes the username from settings and the password from the keyring when they are saved, and asks for whatever is missing. It uses the active profile, or the one `--profile <id>` names. A saved password is sent only for the username it was saved for, compared without regard to case; one saved for another username is deleted and the user is asked. A saved password is never sent twice in a row after a refusal. If the gateway rejects an attempt that used it, the CLI reports `wrong_password` and remembers that the saved password is in doubt; the next attempt asks the user to type the password. The gateway does not say which answer was wrong, so the saved password is deleted at once only when no one-time code was entered in that attempt. When a code was entered it is kept until the next attempt settles it: a typed password that then succeeds replaces it. After a successful login, once the service has accepted the connect, the CLI saves a typed password when the profile asks for that. A refused password keeps the saved username; a username the gateway refuses as a username (`check_username`) is forgotten, with its saved password. With no usable keyring the CLI says so and asks for the password each time.
3. Each question is one JSON line on the CLI's standard output: `{"type":"prompt","id":1,"kind":"password","label":"Password"}`. `kind` is `username`, `password`, `code` or `text`. A prompt may also carry a `message` with whatever the gateway says alongside the question.
4. The app answers on the CLI's standard input: `{"type":"answer","id":1,"value":"..."}`, or `{"type":"cancel"}` to stop.
5. When the gateway accepts the login, the CLI sends the service a `connect` request carrying the cookie, the address of the gateway that issued it, the chosen subnets and the chosen DNS domains, over the channel. The service uses that address only as a hint about where to connect: it refuses addresses that cannot be a gateway, and whatever answers must still match a pin in its own policy before the cookie is sent.
6. If a password that worked was to be saved and could not be, the CLI first says so with `{"type":"password_not_saved"}`; the connect goes ahead, and the app says so on the connection screen until the next login. The CLI ends with one final line and exits: `{"type":"done"}`, or `{"type":"error","code":"wrong_password","message":"..."}`. Error codes include `wrong_password`, `pin_mismatch`, `cancelled`, `gateway_unreachable`, `route_refused`, `busy`, `not_owner` and `service_unavailable`.

#### The Duo method

UBC's gateway reads how a login is confirmed from a suffix on the username: `@app` (a push), `@call` (`@phone` is its old name), `@sms`, or `@` followed by a passcode. Each profile saves the method as `duo_method` (`push`, the default, `call`, `sms` or `passcode`), and its username is the CWL username and department alone, such as `jdoe.dept`. `null` means the username is sent as typed.

- **Composed at login.** The CLI puts the suffix on the username it sends: `@app`, `@call`, `@sms`, or `@<code>`. Every connect uses the saved method, the ones the app starts by itself at sign-in, for auto-connect and after a session ends included; only `connect --duo <method>` uses another, for that connect, and saves nothing. With `passcode` the CLI asks for the code (6 digits) through the same prompt channel as the password, each time, just before the username is sent. It is never saved. A username typed at the prompt with its own `@` is sent as typed.
- **Texted codes.** With `sms` the gateway is expected to refuse the first login and text passcodes. After a login sent with `@sms` is refused, the CLI asks once for the texted code (6 to 8 digits) and logs in again with `@<code>` and the same password, saved or typed. A second refusal is handled as any refused login with a code entered. A gateway that takes `@sms` at once, or asks for the code on a form of its own, never sees the second login. This follows what UBC's own users report, not a document: check it against the real gateway.
- **The passcode is a secret.** A username with a code in it, and the code, are handled as the password is: registered with the log sink, never printed, never in the settings, and masked by the redaction as a second line of defence wherever `@` (or `%40`) is followed by 6 digits or more.
- **Migration.** A profile saved before the method was a setting has none in the file. When read, a username ending in a known suffix is split (`@phone` becomes `call`); a passcode found there is dropped, and the file is saved again without it by the next command that reads it. A username with any other `@` is left as it is, with `null`, so nobody is locked out; one with no `@` gets `push`. The format only gains a field: an older version keeps it, unread.
- **In the app.** The profile editor offers the method, push first. The main screen has a "Duo" choice beside Connect, which saves to the profile in use, so a change needs no trip to Settings. While the gateway is answered, the login screen says what to do: approve the push, answer the call, or enter the texted code. A question at any login brings the window forward, so a passcode at a connect the app started by itself is asked in plain sight, and never skipped or swapped for another method. The app never passes `--duo`.
- **The saved password is the account's.** It is bound to the username without a known suffix, so changing the method keeps it, and a password saved for `jdoe.dept@app` before the change is still `jdoe.dept`'s.

From then on the app learns the connection state from the events the service pushes, which reach it through its bridge. `ubc-vpn login` does steps 2 to 4 only and reports whether the credentials work, without connecting.

The exact message types live in `crates/core` and are the reference; this section describes their shape.

#### User agent

Every request to the gateway, from the login and from the tunnel, carries the user agent `AnyConnect UBC VPN <version>`, one constant (`USER_AGENT` in `crates/engine/src/ffi/handle.rs`) that is the same on all three systems. `libopenconnect` adds its own version after it, so the gateway sees, for example, `AnyConnect UBC VPN 0.1.0 v9.21`.

It must start with `AnyConnect`. Since about 2026-12-16, UBC's gateway answers the AnyConnect XML login (aggregate-auth) with 404 unless the user agent starts with `AnyConnect`; `UBC VPN` and openconnect's own `Open AnyConnect VPN Agent` both get 404. After a 404, `libopenconnect` falls back to the older HTML login, and that path refuses any `@` in the username, so every Duo suffix fails with "Invalid character in User-Name". Cisco's client uses the XML login and is not affected. The stand-in gateway in the engine's tests refuses other user agents the same way, so the login tests fail if the constant changes.

### Wire format

Newline-delimited JSON, one message per line. The service drops a connection that sends a line longer than 64 KiB. TypeScript types are generated from the Rust types with `ts-rs`.

### The log the owner can read

The service keeps its recent log lines in memory and the owner can read them, for the app's log view and for a report to paste into a bug report. The shapes are in `crates/core/src/protocol/`: the requests in `mod.rs`, and the lines and pages in `log.rs` (protocol version 7).

- **What is kept:** 500 lines from the service and the engine, and 100 lines that the client hands over from a login, in a space of their own so a client cannot push the service's lines out. Nothing is written to disk.
- **Before a line is kept:** the service removes any character that could mislead when shown, then every secret it holds at that moment, then everything from a word such as `cookie`, `pass` or `session` to the end of the line, which it replaces with `[redacted]`. The one exception is the words the gateway showed on its login form, its error or message, which the login writes as one line starting `The gateway said: `: they are what tells the user what went wrong, and UBC's say `password` and `username`, so they are kept whole, in the CLI's output and in a line the CLI hands over, apart from every secret held and any Duo passcode, which are still removed. They come from the form, which carries no cookie, and never from the library's own output, whose every line is still cut at a marker. A line that is empty or too long after the first step is replaced whole by a marker, not shortened to fit. Debug-level lines are never kept. Only the exact form of a secret is found; one that is split or encoded is not.
- **The session cookie** is held for this cleaning for 30 seconds after a connection ends, or until the next one starts, and is then wiped.
- **Reading:** `logs` returns a page of lines after a given point, `watch_logs` asks for new lines as events, and `diagnostics` returns a short summary with no paths and no user names. All are for the owner only. A reader that falls behind loses log events, not its connection, and reads the gap again with `logs`.
- **What a reader may see:** login lines can name the username and what the gateway said, and lines can name local paths and addresses. The app's log view is not built yet; it will say so before it copies a report.

### When the session expires

If the service cannot resume a session, during reconnect or otherwise, it reports "login needed" and stops. The app asks the user to log in again. The service never retries a login by itself.

### DNS on Linux

Only systemd-resolved is supported. The tunnel's link there has the DNS servers and the chosen domains for routing only, with its default route, LLMNR and multicast DNS off. Full mode adds the routing domain `~.` and turns the default route on. `~.` is what takes names from the physical network's link: a default route alone would only be asked beside it. The packages declare it as a dependency, since Debian does not install it by default. The `.rpm` names `systemd-resolved`. The `.deb` names `systemd-resolved | systemd (<< 251.3-2~)`, because on Ubuntu 22.04 it is part of systemd and no separate package exists. Where it is not running, connecting fails with a message that says so.

### Licences outside Cargo

`cargo deny` covers Rust crates only. npm packages get their own licence check in CI.

Wintun, the Windows tunnel driver, ships as a prebuilt signed binary under its own licence, which is neither one of the permissive licences on our list nor LGPL. The owner has approved bundling it, on the conditions recorded in `.claude/rules/dependencies.md`. It is the one component of the Windows installer that is not open source, and packaging must leave it out of any code signing.

The app's bundled fonts are under the SIL Open Font License 1.1, approved in the same place for font files only.

The Microsoft Visual C++ runtime (`vcruntime140.dll`) ships beside the service and the command-line client, copied unmodified from the building Visual Studio's `VC\redist` folder, which Microsoft's Distributable List allows. The owner approved it on the conditions in the same file; its version and checksum are pinned in `packaging/windows/vcruntime.lock`, and Microsoft's Visual Studio Community 2026 licence terms (the maintainer's licence, under which it is redistributed) and Distributable List ship with it. Their distribution requirements are met by the setup program's licence page and by indemnifying Microsoft, as the rule records. The two programs are linked with `/DEPENDENTLOADFLAG:0xA00`, so the DLLs they import come from their own folder, the admin-only install folder, and System32, and never from the working folder or `PATH`.

### What the installers must do

A trial packaged the app with pnpm and `electron-builder` on all three OSes, installed it on CI runners, and looked at what landed where. It works. These are the rules it produced; each was observed on a runner unless it says otherwise.

**Every OS**

- The installed service and the libraries it loads run only from a folder that ordinary accounts cannot change: writable only by root on macOS and Linux, and only by SYSTEM, the Administrators group and Windows' own installer account (TrustedInstaller) on Windows. Every folder above it is owned by one of those accounts and lets no one else delete, rename or replace what is in it, so the folder cannot be swapped either; adding something new is allowed there, since users may create folders in the root of a drive. The installed service checks this when it starts and refuses to run otherwise. On Windows it also keeps those folders open while it runs, so none can be renamed (`crates/platform/src/windows/program.rs`). On macOS and Linux it is stricter (`crates/platform/src/unix/program.rs`): the folder, every file in it and every folder above it up to `/` are real folders and files, not links, owned by root, with no group or other write, so `/tmp` fails even though it is sticky. The path is walked from `/` one open folder at a time without following links. On macOS an access list entry that allows anything also fails, since it can grant writing the mode does not show. `ubc-vpn-service install` makes the same check before it changes anything. Dev mode, which runs unprivileged from a build folder, is exempt.
- Extra files (the command-line client, the native libraries, licence texts) ship as separate files beside the app, outside the app archive. They arrive on the user's disk byte for byte as built.
- Electron's fuses are set so that a packaged app cannot be run as plain Node, ignores `NODE_OPTIONS` and `--inspect`, and loads its code only from the app archive. No fuse covers `--remote-debugging-port`, so the main process removes the remote debugging switches itself before anything else.
- The archive's integrity is checked at start on Windows and macOS. Electron has no such check on Linux, where root-owned files are the only protection.
- electron-builder's updater is not included, and the build produces no update feed for it. The app's own updater reads a signed list instead; see [Updates](#updates).
- The fonts' licence files are copied into the package explicitly; the build does not pick them up by itself.

**Windows**

- The setup program installs for the whole machine into `Program Files` and does not let the folder be changed. Given the `/D=` option it stops with a message and installs nothing; in the trial that option installed, and registered the service, in a folder ordinary users could write to.
- The data folder under `ProgramData` gets its owner and access list set by the installer on every install and update, never inherited: a folder made there by default lets users create files in it. A user can also create the folder before the first install, so on a first install the installer empties a folder it finds there, unless the administrators alone own and control it and its `state.json` names an owner: a failed update leaves such a folder, and the setup program run after it counts as a first install, so emptying it would let anyone who can make an update fail reset the owner. On an update it keeps the contents, so `state.json` survives. The service checks the folder's owner and access list when it starts, and refuses to run if they are wrong.
- The installer's script hooks run as an administrator and can register, start and remove the service. During an update the old version's removal hooks run before the new version's install hook, so the service is stopped before files are replaced.
- With no certificate nothing is signed. If signing is added later, DLLs are never included in it, so `wintun.dll` keeps WireGuard's signature.

**macOS**

- `/Applications` is writable by any user in the admin group without a password, so such a user can swap the whole app. The service and its libraries therefore do not run from inside the app. The installer's script copies them to `/Library/PrivilegedHelperTools/io.github.nima-hs.ubc-vpn`, which only root can write, and the daemon runs from there.
- `ubc-vpn-service install` registers the service as the launchd daemon `io.github.nima-hs.ubc-vpn` (`packaging/macos/io.github.nima-hs.ubc-vpn.plist`, written to `/Library/LaunchDaemons`), which starts it from that folder and refuses to register it anywhere else. launchd restarts it after a failure, five seconds apart, and a stop sends `SIGTERM` and gives teardown 30 seconds. What the service says as it starts and stops goes to `service.log` in the data folder. Not tested: a daemon the user has turned off under Login Items, which only a real Mac can show.
- The data folder, `/Library/Application Support/UBC VPN`, holds the policy, the state and the channel's socket, so it is root's with mode 0755 and `policy.json` is root's with mode 0644. Only root can change the folder or any folder above it, and an access list entry that allows anything counts against all of them, as for the service's own folder. The folders above are checked before the install touches anything. A fresh install empties the folder, unless only root can change it and its `state.json` names an owner. An update keeps what is in it and never fixes a folder others could change, because the state cannot be trusted afterwards: the install stops. It only sets the group of one that is safe, since a folder the service remade itself has the group of the folder above. The service and the client refuse a folder that breaks the rule when they use it.
- That leaves two copies of the libraries: the one in the app, which the command-line client loads as the user, and the one the service loads. Both stay separate files that can be replaced, which is what the LGPL asks for.
- The service, its libraries and the policy are in the package's scripts folder, not in the app. macOS unpacks that folder where only root can change it, so nothing in `/Applications` can be swapped before it is copied. `postinstall` copies them to a new folder beside the old one and moves it into place, so a running service is never overwritten, then runs `ubc-vpn-service install`, with `--fresh` when there is no job yet. If that fails it puts the old folder and the old policy back, and starts the old service again; the app has already been replaced and stays new. A new app and an old service compare versions when they connect and tell the user an update is needed if they cannot work together. Before any of this it requires that only root can change `/`, `/Library` and `/Library/PrivilegedHelperTools`, and `uninstall.sh` does the same. Nothing in the package's scripts ever runs a file from `/Applications`. The app holds only the client and its libraries. `/usr/local/bin/ubc-vpn` is a link to the app's client, made only when `/usr/local` and `/usr/local/bin` are real folders only root can change and nothing else is at that name. The scripts change nothing else there and never make those folders. Otherwise there is no command, the script says so, and the client still works by its full path, `/Applications/UBC VPN.app/Contents/Resources/bin/ubc-vpn`.
- The package's own minimum is what keeps it off a macOS older than 14. The programs and the libraries declare 14.0 too, but that does not reliably stop them being loaded. No runner is that old, so the installer workflow shows the same package with a newer minimum being refused.
- A `.pkg` has no uninstall. The project ships `uninstall.sh` in the service's folder (`sudo /Library/PrivilegedHelperTools/io.github.nima-hs.ubc-vpn/uninstall.sh`), which stops the daemon and removes it, the copied service and libraries, the app, the `ubc-vpn` link, the record of the package, the policy and the state. Each user's own settings stay.
- Installer scripts run twice per install, so they must be safe to repeat.
- The package is built with no signing identity. Using the ad-hoc identity would re-sign, and so change, every bundled library. The files keep the ad-hoc signatures the linker and `bundle.sh` gave them, which Apple silicon needs to run them, and the installer workflow checks that they are byte for byte the ones staged.
- One file is signed again: `Electron Framework`. The Electron fuses are bytes inside it, and Apple silicon kills a process as soon as it reads a page of code that does not match its signature. `scripts/after-pack.cjs` sets the fuses and then signs that file alone, ad hoc, over its code alone, as the linker had. The installer workflow checks every program in the installed app against its signature. The runner's macOS let the app start without that, so starting it is not enough of a test.
- From documentation, not tested: macOS blocks an unsigned package downloaded with a browser until the user allows it in System Settings.

**Linux**

- The app lands in `/opt/UBC VPN`, owned by root. The path contains a space, so every script and unit file quotes it.
- `ubc-vpn-service install` registers the service as the systemd unit `ubc-vpn` (`packaging/linux/ubc-vpn.service`, written to `/etc/systemd/system`), which starts it from `/opt/UBC VPN/resources/bin` and refuses to register it anywhere else. The unit runs it as root with only `CAP_NET_ADMIN` and `CAP_CHOWN`, the file system read-only apart from `/run/ubc-vpn` and `/var/lib/ubc-vpn`, and no device but `/dev/net/tun`; it explains each setting. A stop sends `SIGTERM` to the service alone and gives teardown 30 seconds.
- Our install and removal scripts are added to the ones `electron-builder` supplies, not put in their place. The supplied scripts set up the sandbox helper and the AppArmor profile the sandbox needs on Ubuntu 24.04. `check:package:linux` fails if the package's scripts do not hold them unchanged (`packaging/linux/after-install.sh`, `after-remove.sh`).
- The service, the command-line client and `libopenconnect.so.5` are in `/opt/UBC VPN/resources/bin`, the library as a file of its own, never a link. None has an rpath or runpath, so the loader searches no folder before the service has checked its own; the engine loads the library by its full path. The installer workflow checks this with `readelf -d`. `/usr/bin/ubc-vpn` is a link to the client, and `/usr/bin/ubc-vpn-app` electron-builder's link to the app.
- The root update script, `update.sh`, is in the same folder, and the polkit action pkexec takes for it in `/usr/share/polkit-1/actions/io.github.nima-hs.ubc-vpn.update.policy` (see [Updates](#updates)). Both are files of the package, so dpkg and rpm replace and remove them; `check:package:linux` checks both are there with their modes.
- The install script runs `ubc-vpn-service install`, with `--fresh` on a first install, which copies `resources/policy.json` to `/etc/ubc-vpn/policy.json`, so no file of the package is a dpkg conffile. Where systemd is not running, as in a container, the scripts skip the service and say so. An update keeps the service and `/var/lib/ubc-vpn/state.json`, with the owner in it: the new version's script stops the service, brings the unit up to date and starts it again. A removal runs `ubc-vpn-service uninstall`, which also removes the policy and state folders, as on Windows; purging removes them too if that did not run. The user's own settings stay. Every script is safe to run twice.
- Removing the `.rpm` must delete the app's own folders, which are otherwise left behind empty.
- The `.rpm` is built without the links `rpmbuild` adds under `/usr/lib/.build-id`. Every Electron app would own the same ones, so two such packages could not be installed together.

## Open points

- **Linux update prompts.** One pkexec prompt, through the desktop's polkit agent. To confirm on the owner's machines: the dialog's words on GNOME and KDE, Cancel, and a user who is not an administrator.
- **macOS update prompts.** One admin prompt, decided in [Decision 0002](decisions/0002-macos-update-install.md). To confirm on the owner's Mac: the dialog's words, Touch ID, and a non-admin account.
- **Windows install folder owner.** On the CI runner the account that ran the installer kept full control of the install folder. On a normal machine with UAC the owner should be the Administrators group; to confirm on a real machine, or set the owner in the installer.
- **Package and command names.** The trial's package was named after the app's `package.json`; choose the final names before release.
- **Signing.** Revisit before a public release. A signed macOS build needs a setting that keeps the bundled LGPL libraries replaceable.
- **Proxy mode.** A no-admin mode that exposes a local proxy was considered and set aside in favour of transparent routing.
