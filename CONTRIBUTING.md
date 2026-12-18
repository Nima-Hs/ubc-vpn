# Contributing

## Setup

Install Rust with [rustup](https://rustup.rs/). It picks up the version pinned in `rust-toolchain.toml`.

Install [prek](https://prek.j178.dev/) and enable the git hooks once per clone:

```sh
cargo install --locked prek   # or: winget install j178.Prek
prek install
```

The hooks are defined in `.pre-commit-config.yaml`, so [pre-commit](https://pre-commit.com/) works too.

To work on the app in `app/`, install the [Node.js](https://nodejs.org/) version named in `app/.node-version`, then let it provide the pinned [pnpm](https://pnpm.io/):

```sh
corepack enable
cd app
pnpm install --frozen-lockfile
```

The pnpm version is the `packageManager` field of `app/package.json`. `app/README.md` has the commands for running and testing the app.

On Linux, the command-line client keeps saved passwords in Secret Service through the system's D-Bus library, `libdbus-1`, which it loads at run time. Building it needs that library's headers and `pkg-config`: `sudo apt install libdbus-1-dev pkg-config` on Debian or Ubuntu. CI installs them at the exact versions pinned in `native/linux/test-packages.sh`, from that script's dated Ubuntu snapshot. CI keeps the snapshot's signed package lists and the packages between runs with `actions/cache`, so it keeps working while the snapshot is down: on every run, restored or not, the script checks the lists' signatures against the Ubuntu archive key and every package against the size and hash in the signed lists, and stops on any mismatch rather than fetching a fresh copy. The script's hash is part of the cache key, so changing the snapshot or a pin starts a new cache. The script also refuses a cache that holds anything but regular files and folders the runner owns and can read, such as a symbolic link, and lists whose release files differ from the SHA-256 pinned in the script. If a broken entry makes every run fail, delete it with `gh cache delete <key>`, using the key the "Restore the pinned packages" step logs, and the next run fetches from the snapshot again. The script replaces the machine's package sources, so never run it on a machine you keep. Never turn on a `vendored` feature of the D-Bus crates: libdbus must stay the system's own library (`.claude/rules/dependencies.md`).

Apart from that, ordinary builds and tests need no native library. Only the engine's `libopenconnect` feature does, and it takes our own build of it, never one installed on the system. Download the artifact of the newest `Native library` run on `main` for your OS, unpack it into an empty folder, and name that folder:

```sh
gh run list --workflow native-windows.yml --branch main --event push --status success --limit 1
gh run download <run-id> --name libopenconnect-windows-x64 --dir <folder>
UBC_VPN_NATIVE_DIR=<folder> cargo test -p ubc-vpn-engine --features libopenconnect,fake
```

The command-line client and the service connect for real only when built with their `real-engine` feature, which takes the same folder. They load the library from the folder the program is in, and from nowhere else, so on Windows put the libraries beside the programs after building:

```sh
UBC_VPN_NATIVE_DIR=<folder> cargo build -p ubc-vpn-cli --features real-engine
UBC_VPN_NATIVE_DIR=<folder> cargo build -p ubc-vpn-service --features real-engine
native/windows/stage.sh <folder> target/debug
```

`stage.sh` also downloads the Wintun pinned in `native/windows/wintun.pin` and checks its checksum. That copy is for your own machine only: Wintun's licence lets us pass it on only inside our installer. Build each program with `-p`, not `--workspace`, so no other crate's features are switched on for it. A build with `real-engine` and `dev-mode` together refuses to run as the installed service. `ubc-vpn connect` then logs in to the gateway named in the installed policy. The service, in installed mode, needs administrator rights and the installed policy and state folders, so until the installer exists run it only on a machine you can reset.

The macOS and Linux artifacts hold a tarball to unpack, and the tests there build a small stand-in library with the system's C compiler (`cc`). `.github/workflows/engine.yml` has the exact steps.

To build the Windows library yourself rather than download it, install MSYS2 from the dated `msys2-base` archive pinned in `native/windows/base.lock`, not from the MSYS2 installer: from Git Bash, `native/windows/base.sh <new-folder>` downloads it from `repo.msys2.org`, stops if its SHA-256 differs, and unpacks it into that folder. `native/windows/README.md` has the steps after that. The build stops in an MSYS2 that has any package that is not the archive's or a locked one, and `.github/workflows/native-windows.yml` installs MSYS2 the same way.

The engine's login tests talk to a stand-in gateway in `crates/engine/tests/gateway/`, written for the Python version pinned in that workflow, with nothing beyond its standard library. Without it those tests are skipped and say so. To run them, make a throwaway key in a folder outside the repository and name the Python and the folder:

```sh
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=vpn.example.test" -keyout <folder>/key.pem -out <folder>/cert.pem
UBC_VPN_TEST_PYTHON=<python> UBC_VPN_TEST_GATEWAY_DIR=<folder> cargo test -p ubc-vpn-engine --test fake_gateway
```

Some engine tests drive a real gateway, ocserv, which only the engine workflow starts: on a Linux runner, `crates/engine/tests/ocserv/start.sh` installs it with `native/linux/test-packages.sh`, which holds the exact version and the dated Ubuntu snapshot it comes from, and starts it as root with a made-up account. The script replaces the machine's package sources and runs a root service, so never run it on a machine you keep. Without `UBC_VPN_TEST_OCSERV_DIR` those tests are skipped and say so. ocserv is only used for testing and is never shipped.

The Installer (Linux) workflow tests the installed client against a real Secret Service, gnome-keyring, in a session it makes up for the run (`packaging/linux/tests/keyring-session.sh`). It installs gnome-keyring with `native/linux/test-packages.sh` too, so never run that test on a machine you keep. It is a test tool, and never shipped.

The tunnel tests that create a real tunnel device run only with `UBC_VPN_TEST_DEVICE` set, which only the engine workflow sets: on a Windows runner, as administrator, with the Wintun pinned in `native/windows/wintun.pin` beside the test programs, and on macOS and Linux runners in a step of their own, as root. Do not set it on your own machine; without it those tests are skipped and say so.

A skipped test passes, so each test that needs root, an elevated process, a gateway or a device prints `RAN: <name>` (`RAN AS ROOT: <name>` in `platform-unix.yml`) once it has run, and the workflow fails unless every name listed for its OS is a whole line of the log. The names are in `.github/ran/<workflow>/<os>/*.txt`, one per line (`engine-device` is the engine workflow's root step). When you add such a test, add its name to a file there, or a file of your own; the workflow needs no change. `.github/ran/check.sh` does the check, and `.github/ran/test.sh`, which CI runs, tests it. Say the line with `ubc_vpn_test_lines::whole_line!`, not `println!`: tests in parallel share standard output with the harness, and a plain line can land after another test's `test <name> ... `, where the check rightly does not count it. `test.sh` fails on a plain `println!("RAN`.

## Development mode

Development mode runs the real service, the real command-line client and the app together as yourself, with no admin rights. Routing, DNS and the gateway are pretend: nothing on your network changes and nothing is sent to UBC. It is the only way to run the three together today, because the real VPN engine is not connected yet.

The commands below are for a POSIX shell, run from the repository root. On Windows use Git Bash.

### Build

```sh
cargo build --locked -p ubc-vpn-service --features dev-mode
cargo build --locked -p ubc-vpn-cli --features dev-mode
```

Build each program by itself with `-p`, as shown. The programs are `target/debug/ubc-vpn-service` and `target/debug/ubc-vpn`. Without the feature neither knows `--dev`, and the service stops at once, saying it has no VPN engine yet.

### Where it keeps its files

Dev mode has a folder and a channel of its own, so it never reads or changes an installed UBC VPN.

| | Dev folder | Channel |
| --- | --- | --- |
| Windows | `%LOCALAPPDATA%\UBC VPN Dev\` | the pipe `ubc-vpn-dev-<your SID>` |
| macOS | `~/Library/Application Support/UBC VPN Dev/` | `$TMPDIR/ubc-vpn-dev-<your user ID>/service.sock` |
| Linux | `$XDG_CONFIG_HOME/ubc-vpn-dev/`, or `~/.config/ubc-vpn-dev/` | `$XDG_RUNTIME_DIR/ubc-vpn-dev-<your user ID>/service.sock` |

The dev folder holds `policy/policy.json`, `state/state.json` and `settings/settings.json`. On macOS and Linux the socket goes under `/tmp` when the variable is unset or not an absolute path. To start afresh, stop the service and delete the dev folder.

### Write the policy

The service reads its policy from the dev folder and does not create it. Make the `policy` folder inside the dev folder and save this as `policy.json` in it:

```json
{"gateway":"vpn.example.test","pins":["pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]}
```

Both values are made up. The pretend gateway presents the first pin in this file, so any well-formed pin is accepted. Without the file the service stops with "The policy file cannot be read".

### Start the service

```sh
target/debug/ubc-vpn-service --dev
```

It says it is running and stays in the foreground. One user can run one dev-mode service: a second one stops with "The channel could not be opened: already exists".

### Use the command-line client

`--dev` goes first, before the command. In another terminal:

```sh
target/debug/ubc-vpn --dev status
echo '{"subnets":["10.255.0.0/24"],"dns_domains":["dept.example.test"]}' | target/debug/ubc-vpn --dev settings set-routes --json
target/debug/ubc-vpn --dev settings get --json
target/debug/ubc-vpn --dev connect
target/debug/ubc-vpn --dev status
target/debug/ubc-vpn --dev disconnect
```

- The first `status`, `connect` or `disconnect` that reaches the service makes you its owner.
- `connect` uses the saved routes. With none saved it ends with `route_refused`, so save some first, as above or in the app.
- `connect` needs a terminal. It asks three questions, and the pretend gateway accepts exactly one answer to each: username `alice`, password `correct-horse-battery`, one-time code `123456`. These are made up and are compiled only into a dev-mode build. Any other answer is refused as a wrong password.
- The username is saved after a connect that worked and is not asked for again. A refused login forgets it.
- While connected, `status` shows the pretend tunnel `fake0` with the address `10.255.0.2`.

`target/debug/ubc-vpn help` lists every command and exit status.

### Start the app against it

With the service running, and the app's packages installed as in Setup:

```sh
cd app
UBC_VPN_CLI=../target/debug/ubc-vpn UBC_VPN_DEV=1 pnpm dev
```

- `UBC_VPN_CLI` names the client you built. The app starts it for everything it does.
- `UBC_VPN_DEV=1` has the app start that client with `--dev`. Only exactly `1` turns it on. The app then shows "Development mode. This is not the real VPN." on every screen.
- `UBC_VPN_PROFILE` is optional. It names the folder for the app's own profile, which is Chromium's caches and preferences. Without it an app that is not installed uses a folder named `UBC VPN App Dev`, beside the installed product's folders and never inside them.

An installed app ignores all three variables. Log in with the same made-up answers as above.

`pnpm demo` is something else: the interface alone, with no client and no service. `app/README.md` describes it.

### The tests that run it

Two tests run the real programs together in dev mode. Each makes a temporary home of its own and removes it, so neither touches your dev folder. On Windows the pipe is named after the user and not the home, so both stop at once if a dev-mode service of yours is running.

```sh
UBC_VPN_SYSTEM_SERVICE=<absolute path of ubc-vpn-service> cargo test --locked -p ubc-vpn-cli --features dev-mode --test system -- --nocapture
```

The other drives the app's window as well; `app/README.md` has its command (`pnpm test:system`). Both are skipped, and say so, when the variables that name the programs are not set. `.github/workflows/system.yml` and `.github/workflows/app-system.yml` run them on all three OSes.

### Tests never touch what is installed

No test may reach the UBC VPN installed on the machine it runs on. That means its service, the user's settings, and the passwords saved in the OS keyring (Windows Credential Manager, macOS Keychain, Secret Service).
- **Fakes:** tests use the platform fake, the fake keyring, and temporary folders of their own.
- **The real client program:** a test that runs it points it at a channel that test alone names and nobody serves, with `UBC_VPN_TEST_CHANNEL`. Only a debug build reads that variable, so a release build always talks to its own channel. In a release test build, a test that could reach a service therefore runs only when `CI` is set, since CI machines have no UBC VPN installed. **Never set `CI` on your own machine when you run tests with `--release`:** that would let them reach the service you have installed.
- **The system tests** use dev mode, with its own channel and folders.
- **Real-keyring tests** run on CI only.

### Never ship it

A program built with `dev-mode` must never be released or installed: it can be told to trust a pretend gateway and to apply no routes. A release builds each program by itself with `-p` and without the feature, and CI fails if the service or the client would be built with any feature that has `dev`, `fake` or `debug` in its name (`.github/workflows/ci.yml`).

## The Windows installer

The setup program is built with [electron-builder](https://www.electron.build/), pinned in `app/package.json` like the app's other packages. Its settings are in `app/electron-builder.yml`, which holds the settings every system shares (`app/electron-builder.mac.yml` and `app/electron-builder.linux.yml` extend it), and what each package must hold is in `app/scripts/package-files/`. Our additions to the setup script are in `packaging/windows/installer.nsh`. It installs the app, and in `resources\bin` the service, the command-line client, the native libraries, Wintun and the Visual C++ runtime, which it gathers from `app/stage/`. On Windows, with the app's packages installed as in Setup, Rust, and the native library unpacked as in Setup, from the repository root in Git Bash:

```sh
packaging/windows/stage.sh <native-folder> <native-run> <recipe-folder> <sources-archive>   # checks the libraries against their manifest, builds the programs with the real engine, gathers the libraries and the policy
packaging/windows/stage-redist.sh                                                           # adds Wintun, the Visual C++ runtime, their licences and the licence page
cd app
pnpm package:win         # builds the app, then dist/ubc-vpn-setup-<version>-x64.exe
pnpm check:package:win   # fuses, licence files, the staged files, and no updater files
```

`<native-folder>` is the unpacked `libopenconnect-windows-x64` artifact of a Native library run on `main`, and `<native-run>` that run's ID, which is recorded in `SOURCES.txt` and the sources archive. `<recipe-folder>` is `native/windows` as it is at the commit the artifact's `manifest.json` names (`recipe.commit`), for example from `git archive <commit> native/windows`. `stage.sh` first checks every library in its `bin` and every source archive in its `source` against the SHA-256 its `manifest.json` records, and the recipe in `source/recipe` against `<recipe-folder>`, file by file (`packaging/windows/check-native.mjs`). It stops on a mismatch, a missing file, or a file or folder that neither accounts for: that manifest and recipe are what tie each shipped library to its published source. `packaging/windows/tests/check-native.sh` tests the check.

The setup program shows a licence page that must be accepted before anything is written: UBC VPN's licence and the third-party terms, Microsoft's for the Visual C++ runtime among them (`app/stage/license.txt`, written by `stage-redist.sh`). A silent install (`/S`) shows no page; running one counts as accepting it. After the folder is secured it runs `ubc-vpn-service install`, which writes the policy (`packaging/windows/policy.json`) into `%ProgramData%\UBC VPN`, registers the service and starts it. The uninstaller runs `ubc-vpn-service uninstall` first. Wintun and the Visual C++ runtime may only be passed on inside the setup program, so `app/stage` is never committed, and CI never keeps them as an artifact.

Electron is the one the lockfile pins: `pnpm package:win` first runs `node_modules/electron/install.js`, which downloads it and checks it against the SHA-256 sums in the pinned `electron` package's `checksums.json`, and electron-builder packages that copy (`electronDist`). electron-builder downloads its other tools itself the first time: NSIS 3.12 (chosen by `toolsets.nsis` in the settings), 7-Zip and its own helpers, each checked against a SHA-256 that the pinned version of electron-builder carries, so they change only when electron-builder is updated. They are kept in `%LOCALAPPDATA%\electron-builder\Cache`.

Nothing is signed.

The service and the command-line client need Microsoft's Visual C++ runtime, `vcruntime140.dll`, which the installer puts beside them. It is not downloaded: it is the copy in the `VC\Redist\MSVC\<version>\x64\Microsoft.VC145.CRT` folder of the Visual Studio that builds them, and `packaging/windows/vcruntime.lock` pins the compiler and runtime versions and its SHA-256 (any edition has the same file). Install Visual Studio, or the Build Tools, with the "Desktop development with C++" workload (the C++ x64/x86 build tools), then, in Git Bash:

```sh
packaging/windows/vcruntime.sh <folder>   # copies it into <folder>, or says what differs
```

If it stops because your Visual Studio has another compiler or runtime version, the lock is for the one on GitHub's runner; the build there is the one that ships. When the runner image moves to a new compiler or runtime, the installer workflow (`.github/workflows/installer-windows.yml`, the only one that runs it) stops in the same way and prints the new versions and SHA-256 to review and put in the lock. Microsoft's Visual Studio Community 2026 licence terms, under which the maintainer redistributes the file, and its Distributable List are in `packaging/windows/licenses/`; update them when the Visual Studio version changes.

`.github/workflows/installer-windows.yml` stages and builds it, installs it silently on a GitHub runner, checks what landed where and who can change it, that the service runs and answers a standard user, installs it again over itself, removes it, and checks nothing is left. Other jobs build setup programs with one step made to fail and check each undoes everything, and the main job checks that declining the licence page, a folder holding another product and `/D=` all leave things as they were. Those checks are in `packaging/windows/tests/installer.ps1`. They install for the whole machine, so they run only on the runner; do not run them on your own computer.

## The Linux packages

The `.deb` and the `.rpm` are built with the same electron-builder, with the settings in `app/electron-builder.linux.yml`. It installs the app in `/opt/UBC VPN`, and in `resources/bin` the service, the command-line client and `libopenconnect.so.5`, which it gathers from `app/stage/`. Our install and removal scripts are in `packaging/linux/`; the two that run after a step hold electron-builder's own scripts unchanged, and electron-builder fills them in, so a shell variable in them is written without braces. On Linux, with the app's packages installed as in Setup, Rust, the D-Bus headers, and an unpacked `libopenconnect-linux-x64` build, from the repository root:

```sh
packaging/linux/stage.sh <native-folder> <native-build> <sources-archive>   # checks the library against its manifest, builds the programs with the real engine and no rpath, gathers the library and the policy
cd app
pnpm package:linux         # builds the app, then dist/ubc-vpn_<version>_amd64.deb and dist/ubc-vpn-<version>.x86_64.rpm
pnpm check:package:linux   # fuses, licence files, the packages' scripts, dependencies and links, and no updater files
```

`<native-build>` says where the library was built, and goes into `SOURCES.txt`. electron-builder downloads fpm itself the first time, checked against a SHA-256 that the pinned electron-builder carries. fpm builds the `.rpm` with `rpmbuild`, from the `rpm` package (`sudo apt install rpm` on Debian or Ubuntu); CI installs it at the version pinned in `native/linux/test-packages.sh`. fpm writes the `.deb` with the `ar`, `tar` and `xz` it finds on `PATH`, from the `binutils`, `tar` and `xz-utils` packages (`sudo apt install binutils tar xz-utils` on Debian or Ubuntu). CI installs them, and the libraries of theirs that do the work (`liblzma5` and binutils' own, and `liblzma-dev`, which must match `liblzma5`), at the exact versions pinned in `native/linux/test-packages.sh`, from its dated Ubuntu snapshot, downgrading the runner's copies if they are newer, and stops on any version that differs. `packaging/linux/check-tools.sh` then checks that fpm finds those copies first. Nothing is signed.

`.github/workflows/installer-linux.yml` builds the library and the packages, installs the `.deb` as root on a GitHub runner, checks what landed where, who can change it, that no program has an rpath, and that the service runs and answers a standard user, installs it again over itself, removes it and purges it, and checks nothing is left. It then installs the `.deb` in Ubuntu 22.04 and Debian 12 containers and the `.rpm` in a Fedora one, where systemd does not run, and checks the dependencies resolve, the files land, the service is left out, an `rpm -U` over itself keeps the links and files, and removing the package leaves nothing. Last, it installs the `.rpm` in a Fedora container that systemd runs, starts the service for a standard user, upgrades it over itself with `rpm -U`, which runs the scripts with an update's arguments, checks the links, the files, `state.json` with its owner and the running service are kept, and removes it. Those checks are in `packaging/linux/tests/installer.sh`. They install packages and a root service and add a user, so they run only on the runner; do not run them on your own computer.

## The macOS package

The `.pkg` is built with the same electron-builder, with the settings in `app/electron-builder.mac.yml`. It installs the app in `/Applications`, with the command-line client and its libraries in `Contents/Resources/bin`. The service, the libraries it loads and the policy are in the package's scripts folder, and `packaging/macos/scripts/postinstall` copies them to `/Library/PrivilegedHelperTools/io.github.nima-hs.ubc-vpn`. On a Mac with Apple silicon, with the app's packages installed as in Setup, Rust, and the output of `native/macos/bundle.sh`, from the repository root:

```sh
packaging/macos/stage.sh <native-folder> <native-build> native/macos <sources-archive>   # checks the libraries against their manifest, builds the programs with the real engine and no search path, gathers the libraries, the scripts and the policy
cd app
pnpm package:mac         # builds the app, then dist/ubc-vpn-<version>-arm64.pkg
pnpm check:package:mac   # fuses, licence files, the package's scripts, owners and where it may install, and no updater files
```

electron-builder writes the package with the `pkgbuild` and `productbuild` that come with macOS, found by name on `PATH`. They cannot be pinned, so `.claude/rules/dependencies.md` records an exception. `packaging/macos/check-tools.sh` stops if they are found anywhere but `/usr/bin` or the macOS major version is not the one the package is built on, and logs the macOS version, their recorded versions and their SHA-256. Nothing is signed beyond the ad-hoc signatures the linker and `bundle.sh` give.

`.github/workflows/installer-macos.yml` takes the libraries from the Native library (macOS) run built from the same `native/macos`, as the Windows installer does, checks them against their manifest, builds the package, installs it as root on a GitHub runner with `installer`, checks what landed where, who can change it, that each program keeps its ad-hoc signature and has no search path, that the app starts and that the service answers a standard user, updates it over itself, makes an update and a first install fail in each way it can and checks what is left, removes it, and checks nothing is left. Those checks are in `packaging/macos/tests/installer.sh`. They install a root service and change `/Library`, so they run only on the runner; do not run them on your own computer. What the runner cannot show is the Installer app's admin prompt, Gatekeeper's check of a downloaded package and the background item notice.

## Workflow

Branch from `main`, commit using Conventional Commits, and open a pull request whose title follows the same format. The full conventions are in [workflow](.claude/rules/workflow.md), [dependencies](.claude/rules/dependencies.md) and [security](.claude/rules/security.md). How code is written is in [code style](.claude/rules/code-style.md), to which [Rust](.claude/rules/rust.md), [TypeScript](.claude/rules/typescript.md) and [scripts](.claude/rules/scripts.md) add.

CI runs `cargo fmt`, `cargo clippy` and `cargo test`. For the app it runs the lint, type check, unit tests and end-to-end tests. See `.github/workflows/ci.yml` and `.github/workflows/app.yml` for the exact commands.

A pull request starts only the checks its changes reach. `.github/changes/affected.sh` decides, and each workflow's first job, `changes`, asks it:

- Documentation alone (`*.md`, `docs/`, `LICENSE*`) starts no build or test, only the title check and the required `check`, which passes.
- Code for one system (`crates/platform/src/<os>/`, `packaging/<os>/`, `native/<os>/`) starts only that system's jobs; `crates/platform/src/unix/` starts Linux and macOS. Anything else in the crates, `Cargo.*`, `rust-toolchain.toml` and the app start all three.
- The app alone does not start the Rust tests, unless it changes the generated types. The CI scripts' tests run only when something under `.github/` changes, and anything there runs everything. The licence and advisory check runs when a manifest, the lockfile or `deny.toml` changes.
- A path outside the folders it knows, such as `.cargo/config.toml`, starts every check, the licence and CI script checks included. `packaging/windows/policy.json`, which every system ships, starts all three. A moved file counts at both its old and its new path. Every push to `main` runs every workflow in full, whatever changed, so a filter that skipped something it should not have shows on `main` the same day.

The command-line client's help text must be the same on Windows, macOS and Linux ([consistency](.claude/rules/consistency.md)). CI writes `ubc-vpn --help` on each and compares them with `.github/help/compare.sh`. A line meant for one system only starts, after its indent, with that system's name and a colon (`Windows:`, `macOS:` or `Linux:`): the comparison leaves it out, and fails if it appears in another system's help.

The TypeScript types in `app/src/shared/protocol/` are generated from `crates/core` by `cargo test`. Never edit them by hand; change the Rust type, run the tests, and commit the result.

## Releases

Never change a version number or `CHANGELOG.md` by hand, and never make a tag yourself. To prepare a release:

1. In the repository's Actions tab, start **Release (prepare)** on `main`. It works out the next version from the commits since the last release, as `.claude/rules/workflow.md` says, and pushes a branch `chore/release-vX.Y.Z` with that version in `Cargo.toml`, `Cargo.lock` and `app/package.json` and the new `CHANGELOG.md`. If only types that release nothing were merged, it says so and pushes nothing.
2. Open the pull request from the link in the run's summary, titled `chore(release): vX.Y.Z`. Read the changelog section; if a line is wrong, the commit title was wrong, and that is fixed in the history's next release, not by editing the file.
3. Squash-merge it when CI is green. Publish soon after; if a pull request that releases something (`feat`, `fix`, `perf`, `refactor`, or a breaking change) is merged before you publish, Release refuses and says so: start Release (prepare) again, which prepares the same release again with it, and merge that pull request instead. Merges of other types do not get in the way.
4. Start **Release** on `main` with "dry run" unticked. It builds and tests every installer from that commit (about as long as the installer workflows on `main`), then waits for you to approve the `release` environment. Once approved, it tags `vX.Y.Z`, records build attestations, and publishes the GitHub release with the installers, the source of their LGPL libraries, `SHA256SUMS` and the changelog section. If a job fails, open that run and choose **Re-run failed jobs**; do not start a new run. The re-run keeps the files that run already built and checked, and the draft release and tag it made are taken up where it stopped. A new run would build the installers again, and its files would differ from what the first run may already have uploaded.

To try the whole build without publishing, start **Release** with "dry run" ticked, on any branch. It needs no release commit, no environment and no keys, and keeps an unsigned draft as the run's `release-draft` artifact.

The `release` environment is set up once, in the repository's Settings, Environments: add the environment `release`, tick "Required reviewers" with yourself, leave "Prevent self-review" unticked so you can approve your own run, and under "Deployment branches and tags" choose "Selected branches and tags" and add the branch `main` and the tag pattern `v*`.

### Release keys

Every release carries `update-list.json`, signed with a pair of keys, one Ed25519 and one ML-DSA-87 (`docs/architecture.md`, "The keys"). Only the owner makes and holds the private keys; no agent, pull request or log ever sees them. The app carries only the public keys, in `app/src/main/update/keys.ts`. The Release workflow refuses to build a release while that file holds the placeholder, and stops at signing if the secret is missing.

**Making the pair, once.** On your own computer, with the Node version in `app/.node-version` (24.8 or later) and `gh` signed in to an account that can administer the repository:

1. Make a private folder for the key file: outside the repository, and not in a folder that is synced or backed up to a cloud, such as OneDrive (which on Windows often holds Documents and Desktop), Dropbox, iCloud Drive or Google Drive. On macOS and Linux the script makes the file readable by you alone; Windows ignores that, so there the folder must be one only your account can read, such as a new folder in `%LOCALAPPDATA%`.
2. `node packaging/update/make-keys.mjs <private folder>/ubc-vpn-release-keys.pem`. It writes both private keys to that new file, prints the public pair for `keys.ts` and the pair's id, and refuses a file that exists. Never open the file in an editor, print it in a terminal, or copy it to the clipboard.
3. Put the printed pair in `TRUSTED_KEYS` in `app/src/main/update/keys.ts` in place of the placeholder, and merge that as a pull request (`feat(app): trust the release update keys`). `cd app && pnpm check:release` passes once it is there.
4. Set the secret from the file, which `gh` reads on its standard input. The `release` environment must exist first (above).
   - macOS and Linux: `gh secret set UPDATE_SIGNING_KEYS --env release --repo Nima-Hs/ubc-vpn < <private folder>/ubc-vpn-release-keys.pem`
   - Windows (PowerShell): `Get-Content -Raw <private folder>\ubc-vpn-release-keys.pem | gh secret set UPDATE_SIGNING_KEYS --env release --repo Nima-Hs/ubc-vpn`

   Never set it as a repository or organisation secret: only the environment limits it to `main` and `v*` and asks for your approval.
5. Copy the file to an offline backup you trust, such as an encrypted USB drive, then delete it from the computer and empty the recycle bin or trash. If both the backup and the secret are lost, the next release must change keys as below, and installed apps cannot update to it by themselves.

**Changing the pair.** Whether it is routine or a key may have leaked, the whole pair changes, never one half:

1. Make a new pair as in steps 1 and 2 above, into a new file.
2. Add it to `TRUSTED_KEYS` as a second entry, keeping the old pair, and merge that. `pnpm check:release` fails if a key appears twice.
3. Release, still signed with the old pair: leave the secret as it is. Every installed app takes this version, and from then on trusts both pairs.
4. Once most installed apps have that version, set `UPDATE_SIGNING_KEYS` again from the new file, with the same command as in step 4 above, and back the new file up and delete it as in step 5. Releases from then on are signed with the new pair.
5. In a later release, remove the old pair from `TRUSTED_KEYS`. After a leak, do steps 2 to 5 as soon as you can: until the old pair is removed and that release is installed, whoever has the old keys can sign a list those apps accept.

An app that only trusts the old pair cannot take a list signed with the new one, so never skip step 3.

### git-cliff

The changelog and version come from [git-cliff](https://git-cliff.org) (MIT OR Apache-2.0), a release tool that is never shipped. Its version and the SHA-256 of its Linux, macOS (Apple silicon) and Windows release files are pinned in `packaging/release/git-cliff.pin`; `packaging/release/install-git-cliff.sh <folder>` downloads the file for your system, stops if its SHA-256 differs, and prints the program's path. Dependabot does not update it: to move to a newer release at least two weeks old, change the version and the three checksums. To see what a release would hold, on a clean checkout of `main` with its tags:

```sh
GIT_CLIFF=$(packaging/release/install-git-cliff.sh /tmp/git-cliff) packaging/release/prepare.sh
git diff --stat; git checkout -- . && git clean -f CHANGELOG.md   # put it back
```

`packaging/release/tests/version.sh` checks the version rules and the changelog on made-up histories; it needs `git`, `cargo` and `node`, and `GIT_CLIFF` set the same way.

## Mutation tests

A reviewer checks each security rule a pull request states by breaking it and seeing a test fail. `.github/workflows/mutants.yml` does that on GitHub's runners instead of your machine. It runs only from a scratch branch named `test/mut-<N>`, made from `main`, and refuses to start from any other branch. Make the branch, start the workflow for pull request `N` from it, and follow it:

```sh
git push origin origin/main:refs/heads/test/mut-N
gh workflow run mutants.yml --ref test/mut-N -f pr=N
gh run list --workflow mutants.yml --branch test/mut-N --limit 1   # the run's ID
gh run watch <run-id>
```

The pull request's code runs as root and as an administrator there, and it could write to the Actions cache of the branch the run starts from. Run from `main`, that would be the cache every other workflow restores. A scratch branch's cache is read only by that branch.

- It runs [cargo-mutants](https://mutants.rs/) with `--in-diff` over the Rust lines the pull request changed since its merge-base with `main`, split into four shards each on Linux, Windows and macOS. Every mutant is tried on each OS that builds it, and counts as caught if a test fails on any of them. Code built only for macOS (`crates/platform/src/macos/`) is mutated on macOS alone, and code built only for Windows (`crates/platform/src/windows/`) is not tried on macOS.
- A mutant is first tested with its own crate's tests and the features CI tests that crate with, and only if those miss it, with the whole workspace, then both again in release builds, and on Linux and macOS the platform crate's tests as root. On Windows the tests that need an elevated process and a second user run too, as in `platform-windows.yml`.
- The run fails if any mutant was missed, or only timed out: a timeout is not a catch, since a slow suite runs out of time too, so a timed-out mutant is still tried in the later builds, and a miss anywhere counts over a timeout elsewhere. The runs that test the whole workspace get a longer time limit than cargo-mutants would set (10 minutes, 15 on Windows). The run's summary page has the number caught, missed, timed out and unviable, and names each missed and timed-out one. Each shard's reports, its `mutants.out` folders with every mutant's diff and log, are kept as an artifact named `mutants-<os>-<shard>`.
- It has a read-only token and no secrets, and commits and pushes nothing. Its rules are checked by `.github/mutants/test.sh`, which CI runs.
- Not covered: the engine tests that need the stand-in gateway, ocserv or a real tunnel device are skipped there. A mutant only those would catch shows as missed; check it by hand.

cargo-mutants cannot remove an attribute or a `cfg`, such as `#[serde(deny_unknown_fields)]` or `#[cfg(debug_assertions)]`. Write those mutations by hand in a file, commit it on the scratch branch `test/mut-N`, and name the file as well:

```sh
gh workflow run mutants.yml --ref test/mut-N -f pr=N -f patches=mutations.txt
```

The file holds one or more mutations. Each starts with three header lines, then a patch that makes the one change, as `git diff` writes it from the repository's root. Lines before the first header are a comment:

```text
=== mutation: deny-unknown-fields
=== os: all
=== test: -p ubc-vpn-core --lib
diff --git a/crates/core/src/policy.rs b/crates/core/src/policy.rs
...
```

- `os` is `all`, `linux`, `windows` or `macos`. `test` is the arguments for `cargo test --locked`, words separated by single spaces, with no quoting.
- Each mutation runs by itself: its tests must pass without it and its patch must apply to the pull request's head, or the run fails. If it then does not build it is unviable, and that fails the run, since the patch is wrong; otherwise a failing test means it was caught. Its patch is then taken out again. A missed or timed-out one fails the run like a missed mutant. On Windows a test that runs out of time can leave its process running until the job ends; on macOS, which has no `timeout`, the whole process group of a test run is stopped.
- Delete the branch when the review is done. The scripts and the file come from that branch, never from the pull request.

cargo-mutants is a test tool under the MIT licence and is never shipped. Its version, and the SHA-256 of the release's prebuilt Linux and Windows files, are pinned in `.github/mutants/cargo-mutants.pin`. On Linux and Windows the workflow downloads that release file from the cargo-mutants GitHub release and stops if its SHA-256 differs; the release has no build for Apple silicon, so on macOS it runs `cargo install --locked cargo-mutants@<version>`, the same command to use on your own machine. Dependabot does not update it: to move to a newer release at least two weeks old, change the version and both checksums. The later runs for each crate skip cargo-mutants' baseline, with a 10-minute time limit (15 on Windows): each run already proves its tests pass without a mutation.

### Hand-written mutants of scripts

cargo-mutants changes only Rust. To prove a rule in a shell script, an installer script or any other file, list mutants in a JSON file in `.github/mutants/hand/`, in the same pull request; `.github/mutants/hand.pl` describes the format. Each mutant replaces one piece of text in one file, which must be there exactly once, and names the test command that must catch it and a line of text that test prints when it does:

```json
{
  "os": ["macos"],
  "paths": ["packaging/macos/"],
  "mutants": [
    {
      "id": "postinstall-helpers-unchecked",
      "file": "packaging/macos/scripts/postinstall",
      "find": "only_root_changes_up \"$HELPERS\" || exit 1",
      "replace": "true",
      "test": "bash packaging/macos/tests/ownership.sh",
      "expect": "FAIL: a folder above is open"
    }
  ]
}
```

`.github/workflows/hand-mutants.yml` runs on every pull request. It runs a file when the pull request changes it, a file one of its mutants changes, a folder under its `paths`, or a file named in a mutant's `test` or in its `setup` (so weakening the test that must catch a mutant runs it), on each OS in `os`, four mutants to a runner. Each mutant is applied alone to a clean checkout. It counts as caught only if its test fails and prints the `expect` text; a test that passes, fails without that text, or runs out of time fails the run, as does a mutant whose text is not there exactly once, a test that fails without the mutant, or an `expect` text the test prints without the mutant. A file may name `artifacts`, each a workflow file and an artifact name: the shard waits for that workflow's run at the same commit, started by the same event, requires it to have succeeded, downloads them to the folder in `HAND_MUTANTS_ARTIFACTS`, and checks every file against a `SHA256SUMS` the producing workflow must write into the artifact, with none missing or added (`.github/mutants/hand-artifacts.sh`), so a test can use the package a workflow built instead of building it again, and `setup`, a command run once per shard before the mutants. Started by hand (`gh workflow run hand-mutants.yml --ref <branch>`), it runs every file. No branch per mutant is needed. `.github/mutants/hand-test.sh` tests the scripts, and the workflow's own mutants are in `.github/mutants/hand/hand-mutants.json`.

## Security

Never commit VPN profiles, credentials, keys, or logs. Report vulnerabilities privately with the "Report a vulnerability" button under the repository's Security tab, not in a public issue.
