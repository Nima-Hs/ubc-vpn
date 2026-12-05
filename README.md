<div align="center">

# 🔐 UBC VPN

**A friendly VPN app for UBC's myVPN, for Windows, macOS and Linux.**<br>
**Only your UBC traffic goes through the VPN. All other traffic stays on your own connection.**

[![CI](https://github.com/Nima-Hs/ubc-vpn/actions/workflows/ci.yml/badge.svg)](https://github.com/Nima-Hs/ubc-vpn/actions/workflows/ci.yml)
[![Installer (Windows)](https://github.com/Nima-Hs/ubc-vpn/actions/workflows/installer-windows.yml/badge.svg)](https://github.com/Nima-Hs/ubc-vpn/actions/workflows/installer-windows.yml)
[![Installer (Linux)](https://github.com/Nima-Hs/ubc-vpn/actions/workflows/installer-linux.yml/badge.svg)](https://github.com/Nima-Hs/ubc-vpn/actions/workflows/installer-linux.yml)
[![Platform (Unix)](https://github.com/Nima-Hs/ubc-vpn/actions/workflows/platform-unix.yml/badge.svg)](https://github.com/Nima-Hs/ubc-vpn/actions/workflows/platform-unix.yml)

![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4?logo=windows&logoColor=white)
![macOS](https://img.shields.io/badge/macOS-14%2B-555555?logo=apple&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-Ubuntu%20%7C%20Debian%20%7C%20Fedora-E95420?logo=linux&logoColor=white)
![Rust](https://img.shields.io/badge/Rust-1.99-B7410E?logo=rust&logoColor=white)
![Electron](https://img.shields.io/badge/Electron-45-47848F?logo=electron&logoColor=white)
![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)
![Conventional Commits](https://img.shields.io/badge/Conventional%20Commits-1.0.0-FE5196?logo=conventionalcommits&logoColor=white)
![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)

<!-- A screenshot of the app is to be added at the first release. -->

[✨ Features](#-features) ·
[🚦 Status](#-status) ·
[🚀 Quick start](#-quick-start) ·
[⌨️ Commands](#%EF%B8%8F-command-line-cheat-sheet) ·
[🛡️ Safety](#%EF%B8%8F-how-it-keeps-you-safe) ·
[❓ FAQ](#-faq) ·
[🤝 Contributing](#-contributing)

</div>

> [!NOTE]
> This is an independent open-source project. The University of British Columbia does not make, approve or support it.

## 📖 Contents

- [✨ Features](#-features)
- [🔀 Split tunnel or full tunnel](#-split-tunnel-or-full-tunnel)
- [🚦 Status](#-status)
- [🚀 Quick start](#-quick-start)
- [⌨️ Command-line cheat sheet](#%EF%B8%8F-command-line-cheat-sheet)
- [📦 What it installs](#-what-it-installs)
- [🛡️ How it keeps you safe](#%EF%B8%8F-how-it-keeps-you-safe)
- [💻 Supported systems](#-supported-systems)
- [🗂️ Project layout](#%EF%B8%8F-project-layout)
- [🧪 How it is tested](#-how-it-is-tested)
- [🩺 Troubleshooting](#-troubleshooting)
- [❓ FAQ](#-faq)
- [🤝 Contributing](#-contributing)
- [🔒 Report a security problem](#-report-a-security-problem)
- [🙏 Thanks](#-thanks)
- [📄 License](#-license)

## ✨ Features

- 🌿 **Split tunnel.** Only the UBC networks that you choose go through the VPN.
- 🛡️ **Full tunnel.** All your traffic and all your DNS lookups go through UBC. Use it on public Wi-Fi.
- 📱 **Duo.** Choose the Duo method one time, or at each connection.
- 🗂️ **Profiles.** Keep different sets of networks, for example "Library" and "Lab", and change between them.
- 💾 **Saved password.** It stays in the password store of your system, never in a file.
- 🌐 **Names, not only addresses.** Add UBC domains, and the app sends their DNS lookups to UBC.
- 🔁 **Start at sign-in.** The app can start when you sign in.
- 🧬 **Quantum-safe updates.** Each update has two signatures. The app installs it only if the two are correct.
- ⌨️ **A full command-line client.** Every action in the app is also a command.
- 🩺 **Diagnostics.** One command shows if the VPN carries the traffic of a given host.

## 🔀 Split tunnel or full tunnel

UBC's official VPN client sends **all** your traffic through UBC. You cannot change this. This app lets you choose:

| Mode | What goes through UBC | Good for |
|---|---|---|
| 🌿 **Split tunnel** (default) | Only the UBC networks and domains that you choose | Library access, lab computers and campus servers. All other traffic keeps its usual speed. |
| 🛡️ **Full tunnel** | All IPv4 traffic and all DNS lookups. IPv6 is blocked. | Public Wi-Fi, for example in a café, an airport or a hotel |

You can change the mode while the VPN is connected. Your UBC connections stay up.

## 🚦 Status

> [!IMPORTANT]
> There is no release yet. The first release will be **v0.1.0**.

| System | Today | v0.1.0 |
|---|---|---|
| 🪟 Windows | ✅ Connects to UBC. Split tunnel and full tunnel work. | 🏗️ Full tunnel also blocks DNS from other programs' paths |
| 🍎 macOS | 🏗️ Work continues. Full tunnel is not available yet. | 🎯 Same as Windows |
| 🐧 Linux | 🏗️ Work continues. The service does not set routes or DNS yet. | 🎯 Same as Windows |

UBC VPN is one product on three systems. The screens, the settings, the commands and the behaviour are the same on each system.

## 🚀 Quick start

### 📥 Install

There is no release yet. When v0.1.0 is available, you will get it from the [Releases](https://github.com/Nima-Hs/ubc-vpn/releases) page:

| System | Installer |
|---|---|
| 🪟 Windows | `.exe` |
| 🍎 macOS | `.pkg` |
| 🐧 Linux | `.deb` or `.rpm` |

The installer asks for admin rights one time only.

### 🔌 Connect

1. Open **UBC VPN**.
2. Add the UBC networks that you use, or select **Full tunnel**.
3. Select **Connect**.
4. Type your CWL username and password.
5. Approve the Duo request.

### 🛠️ Build it yourself

To try the app now, build it from source. [CONTRIBUTING.md](CONTRIBUTING.md#development-mode) tells you how. Development mode uses a pretend gateway, so it does not need a UBC account.

## ⌨️ Command-line cheat sheet

The command-line client is `ubc-vpn`. It does all the things that the app does.

```sh
ubc-vpn connect                # Log in and connect
ubc-vpn status                 # Show if the VPN is connected, in split or full mode
ubc-vpn disconnect             # Disconnect
ubc-vpn logs --follow          # Show what the service logs
ubc-vpn diagnostics            # Show the version, the state and the last failure
ubc-vpn diagnostics --host host.example.test          # Does the VPN carry this host?
ubc-vpn profiles list --json   # Show your profiles
ubc-vpn help                   # Show all commands and exit codes
```

Most commands can also write JSON. Add `--json`.

## 📦 What it installs

One installer installs three parts:

| Part | What it does | Admin rights |
|---|---|---|
| 🖼️ **The app** | Shows a window and a tray icon. Shows the VPN state and sends your commands. | No |
| ⌨️ **The command-line client, `ubc-vpn`** | Logs you in and talks to the service. The app uses it for these two tasks. | No |
| ⚙️ **The service** | Opens the tunnel. Sets the routes and the DNS. Makes sure that they work. Removes them at the end. | Yes. It is the only part with admin rights. |

```mermaid
flowchart LR
    subgraph you["Runs as you"]
        APP["🖼️ App"]
        CLI["⌨️ Command-line client"]
    end
    subgraph admin["Runs with admin rights"]
        SVC["⚙️ Service"]
    end
    APP --> CLI
    CLI -- "commands" --> SVC
    CLI -- "password, Duo" --> GW["🏛️ UBC gateway"]
    SVC -- "tunnel" --> GW
    SVC --> OS["🧭 Routes, DNS, tunnel"]
```

## 🛡️ How it keeps you safe

These rules come from [docs/architecture.md](docs/architecture.md). Some of them are not built yet.

- 🔑 **Your password goes to UBC only.** The command-line client sends it to the gateway. The service never gets it. Nothing writes it to a file, a log or a command line.
- 💾 **A saved password stays in the password store of your system.** This is Credential Manager on Windows, Keychain on macOS and the Secret Service on Linux.
- 📌 **The app connects only to the real UBC gateway.** It compares the gateway's certificate with a pinned list. Only an admin can change this list.
- 👤 **The service obeys one user only.** This user is the first person who uses the app after the install. The service refuses commands from other computers.
- 🧹 **Secrets do not go into logs.** The VPN library writes the session cookie in its debug output. The service removes the cookie before it keeps a log.
- 🚪 **If something is wrong, it stops.** If the service cannot make sure that the routes are correct, it removes all its changes. Then it tells you.
- 🕳️ **No DNS leaks in full tunnel.** All DNS lookups go to UBC. Other tunnels, for example Tailscale, continue to work.
- 🧬 **Updates are safe from quantum computers.** Each update list has two signatures, Ed25519 and ML-DSA-87. The app installs an update only if the two signatures are correct. [Decision 0001](docs/decisions/0001-hybrid-update-signatures.md) tells why.

## 💻 Supported systems

These systems are planned for v0.1.0:

| System | Versions | Processor |
|---|---|---|
| 🪟 Windows | 10 and 11 | x64 |
| 🍎 macOS | 14 or later | Apple silicon |
| 🐧 Linux | Ubuntu 22.04 or later, Debian 12 or later, the current Fedora | x64 |

The app routes IPv4 networks only. In split tunnel, it does not change your IPv6 setup. In full tunnel, it blocks IPv6, so no traffic goes around the VPN.

## 🗂️ Project layout

| Folder | What it holds |
|---|---|
| [`app/`](app) | 🖼️ The desktop app: Electron, React and TypeScript |
| [`crates/cli/`](crates/cli) | ⌨️ The command-line client |
| [`crates/service/`](crates/service) | ⚙️ The service |
| [`crates/engine/`](crates/engine) | 🔌 The VPN engine, on top of OpenConnect |
| [`crates/platform/`](crates/platform) | 🧭 Routes, DNS and the tunnel on each system |
| [`crates/core/`](crates/core) | 🧩 The shared rules, settings and messages |
| [`native/`](native) | 🧱 The build of OpenConnect and its libraries, for each system |
| [`packaging/`](packaging) | 📦 The installers |
| [`docs/`](docs) | 📚 The design, the decisions and the troubleshooting guide |

## 🧪 How it is tested

- ✅ **Each pull request** runs the tests on Windows, macOS and Linux on GitHub.
- 🧬 **Mutation tests** make small errors in the code on purpose. A test must find each error.
- 🏛️ **A real AnyConnect-compatible server** (ocserv) tests the engine on Linux.
- 📦 **Each installer** is installed, updated and removed on a real machine in CI.
- 🔁 **The help text** of the command-line client must be the same on the three systems.
- 🔒 **Each library** is pinned to an exact version and checksum. Licences are checked with `cargo deny`.

## 🩺 Troubleshooting

[docs/troubleshooting.md](docs/troubleshooting.md) tells you what to do for each error message. Some examples:

- ❗ "UBC VPN is not installed on this computer"
- ❗ "The UBC VPN service is installed but not running"
- ❗ "You are not the owner"
- ❗ "The VPN server's certificate has changed"
- ❗ The traffic of a site does not go through the VPN

## ❓ FAQ

<details>
<summary><b>🤔 Is this an official UBC app?</b></summary>

No. It is an independent open-source project. UBC does not make, approve or support it.
</details>

<details>
<summary><b>🔌 Which VPN does it connect to?</b></summary>

It connects to UBC's myVPN. myVPN is a Cisco gateway that uses the AnyConnect protocol. The app uses OpenConnect to speak this protocol.
</details>

<details>
<summary><b>🔑 Does the app see my password?</b></summary>

The command-line client gets your password and sends it to UBC's gateway only. The app window and the service never get it. If you tell the app to save it, it goes into the password store of your system.
</details>

<details>
<summary><b>🐢 Why is split tunnel faster?</b></summary>

In split tunnel, only UBC traffic goes to UBC. Your other traffic, for example video, goes directly to the internet. It does not go to UBC and back.
</details>

<details>
<summary><b>🦎 Does Tailscale continue to work?</b></summary>

Yes. Split tunnel does not change other tunnels. Full tunnel also lets other tunnels continue to work.
</details>

<details>
<summary><b>🐧 Does it work in WSL or in a virtual machine?</b></summary>

The app runs on the host system. In full tunnel on Windows, the app will also stop DNS lookups from WSL and virtual machines that do not go through the VPN. If the WSL firewall is off, full tunnel stops and tells you how to turn it on again.
</details>

## 🤝 Contributing

Contributions are welcome! 💛 Read [CONTRIBUTING.md](CONTRIBUTING.md) first. It tells you how to:

- 🧰 set up the tools,
- ▶️ run the app in development mode,
- 🌿 make a branch and write commits ([Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/)),
- 🧪 run the tests and the mutation tests.

## 🔒 Report a security problem

Do not open a public issue. Use the **Report a vulnerability** button on the [Security](https://github.com/Nima-Hs/ubc-vpn/security) tab.

## 🙏 Thanks

UBC VPN is built on the work of these projects:

- 🔌 [OpenConnect](https://www.infradead.org/openconnect/), the AnyConnect-compatible VPN library
- 🔐 [GnuTLS](https://gnutls.org/), for the encrypted connection
- 🪟 [Wintun](https://www.wintun.net/), the tunnel driver on Windows
- 🖼️ [Electron](https://www.electronjs.org/) and [React](https://react.dev/), for the app
- 🦀 [Rust](https://www.rust-lang.org/) and its crates, for the service and the command-line client

The licence of each library ships with the app.

## 📄 License

You can use this project under the [Apache License, Version 2.0](LICENSE-APACHE) or the [MIT license](LICENSE-MIT). You choose.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.

<div align="center">

Made with 💙💛 for the UBC community

⭐ If this app helps you, give it a star!

</div>
