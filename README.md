<div align="center">

# 🔐 UBC VPN

**A VPN app for UBC's myVPN, for Windows, macOS and Linux.**<br>
You choose what goes through the VPN. All other traffic stays on your own connection.

[![CI](https://github.com/Nima-Hs/ubc-vpn/actions/workflows/ci.yml/badge.svg)](https://github.com/Nima-Hs/ubc-vpn/actions/workflows/ci.yml)
[![Installer (Windows)](https://github.com/Nima-Hs/ubc-vpn/actions/workflows/installer-windows.yml/badge.svg)](https://github.com/Nima-Hs/ubc-vpn/actions/workflows/installer-windows.yml)
[![Installer (Linux)](https://github.com/Nima-Hs/ubc-vpn/actions/workflows/installer-linux.yml/badge.svg)](https://github.com/Nima-Hs/ubc-vpn/actions/workflows/installer-linux.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#-license)

<!-- A screenshot of the app is to be added at the first release. -->

[Features](#-features) · [Status](#-status) · [Quick start](#-quick-start) · [Commands](#%EF%B8%8F-command-line-client) · [Safety](#%EF%B8%8F-how-it-keeps-you-safe) · [FAQ](#-faq) · [Contributing](#-contributing)

</div>

> [!NOTE]
> This is an independent open-source project. The University of British Columbia does not make, approve or support it.

## ✨ Features

UBC's official VPN client sends **all** your traffic through UBC. You cannot change this. This app lets you choose:

| Mode | What goes through UBC | Use it for |
|---|---|---|
| **Split tunnel** (default) | Only the UBC subnets and domains that you add | Library access, lab computers and campus servers. All other traffic keeps its usual speed. |
| **Full tunnel** | All IPv4 traffic, and the DNS lookups of your system. IPv6 is blocked. | Public Wi-Fi, for example in a café, an airport or a hotel |

You can change the mode while the VPN is connected. Your connections to UBC stay up.

It also has:

- **Duo.** Save a Duo method in your profile: Duo push, phone call, text message or passcode. Or choose a method for one connection only.
- **Profiles.** Keep different sets of subnets and domains, for example one for the library and one for a lab.
- **A saved password, if you want one.** It stays in the password store of your system, never in a file.
- **Domains, not only subnets.** Add a UBC domain, and the app sends its DNS lookups to UBC.
- **Start at sign-in.** The app can start when you sign in.
- **A command-line client.** All the actions of the app are also commands.
- **Diagnostics.** One command tells you if the VPN carries the traffic of a host.

## 🚦 Status

> [!IMPORTANT]
> There is no release yet. The first release will be **v0.1.0**.

| System | Today |
|---|---|
| Windows | Connects to UBC. Split tunnel and full tunnel work. |
| macOS | Work continues. Full tunnel is not available yet. |
| Linux | Work continues. The service does not set routes or DNS yet. |

For v0.1.0, the app must work the same on the three systems. The screens, the settings, the commands and the behaviour are the same on each.

## 🚀 Quick start

### Install

When v0.1.0 is available, get it from the [Releases](https://github.com/Nima-Hs/ubc-vpn/releases) page. There is one installer for each system: `.exe` for Windows, `.pkg` for macOS, and `.deb` or `.rpm` for Linux.

The installer asks for admin rights one time for each install or update.

### Connect

1. Open **UBC VPN**.
2. On the **Routes** screen, select **Add subnet** or **Add domain**. Add the UBC subnets or domains that you use.
3. On the **Connection** screen, select **Split tunnel** or **Full tunnel**.
4. Select **Connect**.
5. Type your CWL username and your password.
6. Do the Duo step, for example approve the push in Duo Mobile.

### Build it yourself

To try the app now, build it from source. [CONTRIBUTING.md](CONTRIBUTING.md#development-mode) tells you how. Development mode uses a pretend gateway, so you do not need a UBC account.

## ⌨️ Command-line client

The command-line client is `ubc-vpn`.

```sh
ubc-vpn connect                            # Log in and connect
ubc-vpn status                             # Is the VPN connected? In split or full mode?
ubc-vpn disconnect                         # Disconnect
ubc-vpn logs --follow                      # Show what the service logs
ubc-vpn diagnostics                        # Show the version, the state and the last failure
ubc-vpn diagnostics --host host.example.test   # Does the VPN carry the traffic of this host?
ubc-vpn help                               # Show all the commands and exit codes
```

Most commands can write JSON. Add `--json`.

## 📦 What it installs

One installer installs three parts:

| Part | What it does | Admin rights |
|---|---|---|
| **The app** | Shows a window and a tray icon. Shows the VPN state and sends your commands. | No |
| **The command-line client, `ubc-vpn`** | Logs you in and talks to the service. The app uses it for these two tasks. | No |
| **The service** | Opens the tunnel. Sets the routes and the DNS. Makes sure that they work. Removes them at the end. | Yes. It is the only part with admin rights. |

```mermaid
flowchart LR
    subgraph you["Runs as you"]
        APP["App"]
        CLI["Command-line client"]
    end
    subgraph admin["Runs with admin rights"]
        SVC["Service"]
    end
    APP --> CLI
    CLI -- "commands" --> SVC
    CLI -- "password, Duo" --> GW["UBC gateway"]
    SVC -- "tunnel" --> GW
    SVC --> OS["Routes, DNS, tunnel device"]
```

## 🛡️ How it keeps you safe

These rules come from [docs/architecture.md](docs/architecture.md). Some of them are not built on all systems yet.

- **Your password goes to UBC only.** The command-line client sends it to the gateway. The service never gets it. Nothing writes it to a file, a log or a command line.
- **A saved password stays in the password store of your system.** This is Credential Manager on Windows, Keychain on macOS and the Secret Service on Linux.
- **The app connects only to the real UBC gateway.** It compares the gateway's certificate with a pinned list. Only an admin can change this list.
- **The service obeys one user only.** This user is the first person who uses the app or the command-line client after the install. The service refuses commands from other computers.
- **Secrets do not go into logs.** The VPN library writes the session cookie in its debug output. The service removes the cookie before it keeps a log.
- **If something is wrong, it stops.** If the service cannot make sure that the routes are correct, it removes all its changes. Then it tells you.
- **Full tunnel does not start if it cannot be complete.** For example, it stops if another program already sends all traffic or all DNS lookups to a different place. It tells you the reason.
- **Updates have two signatures.** Each update list is signed with Ed25519 and with ML-DSA-87. ML-DSA-87 is made to resist quantum computers. A forger must break the two. [Decision 0001](docs/decisions/0001-hybrid-update-signatures.md) tells why.
- **On macOS, an update is checked again as root.** After you approve the admin prompt, a script that only root can change copies the update into a folder that only root can use. It checks the copy again before it installs it. [Decision 0002](docs/decisions/0002-macos-update-install.md) tells why.

## 💻 Supported systems

These systems are planned for v0.1.0:

| System | Versions | Processor |
|---|---|---|
| Windows | 10 and 11 | x64 |
| macOS | 14 or later | Apple silicon |
| Linux | Ubuntu 22.04 or later, Debian 12 or later, the current Fedora | x64 |

The app routes IPv4 subnets only. In split tunnel, it does not change your IPv6 setup. In full tunnel, it blocks IPv6, so no IPv6 traffic goes around the VPN.

## 🗂️ Project layout

| Folder | What it holds |
|---|---|
| [`app/`](app) | The desktop app: Electron, React and TypeScript |
| [`crates/cli/`](crates/cli) | The command-line client, in Rust |
| [`crates/service/`](crates/service) | The service, in Rust |
| [`crates/engine/`](crates/engine) | The VPN engine, on top of OpenConnect |
| [`crates/platform/`](crates/platform) | Routes, DNS and the tunnel device on each system |
| [`crates/core/`](crates/core) | The rules, settings and messages that the other parts share |
| [`native/`](native) | The build of OpenConnect and its libraries for each system |
| [`packaging/`](packaging) | The installers |
| [`docs/`](docs) | The design, the decisions and the troubleshooting guide |

## 🧪 How it is tested

- Each pull request runs the tests on Windows, macOS and Linux.
- Mutation tests put small errors into the code on purpose. A test must find each error.
- On Linux, the engine connects to a real AnyConnect-compatible server, ocserv.
- The Windows and Linux installers are installed, updated and removed in CI.
- The help text of the command-line client must be the same on the three systems.
- Each dependency is pinned to an exact version. `cargo deny` checks the licences of the Rust crates.

## 🩺 Troubleshooting

[docs/troubleshooting.md](docs/troubleshooting.md) tells you what to do for each error message, for example:

- "UBC VPN is not installed on this computer"
- "The UBC VPN service is installed but not running"
- "You are not the owner"
- "The VPN server's certificate has changed"

## ❓ FAQ

<details>
<summary><b>Is this an official UBC app?</b></summary>

No. It is an independent open-source project. UBC does not make, approve or support it.
</details>

<details>
<summary><b>Which VPN does it connect to?</b></summary>

It connects to UBC's myVPN. myVPN is a Cisco gateway that uses the AnyConnect protocol. The app uses OpenConnect to speak this protocol.
</details>

<details>
<summary><b>Does the app see my password?</b></summary>

The command-line client gets your password and sends it to the UBC gateway only. The service never gets it. If you tell the app to save it, it goes into the password store of your system.
</details>

<details>
<summary><b>Why is split tunnel faster?</b></summary>

In split tunnel, only your UBC traffic goes to UBC. Your other traffic, for example video, goes directly to the internet. It does not go to UBC and back.
</details>

<details>
<summary><b>Does Tailscale continue to work?</b></summary>

Split tunnel does not change other tunnels. In full tunnel, traffic to the network of another tunnel, for example Tailscale's `100.64.0.0/10`, stays on that tunnel. Full tunnel does not start if a Tailscale exit node or Tailscale's "override local DNS" is on, because then Tailscale already sends all traffic or all DNS lookups.
</details>

<details>
<summary><b>Can I still reach my printer at home in full tunnel?</b></summary>

Yes. In full tunnel, your local network and your router stay reachable directly. But if you add a subnet that is inside your local network, the traffic to that subnet goes through the VPN.

Names that only your local network knows, for example `.lan` names, do not resolve. Names that devices announce themselves, for example `printer.local`, continue to work.
</details>

## 🤝 Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first. It tells you how to set up the tools, run the app in development mode, write commits ([Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/)) and run the tests.

## 🔒 Report a security problem

Do not open a public issue. Use **Report a vulnerability** on the [Security](https://github.com/Nima-Hs/ubc-vpn/security) tab.

## 🙏 Thanks

UBC VPN uses the work of these projects:

- [OpenConnect](https://www.infradead.org/openconnect/), the AnyConnect-compatible VPN library
- [GnuTLS](https://gnutls.org/), for the encrypted connection
- [Wintun](https://www.wintun.net/), the tunnel driver on Windows
- [Electron](https://www.electronjs.org/) and [React](https://react.dev/), for the app
- [Rust](https://www.rust-lang.org/) and its crates, for the service and the command-line client

The licence text of each library ships with the app.

## 📄 License

You can use this project under the [Apache License, Version 2.0](LICENSE-APACHE) or the [MIT license](LICENSE-MIT). You choose.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.

<div align="center">

Made in blue and gold 💙💛 for the UBC community

</div>
