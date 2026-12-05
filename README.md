<div align="center">

# 🔐 UBC VPN

**A friendly VPN app for UBC's myVPN.**<br>
**Only your UBC traffic goes through the VPN. All other traffic stays on your own connection.**

[![CI](https://github.com/Nima-Hs/ubc-vpn/actions/workflows/ci.yml/badge.svg)](https://github.com/Nima-Hs/ubc-vpn/actions/workflows/ci.yml)
![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4)
![macOS](https://img.shields.io/badge/macOS-14%2B-555555)
![Linux](https://img.shields.io/badge/Linux-Ubuntu%20%7C%20Debian%20%7C%20Fedora-E95420)
![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)

<!-- A screenshot of the app is to be added at the first release. -->

</div>

> [!NOTE]
> This is an independent open-source project. The University of British Columbia does not make, approve or support it.

## ✨ Why use it?

UBC's official VPN client sends **all** your traffic through UBC. You cannot change this.

This app lets you choose:

| Mode | What goes through UBC | Good for |
|---|---|---|
| 🌿 **Split tunnel** (default) | Only the UBC networks that you choose | Library access, lab computers and campus servers. All other traffic keeps its usual speed. |
| 🛡️ **Full tunnel** | All your traffic and all your DNS lookups | Public Wi-Fi, for example in a café, an airport or a hotel |

## 🚦 Status

> [!IMPORTANT]
> There is no release yet. The first release will be **v0.1.0**.

| System | Today |
|---|---|
| 🪟 Windows | Connects to UBC. Split tunnel and full tunnel work. |
| 🍎 macOS | Work continues. Full tunnel is not available yet. |
| 🐧 Linux | Work continues. The service does not set routes or DNS yet. |

To try the app now, build it yourself. [CONTRIBUTING.md](CONTRIBUTING.md#development-mode) tells you how.

## 📦 What it installs

One installer installs three parts. It asks for admin rights one time only.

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
```

## 🛡️ How it keeps you safe

These rules come from [docs/architecture.md](docs/architecture.md). Some of them are not built yet.

- 🔑 **Your password goes to UBC only.** The command-line client sends it to the gateway. The service never gets it. Nothing writes it to a file, a log or a command line.
- 💾 **A saved password stays in the password store of your system.** This is Credential Manager on Windows, Keychain on macOS and the Secret Service on Linux.
- 📌 **The app connects only to the real UBC gateway.** It compares the gateway's certificate with a pinned list. Only an admin can change this list.
- 👤 **The service obeys one user only.** This user is the first person who uses the app after the install. The service refuses commands from other computers.
- 🧹 **Secrets do not go into logs.** The VPN library writes the session cookie in its debug output. The service removes the cookie before it keeps a log.
- 🚪 **If something is wrong, it stops.** If the service cannot make sure that the routes are correct, it removes all its changes. Then it tells you.
- 🧬 **Updates are safe from quantum computers.** Each update list has two signatures, Ed25519 and ML-DSA-87. The app installs an update only if the two signatures are correct.

## 💻 Supported systems

These systems are planned for v0.1.0:

- 🪟 Windows 10 and 11, on x64
- 🍎 macOS 14 or later, on Apple silicon
- 🐧 Ubuntu 22.04 or later, Debian 12 or later and the current Fedora, on x64

The app routes IPv4 networks only. In split tunnel, it does not change your IPv6 setup. In full tunnel, it blocks IPv6, so no traffic goes around the VPN.

## 📚 More to read

- 🏗️ [docs/architecture.md](docs/architecture.md): the design and the reasons for it
- 🩺 [docs/troubleshooting.md](docs/troubleshooting.md): what to do when something does not work
- 🤝 [CONTRIBUTING.md](CONTRIBUTING.md): how to set up, run and change the project

## 📄 License

You can use this project under the [Apache License, Version 2.0](LICENSE-APACHE) or the [MIT license](LICENSE-MIT). You choose.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.

<div align="center">

Made with 💙💛 for the UBC community

</div>
