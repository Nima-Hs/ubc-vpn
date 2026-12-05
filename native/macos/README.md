# libopenconnect for macOS

Builds `libopenconnect` for macOS 14 or later on Apple silicon, from source, as a folder of libraries that can be dropped into the app and run on a Mac with nothing else installed.

## What gets built

| Component | Version | Licence | Libraries |
| --- | --- | --- | --- |
| openconnect | 9.21 | LGPL-2.1-only | `libopenconnect.5.dylib` |
| GnuTLS | 3.8.14 | LGPL-2.1-or-later | `libgnutls.30.dylib` |
| Nettle | 4.0 | LGPL-3.0-or-later or GPL-2.0-or-later | `libnettle.9.dylib`, `libhogweed.7.dylib` |
| GMP | 6.3.0 | LGPL-3.0-or-later or GPL-2.0-or-later | `libgmp.10.dylib` |
| libtasn1 | 4.21.0 | LGPL-2.1-or-later | `libtasn1.6.dylib` |

Download addresses and SHA-256 checksums are in `versions.env`. Every archive is checked before it is unpacked. There is one patch, in `patches/openconnect/`: it stops the library closing file descriptor 0 when a handle is freed that never made a command pipe, stops every handle offering single sign-on to the gateway, and stops a host-scan tag in the reply to an address with no path crashing the library. The Windows and Linux builds apply the same one.

The external-browser login is left out, as on Linux and Windows: `--without-external-browser`, and `ac_cv_func_gnutls_hkdf_expand=no`, which turns off HPKE. Without HPKE a gateway's single sign-on form fails at once; with it, the library would listen on local port 29786 for a browser and wait. The probe job checks the built library has none of that code.

The openconnect source is the upstream release archive, `openconnect-9.21.tar.gz`, not a git checkout: the archive comes with its build files already generated, so autoconf, automake and libtool are not needed. The commit that tag `v9.21` points at is recorded in `versions.env` for reference. The archive's PGP signature was checked by hand when the checksum was pinned; the build checks the checksum only. Built with the patch below, the library reports `v9.21-unknown`, as the Windows and Linux builds do; the workflow expects exactly that.

Everything else comes from macOS itself: `libxml2`, `zlib`, `libiconv`, and the Security and CoreFoundation frameworks.

Homebrew's copies of these libraries are not used, because they are built for the macOS version of the machine that made them, not for macOS 14.

## Building

On an Apple-silicon Mac with the Xcode version named in `versions.env`:

```sh
native/macos/build.sh build
SOURCE_COMMIT=$(git rev-parse HEAD) native/macos/bundle.sh build libopenconnect-macos-arm64
```

`build.sh` compiles everything into `build/prefix`. Nothing from Homebrew takes part: the scripts run with only the system folders on `PATH`, select the pinned Xcode themselves, and build their own `pkgconf` from a checksummed archive. `make` and `m4` are Xcode's.

`bundle.sh` writes the output folder. It refuses to finish unless every library:

- is arm64 and declares macOS 14.0 as its minimum;
- has no weak imports, which is how a function missing from macOS 14 would show up;
- imports from macOS only functions and variables that macOS 14 has, by the SDK's availability marks (`check-imports.sh`). A call through a declaration of the library's own, as a configure test makes, imports a function strongly and is not caught by the weak-import check; `tests/imports.sh` shows this check catching one;
- loads only the other libraries in the folder and the system libraries listed above;
- contains no path from the build machine, and is signed.

It also stops unless the libraries are exactly those in `libraries.txt`, each under the component that file names. That file is the one list of them: `packaging/macos/stage.sh`, the package check and the installer's test hold the package to it too, and the licence lines in the package's `SOURCES.txt` are written from it and the manifest. A new library is added there, with its component, and the package check (`app/scripts/package-files/mac.mjs`) names that component's licence texts.

The compiler also treats any use of a function newer than macOS 14 as an error.

## The output folder

| Path | Holds |
| --- | --- |
| `lib/` | The libraries, plus a pkg-config file that works wherever the folder is |
| `include/openconnect.h` | The header |
| `licenses/` | Licence texts for each component |
| `sources/` | The source archives the libraries were built from, and this recipe |
| `manifest.json` | The commit of this repository the output was built from (`recipe.commit`, as in the Windows manifest), each component's version, licence, minimum macOS, source checksum and the SHA-256 of each of its libraries (`files`, as in the Windows manifest) and of each file in `include/` and `licenses/` (`other_files`), which `packaging/macos/check-native.mjs` checks before the package is staged, and the tools used |

Each library finds the others next to itself (`@loader_path`), and `libopenconnect` is named `@rpath/libopenconnect.5.dylib`. A program that links it needs one search path pointing at the folder, for example `-Wl,-rpath,@executable_path/../Frameworks`.

The libraries are signed ad hoc. The app's release build must sign them again with the real identity.

## Where the package takes them from

The macOS package does not build these libraries itself. `.github/workflows/installer-macos.yml` takes the output folder from a run of the Native library (macOS) workflow, through `.github/native/find-run.mjs`, as the Windows installer does. That is the newest successful run on main built from the same `native/macos` as the checkout, or the pull request's own run when it changes `native/macos`.

That run may not have compiled the libraries either. Its `actions/cache` step can restore a `build/prefix` that an earlier run on the same ref or on main compiled. That is safe for three reasons:

- **Only main's entries reach main.** GitHub lets a run restore only entries saved on its own ref or on the default branch. A pull request's run can save an entry, but only that pull request can restore it. So a run on main, the only kind a package takes unless the pull request changes `native/macos`, restores only what an earlier run on main saved.
- **The key covers every input of the build.** It is made from the runner image and its version, `versions.env` (every pinned version and checksum, Xcode's included), `build.sh` and the patches. A change to any of them misses the cache, and the run compiles again.
- **Restored libraries are checked like compiled ones.** `bundle.sh` checks them as it checks any it compiled, and only then writes their SHA-256 to the manifest. `packaging/macos/check-native.mjs` checks every file of the artifact against those SHA-256s before the package is staged. The SHA-256s are written by the same run that restored the cache, so they prove only that the artifact is what that run produced, not that the cache was clean. That rests on the first two reasons.

## For the service that loads these

The service runs as root, so:

- **Clear three environment variables at start.** GnuTLS honours `SSLKEYLOGFILE` (writes session keys to that file), `GNUTLS_SYSTEM_PRIORITY_FILE` (replaces its settings file) and `GNUTLS_DEBUG_LEVEL`.
- **GnuTLS reads `/etc/gnutls/config`** if it exists. This is its usual system-wide settings file; only an administrator can create it.
- **The folder holding these libraries must be owned by root** and writable by nobody else. Whoever can replace a library there runs code as root.
- **Nettle and GMP are LGPLv3.** Users must be able to replace them with their own builds. If the app is ever signed with the hardened runtime, library validation blocks that unless it is allowed for.

## Choices worth knowing

- **GnuTLS, as on Windows.** It is built with no optional dependency: no p11-kit (smart cards), TPM, IDN host names or compression.
- **Trusted certificates** come from the macOS Keychain.
- **openconnect** is built without stoken, libpskc, libproxy, PC/SC, LZ4, Kerberos and translations. Its command-line client is built along the way but not shipped.
- **Possible later hardening:** switching off SRP, GOST, heartbeat and DTLS-SRTP in GnuTLS, and building releases without the CI cache.

## Not covered

- **CI does not run on macOS 14 itself.** The workflow builds and runs the probe on macOS 15, the oldest Apple-silicon machine GitHub offers. That the libraries work on macOS 14 rests on the static checks above, which the probe job repeats on the artifact it is handed, and on trying a build by hand on a Mac with macOS 14. macOS 13 is not supported: nothing has run there, and no runner that old exists to try it on.
- Intel Macs.
- Signing or notarizing with a real identity.
- The probe accepts any certificate, so certificate checking against the Keychain is not exercised.
