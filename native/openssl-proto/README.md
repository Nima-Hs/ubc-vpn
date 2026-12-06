# OpenSSL prototype (parked)

A prototype on its own branch, never merged: libopenconnect 9.21 built against OpenSSL 3.5 LTS on Linux, macOS and Windows, with the test that decides whether it could replace GnuTLS. The owner chose to stay on GnuTLS for v0.1.0 and to switch to OpenSSL when UBC's gateway offers post-quantum key exchange. This folder is where that switch starts.

| File | Does |
| --- | --- |
| `versions.env` | The OpenSSL release, its URL and its SHA-256, recorded after checking its signature |
| `build.sh` | Builds OpenSSL and libopenconnect into a prefix |
| `judge.c` | Connects the way the engine does and reports whether the certificate callback was asked |
| `test.sh` | The cases below. It changes the machine's certificate store, so it runs only on throwaway CI runners |
| `../../.github/workflows/openssl-proto.yml` | Runs both on the three systems, on push to this branch only |

## What it proves

With system trust off, as the engine sets it, no trust source makes the library accept a certificate without asking the engine's callback, so the pin stays the only judge and nothing is sent first. Run on Linux and macOS (Windows: see the last run of the workflow):

- an authority nothing trusts;
- the system's own store trusting the authority (`update-ca-certificates`, the System keychain, the Windows Root store);
- `SSL_CERT_FILE` and `SSL_CERT_DIR` naming it;
- an `OPENSSL_CONF` file whose `system_default` section names it with `VerifyCAFile`. OpenSSL ignores certificate commands in `system_default` (`ssl/ssl_mcnf.c`), so such a file adds no trust even where it is read;
- `openssl.cnf`, `cert.pem` and `certs/` planted in the compiled-in configuration folder.

Controls show the environment variables and the planted files are live when system trust is on, and that a configuration file does act when it is read (a `Groups` setting that drops the hybrid group), while this build reads none.

It also shows the key exchange: the client negotiates X25519MLKEM768 with a gateway that allows only that, falls back to X25519, and reaches a P-384-only gateway through a HelloRetryRequest. The ClientHello is 1,537 bytes, more than one packet, so an old middlebox that drops split hellos would break the connection.

Sizes, libssl plus libcrypto: 5,366,384 bytes on macOS against 3,827,936 for GnuTLS, Nettle, GMP and libtasn1 today; 7,761,928 on Linux (6,813,048 stripped). Windows: see the workflow's last run, against 4,250,317 for today's GnuTLS stack.

## Release guards

These OpenSSL build options are what keep the configuration file, loadable code and key logging out. A release build must check each, as `build.sh` does:

- `no-autoload-config`: no configuration file is read. A read file can load provider modules and change protocols and groups.
- `no-module`, `no-dso`, `no-engine`: no code loaded at run time. `no-module` leaves no macro, so check that no `ossl-modules` folder is installed.
- `SSLKEYLOGFILE` support off (it is by default; `OPENSSL_NO_SSLKEYLOG`), so no environment variable can write session keys to a file.
- `no-legacy`, `no-quic`, `no-comp`, `no-ssl3`, `no-srp`: less code, and fewer of OpenSSL's advisories that apply.

The engine's own rule stays: system trust off, and the callback judges every certificate.

## Linux

Linux uses the distribution's TLS library. The system OpenSSL is 3.0, without ML-KEM, on Ubuntu 22.04 and 24.04 and Debian 12; it is 3.5 on Ubuntu 25.10 and 26.04, Debian 13 and Fedora 44. Linking the system's `libssl.so.3` gives the hybrid only on the newer ones, a difference `consistency.md` requires to be recorded. Bundling OpenSSL closes the gap, but then every OpenSSL fix is ours to ship, and Linux installs have no silent update path yet. A distribution's OpenSSL also reads its system configuration and `OPENSSL_CONF`, which the user controls in the command-line client.

## What a switch needs

- Build OpenSSL in each `native/<os>` recipe with the options above, pinned and signature-checked, and drop GnuTLS, Nettle, GMP and libtasn1.
- Redo the Windows hardening tests for the new DLLs: planted files, the string and environment-variable scan, no PKCS#11, and the Process Monitor trace.
- Patch openconnect to report the negotiated group: its OpenSSL backend records only the version and cipher. `SSL_get0_group_name` on the HTTPS session gives it, so the app can show whether the key exchange is post-quantum.
- Run the engine's tests, including the one that a certificate the system trusts is still judged, on all three systems.
- Decide the Linux question above and record it.
