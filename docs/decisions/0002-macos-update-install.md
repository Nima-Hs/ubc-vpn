# macOS installs an update through osascript and a root script

## Context

On Windows, "Restart to update" starts the setup program behind one UAC prompt, and the app restarts when it is done ([Updates](../architecture.md#updates)). macOS needs the same flow for its `.pkg` (issue #330). The package is not signed, so Gatekeeper rejects it (`spctl --assess --type install` says "no usable signature"). The app is not signed either, so no macOS API that checks a signed helper is open to us. The service's folder, `/Library/PrivilegedHelperTools/io.github.nima-hs.ubc-vpn`, is one only root can change, and the package's scripts never run anything from `/Applications`, which the admin group can write.

## Decision drivers

- One admin prompt, then a silent install, as on Windows. The same button, notices and restart; only the prompt and the installer differ ([consistency](../../.claude/rules/consistency.md)).
- No Gatekeeper notice during an update.
- No native code in the app, and no API that needs code signing.
- Nothing privileged updates itself, and nothing runs as root from `/Applications`.
- Close, if we can, the gap Windows accepts: the installer swapped between the app's last check and the install.
- The app must know whether the user approved or cancelled, to restart or to bring the connection back.

## Options

- **A. Open the package in Installer.app** (`open`). The user goes through the whole wizard, then the admin prompt.
- **B. `osascript` with `do shell script ... with administrator privileges`**, which runs a fixed root script from the service's folder. The script copies the package into a folder only root can use, checks it again, and runs `/usr/sbin/installer -pkg <copy> -target /`.
- **C. Authorization Services**: `AuthorizationExecuteWithPrivileges`, or a helper installed with `SMJobBless`.
- **D. An `SMAppService` daemon** that installs updates.

| Driver | A. Installer.app | B. osascript and root script | C. Authorization Services | D. SMAppService |
| --- | --- | --- | --- | --- |
| One prompt, then silent | no: a wizard of several pages | yes | yes | no prompt per install: approval once in Login Items |
| No Gatekeeper notice | no: an unsigned package with the quarantine mark is blocked until "Open Anyway" | yes: `installer` from the command line does not ask Gatekeeper | yes | yes |
| No native code, no signing | yes | yes | no: a native addon; `AuthorizationExecuteWithPrivileges` is deprecated since 10.7, and `SMJobBless` needs code signing | no: a native API, built around Developer ID signing |
| Nothing runs as root from `/Applications` | yes | yes: the script is in the service's folder | depends on the helper | no: the daemon runs from inside the app's bundle |
| Swap after the last check | worst: the user's file is opened when the user decides, and never checked again | closed: the root script's own copy is checked | as B, if the helper checks | as B, if the daemon checks |
| Knows approval from cancel | no: `open -W` only waits for Installer.app to quit | yes: error -128 is "User canceled" | yes | not needed |

## Outcome

B. One dialog, no wizard, no Gatekeeper notice, no native code. `do shell script` uses the same authorization system as C underneath, so C gives nothing B lacks, at the cost of native code. D adds a second, always-running privileged program that installs updates, which breaks "nothing privileged updates itself", and it runs as root from a folder the admin group can write. A cannot tell approval from cancel and shows the user a wizard instead of "Restart to update". A sixth way, letting the service install the update with no prompt, was not considered further: it breaks "one admin prompt per install", gives the service a part in updates, and puts a way to install any signed package behind the local socket.

How B is built, and its threats, are in [Updates](../architecture.md#updates).

## Consequences

- macOS closes the gap Windows accepts: a file swapped during the prompt fails the root script's check, and nothing is installed. The threat model records this.
- The root script is new code that runs as root, so it gets the full mutation review, and it is tested on Linux with stand-ins and on a `macos-15` runner with `sudo` in place of the dialog.
- `installer` installs an older package, because the package is built with `isVersionChecked: false`. The app's version check is the only version check.
- Apple caches the right for five minutes for the same script. The root script checks everything again on each run, so the cached right gives a program nothing it could not get by starting its own prompt.
- To be confirmed by the CI test: whether the app's own download gets the quarantine mark. The result is the same either way.
- To be confirmed on the owner's Mac: the dialog's exact words with `with prompt`, whether it names `osascript`, whether it offers Touch ID, a non-admin account typing an administrator's name and password, and `open -a` starting the app in a real session.

## Sources

- Apple, [TN2065: do shell script in AppleScript](https://developer.apple.com/library/archive/technotes/tn2065/_index.html): runs as root with administrator privileges, the five-minute cache, waiting unless the command is in the background, no `sudo` inside.
- Apple, [AppleScript error codes](https://developer.apple.com/library/archive/documentation/AppleScript/Conceptual/AppleScriptLangGuide/reference/ASLR_error_codes.html): -128, "User canceled".
- Apple, [Safely open apps on your Mac](https://support.apple.com/en-us/102445), and [Apple Developer news, 6 August 2024](https://developer.apple.com/news/?id=saqachfa): Gatekeeper's "Open Anyway", and Control-click no longer bypasses it from macOS 15.
- Apple, [Gatekeeper and runtime protection](https://support.apple.com/guide/security/gatekeeper-and-runtime-protection-sec5599b66df/web).
- Apple, [LSFileQuarantineEnabled](https://developer.apple.com/documentation/bundleresources/information-property-list/lsfilequarantineenabled).
- Apple, [AuthorizationExecuteWithPrivileges](https://developer.apple.com/documentation/security/authorizationexecutewithprivileges.md) (deprecated), [SMAppService](https://developer.apple.com/documentation/servicemanagement/smappservice), and [daemon(plistName:)](https://developer.apple.com/documentation/servicemanagement/smappservice/daemon(plistname:)).
- `installer(8)`: `man 8 installer` on any Mac is the source; Apple no longer hosts its man pages, and a [mirror of the Xcode copy](https://keith.github.io/xcode-man-pages/installer.8.html) is online.
- The `.pkg`'s CI test (`packaging/macos/tests/installer.sh`, from pull request #364): `installer` installs the package with the quarantine mark on it, and the mark reaches nothing installed. The test also runs `spctl`, whose answer, "rejected" with "no usable signature", is in the log but not checked by the test.
