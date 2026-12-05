#!/usr/bin/env bash
# Builds and gathers our part of what the macOS package installs, for
# electron-builder to pick up (app/electron-builder.mac.yml). Run on macOS,
# from the repository root.
#
# Usage:
#
#   packaging/macos/stage.sh <native-folder> <native-build> <recipe-folder> <sources-archive>
#
# <native-folder> is an output folder of native/macos/bundle.sh. <native-build>
# is the address of the run that built it, recorded in SOURCES.txt and the
# sources archive so a release says which build it shipped. <recipe-folder> is
# native/macos as git has it in the checkout, which the folder's recipe must
# match. <sources-archive> is where the exact source of the bundled LGPL
# libraries is written, as a .tar.gz, for publishing beside the package.
#
# Before anything else, check-native.mjs checks every library and source
# archive in <native-folder> against the SHA-256 its manifest records, and its
# recipe against <recipe-folder>.
#
# It writes app/stage/:
#   bin/          what the app holds, which runs as the user: the command-line
#                 client and the libraries it loads
#   licenses/     the libraries' licence texts (native/), and SOURCES.txt
#   pkg-scripts/  what the package's installer runs and copies, root's while it
#                 runs, and never in the app:
#                   postinstall  the script
#                   policy.json  the policy `ubc-vpn-service install` copies
#                   service/     the service, the libraries it loads, the
#                                uninstall and update scripts, and
#                                ownership.sh, which the scripts source
#
# Everything is a real file: the service refuses to run beside a link, and
# bundle.sh's link for the linker is left out. The ad-hoc signatures the linker
# and bundle.sh gave stay as they are (decision G21); nothing here signs.
#
# Exits with 2 when it is not given four arguments.
set -euo pipefail

if [ $# -ne 4 ]; then
  echo "error: expected four arguments." \
    "Usage: $0 <native-folder> <native-build> <recipe-folder> <sources-archive>" >&2
  exit 2
fi
native=$(cd "$1" && pwd)
build=$2
recipe=$3
sources=$4
root=$(cd "$(dirname "$0")/../.." && pwd)

# The libraries and sources are those the manifest records, and the recipe is
# this repository's at the commit it names.
node "$root/packaging/macos/check-native.mjs" "$native" "$recipe"
stage="$root/app/stage"
scripts="$stage/pkg-scripts"

rm -rf "$stage"
mkdir -p "$stage/bin" "$stage/licenses/native" "$scripts/service"

# The two programs, each built by itself with -p and the real engine only, as
# on the other systems: built together, the service would get the keyring
# feature only the client enables. No rpath: the engine loads the library by
# its full path beside the program, and a search path would make the loader
# look in a folder before the service has checked it. RUSTFLAGS is emptied so
# nothing adds one.
#
# They declare the same oldest macOS as the libraries: the toolchain's default
# is older than anything we run on.
# shellcheck source=../../native/macos/versions.env
. "$root/native/macos/versions.env"
for package in ubc-vpn-service ubc-vpn-cli; do
  MACOSX_DEPLOYMENT_TARGET="$MACOS_MIN" RUSTFLAGS="" UBC_VPN_NATIVE_DIR="$native" \
    cargo build --locked --release -p "$package" --features real-engine
done
cp "$root/target/release/ubc-vpn" "$stage/bin/"
cp "$root/target/release/ubc-vpn-service" "$scripts/service/"
find "$native/lib" -maxdepth 1 -type f -name '*.dylib' -exec cp {} "$stage/bin/" \;
find "$native/lib" -maxdepth 1 -type f -name '*.dylib' -exec cp {} "$scripts/service/" \;

cp "$root/packaging/macos/scripts/postinstall" "$scripts/"
cp "$root/packaging/macos/uninstall.sh" "$scripts/service/"
cp "$root/packaging/macos/update.sh" "$scripts/service/"
cp "$root/packaging/macos/ownership.sh" "$scripts/service/"
cp "$root/packaging/windows/policy.json" "$scripts/policy.json"
cp -R "$native/licenses/." "$stage/licenses/native/"

version=$(cd "$root" && node -p "require('./app/package.json').version")
# Each library, the component it is built from and that component's licence,
# from the manifest. libraries.mjs stops at a library that
# native/macos/libraries.txt does not list, or one it lists that is missing.
libraries=$(node "$root/packaging/macos/libraries.mjs" "$native/manifest.json" "$root/native/macos/libraries.txt")
cat > "$stage/licenses/SOURCES.txt" <<EOF
The exact source of the LGPL libraries installed with UBC VPN $version, with
our patch and the build scripts, is published with each release of UBC VPN,
beside its package, as

  ubc-vpn-$version-macos-arm64-sources.tar.gz

at https://github.com/Nima-Hs/ubc-vpn/releases.

The libraries, each with the component it is built from and its licence:

$libraries

libopenconnect.5.dylib has json-parser (BSD-2-Clause) built into it, and the
libraries load libxml2 and zlib from macOS itself. Each component's licence
texts are in native/<component>/ in this folder.

Each library is a separate file that can be replaced: in the app's
Contents/Resources/bin for the command-line client, and in
/Library/PrivilegedHelperTools/io.github.nima-hs.ubc-vpn for the service.

The libraries were built by:
$build
EOF
mkdir -p "$(dirname "$sources")"
echo "Built by: $build" > "$native/native-build.txt"
tar -czf "$sources" -C "$native" sources licenses manifest.json native-build.txt

# Folders and programs 755, every other file 644, whatever the umask: the
# package installs them as they are here. Modes do not touch a signature.
find "$stage" -type d -exec chmod 755 {} +
find "$stage" -type f -exec chmod 644 {} +
chmod 755 "$stage/bin/ubc-vpn" "$scripts/postinstall" \
  "$scripts/service/ubc-vpn-service" "$scripts/service/uninstall.sh" \
  "$scripts/service/update.sh"

if find "$stage" ! -type f ! -type d | grep .; then
  echo "error: the stage holds something that is not a file or a folder, listed above." \
    "Leave it out of the stage." >&2
  exit 1
fi
# The client's and the service's libraries are exactly those
# native/macos/libraries.txt lists: none missing, none more.
expected=$(sed -n 's/^\(lib[A-Za-z0-9_.-]*\.dylib\)[[:space:]].*/\1/p' "$root/native/macos/libraries.txt" | sort)
for folder in "$stage/bin" "$scripts/service"; do
  found=$(find "$folder" -maxdepth 1 -name '*.dylib' -exec basename {} \; | sort)
  if [ -z "$expected" ] || [ "$expected" != "$found" ]; then
    echo "error: the libraries in $folder differ from native/macos/libraries.txt." \
      "Check that <native-folder> is a whole output of bundle.sh." >&2
    diff <(echo "$expected") <(echo "$found") >&2 || true
    exit 1
  fi
done

echo "Staged in $stage:"
(cd "$stage" && find . -type f | sort)
