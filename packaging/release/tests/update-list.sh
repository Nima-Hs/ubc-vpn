#!/usr/bin/env bash
# Signs an update list the way the Release workflow does, with a throwaway
# pair of keys made here, and checks it with the app's own reader.
#
# Usage: packaging/release/tests/update-list.sh
#
# Makes the pair with packaging/update/make-keys.mjs, signs stand-in
# installers with packaging/release/sign-list.sh, and runs
# app/tests/release-list.test.ts against the pair's public keys. Also checks
# that sign-list.sh refuses to run without keys, and that the list is refused
# by an app that trusts only the keys in app/src/main/update/keys.ts. The
# throwaway keys stay in a folder of its own, removed on exit, and are never
# printed. Needs node at the version in app/.node-version and the app's
# packages installed.
set -euo pipefail

root=$(cd "$(dirname "$0")/../../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
version=1.2.3
failures=0
bad() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}

node "$root/packaging/update/make-keys.mjs" "$work/keys.pem" >"$work/make-keys.out"
grep -q '^        ed25519: "' "$work/make-keys.out" || bad "make-keys.mjs printed no public keys for keys.ts"
if grep -q 'PRIVATE KEY' "$work/make-keys.out"; then bad "make-keys.mjs printed a private key"; fi
if node "$root/packaging/update/make-keys.mjs" "$work/keys.pem" >/dev/null 2>&1; then
  bad "make-keys.mjs overwrote a file that exists"
fi

# The pair's public halves as keys.ts holds them.
node -e '
  const { createPublicKey, createPrivateKey } = require("node:crypto");
  const pem = require("node:fs").readFileSync(process.argv[1], "utf8");
  const keys = pem.match(/-----BEGIN PRIVATE KEY-----[^-]*-----END PRIVATE KEY-----/g).map((k) => createPrivateKey(k));
  const raw = (type, part) => Buffer.from(createPublicKey(keys.find((k) => k.asymmetricKeyType === type))
    .export({ format: "jwk" })[part], "base64url").toString("base64");
  console.log(JSON.stringify({ label: "throwaway", ed25519: raw("ed25519", "x"), mlDsa87: raw("ml-dsa-87", "pub") }));
' "$work/keys.pem" >"$work/public.json"

mkdir "$work/release"
echo "a stand-in for the setup program" >"$work/release/ubc-vpn-setup-$version-x64.exe"
echo "a stand-in for the macOS package" >"$work/release/ubc-vpn-$version-arm64.pkg"
echo "a stand-in for the .deb" >"$work/release/ubc-vpn_${version}_amd64.deb"
echo "a stand-in for the .rpm" >"$work/release/ubc-vpn-$version.x86_64.rpm"

# A release without one of the Linux packages is not signed.
mkdir "$work/no-rpm"
cp "$work/release/"* "$work/no-rpm/"
rm "$work/no-rpm/ubc-vpn-$version.x86_64.rpm"
if UPDATE_SIGNING_KEYS=$(cat "$work/keys.pem") \
  bash "$root/packaging/release/sign-list.sh" "$version" "$work/no-rpm" "$work/no-rpm.json" 2>"$work/err"; then
  bad "sign-list.sh signed a list without the .rpm"
fi
if grep -q 'PRIVATE KEY' "$work/err"; then bad "a private key was printed"; fi

if UPDATE_SIGNING_KEYS= bash "$root/packaging/release/sign-list.sh" "$version" "$work/release" "$work/none.json" \
  2>"$work/err"; then
  bad "sign-list.sh signed without keys"
elif ! grep -q 'UPDATE_SIGNING_KEYS secret of the "release" environment' "$work/err"; then
  bad "sign-list.sh did not say the secret is missing: $(cat "$work/err")"
fi

UPDATE_SIGNING_KEYS=$(cat "$work/keys.pem") \
  bash "$root/packaging/release/sign-list.sh" "$version" "$work/release" "$work/update-list.json" 2>"$work/err" ||
  bad "sign-list.sh failed: $(cat "$work/err")"
if grep -q 'PRIVATE KEY' "$work/err" "$work/update-list.json"; then bad "a private key was printed or written"; fi

cd "$root/app"
# Plain text, so the summary line can be matched.
export NO_COLOR=1
UBC_VPN_RELEASE_LIST=$work/update-list.json UBC_VPN_RELEASE_DIR=$work/release \
  UBC_VPN_RELEASE_VERSION=$version UBC_VPN_RELEASE_KEYS=$work/public.json \
  pnpm exec vitest run tests/release-list.test.ts >"$work/test.out" 2>&1 ||
  bad "the app's reader refused the list: $(cat "$work/test.out")"
grep -q 'Tests  2 passed' "$work/test.out" || bad "the list's checks did not run: $(cat "$work/test.out")"

# An installer changed after signing.
cp "$work/release/ubc-vpn-$version-arm64.pkg" "$work/pkg"
echo "something else" >"$work/release/ubc-vpn-$version-arm64.pkg"
if UBC_VPN_RELEASE_LIST=$work/update-list.json UBC_VPN_RELEASE_DIR=$work/release \
  UBC_VPN_RELEASE_VERSION=$version UBC_VPN_RELEASE_KEYS=$work/public.json \
  pnpm exec vitest run tests/release-list.test.ts >"$work/test.out" 2>&1; then
  bad "the check passed an installer that is not the one signed"
fi
mv "$work/pkg" "$work/release/ubc-vpn-$version-arm64.pkg"

# The same, for each Linux package.
for linux in "ubc-vpn_${version}_amd64.deb" "ubc-vpn-$version.x86_64.rpm"; do
  cp "$work/release/$linux" "$work/kept"
  echo "something else" >"$work/release/$linux"
  if UBC_VPN_RELEASE_LIST=$work/update-list.json UBC_VPN_RELEASE_DIR=$work/release \
    UBC_VPN_RELEASE_VERSION=$version UBC_VPN_RELEASE_KEYS=$work/public.json \
    pnpm exec vitest run tests/release-list.test.ts >"$work/test.out" 2>&1; then
    bad "the check passed a $linux that is not the one signed"
  fi
  mv "$work/kept" "$work/release/$linux"
done

# Another version than the one released.
if UBC_VPN_RELEASE_LIST=$work/update-list.json UBC_VPN_RELEASE_DIR=$work/release \
  UBC_VPN_RELEASE_VERSION=1.2.4 UBC_VPN_RELEASE_KEYS=$work/public.json \
  pnpm exec vitest run tests/release-list.test.ts >"$work/test.out" 2>&1; then
  bad "the check passed a list for another version"
fi

# Against the keys the app itself trusts, which the throwaway pair is not.
if UBC_VPN_RELEASE_LIST=$work/update-list.json UBC_VPN_RELEASE_DIR=$work/release \
  UBC_VPN_RELEASE_VERSION=$version \
  pnpm exec vitest run tests/release-list.test.ts >"$work/test.out" 2>&1; then
  bad "an app that does not trust the throwaway pair took its list"
fi

if [ "$failures" -ne 0 ]; then
  echo "$failures check(s) failed" >&2
  exit 1
fi
echo "every update list check passed"
