// A release's signed update list, checked with the app's own reader before the
// Release workflow publishes it. It runs only when the workflow names a list
// (UBC_VPN_RELEASE_LIST); in the app's ordinary tests it skips itself.
//
//   UBC_VPN_RELEASE_LIST     the signed update-list.json
//   UBC_VPN_RELEASE_DIR      the folder with the installers it names
//   UBC_VPN_RELEASE_VERSION  the version being released
//   UBC_VPN_RELEASE_KEYS     optional: a JSON file with one TrustedKeyPair, the
//                            throwaway pair of Release (check). Without it the
//                            list must be signed with a pair this app trusts.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { TRUSTED_KEYS, type TrustedKeyPair } from "../src/main/update/keys";
import { verifyUpdateList } from "../src/main/update/list";
import { sha256 } from "./update-harness";

const LIST = process.env.UBC_VPN_RELEASE_LIST;
const DIR = process.env.UBC_VPN_RELEASE_DIR ?? "";
const VERSION = process.env.UBC_VPN_RELEASE_VERSION ?? "";
const KEYS = process.env.UBC_VPN_RELEASE_KEYS;

describe.skipIf(LIST === undefined)("the release's update list", () => {
    // Read in beforeAll: a skipped describe still runs its body when collected.
    let pairs: readonly TrustedKeyPair[] = [];
    let bytes = Buffer.alloc(0);
    beforeAll(() => {
        pairs = KEYS === undefined ? TRUSTED_KEYS : [JSON.parse(readFileSync(KEYS, "utf8"))];
        bytes = readFileSync(LIST ?? "");
    });

    it("is signed with a trusted pair and names this version's installers", () => {
        const list = verifyUpdateList(bytes, pairs);
        expect(list.version).toBe(VERSION);
        expect(list.files.map((file) => [file.platform, file.name])).toEqual([
            ["windows-x64", `ubc-vpn-setup-${VERSION}-x64.exe`],
            ["macos-arm64", `ubc-vpn-${VERSION}-arm64.pkg`],
            ["linux-x64-deb", `ubc-vpn_${VERSION}_amd64.deb`],
            ["linux-x64-rpm", `ubc-vpn-${VERSION}.x86_64.rpm`],
        ]);
        for (const file of list.files) {
            const installer = readFileSync(join(DIR, file.name));
            expect(file.size).toBe(installer.length);
            expect(file.sha256).toBe(sha256(installer));
        }
    });

    // So the check above cannot pass a list it does not read.
    it("would refuse the list with one byte of it changed", () => {
        const changed = Buffer.from(
            bytes
                .toString("utf8")
                .replace(/"list": "(.)/, (_, first) => `"list": "${first === "A" ? "B" : "A"}`),
        );
        expect(changed.equals(bytes)).toBe(false);
        expect(() => verifyUpdateList(changed, pairs)).toThrow();
    });
});
