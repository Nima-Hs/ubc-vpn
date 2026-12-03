// What the app does when its crypto cannot check a signature at all, such as
// an Electron without ML-DSA: the list is refused, as if it were not signed.

import type { JsonWebKeyInput, KeyObject } from "node:crypto";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { UpdateRefused, verifyUpdateList } from "../src/main/update/list";
import { listBody, makeKey, signList } from "./update-harness";

const broken = vi.hoisted(() => ({ verifying: "", importing: "" }));

vi.mock("node:crypto", async (actual) => {
    const real = await actual<typeof import("node:crypto")>();
    return {
        ...real,
        verify: (
            hash: null,
            message: Uint8Array,
            input: { key: KeyObject; context?: Uint8Array },
            signature: Uint8Array,
        ) => {
            if (input.key.asymmetricKeyType === broken.verifying) {
                throw new Error("the crypto cannot check this signature");
            }
            return real.verify(hash, message, input, signature);
        },
        createPublicKey: (input: JsonWebKeyInput | KeyObject) => {
            if ("key" in input && input.key.kty === broken.importing) {
                throw new Error("the crypto cannot read this key");
            }
            return real.createPublicKey(input);
        },
    };
});

const key = makeKey();
const list = signList(listBody("0.2.0", Buffer.from("not really an installer")), key);

beforeEach(() => {
    broken.verifying = "";
    broken.importing = "";
});

describe("crypto that fails", () => {
    it("is not in the way while it works", () => {
        expect(verifyUpdateList(list, [key.trusted]).version).toBe("0.2.0");
    });

    it.each(["ed25519", "ml-dsa-87"])("refuses a list when checking %s throws", (type) => {
        broken.verifying = type;
        expect(() => verifyUpdateList(list, [key.trusted])).toThrow(UpdateRefused);
    });

    it.each(["OKP", "AKP"])("refuses a list when reading a %s key throws", (type) => {
        broken.importing = type;
        expect(() => verifyUpdateList(list, [key.trusted])).toThrow(UpdateRefused);
    });
});
