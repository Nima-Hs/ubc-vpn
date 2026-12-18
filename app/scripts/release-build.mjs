// Whether a packaged app was made from a release build (`pnpm build:release`).
//
// Only a release build checks for updates (`__RELEASE__`, see
// docs/architecture.md, "Updates"), so an installer made from any other build
// would never update itself. electron.vite.config.ts puts RELEASE_BANNER as
// the first line of the main process's code in a release build, and in no
// other; scripts/check-package.mjs reads that file out of the packaged app's
// archive and fails unless the line is there.

import { closeSync, openSync, readSync } from "node:fs";

export const RELEASE_BANNER = "// ubc-vpn: release build";

/**
 * The build plugin that puts the mark on the first line of the main process's
 * entry file. It adds it to the finished file, after every other plugin has
 * run: Vite's own last step reprints each file with esbuild, which drops
 * comments, so neither Rollup's `output.banner` nor `renderChunk` keeps it.
 */
export function releaseMark() {
    return {
        name: "ubc-vpn:release-mark",
        apply: "build",
        enforce: "post",
        generateBundle(_options, bundle) {
            for (const file of Object.values(bundle)) {
                if (file.type === "chunk" && file.isEntry) {
                    file.code = `${RELEASE_BANNER}\n${file.code}`;
                }
            }
        },
    };
}

/** Where the main process's code is in the archive: package.json's `main`. */
export const MAIN_IN_ARCHIVE = ["out", "main", "index.js"];

const HEADER_LIMIT = 64 * 1024 * 1024;
const FILE_LIMIT = 64 * 1024 * 1024;

function readAt(fd, position, length) {
    const buffer = Buffer.alloc(length);
    const got = readSync(fd, buffer, 0, length, position);
    if (got !== length) {
        throw new Error("the archive ends early");
    }
    return buffer;
}

/**
 * Reads one file out of an asar archive. Its layout: a 4-byte length (4), the
 * header's pickle size, then the pickle (its payload size, the JSON's length,
 * the JSON), then the files, each at its offset from the end of the pickle.
 */
export function readFromAsar(archive, path) {
    const fd = openSync(archive, "r");
    try {
        const sizes = readAt(fd, 0, 8);
        const pickleSize = sizes.readUInt32LE(4);
        if (sizes.readUInt32LE(0) !== 4 || pickleSize < 8 || pickleSize > HEADER_LIMIT) {
            throw new Error("not an asar archive");
        }
        const pickle = readAt(fd, 8, pickleSize);
        const jsonLength = pickle.readUInt32LE(4);
        if (jsonLength > pickleSize - 8) {
            throw new Error("the archive's header is cut short");
        }
        const header = JSON.parse(pickle.subarray(8, 8 + jsonLength).toString("utf8"));
        let entry = header;
        for (const name of path) {
            entry = entry?.files?.[name];
        }
        if (
            entry === undefined ||
            entry.unpacked === true ||
            typeof entry.offset !== "string" ||
            !Number.isSafeInteger(entry.size) ||
            entry.size < 0 ||
            entry.size > FILE_LIMIT
        ) {
            return null;
        }
        return readAt(fd, 8 + pickleSize + Number(entry.offset), entry.size);
    } finally {
        closeSync(fd);
    }
}

/** A problem with the packaged app's build, or null if it is a release build. */
export function releaseBuildProblem(archive) {
    let main;
    try {
        main = readFromAsar(archive, MAIN_IN_ARCHIVE);
    } catch (error) {
        return `cannot read ${archive}: ${error.message}`;
    }
    if (main === null) {
        return `${MAIN_IN_ARCHIVE.join("/")} is not in ${archive}`;
    }
    const first = main.toString("utf8").split("\n", 1)[0].trimEnd();
    if (first !== RELEASE_BANNER) {
        return "the app is not a release build (`pnpm build:release`), so it would never check for updates";
    }
    return null;
}
