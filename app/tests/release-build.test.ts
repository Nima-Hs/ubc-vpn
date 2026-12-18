// scripts/release-build.mjs: how check-package.mjs tells a release build,
// the only one that checks for updates, from any other.

import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import config from "../electron.vite.config";
import { RELEASE_BANNER, readFromAsar, releaseBuildProblem } from "../scripts/release-build.mjs";

const folder = mkdtempSync(join(tmpdir(), "ubc-vpn-release-build-"));
afterAll(() => rmSync(folder, { recursive: true, force: true }));

/** An asar archive, laid out as @electron/asar writes one. */
function archive(name: string, files: Record<string, string>, unpacked = false): string {
    const tree: { files: Record<string, unknown> } = { files: {} };
    const bodies: Buffer[] = [];
    let offset = 0;
    for (const [path, text] of Object.entries(files)) {
        const body = Buffer.from(text, "utf8");
        const parts = path.split("/");
        let node = tree;
        for (const part of parts.slice(0, -1)) {
            node.files[part] ??= { files: {} };
            node = node.files[part] as typeof tree;
        }
        node.files[parts.at(-1) as string] = unpacked
            ? { size: body.length, unpacked: true }
            : { size: body.length, offset: String(offset) };
        bodies.push(body);
        offset += body.length;
    }
    const json = Buffer.from(JSON.stringify(tree), "utf8");
    const padded = Math.ceil(json.length / 4) * 4;
    const pickle = Buffer.alloc(8 + padded);
    pickle.writeUInt32LE(4 + padded, 0);
    pickle.writeUInt32LE(json.length, 4);
    json.copy(pickle, 8);
    const sizes = Buffer.alloc(8);
    sizes.writeUInt32LE(4, 0);
    sizes.writeUInt32LE(pickle.length, 4);
    const path = join(folder, name);
    writeFileSync(path, Buffer.concat([sizes, pickle, ...bodies]));
    return path;
}

describe("a release build", () => {
    it("is told by the mark on the main process's first line", () => {
        const path = archive("release.asar", {
            "package.json": "{}",
            "out/main/index.js": `${RELEASE_BANNER}\n"use strict";\n`,
        });
        expect(readFromAsar(path, ["package.json"])?.toString()).toBe("{}");
        expect(releaseBuildProblem(path)).toBeNull();
    });

    it("is refused without the mark, or with it anywhere else", () => {
        const texts: [string, string][] = [
            ["plain", '"use strict";\nconst release = false;\n'],
            ["later", `"use strict";\n${RELEASE_BANNER}\n`],
            ["prefixed", ` ${RELEASE_BANNER}\n`],
            ["longer", `${RELEASE_BANNER} not\n`],
        ];
        for (const [name, text] of texts) {
            const path = archive(`${name}.asar`, { "out/main/index.js": text });
            expect(releaseBuildProblem(path), name).toMatch(/not a release build/);
        }
    });

    it("is refused when the main process is missing, unpacked or not in an asar", () => {
        const missing = archive("missing.asar", { "out/main/other.js": RELEASE_BANNER });
        expect(releaseBuildProblem(missing)).toMatch(/is not in/);
        const unpacked = archive("unpacked.asar", { "out/main/index.js": RELEASE_BANNER }, true);
        expect(releaseBuildProblem(unpacked)).toMatch(/is not in/);
        const junk = join(folder, "junk.asar");
        writeFileSync(junk, "not an archive at all");
        expect(releaseBuildProblem(junk)).toMatch(/cannot read/);
    });
});

describe("the build's mark", () => {
    type Chunk = { type: string; isEntry?: boolean; code?: string };
    type Plugin = {
        name: string;
        enforce?: string;
        generateBundle: (options: unknown, bundle: Record<string, Chunk>) => void;
    };
    const plugins = (mode: string): Plugin[] => {
        const made = typeof config === "function" ? config({ mode, command: "build" }) : config;
        return ((made as { main: { plugins?: Plugin[] } }).main.plugins ?? []).filter(
            (plugin) => plugin.name === "ubc-vpn:release-mark",
        );
    };

    it("is put on the main process only in a release build", () => {
        expect(plugins("release")).toHaveLength(1);
        const mark = plugins("release")[0] as Plugin;
        // After every other plugin, on the finished files.
        expect(mark.enforce).toBe("post");
        const bundle: Record<string, Chunk> = {
            "index.js": { type: "chunk", isEntry: true, code: '"use strict";\n' },
            "chunks/ipc.js": { type: "chunk", isEntry: false, code: '"use strict";\n' },
            "icon.png": { type: "asset" },
        };
        mark.generateBundle({}, bundle);
        expect(bundle["index.js"]?.code).toBe(`${RELEASE_BANNER}\n"use strict";\n`);
        // Only on the entry file, which check-package reads.
        expect(bundle["chunks/ipc.js"]?.code).toBe('"use strict";\n');
        expect(bundle["icon.png"]?.code).toBeUndefined();
        for (const mode of ["production", "development", "demo"]) {
            expect(plugins(mode), mode).toEqual([]);
        }
    });
});
