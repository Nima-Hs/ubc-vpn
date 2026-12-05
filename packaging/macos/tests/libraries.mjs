// Tests for packaging/macos/libraries.mjs, from canned manifests, and that
// native/macos/libraries.txt itself is well formed. Needs only Node.
//
// Usage: node packaging/macos/tests/libraries.mjs

import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, listed } from "../libraries.mjs";

let failures = 0;
function check(name, ok, detail) {
    if (ok) {
        console.log(`ok: ${name}`);
    } else {
        console.error(`FAIL: ${name}: ${JSON.stringify(detail)}`);
        failures += 1;
    }
}

const component = (name, ...libraries) => ({
    name,
    version: "1.0",
    licence: `${name}-licence`,
    libraries: libraries.map((library) => `lib/${library}`),
});
const manifest = {
    components: [component("alpha", "liba.1.dylib"), component("beta", "libb.2.dylib", "libc.3.dylib")],
};
const list = `# a comment naming libz.9.dylib
# libz.9.dylib  zeta  A line left out.
liba.1.dylib  alpha  The first.
libb.2.dylib  beta   The second.

libc.3.dylib  beta   The third, from the same component.
`;

check("the list is read, comments and blank lines left out", JSON.stringify(listed(list)) ===
    JSON.stringify([
        { library: "liba.1.dylib", component: "alpha" },
        { library: "libb.2.dylib", component: "beta" },
        { library: "libc.3.dylib", component: "beta" },
    ]), listed(list));

let r = describe(manifest, listed(list));
check("a manifest that matches passes", r.problems.length === 0, r);
check("each library is named with its component, version and licence",
    r.lines.includes("  libb.2.dylib  beta 1.0, beta-licence") && r.lines.length === 3, r.lines);

r = describe({ components: [...manifest.components, component("gamma", "libd.4.dylib")] }, listed(list));
check("a library the list does not name is refused", r.problems.some((p) => p.startsWith("libd.4.dylib is in the manifest")), r);

r = describe({ components: [component("alpha", "liba.1.dylib"), component("beta", "libb.2.dylib")] }, listed(list));
check("a listed library the manifest lacks is refused", r.problems.some((p) => p.startsWith("libc.3.dylib is in libraries.txt")), r);

r = describe(manifest, listed(list.replace("libb.2.dylib  beta", "libb.2.dylib  alpha")));
check("a library under another component is refused", r.problems.some((p) => p.startsWith("libb.2.dylib is beta's")), r);

r = describe(manifest, listed(`${list}liba.1.dylib  alpha  Twice.\n`));
check("a library listed twice is refused", r.problems.length > 0, r);

r = describe({ components: [] }, []);
check("an empty list is refused", r.problems.includes("libraries.txt lists no library"), r);

// The command itself: the problems on standard error, exit code 1.
const work = mkdtempSync(join(tmpdir(), "libraries-"));
try {
    writeFileSync(join(work, "manifest.json"), JSON.stringify(manifest));
    writeFileSync(join(work, "short.txt"), "liba.1.dylib  alpha  Only one.\n");
    const script = fileURLToPath(new URL("../libraries.mjs", import.meta.url));
    const run = (listFile) =>
        spawnSync(process.execPath, [script, join(work, "manifest.json"), listFile], { encoding: "utf8", timeout: 30000 });
    writeFileSync(join(work, "list.txt"), list);
    r = run(join(work, "list.txt"));
    check("the command prints the lines", r.status === 0 && r.stdout.includes("liba.1.dylib  alpha 1.0"), r);
    r = run(join(work, "short.txt"));
    check("the command stops at a problem", r.status === 1 && r.stderr.startsWith("error: ") && r.stdout === "", r);
} finally {
    rmSync(work, { recursive: true, force: true });
}

// The real list: every line names a library and a component, once each.
const real = readFileSync(new URL("../../../native/macos/libraries.txt", import.meta.url), "utf8");
const lines = real.split("\n").filter((line) => line !== "" && !line.startsWith("#"));
const names = listed(real).map(({ library }) => library);
check("native/macos/libraries.txt: every line is a library and a component", lines.length === names.length && names.length > 0, lines);
check("native/macos/libraries.txt: no library twice", new Set(names).size === names.length, names);
check("native/macos/libraries.txt names libopenconnect", names.includes("libopenconnect.5.dylib"), names);

if (failures !== 0) {
    console.error(`${failures} failed`);
    process.exit(1);
}
console.log("All passed.");
