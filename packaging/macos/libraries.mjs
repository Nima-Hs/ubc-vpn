// Checks a bundle.sh output's manifest against native/macos/libraries.txt
// and prints, for SOURCES.txt, each library with the component it comes
// from and that component's licence, as the manifest records them:
//
//   node packaging/macos/libraries.mjs <manifest.json> <libraries.txt>
//
// Every library the list names must be in the manifest, under the component
// the list names, and the manifest may hold no other. It stops with exit
// code 1 at anything else, so a library nobody listed never ships without
// its licence named.

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

export function listed(text) {
    return text
        .split("\n")
        .map((line) => /^(lib[A-Za-z0-9_.-]*\.dylib)\s+([a-z0-9-]+)\s/.exec(line))
        .filter((match) => match !== null)
        .map(([, library, component]) => ({ library, component }));
}

export function describe(manifest, list) {
    const problems = [];
    const lines = [];
    const inManifest = new Map();
    for (const component of manifest.components ?? []) {
        for (const path of component.libraries ?? []) {
            inManifest.set(path.replace(/^lib\//, ""), component);
        }
    }
    if (list.length === 0) problems.push("libraries.txt lists no library");
    for (const { library, component } of list) {
        const found = inManifest.get(library);
        if (found === undefined) {
            problems.push(`${library} is in libraries.txt but not in the manifest`);
        } else if (found.name !== component) {
            problems.push(`${library} is ${found.name}'s in the manifest, ${component}'s in libraries.txt`);
        } else {
            lines.push(`  ${library}  ${found.name} ${found.version}, ${found.licence}`);
        }
        inManifest.delete(library);
    }
    for (const library of inManifest.keys()) {
        problems.push(`${library} is in the manifest but not in libraries.txt`);
    }
    return { problems, lines };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    const [manifestFile, listFile] = process.argv.slice(2);
    const { problems, lines } = describe(
        JSON.parse(readFileSync(manifestFile, "utf8")),
        listed(readFileSync(listFile, "utf8")),
    );
    if (problems.length > 0) {
        for (const problem of problems) console.error(`error: ${problem}`);
        process.exit(1);
    }
    console.log(lines.join("\n"));
}
