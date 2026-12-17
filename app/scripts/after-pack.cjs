// electron-builder's afterPack hook (electron-builder.yml).
//
// Packaging the Electron in node_modules (electronDist) copies its folder
// as it is, so Electron's own default app and its version file come along.
// electron-builder removes them only from an Electron it downloaded itself.
// Neither belongs in the app; scripts/check-package.mjs fails if either is
// there.
//
// On Linux and macOS that copy also keeps the modes the files had in
// node_modules, where some are writable by the group. The packages install
// every file with the mode it has here, owned by root, and nobody but root
// may change the app, so group and other write is taken off everything. A
// mode is not part of what a macOS signature covers. The installer workflows
// check the installed app.
//
// On macOS it also sets the fuses (electronFuses) and signs again the one file
// they change. Apple silicon kills a process as soon as it reads a page of
// code that does not match the hash its signature holds for it. The fuses are
// bytes inside Electron Framework, which the linker signed over the bytes it
// had before, and the package is not signed (decision G21), so nothing would
// sign it again. electron-builder sets the fuses only after this hook, so they
// are set here first, and electron-builder later writes the same bytes again.
// That one file is signed again, ad hoc, as a copy on its own, so that the
// signature covers its code alone, as the linker's did. Signing the app, or
// electron-builder's resetAdHocDarwinSignature, which runs `codesign --deep`
// on the whole app, would sign every program in it again. The installer
// workflow checks every program in the installed app against its signature.

const { execFileSync } = require("node:child_process");
const { chmod, copyFile, lstat, mkdtemp, readdir, rm } = require("node:fs/promises");
const { tmpdir } = require("node:os");
const { join } = require("node:path");

async function closeToOthers(path) {
    const found = await lstat(path);
    if (found.isSymbolicLink()) {
        return;
    }
    await chmod(path, found.mode & 0o7755);
    if (found.isDirectory()) {
        for (const name of await readdir(path)) {
            await closeToOthers(join(path, name));
        }
    }
}

async function setFusesAndSign(context, app) {
    const { packager } = context;
    if (packager.config.electronFuses == null) {
        throw new Error("electronFuses is not set");
    }
    await packager.addElectronFuses(
        context,
        await packager.generateFuseConfig(packager.config.electronFuses),
    );
    const framework = join(
        app,
        "Contents",
        "Frameworks",
        "Electron Framework.framework",
        "Versions",
        "A",
        "Electron Framework",
    );
    const folder = await mkdtemp(join(tmpdir(), "ubc-vpn-framework-"));
    try {
        const alone = join(folder, "Electron Framework");
        await copyFile(framework, alone);
        const codesign = (...args) => execFileSync("/usr/bin/codesign", args, { stdio: "inherit" });
        codesign("--sign", "-", "--force", "--identifier", "Electron Framework", alone);
        codesign("--verify", "--strict", alone);
        await copyFile(alone, framework);
    } finally {
        await rm(folder, { recursive: true, force: true });
    }
}

exports.default = async function afterPack(context) {
    if (context.electronPlatformName === "darwin") {
        const app = join(context.appOutDir, `${context.packager.appInfo.productFilename}.app`);
        await rm(join(app, "Contents", "Resources", "default_app.asar"), { force: true });
        await setFusesAndSign(context, app);
        await closeToOthers(app);
        return;
    }
    for (const leftover of [join("resources", "default_app.asar"), "version"]) {
        await rm(join(context.appOutDir, leftover), { force: true });
    }
    if (context.electronPlatformName === "linux") {
        await closeToOthers(context.appOutDir);
    }
};
