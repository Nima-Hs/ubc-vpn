// Types for release-build.mjs, which the build config and the tests import.

import type { Plugin } from "vite";

export const RELEASE_BANNER: string;
export const MAIN_IN_ARCHIVE: string[];
export function releaseMark(): Plugin;
export function readFromAsar(archive: string, path: string[]): Buffer | null;
export function releaseBuildProblem(archive: string): string | null;
