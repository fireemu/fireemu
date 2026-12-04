#!/usr/bin/env node
// Prints the release build matrix as one line of JSON, for a GitHub Actions job output.
//
//   node npm/scripts/matrix.mjs [--only <name> | --exclude <name>]
//
// The workflow reads its matrix from here rather than repeating the platform list in YAML, so
// `platforms.mjs` stays the only place a platform is declared. Adding one is a single row.

import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { PLATFORMS, packageName, platformByName } from "../platforms/platforms.mjs";

const toMatrixEntry = (platform) => ({
  name: platform.name,
  package: packageName(platform),
  os: platform.os,
  cpu: platform.cpu,
  target: platform.target,
  exe: platform.exe,
  runner: platform.runner,
  // A cross-compiled target cannot run its own tests; the host it is built on runs them for
  // the same source. Only `darwin-x64` is in this position today.
  cross: platform.cross,
});

/**
 * Selects the requested subset of release matrix entries.
 * @param {string[]} argv
 */
export function selectMatrix(argv = []) {
  if (argv.length === 0) {
    return PLATFORMS.map(toMatrixEntry);
  }
  if (argv.length !== 2 || (argv[0] !== "--only" && argv[0] !== "--exclude")) {
    throw new Error("usage: matrix.mjs [--only <platform> | --exclude <platform>]");
  }
  const [flag, targetName] = argv;
  if (!targetName || targetName.startsWith("--")) {
    throw new Error(`usage: matrix.mjs ${flag} <platform>`);
  }
  platformByName(targetName);
  const selected =
    flag === "--only"
      ? PLATFORMS.filter((platform) => platform.name === targetName)
      : PLATFORMS.filter((platform) => platform.name !== targetName);
  return selected.map(toMatrixEntry);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    process.stdout.write(`${JSON.stringify(selectMatrix(process.argv.slice(2)))}\n`);
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exit(1);
  }
}
