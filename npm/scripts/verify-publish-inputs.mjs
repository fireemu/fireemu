#!/usr/bin/env node
// Verifies that every platform package and release archive declared in `platforms.mjs` is present,
// complete (exact serialized manifest, executable daemon binary, and bundled Node/Python runners),
// free of unsafe/duplicate/link archive members without extracting to disk, and byte-for-byte
// identical to the npm package tree before `publish` stamps the launcher, computes checksums,
// signs provenance attestations, or publishes to npm.

import { spawnSync } from "node:child_process";
import { lstatSync, readFileSync, readdirSync } from "node:fs";
import { dirname, join, posix, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  PYTHON_RUNNER_FILES,
  RUNNER_FILES,
  SUPERVISOR_RUNNER_FILES,
  platformManifest,
} from "../platforms/build-platform.mjs";
import { PLATFORMS } from "../platforms/platforms.mjs";
import { versionFromTag } from "./stamp-version.mjs";

const INSPECTOR_PATH = join(dirname(fileURLToPath(import.meta.url)), "inspect_archive.py");

function archiveFilename(platform, version) {
  const ext = platform.os === "win32" ? "zip" : "tar.gz";
  return `fireemu-${version}-${platform.name}.${ext}`;
}

function expectedPackageFiles(platform) {
  return [
    "LICENSE",
    "README.md",
    "THIRD_PARTY_LICENSES.txt",
    "package.json",
    `bin/fireemu${platform.exe}`,
    ...RUNNER_FILES.map((file) => `bin/runner-node/${file}`),
    ...SUPERVISOR_RUNNER_FILES.map((file) => `bin/runner-node/${file}`),
    ...PYTHON_RUNNER_FILES.map((file) => `bin/runner-python/${file}`),
  ].sort();
}

function assertDirectory(path, label) {
  if (!lstatSync(path, { throwIfNoEntry: false })?.isDirectory()) {
    throw new Error(`missing directory for ${label}: ${path}`);
  }
}

function assertExactSet(actual, expected, label) {
  const missing = expected.filter((item) => !actual.includes(item));
  const extra = actual.filter((item) => !expected.includes(item));
  if (missing.length > 0 || extra.length > 0) {
    const parts = [];
    if (missing.length > 0) parts.push(`missing [${missing.join(", ")}]`);
    if (extra.length > 0) parts.push(`unexpected [${extra.join(", ")}]`);
    throw new Error(`${label} mismatch: ${parts.join("; ")}`);
  }
}

function collectRegularFiles(rootDir, relDir = "") {
  const currentDir = join(rootDir, relDir);
  const files = [];
  for (const entry of readdirSync(currentDir)) {
    const relPath = posix.join(relDir, entry);
    const fullPath = join(rootDir, relPath);
    const st = lstatSync(fullPath);
    if (st.isDirectory()) {
      files.push(...collectRegularFiles(rootDir, relPath));
    } else if (st.isFile()) {
      files.push(relPath);
    } else {
      throw new Error(`unexpected non-regular entry: ${fullPath}`);
    }
  }
  return files.sort();
}

export function verifyPublishInputs(rawVersion, { root = process.cwd() } = {}) {
  if (typeof rawVersion !== "string") {
    throw new Error("a version string is required");
  }
  if (rawVersion.startsWith("v")) {
    throw new Error(`version must be normalized without leading v before publish: ${rawVersion}`);
  }
  const version = versionFromTag(rawVersion);
  const resolvedRoot = resolve(root);
  const buildDir = join(resolvedRoot, "npm", "platforms", "build");
  const distDir = join(resolvedRoot, "dist");

  assertDirectory(buildDir, "platform packages");
  assertDirectory(distDir, "release archives");

  const expectedPlatforms = PLATFORMS.map((p) => p.name).sort();
  assertExactSet(readdirSync(buildDir), expectedPlatforms, "platform build directory");

  const expectedArchives = PLATFORMS.map((p) => archiveFilename(p, version)).sort();
  assertExactSet(readdirSync(distDir), expectedArchives, "archive set");

  for (const platform of PLATFORMS) {
    const pkgDir = join(buildDir, platform.name);
    assertDirectory(pkgDir, `platform package ${platform.name}`);
    const expectedFiles = expectedPackageFiles(platform);
    const actualFiles = collectRegularFiles(pkgDir);
    assertExactSet(actualFiles, expectedFiles, `package files for ${platform.name}`);

    for (const relPath of expectedFiles) {
      const fullPath = join(pkgDir, relPath);
      const st = lstatSync(fullPath);
      if (st.size === 0) {
        throw new Error(`empty file in ${platform.name}: ${relPath}`);
      }
      if (relPath === "bin/fireemu" && (st.mode & 0o111) !== 0o111) {
        throw new Error(`non-executable package binary in ${platform.name}: ${relPath}`);
      }
    }

    const expectedManifestText = `${JSON.stringify(platformManifest(platform, version), undefined, 2)}\n`;
    const actualManifestText = readFileSync(join(pkgDir, "package.json"), "utf8");
    if (actualManifestText !== expectedManifestText) {
      throw new Error(
        `manifest mismatch for ${platform.name}: expected canonical package.json serialization`,
      );
    }

    const archiveName = archiveFilename(platform, version);
    const archivePath = join(distDir, archiveName);
    if (!lstatSync(archivePath).isFile()) {
      throw new Error(`archive is not a regular file: ${archiveName}`);
    }

    const kind = platform.os === "win32" ? "zip" : "tar.gz";
    const result = spawnSync(
      "python3",
      [INSPECTOR_PATH, archivePath, kind, platform.name, pkgDir, JSON.stringify(expectedFiles)],
      { encoding: "utf8" },
    );
    if (result.status !== 0) {
      throw new Error(result.stderr.trim());
    }
  }

  return { version, platforms: expectedPlatforms, archives: expectedArchives };
}

export function runCli(argv = []) {
  if (argv.length !== 1) {
    throw new Error("usage: verify-publish-inputs.mjs <version>");
  }
  const [version] = argv;
  return verifyPublishInputs(version);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const summary = runCli(process.argv.slice(2));
    process.stdout.write(
      `verified ${summary.platforms.length} platform packages and ${summary.archives.length} archives for ${summary.version}\n`,
    );
  } catch (error) {
    process.stderr.write(`verify-publish-inputs: ${error.message}\n`);
    process.exitCode = 1;
  }
}
