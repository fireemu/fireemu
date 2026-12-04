#!/usr/bin/env node
// Verifies that every platform package and release archive declared in `platforms.mjs` is present,
// stamped at the release version, and non-empty before `publish` computes checksums, signs
// provenance attestations, uploads release assets, or publishes to npm.

import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { PLATFORMS, packageName } from "../platforms/platforms.mjs";
import { versionFromTag } from "./stamp-version.mjs";

function archiveFilename(platform, version) {
  const ext = platform.os === "win32" ? "zip" : "tar.gz";
  return `fireemu-${version}-${platform.name}.${ext}`;
}

function assertDirectory(path, label) {
  if (!statSync(path, { throwIfNoEntry: false })?.isDirectory()) {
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

export function verifyPublishInputs(rawVersion, { root = process.cwd() } = {}) {
  if (typeof rawVersion !== "string") {
    throw new Error("a version string is required");
  }
  const version = versionFromTag(rawVersion);
  const resolvedRoot = resolve(root);
  const buildDir = join(resolvedRoot, "npm", "platforms", "build");
  const distDir = join(resolvedRoot, "dist");

  assertDirectory(buildDir, "platform packages");
  assertDirectory(distDir, "release archives");

  const expectedPlatforms = PLATFORMS.map((p) => p.name).sort();
  assertExactSet(readdirSync(buildDir), expectedPlatforms, "platform build directory");

  for (const platform of PLATFORMS) {
    const pkgDir = join(buildDir, platform.name);
    const manifestPath = join(pkgDir, "package.json");
    if (!statSync(manifestPath, { throwIfNoEntry: false })?.isFile()) {
      throw new Error(`missing manifest for ${platform.name}: ${manifestPath}`);
    }
    const manifest = JSON.parse(readFileSync(manifestPath));
    const expectedName = packageName(platform);
    if (manifest.name !== expectedName) {
      throw new Error(
        `manifest name mismatch for ${platform.name}: expected ${expectedName}, got ${manifest.name}`,
      );
    }
    if (manifest.version !== version) {
      throw new Error(
        `manifest version mismatch for ${platform.name}: expected ${version}, got ${manifest.version}`,
      );
    }
    const binaryPath = join(pkgDir, "bin", `fireemu${platform.exe}`);
    const binaryStat = statSync(binaryPath, { throwIfNoEntry: false });
    if (!binaryStat?.isFile() || binaryStat.size === 0) {
      throw new Error(`missing or empty binary for ${platform.name}: ${binaryPath}`);
    }
  }

  const expectedArchives = PLATFORMS.map((p) => archiveFilename(p, version)).sort();
  assertExactSet(readdirSync(distDir), expectedArchives, "archive set");

  for (const archive of expectedArchives) {
    const archiveStat = statSync(join(distDir, archive));
    if (!archiveStat.isFile() || archiveStat.size === 0) {
      throw new Error(`missing or empty archive: ${archive}`);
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
