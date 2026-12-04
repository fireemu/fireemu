#!/usr/bin/env node
// Verifies that every platform package and release archive declared in `platforms.mjs` is present,
// complete (manifest fields, daemon binary, and bundled Node/Python runners), extractable without
// unsafe paths or symlinks, and byte-for-byte identical to the npm package tree before `publish`
// stamps the launcher, computes checksums, signs provenance attestations, or publishes to npm.

import { execFileSync } from "node:child_process";
import { lstatSync, mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, posix, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";

import {
  PYTHON_RUNNER_FILES,
  RUNNER_FILES,
  platformManifest,
} from "../platforms/build-platform.mjs";
import { PLATFORMS } from "../platforms/platforms.mjs";
import { versionFromTag } from "./stamp-version.mjs";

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

function listAndExtractArchive(platform, archivePath, archiveName, scratchDir) {
  const isZip = platform.os === "win32";
  let rawListing;
  try {
    if (!isZip) {
      execFileSync("gzip", ["-t", archivePath], { stdio: ["ignore", "pipe", "pipe"] });
    }
    rawListing = execFileSync(
      isZip ? "unzip" : "tar",
      isZip ? ["-Z1", archivePath] : ["-tzf", archivePath],
      { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
    );
  } catch (error) {
    throw new Error(`corrupt or unreadable archive ${archiveName}: ${error.message}`);
  }

  const members = rawListing.split(/\r?\n/).filter((line) => line.length > 0);
  if (members.length === 0) {
    throw new Error(`empty archive ${archiveName}`);
  }
  for (const member of members) {
    if (
      member.startsWith("/") ||
      member.includes("\\") ||
      member.includes(":") ||
      member.split("/").includes("..")
    ) {
      throw new Error(`unsafe archive member in ${archiveName}: ${member}`);
    }
  }

  execFileSync(
    isZip ? "unzip" : "tar",
    isZip ? ["-q", archivePath, "-d", scratchDir] : ["-xzf", archivePath, "-C", scratchDir],
    { stdio: ["ignore", "pipe", "pipe"] },
  );
}

export function verifyPublishInputs(
  rawVersion,
  { root = process.cwd(), scratchParent = tmpdir() } = {},
) {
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
      if (lstatSync(fullPath).size === 0) {
        throw new Error(`empty file in ${platform.name}: ${relPath}`);
      }
    }

    const manifest = JSON.parse(readFileSync(join(pkgDir, "package.json")));
    const expectedManifest = platformManifest(platform, version);
    if (!isDeepStrictEqual(manifest, expectedManifest)) {
      throw new Error(
        `manifest mismatch for ${platform.name}: expected ${JSON.stringify(expectedManifest)}, got ${JSON.stringify(manifest)}`,
      );
    }

    const archiveName = archiveFilename(platform, version);
    const archivePath = join(distDir, archiveName);
    if (!lstatSync(archivePath).isFile()) {
      throw new Error(`archive is not a regular file: ${archiveName}`);
    }

    const scratch = mkdtempSync(join(scratchParent, "fireemu-verify-archive-"));
    try {
      listAndExtractArchive(platform, archivePath, archiveName, scratch);
      assertExactSet(readdirSync(scratch), [platform.name], `archive top-level for ${archiveName}`);
      const extractedRoot = join(scratch, platform.name);
      assertDirectory(extractedRoot, `extracted package ${platform.name}`);
      const extractedFiles = collectRegularFiles(extractedRoot);
      assertExactSet(extractedFiles, expectedFiles, `archive files for ${archiveName}`);

      for (const relPath of expectedFiles) {
        const pkgBytes = readFileSync(join(pkgDir, relPath));
        const archiveBytes = readFileSync(join(extractedRoot, relPath));
        if (!archiveBytes.equals(pkgBytes)) {
          throw new Error(`archive content mismatch for ${platform.name}: ${relPath}`);
        }
      }
    } finally {
      rmSync(scratch, { recursive: true, force: true });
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
