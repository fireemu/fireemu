import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import { PLATFORMS, packageName } from "../platforms/platforms.mjs";
import { runCli, verifyPublishInputs } from "./verify-publish-inputs.mjs";

const scriptPath = resolve(dirname(fileURLToPath(import.meta.url)), "verify-publish-inputs.mjs");
const VERSION = "1.2.3";

function makeValidRoot(t, version = VERSION) {
  const root = mkdtempSync(join(tmpdir(), "fireemu-publish-inputs-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));

  const buildDir = join(root, "npm", "platforms", "build");
  const distDir = join(root, "dist");
  mkdirSync(buildDir, { recursive: true });
  mkdirSync(distDir, { recursive: true });

  for (const platform of PLATFORMS) {
    const pkgDir = join(buildDir, platform.name);
    mkdirSync(join(pkgDir, "bin"), { recursive: true });
    writeFileSync(
      join(pkgDir, "package.json"),
      JSON.stringify({ name: packageName(platform), version }, null, 2),
    );
    writeFileSync(join(pkgDir, "bin", `fireemu${platform.exe}`), "binary-bytes");

    const ext = platform.os === "win32" ? "zip" : "tar.gz";
    writeFileSync(join(distDir, `fireemu-${version}-${platform.name}.${ext}`), "archive-bytes");
  }
  return root;
}

test("verifyPublishInputs accepts complete platform packages and returns sorted manifests and archives", (t) => {
  const root = makeValidRoot(t);
  const summary = verifyPublishInputs(VERSION, { root });
  assert.deepEqual(summary.platforms, [
    "darwin-arm64",
    "darwin-x64",
    "linux-arm64",
    "linux-x64",
    "win32-x64",
  ]);
  assert.deepEqual(summary.archives, [
    "fireemu-1.2.3-darwin-arm64.tar.gz",
    "fireemu-1.2.3-darwin-x64.tar.gz",
    "fireemu-1.2.3-linux-arm64.tar.gz",
    "fireemu-1.2.3-linux-x64.tar.gz",
    "fireemu-1.2.3-win32-x64.zip",
  ]);
});

test("verifyPublishInputs normalizes a leading v tag prefix and rejects non-strings or invalid semver", (t) => {
  const root = makeValidRoot(t, "2.0.0-rc.1");
  const summary = verifyPublishInputs("v2.0.0-rc.1", { root });
  assert.equal(summary.version, "2.0.0-rc.1");
  assert.throws(() => verifyPublishInputs(undefined, { root }), /a version string is required/);
  assert.throws(() => verifyPublishInputs(123, { root }), /a version string is required/);
  assert.throws(() => verifyPublishInputs("", { root }), /not a release tag/);
  assert.throws(() => verifyPublishInputs("not-semver", { root }), /not a release tag/);
});

test("verifyPublishInputs reports exact missing, unexpected, and combined platform directory mismatches", (t) => {
  const missingOnly = makeValidRoot(t);
  rmSync(join(missingOnly, "npm", "platforms", "build", "darwin-arm64"), { recursive: true, force: true });
  rmSync(join(missingOnly, "npm", "platforms", "build", "linux-x64"), { recursive: true, force: true });
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: missingOnly }),
    /^Error: platform build directory mismatch: missing \[darwin-arm64, linux-x64\]$/,
  );

  const extraOnly = makeValidRoot(t);
  mkdirSync(join(extraOnly, "npm", "platforms", "build", "package-a"));
  mkdirSync(join(extraOnly, "npm", "platforms", "build", "package-b"));
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: extraOnly }),
    /^Error: platform build directory mismatch: unexpected \[package-a, package-b\]$/,
  );

  const both = makeValidRoot(t);
  rmSync(join(both, "npm", "platforms", "build", "linux-x64"), { recursive: true, force: true });
  mkdirSync(join(both, "npm", "platforms", "build", "package-linux-x64"));
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: both }),
    /^Error: platform build directory mismatch: missing \[linux-x64\]; unexpected \[package-linux-x64\]$/,
  );
});

test("verifyPublishInputs distinguishes missing platform-packages vs release-archives directories", (t) => {
  const rootNoBuild = makeValidRoot(t);
  rmSync(join(rootNoBuild, "npm", "platforms", "build"), { recursive: true, force: true });
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: rootNoBuild }),
    /missing directory for platform packages:/,
  );

  const rootNoDist = makeValidRoot(t);
  rmSync(join(rootNoDist, "dist"), { recursive: true, force: true });
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: rootNoDist }),
    /missing directory for release archives:/,
  );
});

test("verifyPublishInputs fails when package.json is missing or carries wrong name or unstamped version", (t) => {
  const rootMissingManifest = makeValidRoot(t);
  unlinkSync(join(rootMissingManifest, "npm", "platforms", "build", "darwin-arm64", "package.json"));
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: rootMissingManifest }),
    /missing manifest for darwin-arm64:/,
  );

  const rootWrongName = makeValidRoot(t);
  writeFileSync(
    join(rootWrongName, "npm", "platforms", "build", "darwin-arm64", "package.json"),
    JSON.stringify({ name: "@fireemu/wrong", version: VERSION }),
  );
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: rootWrongName }),
    /manifest name mismatch for darwin-arm64: expected @fireemu\/darwin-arm64, got @fireemu\/wrong/,
  );

  const rootWrongVersion = makeValidRoot(t);
  writeFileSync(
    join(rootWrongVersion, "npm", "platforms", "build", "darwin-arm64", "package.json"),
    JSON.stringify({ name: "@fireemu/darwin-arm64", version: "0.0.0-dev" }),
  );
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: rootWrongVersion }),
    /manifest version mismatch for darwin-arm64: expected 1\.2\.3, got 0\.0\.0-dev/,
  );
});

test("verifyPublishInputs fails when a daemon binary is missing, a directory, or empty", (t) => {
  const rootMissingBin = makeValidRoot(t);
  unlinkSync(join(rootMissingBin, "npm", "platforms", "build", "win32-x64", "bin", "fireemu.exe"));
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: rootMissingBin }),
    /missing or empty binary for win32-x64:/,
  );

  const rootEmptyBin = makeValidRoot(t);
  writeFileSync(join(rootEmptyBin, "npm", "platforms", "build", "linux-x64", "bin", "fireemu"), "");
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: rootEmptyBin }),
    /missing or empty binary for linux-x64:/,
  );
});

test("verifyPublishInputs fails when an archive is missing, unexpected, a directory, or empty", (t) => {
  const rootMissingArchive = makeValidRoot(t);
  unlinkSync(join(rootMissingArchive, "dist", `fireemu-${VERSION}-linux-x64.tar.gz`));
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: rootMissingArchive }),
    /^Error: archive set mismatch: missing \[fireemu-1\.2\.3-linux-x64\.tar\.gz\]$/,
  );

  const rootEmptyArchive = makeValidRoot(t);
  writeFileSync(join(rootEmptyArchive, "dist", `fireemu-${VERSION}-win32-x64.zip`), "");
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: rootEmptyArchive }),
    /missing or empty archive: fireemu-1\.2\.3-win32-x64\.zip/,
  );

  const rootDirArchive = makeValidRoot(t);
  const dirArchivePath = join(rootDirArchive, "dist", `fireemu-${VERSION}-linux-x64.tar.gz`);
  unlinkSync(dirArchivePath);
  mkdirSync(dirArchivePath);
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: rootDirArchive }),
    /missing or empty archive: fireemu-1\.2\.3-linux-x64\.tar\.gz/,
  );

  const rootStrayArchive = makeValidRoot(t);
  writeFileSync(join(rootStrayArchive, "dist", "fireemu-1.2.2-linux-x64.tar.gz"), "stale");
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: rootStrayArchive }),
    /^Error: archive set mismatch: unexpected \[fireemu-1\.2\.2-linux-x64\.tar\.gz\]$/,
  );
});

test("CLI entry point, default cwd root, runCli argument checks, and library import without side effects", (t) => {
  const validRoot = makeValidRoot(t);
  const prevCwd = process.cwd();
  process.chdir(validRoot);
  try {
    assert.equal(verifyPublishInputs(VERSION).version, VERSION);
    assert.equal(runCli([VERSION]).version, VERSION);
  } finally {
    process.chdir(prevCwd);
  }
  assert.throws(() => runCli(), /usage: verify-publish-inputs\.mjs <version>/);
  assert.throws(() => runCli([]), /usage: verify-publish-inputs\.mjs <version>/);
  assert.throws(() => runCli([VERSION, "extra"]), /usage: verify-publish-inputs\.mjs <version>/);

  const ok = spawnSync(process.execPath, [scriptPath, VERSION], {
    cwd: validRoot,
    encoding: "utf8",
  });
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(ok.stdout, "verified 5 platform packages and 5 archives for 1.2.3\n");

  const missingArg = spawnSync(process.execPath, [scriptPath], {
    cwd: validRoot,
    encoding: "utf8",
  });
  assert.equal(missingArg.status, 1);
  assert.match(missingArg.stderr, /verify-publish-inputs: usage: verify-publish-inputs\.mjs <version>/);

  rmSync(join(validRoot, "dist", `fireemu-${VERSION}-linux-x64.tar.gz`));
  const bad = spawnSync(process.execPath, [scriptPath, VERSION], {
    cwd: validRoot,
    encoding: "utf8",
  });
  assert.equal(bad.status, 1);
  assert.match(bad.stderr, /verify-publish-inputs: archive set mismatch/);

  const url = pathToFileURL(scriptPath).href;
  for (const extra of [[], ["--", VERSION]]) {
    const imported = spawnSync(
      process.execPath,
      ["--input-type=module", "-e", `await import(${JSON.stringify(url)});`, ...extra],
      { cwd: validRoot, encoding: "utf8" },
    );
    assert.equal(imported.status, 0, imported.stderr);
    assert.equal(imported.stdout, "");
    assert.equal(imported.stderr, "");
  }
});
