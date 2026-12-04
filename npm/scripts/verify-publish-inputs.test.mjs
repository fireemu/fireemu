import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import {
  cpSync,
  mkdtempSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import { buildPlatformPackage } from "../platforms/build-platform.mjs";
import { PLATFORMS } from "../platforms/platforms.mjs";
import { runCli, verifyPublishInputs } from "./verify-publish-inputs.mjs";

const scriptPath = resolve(dirname(fileURLToPath(import.meta.url)), "verify-publish-inputs.mjs");
const VERSION = "1.2.3";
const templateCache = new Map();

function packPlatformArchive(buildDir, distDir, platform, version = VERSION) {
  const ext = platform.os === "win32" ? "zip" : "tar.gz";
  const archivePath = join(distDir, `fireemu-${version}-${platform.name}.${ext}`);
  rmSync(archivePath, { force: true });
  if (platform.os === "win32") {
    execFileSync("zip", ["-qr", archivePath, platform.name], { cwd: buildDir });
  } else {
    execFileSync("tar", ["-czf", archivePath, "-C", buildDir, platform.name]);
  }
  return archivePath;
}

function getTemplateRoot(version) {
  let cached = templateCache.get(version);
  if (!cached) {
    cached = mkdtempSync(join(tmpdir(), "fireemu-publish-template-"));
    process.on("exit", () => rmSync(cached, { recursive: true, force: true }));
    const buildDir = join(cached, "npm", "platforms", "build");
    const distDir = join(cached, "dist");
    const rawBinDir = join(cached, "raw-bins");
    mkdirSync(buildDir, { recursive: true });
    mkdirSync(distDir, { recursive: true });
    mkdirSync(rawBinDir, { recursive: true });

    for (const platform of PLATFORMS) {
      const rawBin = join(rawBinDir, `daemon-${platform.name}${platform.exe}`);
      writeFileSync(rawBin, `compiled-daemon-for-${platform.name}-${version}`);
      buildPlatformPackage({
        platformName: platform.name,
        binaryPath: rawBin,
        outDir: join(buildDir, platform.name),
        version,
      });
      packPlatformArchive(buildDir, distDir, platform, version);
    }
    rmSync(rawBinDir, { recursive: true, force: true });
    templateCache.set(version, cached);
  }
  return cached;
}

function makeValidRoot(t, version = VERSION) {
  const root = mkdtempSync(join(tmpdir(), "fireemu-publish-inputs-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  cpSync(getTemplateRoot(version), root, { recursive: true });
  return root;
}

test("verifyPublishInputs accepts complete real packages/archives and cleans up extraction scratch", (t) => {
  const root = makeValidRoot(t);
  const scratchParent = mkdtempSync(join(tmpdir(), "fireemu-scratch-parent-"));
  t.after(() => rmSync(scratchParent, { recursive: true, force: true }));

  const summary = verifyPublishInputs(VERSION, { root, scratchParent });
  assert.deepEqual(readdirSync(scratchParent), []);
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
  rmSync(join(missingOnly, "npm", "platforms", "build", "darwin-arm64"), {
    recursive: true,
    force: true,
  });
  rmSync(join(missingOnly, "npm", "platforms", "build", "linux-x64"), {
    recursive: true,
    force: true,
  });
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

  const fileAsPkgDir = makeValidRoot(t);
  rmSync(join(fileAsPkgDir, "npm", "platforms", "build", "linux-x64"), {
    recursive: true,
    force: true,
  });
  writeFileSync(join(fileAsPkgDir, "npm", "platforms", "build", "linux-x64"), "not-a-dir");
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: fileAsPkgDir }),
    /missing directory for platform package linux-x64:/,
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

test("verifyPublishInputs rejects wrong manifest version, os, cpu, missing runner files, empty files, extra files, and symlinks", (t) => {
  const wrongVersion = makeValidRoot(t);
  const manifestPath = join(wrongVersion, "npm", "platforms", "build", "darwin-arm64", "package.json");
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  manifest.version = "0.0.0-dev";
  writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: wrongVersion }),
    /manifest mismatch for darwin-arm64:/,
  );

  const wrongOsCpu = makeValidRoot(t);
  const linuxManifestPath = join(wrongOsCpu, "npm", "platforms", "build", "linux-x64", "package.json");
  const linuxManifest = JSON.parse(readFileSync(linuxManifestPath, "utf8"));
  linuxManifest.os = ["darwin"];
  linuxManifest.cpu = ["arm64"];
  writeFileSync(linuxManifestPath, JSON.stringify(linuxManifest, null, 2));
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: wrongOsCpu }),
    /manifest mismatch for linux-x64:/,
  );

  const missingNodeRunner = makeValidRoot(t);
  unlinkSync(
    join(missingNodeRunner, "npm", "platforms", "build", "linux-x64", "bin", "runner-node", "index.mjs"),
  );
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: missingNodeRunner }),
    /package files for linux-x64 mismatch: missing \[bin\/runner-node\/index\.mjs\]/,
  );

  const missingPyRunner = makeValidRoot(t);
  unlinkSync(
    join(missingPyRunner, "npm", "platforms", "build", "win32-x64", "bin", "runner-python", "runner.py"),
  );
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: missingPyRunner }),
    /package files for win32-x64 mismatch: missing \[bin\/runner-python\/runner\.py\]/,
  );

  const extraPkgFile = makeValidRoot(t);
  writeFileSync(join(extraPkgFile, "npm", "platforms", "build", "linux-x64", "stray.txt"), "x");
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: extraPkgFile }),
    /package files for linux-x64 mismatch: unexpected \[stray\.txt\]/,
  );

  const emptyBin = makeValidRoot(t);
  writeFileSync(join(emptyBin, "npm", "platforms", "build", "linux-x64", "bin", "fireemu"), "");
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: emptyBin }),
    /empty file in linux-x64: bin\/fireemu/,
  );

  const symlinkInPkg = makeValidRoot(t);
  symlinkSync(
    join(symlinkInPkg, "npm", "platforms", "build", "linux-x64", "LICENSE"),
    join(symlinkInPkg, "npm", "platforms", "build", "linux-x64", "LINK"),
  );
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: symlinkInPkg }),
    /unexpected non-regular entry:/,
  );
});

test("verifyPublishInputs rejects corrupt, truncated, unsafe, mismatched-tree, or mismatched-content archives and cleans up on error", (t) => {
  const scratchParent = mkdtempSync(join(tmpdir(), "fireemu-err-scratch-"));
  t.after(() => rmSync(scratchParent, { recursive: true, force: true }));

  const corruptTar = makeValidRoot(t);
  writeFileSync(join(corruptTar, "dist", `fireemu-${VERSION}-linux-x64.tar.gz`), "archive-bytes");
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: corruptTar, scratchParent }),
    /corrupt or unreadable archive fireemu-1\.2\.3-linux-x64\.tar\.gz/,
  );
  assert.deepEqual(readdirSync(scratchParent), []);

  const corruptZip = makeValidRoot(t);
  writeFileSync(join(corruptZip, "dist", `fireemu-${VERSION}-win32-x64.zip`), "archive-bytes");
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: corruptZip }),
    /corrupt or unreadable archive fireemu-1\.2\.3-win32-x64\.zip/,
  );

  const truncatedTar = makeValidRoot(t);
  const tarPath = join(truncatedTar, "dist", `fireemu-${VERSION}-linux-x64.tar.gz`);
  writeFileSync(tarPath, readFileSync(tarPath).subarray(0, 40));
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: truncatedTar }),
    /corrupt or unreadable archive fireemu-1\.2\.3-linux-x64\.tar\.gz/,
  );

  const dirArchive = makeValidRoot(t);
  const dirArchivePath = join(dirArchive, "dist", `fireemu-${VERSION}-linux-x64.tar.gz`);
  unlinkSync(dirArchivePath);
  mkdirSync(dirArchivePath);
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: dirArchive }),
    /archive is not a regular file: fireemu-1\.2\.3-linux-x64\.tar\.gz/,
  );

  // Empty tar archive (valid gzip of empty tar stream: 1024 zero bytes).
  const emptyMembersTar = makeValidRoot(t);
  const emptyTarScratch = mkdtempSync(join(tmpdir(), "empty-tar-"));
  t.after(() => rmSync(emptyTarScratch, { recursive: true, force: true }));
  const rawEmptyTar = join(emptyTarScratch, "empty.tar");
  writeFileSync(rawEmptyTar, Buffer.alloc(1024, 0));
  const gzBytes = execFileSync("gzip", ["-c", rawEmptyTar]);
  writeFileSync(join(emptyMembersTar, "dist", `fireemu-${VERSION}-linux-x64.tar.gz`), gzBytes);
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: emptyMembersTar }),
    /empty archive fireemu-1\.2\.3-linux-x64\.tar\.gz/,
  );

  // Unsafe path-traversal / leading-slash / backslash / colon archive members.
  for (const unsafeName of ["../escape.txt", "/abs/path.txt", "linux-x64\\back.txt", "C:drive.txt"]) {
    const unsafeRoot = makeValidRoot(t);
    const unsafeArchive = join(unsafeRoot, "dist", `fireemu-${VERSION}-linux-x64.tar.gz`);
    execFileSync("python3", [
      "-c",
      [
        "import io, sys, tarfile",
        "with tarfile.open(sys.argv[1], 'w:gz') as tf:",
        "    info = tarfile.TarInfo(name=sys.argv[2])",
        "    data = b'bad'",
        "    info.size = len(data)",
        "    tf.addfile(info, io.BytesIO(data))",
      ].join("\n"),
      unsafeArchive,
      unsafeName,
    ]);
    assert.throws(
      () => verifyPublishInputs(VERSION, { root: unsafeRoot }),
      /unsafe archive member in fireemu-1\.2\.3-linux-x64\.tar\.gz/,
    );
  }

  // Wrong top-level directory inside archive.
  const wrongTop = makeValidRoot(t);
  const wrongTopScratch = mkdtempSync(join(tmpdir(), "wrong-top-"));
  t.after(() => rmSync(wrongTopScratch, { recursive: true, force: true }));
  mkdirSync(join(wrongTopScratch, "wrong-dir"));
  writeFileSync(join(wrongTopScratch, "wrong-dir", "f.txt"), "x");
  execFileSync("tar", [
    "-czf",
    join(wrongTop, "dist", `fireemu-${VERSION}-linux-x64.tar.gz`),
    "-C",
    wrongTopScratch,
    "wrong-dir",
  ]);
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: wrongTop }),
    /archive top-level for fireemu-1\.2\.3-linux-x64\.tar\.gz mismatch/,
  );

  // Top-level entry named `linux-x64` is a regular file instead of a directory.
  const fileTop = makeValidRoot(t);
  const fileTopScratch = mkdtempSync(join(tmpdir(), "file-top-"));
  t.after(() => rmSync(fileTopScratch, { recursive: true, force: true }));
  writeFileSync(join(fileTopScratch, "linux-x64"), "not-a-dir");
  execFileSync("tar", [
    "-czf",
    join(fileTop, "dist", `fireemu-${VERSION}-linux-x64.tar.gz`),
    "-C",
    fileTopScratch,
    "linux-x64",
  ]);
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: fileTop }),
    /missing directory for extracted package linux-x64:/,
  );

  // Archive missing a runner file present in the npm package.
  const missingInArchive = makeValidRoot(t);
  const pkgCopyParent = mkdtempSync(join(tmpdir(), "archive-missing-"));
  t.after(() => rmSync(pkgCopyParent, { recursive: true, force: true }));
  cpSync(
    join(missingInArchive, "npm", "platforms", "build", "linux-x64"),
    join(pkgCopyParent, "linux-x64"),
    { recursive: true },
  );
  unlinkSync(join(pkgCopyParent, "linux-x64", "bin", "runner-node", "index.mjs"));
  execFileSync("tar", [
    "-czf",
    join(missingInArchive, "dist", `fireemu-${VERSION}-linux-x64.tar.gz`),
    "-C",
    pkgCopyParent,
    "linux-x64",
  ]);
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: missingInArchive }),
    /archive files for fireemu-1\.2\.3-linux-x64\.tar\.gz mismatch: missing \[bin\/runner-node\/index\.mjs\]/,
  );

  // Archive carries another platform's binary bytes while package has the right file list.
  const wrongBytesInTar = makeValidRoot(t);
  writeFileSync(
    join(wrongBytesInTar, "npm", "platforms", "build", "linux-x64", "bin", "fireemu"),
    "tampered-after-archiving",
  );
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: wrongBytesInTar }),
    /archive content mismatch for linux-x64: bin\/fireemu/,
  );

  const wrongBytesInZip = makeValidRoot(t);
  writeFileSync(
    join(wrongBytesInZip, "npm", "platforms", "build", "win32-x64", "bin", "fireemu.exe"),
    "tampered-win32-binary",
  );
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: wrongBytesInZip }),
    /archive content mismatch for win32-x64: bin\/fireemu\.exe/,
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

  writeFileSync(join(validRoot, "dist", `fireemu-${VERSION}-linux-x64.tar.gz`), "corrupt");
  const bad = spawnSync(process.execPath, [scriptPath, VERSION], {
    cwd: validRoot,
    encoding: "utf8",
  });
  assert.equal(bad.status, 1);
  assert.match(bad.stderr, /verify-publish-inputs: corrupt or unreadable archive/);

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
