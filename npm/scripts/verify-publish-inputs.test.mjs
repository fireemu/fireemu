import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import {
  chmodSync,
  cpSync,
  mkdtempSync,
  mkdirSync,
  readFileSync,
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
import { stamp } from "./stamp-version.mjs";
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
    execFileSync("tar", ["-czf", archivePath, "-C", buildDir, platform.name], {
      env: { ...process.env, COPYFILE_DISABLE: "1" },
    });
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
    const launcherDir = join(cached, "npm", "fireemu");
    const rawBinDir = join(cached, "raw-bins");
    mkdirSync(buildDir, { recursive: true });
    mkdirSync(distDir, { recursive: true });
    mkdirSync(launcherDir, { recursive: true });
    mkdirSync(rawBinDir, { recursive: true });

    writeFileSync(
      join(launcherDir, "package.json"),
      JSON.stringify({ name: "fireemu", version: "0.0.0-dev", optionalDependencies: {} }, null, 2),
    );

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

test("verifyPublishInputs accepts complete real packages/archives and preserves byte parity across stamp()", (t) => {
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

  // Running stamp-version.mjs afterwards must keep every platform package byte-identical to its archive.
  stamp(VERSION, { root });
  assert.equal(verifyPublishInputs(VERSION, { root }).version, VERSION);
});

test("verifyPublishInputs requires canonical normalized semver without leading v", (t) => {
  const root = makeValidRoot(t, "2.0.0-rc.1");
  assert.equal(verifyPublishInputs("2.0.0-rc.1", { root }).version, "2.0.0-rc.1");
  assert.throws(
    () => verifyPublishInputs("v2.0.0-rc.1", { root }),
    /version must be normalized without leading v/,
  );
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

test("verifyPublishInputs rejects wrong manifest values or formatting, non-executable binaries, missing runners, empty files, and symlinks", (t) => {
  const wrongVersion = makeValidRoot(t);
  const manifestPath = join(wrongVersion, "npm", "platforms", "build", "darwin-arm64", "package.json");
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  manifest.version = "0.0.0-dev";
  writeFileSync(manifestPath, `${JSON.stringify(manifest, undefined, 2)}\n`);
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: wrongVersion }),
    /manifest mismatch for darwin-arm64:/,
  );

  // Semantically equal JSON with single-line formatting (which stamp-version.mjs would rewrite, breaking archive byte parity).
  const unformattedManifest = makeValidRoot(t);
  const linuxManifestPath = join(
    unformattedManifest,
    "npm",
    "platforms",
    "build",
    "linux-x64",
    "package.json",
  );
  const linuxManifest = JSON.parse(readFileSync(linuxManifestPath, "utf8"));
  writeFileSync(linuxManifestPath, JSON.stringify(linuxManifest));
  packPlatformArchive(
    join(unformattedManifest, "npm", "platforms", "build"),
    join(unformattedManifest, "dist"),
    PLATFORMS.find((p) => p.name === "linux-x64"),
  );
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: unformattedManifest }),
    /manifest mismatch for linux-x64: expected canonical package\.json serialization/,
  );

  const nonExecPkgBin = makeValidRoot(t);
  chmodSync(join(nonExecPkgBin, "npm", "platforms", "build", "linux-x64", "bin", "fireemu"), 0o644);
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: nonExecPkgBin }),
    /non-executable package binary in linux-x64: bin\/fireemu/,
  );

  const missingNodeRunner = makeValidRoot(t);
  unlinkSync(
    join(missingNodeRunner, "npm", "platforms", "build", "linux-x64", "bin", "runner-node", "femu_runner.mjs"),
  );
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: missingNodeRunner }),
    /package files for linux-x64 mismatch: missing \[bin\/runner-node\/femu_runner\.mjs\]/,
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

test("verifyPublishInputs rejects corrupt, non-executable, link, duplicate, unsafe, or mismatched archives in memory", (t) => {
  const corruptTar = makeValidRoot(t);
  writeFileSync(join(corruptTar, "dist", `fireemu-${VERSION}-linux-x64.tar.gz`), "archive-bytes");
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: corruptTar }),
    /corrupt or unreadable archive fireemu-1\.2\.3-linux-x64\.tar\.gz/,
  );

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

  // Gzip footer truncation (last 4 bytes missing) and gzip CRC bit-flip even when tar stream was read.
  const footerTruncated = makeValidRoot(t);
  const footerTarPath = join(footerTruncated, "dist", `fireemu-${VERSION}-linux-x64.tar.gz`);
  const fullGz = readFileSync(footerTarPath);
  writeFileSync(footerTarPath, fullGz.subarray(0, fullGz.length - 4));
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: footerTruncated }),
    /corrupt or unreadable archive fireemu-1\.2\.3-linux-x64\.tar\.gz/,
  );

  const badCrcTar = makeValidRoot(t);
  const badCrcPath = join(badCrcTar, "dist", `fireemu-${VERSION}-linux-x64.tar.gz`);
  const mutatedGz = Buffer.from(readFileSync(badCrcPath));
  mutatedGz[mutatedGz.length - 6] ^= 0xff;
  writeFileSync(badCrcPath, mutatedGz);
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: badCrcTar }),
    /corrupt or unreadable archive fireemu-1\.2\.3-linux-x64\.tar\.gz/,
  );

  // Directory nested beneath a regular file (`LICENSE/empty/`) in both TAR and ZIP.
  const fileShadowedDirTar = makeValidRoot(t);
  const shadowTarPath = join(fileShadowedDirTar, "dist", `fireemu-${VERSION}-linux-x64.tar.gz`);
  execFileSync("python3", [
    "-c",
    [
      "import io, sys, tarfile",
      "src_path = sys.argv[1]",
      "with tarfile.open(src_path, 'r:gz') as src:",
      "    items = [(m, src.extractfile(m).read() if m.isfile() else None) for m in src.getmembers()]",
      "with tarfile.open(src_path, 'w:gz') as dst:",
      "    for m, payload in items:",
      "        dst.addfile(m, io.BytesIO(payload) if payload is not None else None)",
      "    d = tarfile.TarInfo('linux-x64/LICENSE/empty')",
      "    d.type = tarfile.DIRTYPE",
      "    dst.addfile(d)",
    ].join("\n"),
    shadowTarPath,
  ]);
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: fileShadowedDirTar }),
    /unexpected archive directory in fireemu-1\.2\.3-linux-x64\.tar\.gz: linux-x64\/LICENSE\/empty/,
  );

  const fileShadowedDirZip = makeValidRoot(t);
  const shadowZipPath = join(fileShadowedDirZip, "dist", `fireemu-${VERSION}-win32-x64.zip`);
  execFileSync("python3", [
    "-c",
    [
      "import sys, zipfile",
      "with zipfile.ZipFile(sys.argv[1], 'a') as zf:",
      "    zf.writestr('win32-x64/LICENSE/empty/', b'')",
    ].join("\n"),
    shadowZipPath,
  ]);
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: fileShadowedDirZip }),
    /unexpected archive directory in fireemu-1\.2\.3-win32-x64\.zip: win32-x64\/LICENSE\/empty/,
  );

  const dirArchive = makeValidRoot(t);
  const dirArchivePath = join(dirArchive, "dist", `fireemu-${VERSION}-linux-x64.tar.gz`);
  unlinkSync(dirArchivePath);
  mkdirSync(dirArchivePath);
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: dirArchive }),
    /archive is not a regular file: fireemu-1\.2\.3-linux-x64\.tar\.gz/,
  );

  // Unix archive whose bin/fireemu lost executable permission while package still has 0o755.
  const nonExecArchive = makeValidRoot(t);
  const nonExecScratch = mkdtempSync(join(tmpdir(), "non-exec-arch-"));
  t.after(() => rmSync(nonExecScratch, { recursive: true, force: true }));
  cpSync(
    join(nonExecArchive, "npm", "platforms", "build", "linux-x64"),
    join(nonExecScratch, "linux-x64"),
    { recursive: true },
  );
  chmodSync(join(nonExecScratch, "linux-x64", "bin", "fireemu"), 0o644);
  execFileSync(
    "tar",
    [
      "-czf",
      join(nonExecArchive, "dist", `fireemu-${VERSION}-linux-x64.tar.gz`),
      "-C",
      nonExecScratch,
      "linux-x64",
    ],
    { env: { ...process.env, COPYFILE_DISABLE: "1" } },
  );
  assert.throws(
    () => verifyPublishInputs(VERSION, { root: nonExecArchive }),
    /non-executable binary in fireemu-1\.2\.3-linux-x64\.tar\.gz/,
  );

  // Tar archives with: (a) symlink followed by same-named regular file, (b) hardlink, (c) duplicate regular file.
  for (const [mode, expectedRegex] of [
    ["symlink-then-regular", /non-regular archive member/],
    ["hardlink", /non-regular archive member/],
    ["duplicate-regular", /duplicate archive member/],
  ]) {
    const badRoot = makeValidRoot(t);
    const badTar = join(badRoot, "dist", `fireemu-${VERSION}-linux-x64.tar.gz`);
    execFileSync("python3", [
      "-c",
      [
        "import io, sys, tarfile",
        "mode, out_path = sys.argv[1], sys.argv[2]",
        "with tarfile.open(out_path, 'w:gz') as tf:",
        "    if mode == 'symlink-then-regular':",
        "        lnk = tarfile.TarInfo('linux-x64/LICENSE')",
        "        lnk.type = tarfile.SYMTYPE",
        "        lnk.linkname = '/etc/passwd'",
        "        tf.addfile(lnk)",
        "    elif mode == 'hardlink':",
        "        h = tarfile.TarInfo('linux-x64/LICENSE')",
        "        h.type = tarfile.LNKTYPE",
        "        h.linkname = 'linux-x64/README.md'",
        "        tf.addfile(h)",
        "    for _ in (1, 2) if mode == 'duplicate-regular' else (1,):",
        "        reg = tarfile.TarInfo('linux-x64/LICENSE')",
        "        data = b'license'",
        "        reg.size = len(data)",
        "        tf.addfile(reg, io.BytesIO(data))",
      ].join("\n"),
      mode,
      badTar,
    ]);
    assert.throws(() => verifyPublishInputs(VERSION, { root: badRoot }), expectedRegex, mode);
  }

  // Zip archives with: (a) Unix symlink entry followed by regular file, (b) duplicate regular file.
  for (const [mode, expectedRegex] of [
    ["zip-symlink", /non-regular archive member/],
    ["zip-duplicate", /duplicate archive member/],
  ]) {
    const badZipRoot = makeValidRoot(t);
    const badZip = join(badZipRoot, "dist", `fireemu-${VERSION}-win32-x64.zip`);
    execFileSync("python3", [
      "-c",
      [
        "import stat, sys, warnings, zipfile",
        "warnings.filterwarnings('ignore')",
        "mode, out_path = sys.argv[1], sys.argv[2]",
        "with zipfile.ZipFile(out_path, 'w') as zf:",
        "    if mode == 'zip-symlink':",
        "        zi = zipfile.ZipInfo('win32-x64/LICENSE')",
        "        zi.create_system = 3",
        "        zi.external_attr = (stat.S_IFLNK | 0o777) << 16",
        "        zf.writestr(zi, '/etc/passwd')",
        "    for _ in (1, 2) if mode == 'zip-duplicate' else (1,):",
        "        zf.writestr('win32-x64/LICENSE', b'license')",
      ].join("\n"),
      mode,
      badZip,
    ]);
    assert.throws(() => verifyPublishInputs(VERSION, { root: badZipRoot }), expectedRegex, mode);
  }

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

  // Archive carries another platform's binary bytes while package has the right file list.
  const wrongBytesInTar = makeValidRoot(t);
  writeFileSync(
    join(wrongBytesInTar, "npm", "platforms", "build", "linux-x64", "bin", "fireemu"),
    "tampered-after-archiving",
  );
  chmodSync(join(wrongBytesInTar, "npm", "platforms", "build", "linux-x64", "bin", "fireemu"), 0o755);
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
