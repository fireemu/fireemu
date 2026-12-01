import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFile, execFileSync } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
import { chmodSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const INSTALL_SH = join(REPO_ROOT, "scripts", "install.sh");

function hostPlatform() {
  const os = process.platform === "darwin" ? "darwin" : process.platform === "linux" ? "linux" : null;
  const arch = process.arch === "arm64" ? "arm64" : process.arch === "x64" ? "x64" : null;
  if (!os || !arch) return null;
  return `${os}-${arch}`;
}

function buildMockArchive(workDir, platform, version) {
  const root = join(workDir, "pkg", platform);
  mkdirSync(join(root, "bin", "runner-node"), { recursive: true });
  mkdirSync(join(root, "bin", "runner-python"), { recursive: true });
  writeFileSync(join(root, "bin", "fireemu"), "#!/bin/sh\necho fireemu-mock-" + version + "\n");
  chmodSync(join(root, "bin", "fireemu"), 0o755);
  writeFileSync(join(root, "bin", "runner-node", "index.mjs"), "// node runner\n");
  writeFileSync(join(root, "bin", "runner-python", "runner.py"), "# python runner\n");

  const archiveName = `fireemu-${version}-${platform}.tar.gz`;
  const archivePath = join(workDir, archiveName);
  execFileSync("tar", ["-C", join(workDir, "pkg"), "-czf", archivePath, platform]);
  const bytes = readFileSync(archivePath);
  const sha = createHash("sha256").update(bytes).digest("hex");
  return { archiveName, bytes, sha };
}

function startServer(routes) {
  return new Promise((resolvePromise) => {
    const server = http.createServer((req, res) => {
      const handler = routes[req.url];
      if (!handler) {
        res.writeHead(404);
        res.end("not found");
        return;
      }
      handler(req, res);
    });
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolvePromise({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

test("install.sh downloads, verifies SHA256SUMS, installs runners, and symlinks fireemu", async (t) => {
  const platform = hostPlatform();
  if (!platform) {
    t.skip(`unsupported host platform: ${process.platform}-${process.arch}`);
    return;
  }

  const workDir = mkdtempSync(join(tmpdir(), "fireemu-install-test-"));
  const installDir = join(workDir, "share");
  const binDir = join(workDir, "bin");
  const version = "0.74.0";
  const { archiveName, bytes, sha } = buildMockArchive(workDir, platform, version);

  const { server, baseUrl } = await startServer({
    "/latest": (_req, res) => {
      res.writeHead(302, { Location: `${baseUrl}/tag/v${version}` });
      res.end();
    },
    [`/download/v${version}/${archiveName}`]: (_req, res) => {
      res.writeHead(200, { "Content-Type": "application/gzip" });
      res.end(bytes);
    },
    [`/download/v${version}/SHA256SUMS`]: (_req, res) => {
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end(`${sha}  ${archiveName}\n`);
    },
  });

  try {
    const { stdout } = await execFileAsync("sh", [INSTALL_SH], {
      env: {
        ...process.env,
        FIREEMU_VERSION: "latest",
        FIREEMU_INSTALL_DIR: installDir,
        FIREEMU_BIN_DIR: binDir,
        FIREEMU_DOWNLOAD_BASE_URL: baseUrl,
      },
      encoding: "utf8",
    });

    assert.match(stdout, /Verified SHA-256 checksum/);
    assert.match(stdout, new RegExp(`Installed fireemu ${version}`));

    const linkPath = join(binDir, "fireemu");
    assert.equal(lstatSync(linkPath).isSymbolicLink(), true);
    assert.equal(readlinkSync(linkPath), join(installDir, version, "bin", "fireemu"));

    const output = execFileSync(linkPath, [], { encoding: "utf8" }).trim();
    assert.equal(output, `fireemu-mock-${version}`);

    assert.equal(readFileSync(join(installDir, version, "bin", "runner-node", "index.mjs"), "utf8"), "// node runner\n");
    assert.equal(readFileSync(join(installDir, version, "bin", "runner-python", "runner.py"), "utf8"), "# python runner\n");
  } finally {
    server.close();
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("install.sh rejects mismatched SHA256SUMS without installing", async (t) => {
  const platform = hostPlatform();
  if (!platform) {
    t.skip(`unsupported host platform: ${process.platform}-${process.arch}`);
    return;
  }

  const workDir = mkdtempSync(join(tmpdir(), "fireemu-install-badsha-"));
  const installDir = join(workDir, "share");
  const binDir = join(workDir, "bin");
  const version = "0.74.0";
  const { archiveName, bytes } = buildMockArchive(workDir, platform, version);

  const { server, baseUrl } = await startServer({
    [`/download/v${version}/${archiveName}`]: (_req, res) => {
      res.writeHead(200);
      res.end(bytes);
    },
    [`/download/v${version}/SHA256SUMS`]: (_req, res) => {
      res.writeHead(200);
      res.end(`${"0".repeat(64)}  ${archiveName}\n`);
    },
  });

  try {
    await assert.rejects(
      () =>
        execFileAsync("sh", [INSTALL_SH], {
          env: {
            ...process.env,
            FIREEMU_VERSION: version,
            FIREEMU_INSTALL_DIR: installDir,
            FIREEMU_BIN_DIR: binDir,
            FIREEMU_DOWNLOAD_BASE_URL: baseUrl,
          },
        }),
      /SHA-256 checksum mismatch/,
    );
    assert.throws(() => lstatSync(join(binDir, "fireemu")));
  } finally {
    server.close();
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("install.sh rejects path traversal in FIREEMU_VERSION", () => {
  assert.throws(
    () =>
      execFileSync("sh", [INSTALL_SH], {
        env: {
          ...process.env,
          FIREEMU_VERSION: "../0.74.0",
        },
        stdio: "pipe",
      }),
    /invalid version/,
  );
});
