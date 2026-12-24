import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { buildPlatformPackage, platformManifest, PYTHON_RUNNER_FILES, RUNNER_FILES } from "../platforms/build-platform.mjs";
import { PLATFORMS } from "../platforms/platforms.mjs";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const repositoryUrl = "https://github.com/fireemu/fireemu";
const homepageUrl = "https://fireemu.github.io/";
const retiredRepositoryPath = ["github.com", "reckona", "fireemu"].join("/");

test("every public distribution reference names the canonical repository", () => {
  const launcher = JSON.parse(readFileSync(resolve(repoRoot, "npm/fireemu/package.json"), "utf8"));
  assert.equal(launcher.homepage, homepageUrl);
  assert.equal(launcher.bugs, `${repositoryUrl}/issues`);
  assert.equal(launcher.repository.url, `git+${repositoryUrl}.git`);

  for (const platform of PLATFORMS) {
    const manifest = platformManifest(platform, "1.2.3");
    assert.equal(manifest.homepage, homepageUrl);
    assert.equal(manifest.repository.url, `git+${repositoryUrl}.git`);
  }

  const search = spawnSync(
    "git",
    [
      "grep",
      "-n",
      retiredRepositoryPath,
      "--",
      "README.md",
      "npm",
      ".github/workflows",
    ],
    { cwd: repoRoot, encoding: "utf8" },
  );
  assert.equal(search.status, 1, search.stdout || search.stderr);
});

test("the platform package includes every Python runner module", () => {
  const root = resolve(repoRoot, "engine/tools/runner-python");
  const onDisk = [
    "runner.py",
    ...readdirSync(resolve(root, "fireemu_runner"))
      .filter(name => name.endsWith(".py"))
      .map(name => `fireemu_runner/${name}`),
  ];
  assert.deepEqual([...PYTHON_RUNNER_FILES].sort(), onDisk.sort());
});

test("the platform package carries the Python runner beside the binary, byte for byte", () => {
  const temp = mkdtempSync(resolve(tmpdir(), "fireemu-package-python-"));
  try {
    const binary = resolve(temp, "unused-native-fixture");
    writeFileSync(binary, "not a native artifact\n");
    const output = buildPlatformPackage({
      platformName: PLATFORMS[0].name, binaryPath: binary,
      outDir: resolve(temp, "platform"), version: "0.0.0-offline-test",
    });
    for (const file of PYTHON_RUNNER_FILES) {
      assert.deepEqual(
        readFileSync(resolve(output, "bin/runner-python", file)),
        readFileSync(resolve(repoRoot, "engine/tools/runner-python", file)),
        file,
      );
    }
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
});

test("the platform package includes every local runner module", () => {
  for (const file of RUNNER_FILES) {
    const source = readFileSync(resolve(repoRoot, "tools/runner-node", file), "utf8");
    const imports = [...source.matchAll(/from ["']\.\/(.+\.mjs)["'];/g)].map(match => match[1]);
    for (const dependency of imports) {
      assert.ok(RUNNER_FILES.includes(dependency), `${file} imports unpackaged ${dependency}`);
    }
  }
});

for (const graph of ["empty", "grouped"]) {
test(`copied platform runner boots without the source checkout (${graph})`, () => {
  const temp = mkdtempSync(resolve(tmpdir(), "fireemu-package-runner-"));
  try {
    // A dummy native file is sufficient for the file-copy contract. It is never
    // executed; this test is not a native build or an npm installation test.
    const binary = resolve(temp, "unused-native-fixture");
    writeFileSync(binary, "not a native artifact\n");
    const output = buildPlatformPackage({
      platformName: PLATFORMS[0].name, binaryPath: binary,
      outDir: resolve(temp, "platform"), version: "0.0.0-offline-test",
    });
    const code = resolve(temp, "functions");
    mkdirSync(code);
    writeFileSync(resolve(code, "package.json"), JSON.stringify({main:"index.cjs"}));
    writeFileSync(resolve(code, "index.cjs"), graph === "empty" ? "module.exports={};\n" : `
      const fn=async()=>{};
      fn.run=fn;
      fn.__endpoint={platform:'gcfv2',scheduleTrigger:{schedule:'every 5 minutes'}};
      module.exports={healthy:fn,group:{leaf:fn}};
    `);
    const shutdown = JSON.stringify({type:"shutdown"});
    const run = spawnSync(process.execPath, [resolve(output, "bin/runner-node/index.mjs"), "--source", code], {
      cwd: temp, env: {PATH:process.env.PATH,GCLOUD_PROJECT:"demo-package"},
      input: `${Buffer.byteLength(shutdown)}\n${shutdown}`, encoding:"utf8", timeout:5000,
    });
    assert.equal(run.status, 0, run.stderr);
    assert.equal(run.error, undefined);
    const frames = [];
    let bytes = Buffer.from(run.stdout);
    while (bytes.length) {
      const nl = bytes.indexOf(10);
      assert.ok(nl > 0);
      const length = Number(bytes.subarray(0, nl).toString("ascii"));
      assert.ok(Number.isSafeInteger(length) && length > 0 && length <= 16 * 1024 * 1024);
      assert.ok(bytes.length >= nl + 1 + length);
      frames.push(JSON.parse(bytes.subarray(nl + 1, nl + 1 + length)));
      bytes = bytes.subarray(nl + 1 + length);
    }
    assert.equal(frames.filter(frame => frame.type === "hello").length, 1);
    if (graph !== "empty") {
      const manifest = frames.find(frame => frame.type === "hello").manifest;
      assert.deepEqual(manifest.functions.map(value => value.name), ["healthy", "group-leaf"]);
    }
  } finally {
    rmSync(temp, {recursive:true,force:true});
  }
});
}

test("copied platform Python runner accepts python:accept and shutdown without checkout", () => {
  const temp = mkdtempSync(resolve(tmpdir(), "fireemu-package-py-accept-"));
  try {
    const binary = resolve(temp, "unused-native-fixture");
    writeFileSync(binary, "not a native artifact\n");
    const output = buildPlatformPackage({
      platformName: PLATFORMS[0].name, binaryPath: binary,
      outDir: resolve(temp, "platform"), version: "0.0.0-offline-test",
    });
    const framingPath = resolve(output, "bin/runner-python/fireemu_runner/framing.py");
    const check = spawnSync("python3", [
      "-c",
      `import io, sys; sys.path.insert(0, ${JSON.stringify(resolve(output, "bin/runner-python"))}); ` +
      `import fireemu_runner.reload as reload; ` +
      `from fireemu_runner.framing import read_frame; ` +
      `assert hasattr(reload, "supervise"); ` +
      `payload = b'{"type":"shutdown"}'; ` +
      `msg = read_frame(io.BytesIO(f"{len(payload)}\\n".encode() + payload)); ` +
      `assert msg == {"type": "shutdown"}, msg`,
    ], { cwd: temp, encoding: "utf8", timeout: 5000 });
    assert.equal(check.status, 0, check.stderr || framingPath);
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
});

test("packaging never ships legacy top-level tools/runner-python instead of engine/tools/runner-python", () => {
  for (const rel of ["npm/platforms/build-platform.mjs", "flake.nix"]) {
    const text = readFileSync(resolve(repoRoot, rel), "utf8");
    const legacy = text.match(/(?<!engine\/)tools\/runner-python/g) ?? [];
    assert.deepEqual(legacy, [], `${rel} references legacy top-level Python runner path: ${legacy.join(", ")}`);
  }
});

test("the packaged supervisor routes two codebases without a source checkout", async t => {
  const { buildPlatformPackage, SUPERVISOR_RUNNER_FILES } = await import("../platforms/build-platform.mjs");
  const { hostPlatform } = await import("../platforms/platforms.mjs");
  const platform = hostPlatform();
  const binary = resolve(repoRoot, "engine/build/femu_cli");
  const temp = mkdtempSync(resolve(tmpdir(), "fireemu-supervisor-"));
  t.after(() => rmSync(temp, { recursive: true, force: true }));
  const source = resolve(repoRoot, "engine/tools/runner-node");
  assert.deepEqual([...SUPERVISOR_RUNNER_FILES].sort(), readdirSync(source).filter(f => f.endsWith(".mjs") && !f.endsWith(".test.mjs")).sort());
  const native = platform && existsSync(binary);
  const output = buildPlatformPackage({
    platformName: (platform ?? PLATFORMS[0]).name, binaryPath: native ? binary : fileURLToPath(import.meta.url),
    outDir: resolve(temp, "platform"),
  });
  for (const file of SUPERVISOR_RUNNER_FILES) {
    assert.deepEqual(readFileSync(resolve(output, "bin/runner-node", file)), readFileSync(resolve(source, file)));
  }
  if (!native) return t.diagnostic("No host CLI build, checked runner contents only");
  const functions = ["api", "jobs"].map(name => {
    mkdirSync(resolve(temp, name));
    writeFileSync(resolve(temp, name, "index.js"), `
      exports.${name} = (req, res) => res.end("${name}");
      exports.${name}.__endpoint = {platform:"gcfv2", httpsTrigger:{}};
    `);
    return {source: name, codebase: name};
  });
  writeFileSync(resolve(temp, "firebase.json"), JSON.stringify({functions}));
  const probe = `
    for (const name of ["api", "jobs"]) {
      const response = await fetch("http://" + process.env.FIREEMU_FUNCTIONS_HOST + "/demo-proj/us-central1/" + name);
      if (await response.text() !== name) throw Error(name);
    }
  `;
  const run = spawnSync(resolve(output, "bin/fireemu" + platform.exe), [
    "exec", "--only", "functions", "--project", "demo-proj", "--functions-port", "0", "--tasks-port", "0",
    "--", process.execPath, "--input-type=module", "-e", probe,
  ], {cwd: temp, env: {PATH: process.env.PATH, HOME: temp}, encoding: "utf8", timeout: 30000});
  assert.equal(run.status, 0, run.stderr + run.stdout);
});
