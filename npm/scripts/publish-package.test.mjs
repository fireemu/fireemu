import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { publishPackage } from "./publish-package.mjs";

const SLSA_ATTESTATIONS = {
  provenance: { predicateType: "https://slsa.dev/provenance/v1" },
};

function makeTempPkg(name, version) {
  const dir = mkdtempSync(path.join(os.tmpdir(), "fireemu-publish-test-"));
  writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name, version }), "utf8");
  return dir;
}

test("partial publish re-run skips already-published matching packages with provenance and publishes remaining ones", () => {
  const darwin = makeTempPkg("@fireemu/darwin-arm64", "0.77.0");
  const linux = makeTempPkg("@fireemu/linux-x64", "0.77.0");
  const launcher = makeTempPkg("fireemu", "0.77.0");
  const registry = new Map([
    ["@fireemu/darwin-arm64@0.77.0", { integrity: "sha512-darwin-ok", attestations: SLSA_ATTESTATIONS }],
  ]);
  const localHashes = new Map([
    [darwin, "sha512-darwin-ok"],
    [linux, "sha512-linux-ok"],
    [launcher, "sha512-launcher-ok"],
  ]);
  const calls = [];

  const run = (_cmd, args) => {
    calls.push(args);
    if (args[0] === "pack") {
      return { status: 0, stdout: JSON.stringify([{ integrity: localHashes.get(args[1]) }]), stderr: "" };
    }
    if (args[0] === "view") {
      const hit = registry.get(args[1]);
      if (hit) {
        return { status: 0, stdout: JSON.stringify(hit), stderr: "" };
      }
      return { status: 1, stdout: "", stderr: "npm error code E404\nnpm error 404 Not Found" };
    }
    if (args[0] === "publish") {
      const dir = args[1];
      const spec = dir === darwin ? "@fireemu/darwin-arm64@0.77.0" : dir === linux ? "@fireemu/linux-x64@0.77.0" : "fireemu@0.77.0";
      registry.set(spec, { integrity: localHashes.get(dir), attestations: SLSA_ATTESTATIONS });
      return { status: 0, stdout: "", stderr: "" };
    }
    throw new Error(`unexpected args: ${args.join(" ")}`);
  };

  try {
    const r1 = publishPackage(darwin, { publish: true, run, log: () => {} });
    const r2 = publishPackage(linux, { publish: true, run, log: () => {} });
    const r3 = publishPackage(launcher, { publish: true, run, log: () => {} });
    assert.equal(r1.status, "skipped");
    assert.equal(r2.status, "published");
    assert.equal(r3.status, "published");
    const publishCalls = calls.filter((a) => a[0] === "publish");
    assert.equal(publishCalls.length, 2);
    assert.deepEqual(publishCalls[0], ["publish", linux, "--provenance", "--access", "public", "--tag", "legacy-v0"]);
    assert.deepEqual(publishCalls[1], ["publish", launcher, "--provenance", "--access", "public", "--tag", "legacy-v0"]);
  } finally {
    rmSync(darwin, { recursive: true, force: true });
    rmSync(linux, { recursive: true, force: true });
    rmSync(launcher, { recursive: true, force: true });
  }
});

test("refuses to skip when registry integrity differs from local tarball", () => {
  const pkg = makeTempPkg("@fireemu/darwin-arm64", "0.77.0");
  const run = (_cmd, args) => {
    if (args[0] === "pack") {
      return { status: 0, stdout: JSON.stringify([{ integrity: "sha512-local-new" }]), stderr: "" };
    }
    if (args[0] === "view") {
      return {
        status: 0,
        stdout: JSON.stringify({ integrity: "sha512-registry-different", attestations: SLSA_ATTESTATIONS }),
        stderr: "",
      };
    }
    throw new Error(`should not publish: ${args.join(" ")}`);
  };
  try {
    assert.throws(
      () => publishPackage(pkg, { publish: true, run, log: () => {} }),
      /does not match local tarball integrity/,
    );
  } finally {
    rmSync(pkg, { recursive: true, force: true });
  }
});

test("refuses to skip or recover when registry package lacks SLSA provenance attestation", () => {
  const pkg = makeTempPkg("@fireemu/linux-x64", "0.77.0");
  const runSkip = (_cmd, args) => {
    if (args[0] === "pack") {
      return { status: 0, stdout: JSON.stringify([{ integrity: "sha512-linux-ok" }]), stderr: "" };
    }
    if (args[0] === "view") {
      return { status: 0, stdout: JSON.stringify({ integrity: "sha512-linux-ok" }), stderr: "" };
    }
    throw new Error(`should not publish: ${args.join(" ")}`);
  };
  let viewCount = 0;
  const runRecover = (_cmd, args) => {
    if (args[0] === "pack") {
      return { status: 0, stdout: JSON.stringify([{ integrity: "sha512-linux-ok" }]), stderr: "" };
    }
    if (args[0] === "view") {
      viewCount += 1;
      if (viewCount === 1) {
        return { status: 1, stdout: "", stderr: "npm error code E404" };
      }
      return { status: 0, stdout: JSON.stringify({ integrity: "sha512-linux-ok" }), stderr: "" };
    }
    if (args[0] === "publish") {
      return { status: 1, stdout: "", stderr: "npm error code TLOG_CREATE_ENTRY_ERROR" };
    }
    throw new Error(`unexpected args: ${args.join(" ")}`);
  };
  try {
    assert.throws(
      () => publishPackage(pkg, { publish: true, run: runSkip, log: () => {} }),
      /missing required SLSA provenance attestation/,
    );
    assert.throws(
      () => publishPackage(pkg, { publish: true, run: runRecover, log: () => {} }),
      /missing required SLSA provenance attestation/,
    );
  } finally {
    rmSync(pkg, { recursive: true, force: true });
  }
});

test("recovers when npm publish fails with Rekor 409 after uploading matching tarball with provenance", () => {
  const pkg = makeTempPkg("@fireemu/linux-x64", "0.77.0");
  let viewCount = 0;
  const run = (_cmd, args) => {
    if (args[0] === "pack") {
      return { status: 0, stdout: JSON.stringify([{ integrity: "sha512-linux-ok" }]), stderr: "" };
    }
    if (args[0] === "view") {
      viewCount += 1;
      if (viewCount === 1) {
        return { status: 1, stdout: "", stderr: "npm error code E404" };
      }
      return {
        status: 0,
        stdout: JSON.stringify({ integrity: "sha512-linux-ok", attestations: SLSA_ATTESTATIONS }),
        stderr: "",
      };
    }
    if (args[0] === "publish") {
      return {
        status: 1,
        stdout: "",
        stderr: "npm error code TLOG_CREATE_ENTRY_ERROR (409) an equivalent entry already exists",
      };
    }
    throw new Error(`unexpected args: ${args.join(" ")}`);
  };
  try {
    const res = publishPackage(pkg, { publish: true, run, log: () => {} });
    assert.equal(res.status, "recovered");
  } finally {
    rmSync(pkg, { recursive: true, force: true });
  }
});

test("dry-run passes --tag next for prerelease versions like 0.0.0-dev and omits --tag for stable versions from v1 onward", () => {
  const prerelease = makeTempPkg("fireemu", "0.0.0-dev");
  const stable = makeTempPkg("fireemu", "1.0.0");
  const calls = [];
  const run = (_cmd, args) => {
    calls.push(args);
    return { status: 0, stdout: "", stderr: "" };
  };
  try {
    const r1 = publishPackage(prerelease, { publish: false, run, log: () => {} });
    const r2 = publishPackage(stable, { publish: false, run, log: () => {} });
    assert.equal(r1.status, "dry-run");
    assert.equal(r2.status, "dry-run");
    assert.deepEqual(calls, [
      ["publish", prerelease, "--dry-run", "--access", "public", "--tag", "next"],
      ["publish", stable, "--dry-run", "--access", "public"],
    ]);
  } finally {
    rmSync(prerelease, { recursive: true, force: true });
    rmSync(stable, { recursive: true, force: true });
  }
});

test("a stable 0.x hotfix targets legacy-v0 even in dry-run mode", () => {
  const pkg = makeTempPkg("fireemu", "0.80.9");
  try {
    publishPackage(pkg, {
      publish: false,
      run(command, args) {
        assert.equal(command, "npm");
        assert.deepEqual(args, ["publish", pkg, "--dry-run", "--access", "public", "--tag", "legacy-v0"]);
        return { status: 0, stdout: "", stderr: "" };
      },
      log: () => {},
    });
  } finally {
    rmSync(pkg, { recursive: true, force: true });
  }
});
