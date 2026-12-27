import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

test("release SBOM is deterministic and identifies the embedded components", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "fireemu-sbom-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const script = fileURLToPath(new URL("../../scripts/generate-engine-sbom.mjs", import.meta.url));
  const version = "1.0.0-rc.1";
  function generate(name) {
    const path = join(dir, name);
    execFileSync(process.execPath, [script, version, path]);
    return readFileSync(path, "utf8");
  }
  const first = generate("first.json");
  assert.equal(first, generate("second.json"));
  const bom = JSON.parse(first);
  assert.equal(bom.bomFormat, "CycloneDX");
  assert.equal(bom.specVersion, "1.5");
  assert.equal(bom.metadata.component.name, "fireemu");
  assert.equal(bom.metadata.component.version, version);
  const licenses = Object.fromEntries(bom.components.map(({ name, licenses }) => {
    const { license } = licenses[0];
    return [name, license.id ?? license.name];
  }));
  assert.deepEqual(licenses, {
    zlib: "Zlib",
    musl: "MIT",
    mimalloc: "MIT",
    "mime-types": "MIT",
    Unicode: "Unicode-3.0",
    "IANA tzdb": "Public domain",
    "Emulator UI": "Apache-2.0",
  });
  assert.equal(bom.components.find((c) => c.name === "zlib").version, "1.3.1");
  assert.equal(bom.components.find((c) => c.name === "mimalloc").version, "3.7.3");
});
