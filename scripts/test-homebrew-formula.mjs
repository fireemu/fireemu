import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import test from "node:test";

import { generateFormula, parseChecksums } from "./generate-homebrew-formula.mjs";

const SAMPLE_SUMS = [
  `${"a".repeat(64)}  fireemu-0.74.0-darwin-arm64.tar.gz`,
  `${"b".repeat(64)}  fireemu-0.74.0-darwin-x64.tar.gz`,
  `${"c".repeat(64)}  fireemu-0.74.0-linux-arm64.tar.gz`,
  `${"d".repeat(64)}  fireemu-0.74.0-linux-x64.tar.gz`,
  `${"e".repeat(64)}  fireemu-0.74.0-win32-x64.zip`,
].join("\n");

test("generateFormula renders valid Ruby with all 4 Homebrew targets", () => {
  const checksums = parseChecksums(SAMPLE_SUMS);
  const ruby = generateFormula({ version: "v0.74.0", checksums });

  assert.match(ruby, /version "0\.74\.0"/);
  assert.match(ruby, /fireemu-0\.74\.0-darwin-arm64\.tar\.gz/);
  assert.match(ruby, new RegExp(`sha256 "${"a".repeat(64)}"`));
  assert.match(ruby, /fireemu-0\.74\.0-darwin-x64\.tar\.gz/);
  assert.match(ruby, new RegExp(`sha256 "${"b".repeat(64)}"`));
  assert.match(ruby, /fireemu-0\.74\.0-linux-arm64\.tar\.gz/);
  assert.match(ruby, new RegExp(`sha256 "${"c".repeat(64)}"`));
  assert.match(ruby, /fireemu-0\.74\.0-linux-x64\.tar\.gz/);
  assert.match(ruby, new RegExp(`sha256 "${"d".repeat(64)}"`));
  assert.match(ruby, /libexec\.install "bin\/fireemu", "bin\/runner-node", "bin\/runner-python"/);
  assert.match(ruby, /bin\.install_symlink libexec\/"fireemu"/);

  // Verify Ruby syntax using system ruby
  execFileSync("ruby", ["-c", "-"], { input: ruby, stdio: ["pipe", "pipe", "pipe"] });
});

test("generateFormula rejects missing platform checksum", () => {
  const checksums = parseChecksums(`${"a".repeat(64)}  fireemu-0.74.0-darwin-arm64.tar.gz\n`);
  assert.throws(() => generateFormula({ version: "0.74.0", checksums }), /missing or invalid SHA-256/);
});

test("generateFormula rejects invalid version", () => {
  const checksums = parseChecksums(SAMPLE_SUMS);
  assert.throws(() => generateFormula({ version: "0.74.0; rm -rf /", checksums }), /invalid semver/);
});
