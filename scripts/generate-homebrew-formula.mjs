#!/usr/bin/env node
// Generates the Homebrew Formula (Formula/fireemu.rb) from a release version and SHA256SUMS.
//
// Usage:
//   node scripts/generate-homebrew-formula.mjs \
//     --version 0.74.0 \
//     --checksums path/to/SHA256SUMS \
//     [--repo fireemu/fireemu] \
//     [--out Formula/fireemu.rb]

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const SEMVER_RE = /^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const REPO_RE = /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/;

const HOMEBREW_PLATFORMS = [
  "darwin-arm64",
  "darwin-x64",
  "linux-arm64",
  "linux-x64",
];

/**
 * Parses a SHA256SUMS file into a Map<filename, sha256>.
 * @param {string} content
 * @returns {Map<string, string>}
 */
export function parseChecksums(content) {
  const map = new Map();
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const match = /^([0-9a-fA-F]{64})\s+\*?(.+)$/.exec(line);
    if (!match) {
      throw new Error(`malformed SHA256SUMS line: ${rawLine}`);
    }
    const sha = match[1].toLowerCase();
    const filename = match[2].trim();
    if (map.has(filename)) {
      throw new Error(`duplicate checksum entry for ${filename}`);
    }
    map.set(filename, sha);
  }
  return map;
}

/**
 * Generates deterministic Ruby source for Formula/fireemu.rb.
 * @param {{ version: string, checksums: Map<string, string>, repo?: string }} opts
 * @returns {string}
 */
export function generateFormula({ version, checksums, repo = "fireemu/fireemu" }) {
  const cleanVersion = version.replace(/^v/, "");
  if (!SEMVER_RE.test(cleanVersion)) {
    throw new Error(`invalid semver version: ${version}`);
  }
  if (!REPO_RE.test(repo)) {
    throw new Error(`invalid repository: ${repo}`);
  }

  const tag = `v${cleanVersion}`;
  const assets = {};
  for (const platform of HOMEBREW_PLATFORMS) {
    const filename = `fireemu-${cleanVersion}-${platform}.tar.gz`;
    const sha = checksums.get(filename);
    if (!sha || !SHA256_RE.test(sha)) {
      throw new Error(`missing or invalid SHA-256 checksum for ${filename}`);
    }
    assets[platform] = {
      url: `https://github.com/${repo}/releases/download/${tag}/${filename}`,
      sha256: sha,
    };
  }

  return `class Fireemu < Formula
  desc "Single-binary local Firebase emulator targeting production Firebase behavior"
  homepage "https://fireemu.github.io/fireemu/"
  version "${cleanVersion}"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "${assets["darwin-arm64"].url}"
      sha256 "${assets["darwin-arm64"].sha256}"
    end
    on_intel do
      url "${assets["darwin-x64"].url}"
      sha256 "${assets["darwin-x64"].sha256}"
    end
  end

  on_linux do
    on_arm do
      url "${assets["linux-arm64"].url}"
      sha256 "${assets["linux-arm64"].sha256}"
    end
    on_intel do
      url "${assets["linux-x64"].url}"
      sha256 "${assets["linux-x64"].sha256}"
    end
  end

  def install
    libexec.install "bin/fireemu", "bin/runner-node", "bin/runner-python"
    bin.install_symlink libexec/"fireemu"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/fireemu --version")
    system bin/"fireemu", "doctor"
  end
end
`;
}

/**
 * Extracts `version "X.Y.Z"` from an existing Formula file, or null if absent.
 */
export function extractFormulaVersion(source) {
  const match = /^\s*version\s+"([^"]+)"\s*$/m.exec(source);
  return match ? match[1] : null;
}

/**
 * Compares two stable `MAJOR.MINOR.PATCH` semver strings.
 * Returns -1 if a < b, 0 if a == b, 1 if a > b.
 */
export function compareSemver(a, b) {
  const parse = (v) => {
    const clean = String(v).replace(/^v/, "").split("+")[0].split("-")[0];
    const parts = clean.split(".").map(Number);
    if (parts.length !== 3 || parts.some((n) => !Number.isInteger(n) || n < 0)) {
      throw new Error(`invalid semver version: ${v}`);
    }
    return parts;
  };
  const pa = parse(a);
  const pb = parse(b);
  for (let i = 0; i < 3; i++) {
    if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
  }
  return 0;
}

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    if (!flag.startsWith("--")) throw new Error(`unexpected argument: ${flag}`);
    if (flag === "--no-downgrade") {
      out.noDowngrade = true;
      continue;
    }
    const value = argv[++i];
    if (value === undefined) throw new Error(`${flag} requires a value`);
    out[flag.slice(2)] = value;
  }
  return out;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (!args.version) throw new Error("--version is required");
  if (!args.checksums) throw new Error("--checksums is required");
  const cleanVersion = args.version.replace(/^v/, "");
  if (args.noDowngrade && args.out && existsSync(args.out)) {
    const existing = extractFormulaVersion(readFileSync(args.out, "utf8"));
    if (existing && compareSemver(cleanVersion, existing) < 0) {
      process.stdout.write(
        `generate-homebrew-formula: skipping downgrade (${existing} -> ${cleanVersion})\n`,
      );
      return;
    }
  }
  const checksums = parseChecksums(readFileSync(args.checksums, "utf8"));
  const formula = generateFormula({
    version: args.version,
    checksums,
    repo: args.repo ?? "fireemu/fireemu",
  });
  if (args.out) {
    writeFileSync(args.out, formula, "utf8");
  } else {
    process.stdout.write(formula);
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main();
  } catch (err) {
    process.stderr.write(`generate-homebrew-formula: ${err.message}\n`);
    process.exit(1);
  }
}
