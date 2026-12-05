#!/usr/bin/env node
/**
 * Synchronizes or verifies the "Statically linked Rust crates" section of
 * THIRD_PARTY_LICENSES.txt from `cargo metadata --locked --format-version 1`.
 *
 * Usage:
 *   node scripts/sync-rust-licenses.mjs --write
 *   node scripts/sync-rust-licenses.mjs --check
 */
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const NOTICE_PATH = path.join(REPO_ROOT, "THIRD_PARTY_LICENSES.txt");
const SECTION_HEADER = "Statically linked Rust crates\n-----------------------------";

function collectNormalRustCrates(repoRoot) {
  const raw = execFileSync(
    "cargo",
    ["metadata", "--locked", "--format-version", "1"],
    { cwd: repoRoot, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 },
  );
  const metadata = JSON.parse(raw);
  const packagesById = new Map(metadata.packages.map((p) => [p.id, p]));
  const workspaceIds = new Set(metadata.workspace_members);
  const nodesById = new Map(metadata.resolve.nodes.map((n) => [n.id, n]));

  const fireemuPkg = metadata.packages.find(
    (p) => p.name === "fireemu" && workspaceIds.has(p.id),
  );
  if (!fireemuPkg) {
    throw new Error("could not locate workspace package `fireemu` in cargo metadata");
  }

  // Traverse normal (non-dev) dependencies of `fireemu` so every statically linked
  // third-party crate across all target platforms is included deterministically.
  const visited = new Set();
  const queue = [fireemuPkg.id];
  while (queue.length > 0) {
    const id = queue.shift();
    if (visited.has(id)) continue;
    visited.add(id);
    const node = nodesById.get(id);
    if (!node) continue;
    for (const dep of node.deps ?? []) {
      const isNormal = (dep.dep_kinds ?? []).some((k) => k.kind === null);
      if (isNormal && !visited.has(dep.pkg)) {
        queue.push(dep.pkg);
      }
    }
  }

  const thirdParty = [];
  for (const id of visited) {
    if (workspaceIds.has(id)) continue;
    const pkg = packagesById.get(id);
    if (!pkg) continue;
    const license = pkg.license || (pkg.license_file ? `see ${pkg.license_file}` : "UNKNOWN");
    const source = pkg.repository || pkg.homepage || `https://crates.io/crates/${pkg.name}/${pkg.version}`;
    thirdParty.push({ name: pkg.name, version: pkg.version, license, source });
  }

  thirdParty.sort((a, b) =>
    a.name.localeCompare(b.name) || a.version.localeCompare(b.version),
  );
  return thirdParty;
}

export function renderRustSection(crates) {
  const lines = [
    SECTION_HEADER,
    "",
    "The fireemu binary statically links the following third-party Rust crates (generated from",
    "Cargo.lock by scripts/sync-rust-licenses.mjs). Standard Apache-2.0 text is in LICENSE;",
    "standard MIT and ISC texts appear above.",
    "",
  ];
  for (const c of crates) {
    lines.push(`${c.name} ${c.version} — ${c.license} (${c.source})`);
  }
  lines.push("");
  return lines.join("\n");
}

export function applyRustSection(existingText, rustSection) {
  const idx = existingText.indexOf(SECTION_HEADER);
  const base = (idx >= 0 ? existingText.slice(0, idx) : existingText).trimEnd();
  return `${base}\n\n${rustSection}`;
}

function main() {
  const mode = process.argv[2];
  if (mode !== "--write" && mode !== "--check") {
    console.error("usage: sync-rust-licenses.mjs <--write|--check>");
    process.exit(2);
  }
  const crates = collectNormalRustCrates(REPO_ROOT);
  const section = renderRustSection(crates);
  const current = readFileSync(NOTICE_PATH, "utf8");
  const expected = applyRustSection(current, section);

  if (mode === "--write") {
    writeFileSync(NOTICE_PATH, expected, "utf8");
    console.log(`Updated THIRD_PARTY_LICENSES.txt with ${crates.length} statically linked Rust crates.`);
    return;
  }

  if (current !== expected) {
    console.error(
      "THIRD_PARTY_LICENSES.txt is out of date with Cargo.lock; run `node scripts/sync-rust-licenses.mjs --write`",
    );
    process.exit(1);
  }
  console.log(`THIRD_PARTY_LICENSES.txt Rust crate notices: ok (${crates.length} crates)`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
