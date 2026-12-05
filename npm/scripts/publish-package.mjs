#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

function defaultRun(command, args) {
  const result = spawnSync(command, args, {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (result.error) {
    throw new Error(`${command} ${args.join(" ")} failed to start: ${result.error.message}`);
  }
  return {
    status: result.status ?? 1,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
  };
}

function parseJson(raw, label) {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error(`${label} produced empty output`);
  }
  return JSON.parse(trimmed);
}

function queryPublishedIntegrity(spec, run) {
  const res = run("npm", ["view", spec, "dist.integrity", "--json"]);
  if (res.status === 0) {
    const parsed = parseJson(res.stdout, `npm view ${spec}`);
    if (typeof parsed !== "string" || !parsed.startsWith("sha")) {
      throw new Error(`npm view ${spec} returned unexpected integrity: ${res.stdout.trim()}`);
    }
    return parsed;
  }
  const combined = `${res.stdout}\n${res.stderr}`;
  if (combined.includes("E404") || combined.includes("404 Not Found") || combined.includes("is not in this registry")) {
    return null;
  }
  throw new Error(`npm view ${spec} failed (exit ${res.status}): ${combined.trim()}`);
}

function computeLocalIntegrity(packageDir, run) {
  const res = run("npm", ["pack", packageDir, "--dry-run", "--json"]);
  if (res.status !== 0) {
    throw new Error(`npm pack --dry-run failed for ${packageDir} (exit ${res.status}): ${res.stderr.trim()}`);
  }
  const parsed = parseJson(res.stdout, `npm pack --dry-run ${packageDir}`);
  const entry = Array.isArray(parsed) ? parsed[0] : parsed;
  if (!entry || typeof entry.integrity !== "string" || !entry.integrity.startsWith("sha")) {
    throw new Error(`npm pack --dry-run for ${packageDir} did not report an integrity hash`);
  }
  return entry.integrity;
}

/**
 * Idempotently publishes a single npm package directory.
 *
 * - In dry-run mode, runs `npm publish <dir> --dry-run --access public`.
 * - In publish mode, compares the local packed tarball integrity with any already-published
 *   version on the registry:
 *   - Matching integrity: skips publication and returns `{ status: "skipped", spec, integrity }`.
 *   - Mismatching integrity: throws an error rather than silently skipping a different artifact.
 *   - Not yet published: runs `npm publish <dir> --provenance --access public`. If publish exits
 *     non-zero (for example after a Rekor 409 transparency-log collision), re-queries the registry
 *     and treats a matching published integrity as recovered.
 */
export function publishPackage(packageDir, { publish = false, run = defaultRun, log = console.log } = {}) {
  const manifestPath = path.join(packageDir, "package.json");
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  const spec = `${manifest.name}@${manifest.version}`;

  if (!publish) {
    const res = run("npm", ["publish", packageDir, "--dry-run", "--access", "public"]);
    if (res.status !== 0) {
      throw new Error(`npm publish --dry-run failed for ${spec} (exit ${res.status}): ${res.stderr.trim()}`);
    }
    return { status: "dry-run", spec };
  }

  const localIntegrity = computeLocalIntegrity(packageDir, run);
  const existingIntegrity = queryPublishedIntegrity(spec, run);
  if (existingIntegrity !== null) {
    if (existingIntegrity === localIntegrity) {
      log(`already published ${spec} with matching integrity (${localIntegrity}); skipping`);
      return { status: "skipped", spec, integrity: localIntegrity };
    }
    throw new Error(
      `refusing to skip ${spec}: registry integrity ${existingIntegrity} does not match local tarball integrity ${localIntegrity}`,
    );
  }

  const res = run("npm", ["publish", packageDir, "--provenance", "--access", "public"]);
  if (res.status === 0) {
    log(`published ${spec} (${localIntegrity})`);
    return { status: "published", spec, integrity: localIntegrity };
  }

  // Re-check registry state in case npm uploaded the tarball before failing on a transparency-log
  // collision (e.g. Rekor 409 TLOG_CREATE_ENTRY_ERROR) or transient response error.
  const afterIntegrity = queryPublishedIntegrity(spec, run);
  if (afterIntegrity === localIntegrity) {
    log(`recovered ${spec}: registry now holds matching integrity (${localIntegrity}) after publish error`);
    return { status: "recovered", spec, integrity: localIntegrity };
  }
  if (afterIntegrity !== null) {
    throw new Error(
      `npm publish failed for ${spec} and registry holds mismatched integrity ${afterIntegrity} (expected ${localIntegrity})`,
    );
  }
  throw new Error(
    `npm publish failed for ${spec} (exit ${res.status}): ${(res.stderr || res.stdout).trim()}`,
  );
}

function main() {
  const args = process.argv.slice(2);
  let publish = false;
  const dirs = [];
  for (const arg of args) {
    if (arg === "--publish") {
      publish = true;
    } else if (arg === "--dry-run") {
      publish = false;
    } else if (arg.startsWith("-")) {
      console.error(`unknown option: ${arg}`);
      process.exit(2);
    } else {
      dirs.push(arg);
    }
  }
  if (dirs.length === 0) {
    console.error("usage: publish-package.mjs [--publish|--dry-run] <package-dir>...");
    process.exit(2);
  }
  for (const dir of dirs) {
    publishPackage(dir, { publish });
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
