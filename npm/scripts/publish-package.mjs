#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const PROVENANCE_PREDICATE_TYPE = "https://slsa.dev/provenance/v1";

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

export function isPrereleaseVersion(version) {
  return String(version).split("+")[0].includes("-");
}

function publishTagArgs(version) {
  if (isPrereleaseVersion(version)) return ["--tag", "next"];
  return version.startsWith("0.") ? ["--tag", "legacy-v0"] : [];
}

function queryPublishedDist(spec, run) {
  const res = run("npm", ["view", spec, "dist", "--json"]);
  if (res.status === 0) {
    const parsed = parseJson(res.stdout, `npm view ${spec} dist`);
    if (!parsed || typeof parsed !== "object" || typeof parsed.integrity !== "string" || !parsed.integrity.startsWith("sha")) {
      throw new Error(`npm view ${spec} dist returned unexpected metadata: ${res.stdout.trim()}`);
    }
    const provenancePredicateType =
      typeof parsed.attestations?.provenance?.predicateType === "string"
        ? parsed.attestations.provenance.predicateType
        : null;
    return {
      integrity: parsed.integrity,
      provenancePredicateType,
    };
  }
  const combined = `${res.stdout}\n${res.stderr}`;
  if (combined.includes("E404") || combined.includes("404 Not Found") || combined.includes("is not in this registry")) {
    return null;
  }
  throw new Error(`npm view ${spec} dist failed (exit ${res.status}): ${combined.trim()}`);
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

function assertVerifiedPublishedDist(spec, existing, localIntegrity, context) {
  if (existing.integrity !== localIntegrity) {
    throw new Error(
      `${context} ${spec}: registry integrity ${existing.integrity} does not match local tarball integrity ${localIntegrity}`,
    );
  }
  if (existing.provenancePredicateType !== PROVENANCE_PREDICATE_TYPE) {
    throw new Error(
      `${context} ${spec}: registry package is missing required SLSA provenance attestation (${PROVENANCE_PREDICATE_TYPE}), got ${existing.provenancePredicateType ?? "none"}`,
    );
  }
}

/**
 * Idempotently publishes a single npm package directory.
 *
 * - Prerelease versions (e.g. `0.0.0-dev`, `0.78.2-rc.1`) automatically pass `--tag next`
 *   because npm 11+ refuses to publish or dry-run prerelease versions under `latest`.
 * - Stable 0.x hotfixes use legacy-v0 to preserve latest for GA releases.
 * - In dry-run mode, runs `npm publish <dir> --dry-run --access public [--tag <tag>]`.
 * - In publish mode, compares the local packed tarball integrity AND SLSA provenance attestation
 *   with any already-published version on the registry:
 *   - Matching integrity + valid SLSA provenance: skips publication.
 *   - Mismatching integrity or missing provenance: throws loudly.
 *   - Not yet published: runs `npm publish <dir> --provenance --access public [--tag <tag>]`.
 *     If publish exits non-zero (e.g. Rekor 409 collision), re-queries registry `dist` and
 *     recovers only if BOTH integrity AND SLSA provenance attestation match.
 */
export function publishPackage(packageDir, { publish = false, run = defaultRun, log = console.log } = {}) {
  const manifestPath = path.join(packageDir, "package.json");
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  const spec = `${manifest.name}@${manifest.version}`;
  const tagArgs = publishTagArgs(manifest.version);

  if (!publish) {
    const res = run("npm", ["publish", packageDir, "--dry-run", "--access", "public", ...tagArgs]);
    if (res.status !== 0) {
      throw new Error(`npm publish --dry-run failed for ${spec} (exit ${res.status}): ${res.stderr.trim()}`);
    }
    return { status: "dry-run", spec };
  }

  const localIntegrity = computeLocalIntegrity(packageDir, run);
  const existing = queryPublishedDist(spec, run);
  if (existing !== null) {
    assertVerifiedPublishedDist(spec, existing, localIntegrity, "refusing to skip");
    log(`already published ${spec} with matching integrity (${localIntegrity}) and SLSA provenance; skipping`);
    return { status: "skipped", spec, integrity: localIntegrity };
  }

  const res = run("npm", ["publish", packageDir, "--provenance", "--access", "public", ...tagArgs]);
  if (res.status === 0) {
    log(`published ${spec} (${localIntegrity})`);
    return { status: "published", spec, integrity: localIntegrity };
  }

  // Re-check registry state in case npm uploaded the tarball before failing on a transparency-log
  // collision (e.g. Rekor 409 TLOG_CREATE_ENTRY_ERROR) or transient response error.
  const after = queryPublishedDist(spec, run);
  if (after !== null) {
    assertVerifiedPublishedDist(spec, after, localIntegrity, "refusing to recover");
    log(`recovered ${spec}: registry now holds matching integrity (${localIntegrity}) and SLSA provenance after publish error`);
    return { status: "recovered", spec, integrity: localIntegrity };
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
