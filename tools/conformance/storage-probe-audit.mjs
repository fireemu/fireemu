import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { isDeepStrictEqual } from "node:util";

const parseFile = (file) => JSON.parse(readFileSync(file, "utf8"));
export const allowance = parseFile(new URL("./storage-probe-reviewed-differences.json", import.meta.url));
const keyOf = ({ program, step }) => `${program}#${step}`;
const differences = new Map(allowance.differences.map((row) => [keyOf(row), row]));

function requireMatch(condition, message) {
  if (!condition) throw new Error(message);
}

function sameIds(actual, expected) {
  return isDeepStrictEqual([...actual].sort(), [...expected].sort());
}

function requireStockDifference(log, exitCode) {
  requireMatch(exitCode === 1, `unexpected stock storage probe exit ${exitCode}`);
  const summaries = [...log.matchAll(/^(\d+) storage-probe failure\(s\):$/gm)];
  const markers = [...log.matchAll(/^- (.+)$/gm)];
  const rows = [...log.matchAll(/^- (.+): (?:parity drift|documented divergence drifted from its recorded fireemu value\n  documents: (.+))\n  matrix: (.+)\n  run:    (.+)$/gm)];
  requireMatch(summaries.length === 1 && Number(summaries[0][1]) === differences.size &&
    markers.length === differences.size && sameIds(rows.map((row) => row[1]), differences.keys()),
  "stock storage probe did not report exactly the reviewed differences");
  for (const [, key, documents, recorded, observed] of rows) {
    const expected = differences.get(key);
    const documented = expected.status === "documented-divergence";
    requireMatch(documents === expected.documents &&
      isDeepStrictEqual(JSON.parse(recorded), documented ? expected.fireemu : expected.official) &&
      isDeepStrictEqual(JSON.parse(observed), expected.rust), `stock storage probe reported different values: ${key}`);
  }
}

export function auditStorageProbe({ matrix, observed, log, exitCode }) {
  requireStockDifference(log, exitCode);
  requireMatch(matrix.version === 1 && matrix.recordedAgainst.firebaseTools === allowance.firebaseTools &&
    matrix.project === allowance.project && observed.project === allowance.project, "unexpected storage probe schema or project");
  requireMatch(sameIds(Object.keys(observed.programs), matrix.programs.map((program) => program.id)),
    "storage probe program inventory changed");

  let checked = 0;
  let reviewed = 0;
  for (const program of matrix.programs) {
    const actual = observed.programs[program.id];
    requireMatch(program.faults.length === 0 && !actual.fault, `storage probe fault: ${program.id}`);
    const steps = program.steps.map((step) => step.id);
    requireMatch(sameIds(Object.keys(actual.steps), steps) && sameIds(actual.order, steps),
      `storage probe step inventory changed: ${program.id}`);
    for (const step of program.steps) {
      const key = `${program.id}#${step.id}`;
      const value = actual.steps[step.id];
      const difference = differences.get(key);
      if (difference) {
        requireMatch(step.status === difference.status, `reviewed storage classification changed: ${key}`);
        if (step.status === "documented-divergence") {
          requireMatch(step.documents === difference.documents && isDeepStrictEqual(step.fireemu, difference.fireemu),
            `documented storage divergence changed: ${key}`);
          requireMatch(isDeepStrictEqual(step.oracle, difference.official), `official storage recording changed: ${key}`);
        } else {
          requireMatch(isDeepStrictEqual(step.value, difference.official), `official storage recording changed: ${key}`);
        }
        requireMatch(isDeepStrictEqual(value, difference.rust), `storage probe differs from the reviewed Rust response: ${key}`);
        reviewed++;
      } else {
        requireMatch(step.status === "parity" || step.status === "documented-divergence", `unclassified step: ${key}`);
        const expected = step.status === "parity" ? step.value : step.fireemu;
        requireMatch(isDeepStrictEqual(value, expected), `unexpected storage probe difference: ${key}`);
      }
      checked++;
    }
  }
  requireMatch(checked === 219 && reviewed === differences.size, "storage probe coverage changed");
  return { checked, recordedMatches: checked - reviewed, reviewed };
}

function main([directory, code]) {
  const files = (name) => `${directory}/${name}`;
  const matrix = readFileSync(files("storage-matrix.json"));
  requireMatch(createHash("sha256").update(matrix).digest("hex") === allowance.matrixSha256,
    "official storage matrix differs from the reviewed corpus");
  const config = parseFile(files("storage-probe.fireemu.json"));
  requireMatch(config.schemaVersion === 1 && config.profile === "emulator", "unexpected storage probe profile");
  const result = auditStorageProbe({
    matrix: JSON.parse(matrix), observed: parseFile(files("observed.json")),
    log: readFileSync(files("stock.log"), "utf8"), exitCode: Number(code),
  });
  writeFileSync(files("result.json"), JSON.stringify({ ...result, stockExit: Number(code), allowance }, null, 2) + "\n");
  console.log(`storage-probe ok: ${result.checked} checks, ${result.recordedMatches} unchanged expectations, ${result.reviewed} reviewed Rust matches against differing official recordings`);
  for (const row of differences.values()) {
    if (row.status === "documented-divergence") {
      console.log(`  ${keyOf(row)}: Rust ${row.rust.events.length} events, recorded fireemu ${row.fireemu.events.length}, official recording ${row.official.events.length}`);
      continue;
    }
    const rustMeta = row.rust.headers["x-goog-metadatageneration"];
    const officialMeta = row.official.headers["x-goog-metadatageneration"];
    const metadata = rustMeta === officialMeta ? "" : `, metageneration Rust ${rustMeta}, official ${officialMeta}`;
    console.log(`  ${keyOf(row)}: Rust ${row.rust.status}, official recording ${row.official.status}${metadata}`);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    main(process.argv.slice(2));
  } catch (error) {
    console.error(`storage-probe audit failed: ${error.message}`);
    process.exitCode = 1;
  }
}
