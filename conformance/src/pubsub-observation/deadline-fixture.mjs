// Reads stream-deadline captures (capture-<run>.jsonl) and writes the reductions that
// deadline-judge.mjs compares, or judges a local capture against the committed production fixture.
// Offline: it reads the named files only.
//
//   node deadline-fixture.mjs production --capture <c1> --capture <c2> --out <file>
//   node deadline-fixture.mjs local --capture <c> --profile <name> --version <v> --out <file>
//   node deadline-fixture.mjs judge --capture <local capture>   (exit 1 on a problem)
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { judgeDeadline, reduceDeadlineCapture } from "./deadline-judge.mjs";

export const PRODUCTION_FIXTURE = new URL(
  "./fixtures/stream-deadline-production.json",
  import.meta.url,
);

/** The reduction of a capture file with its provenance. */
export function reduceCaptureFile(path, extra) {
  const bytes = readFileSync(path);
  const rows = bytes
    .toString("utf8")
    .split("\n")
    .filter((line) => line.trim())
    .map((line) => JSON.parse(line));
  const start = rows.find((row) => row.event === "run-start");
  if (!start) throw new Error(`${path}: no run-start row`);
  return {
    source: {
      ...extra,
      runId: start.runId,
      envelopeId: start.envelopeId,
      sourceHead: start.sourceHead,
      captureSha256: createHash("sha256").update(bytes).digest("hex"),
    },
    ...reduceDeadlineCapture(rows),
  };
}

function options(argv) {
  const found = { capture: [] };
  for (let index = 0; index < argv.length; index += 2) {
    const [key, value] = [argv[index], argv[index + 1]];
    if (!key?.startsWith("--") || value === undefined) throw new Error(`bad argument ${key}`);
    const name = key.slice(2);
    if (name === "capture") found.capture.push(value);
    else found[name] = value;
  }
  return found;
}

const write = (path, value) =>
  writeFileSync(path, `${JSON.stringify(value, null, 2)}\n`, { flag: "wx" });

export function main(argv) {
  const [command, ...rest] = argv;
  const opts = options(rest);
  if (command === "production") {
    if (opts.capture.length !== 2 || !opts.out)
      throw new Error("production needs two --capture and --out");
    write(opts.out, {
      schema: 1,
      recordings: opts.capture.map((path) =>
        reduceCaptureFile(path, { evidenceKind: "production" }),
      ),
    });
    return 0;
  }
  if (command === "local") {
    if (opts.capture.length !== 1 || !opts.out || !opts.profile || !opts.version)
      throw new Error("local needs --capture, --profile, --version and --out");
    write(opts.out, {
      schema: 1,
      ...reduceCaptureFile(opts.capture[0], {
        evidenceKind: "local",
        profile: opts.profile,
        version: opts.version,
      }),
    });
    return 0;
  }
  if (command === "judge") {
    if (opts.capture.length !== 1) throw new Error("judge needs one --capture");
    const production = JSON.parse(readFileSync(PRODUCTION_FIXTURE, "utf8"));
    const report = judgeDeadline(
      production.recordings,
      reduceCaptureFile(opts.capture[0], { evidenceKind: "local" }),
    );
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    return report.problems.length ? 1 : 0;
  }
  throw new Error("command is production, local or judge");
}

if (import.meta.url === `file://${process.argv[1]}`) process.exitCode = main(process.argv.slice(2));
