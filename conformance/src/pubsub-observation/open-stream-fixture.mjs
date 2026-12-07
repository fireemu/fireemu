// Reads open-stream-redelivery captures (capture-<run>.jsonl) and writes the reductions that
// open-stream-judge.mjs reports, or reports a local capture beside a production fixture. The report
// gives ranges per condition only; it asserts no production rule. Offline: it reads the named
// files only.
//
//   node open-stream-fixture.mjs production --capture <c1> --capture <c2> --out <file>
//   node open-stream-fixture.mjs local --capture <c> --profile <name> --version <v> --out <file>
//   node open-stream-fixture.mjs report --fixture <production fixture> --capture <local capture>
//     (exit 1 when a recording is incomplete or missing)
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { reduceOpenStreamCapture, reportOpenStream } from "./open-stream-judge.mjs";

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
    ...reduceOpenStreamCapture(rows),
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

export function main(argv, print = (text) => process.stdout.write(text)) {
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
  if (command === "report") {
    if (opts.capture.length !== 1 || !opts.fixture)
      throw new Error("report needs --fixture and one --capture");
    const production = JSON.parse(readFileSync(opts.fixture, "utf8"));
    const report = {
      production: reportOpenStream(production.recordings),
      local: reportOpenStream([reduceCaptureFile(opts.capture[0], { evidenceKind: "local" })]),
    };
    print(`${JSON.stringify(report, null, 2)}\n`);
    return report.production.problems.length || report.local.problems.length ? 1 : 0;
  }
  throw new Error("command is production, local or report");
}

if (import.meta.url === `file://${process.argv[1]}`) process.exitCode = main(process.argv.slice(2));
