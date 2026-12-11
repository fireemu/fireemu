import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { auditStorageProbe, allowance } from "./storage-probe-audit.mjs";

function evidence() {
  const { project, firebaseTools, differences } = allowance;
  const { program } = differences[0];
  const other = Array.from({ length: 219 - differences.length }, (_, i) => {
    const id = "step-" + i;
    const body = { value: i };
    return i < 110 - differences.length ? { id, status: "parity", value: body } :
      { id, status: "documented-divergence", oracle: { value: "official" }, fireemu: body };
  });
  const targets = differences.map(({ step, official }) => ({ id: step, status: "parity", value: structuredClone(official) }));
  const matrix = {
    version: 1, recordedAgainst: { firebaseTools }, project,
    programs: [{ id: program, faults: [], steps: targets }, { id: "other", faults: [], steps: other }],
  };
  const observed = {
    project,
    programs: {
      [program]: { fault: null, order: targets.map(({ id }) => id),
        steps: Object.fromEntries(differences.map(({ step, rust }) => [step, structuredClone(rust)])) },
      other: { fault: null, order: other.map((row) => row.id),
        steps: Object.fromEntries(other.map((row) => [row.id, structuredClone(row.value ?? row.fireemu)])) },
    },
  };
  const log = `${differences.length} storage-probe failure(s):\n\n` + differences.map(({ program, step, official, rust }) =>
    `- ${program}#${step}: parity drift\n  matrix: ${JSON.stringify(official)}\n  run:    ${JSON.stringify(rust)}\n`).join("\n");
  return { matrix, observed, log, exitCode: 1 };
}

const table = readFileSync(new URL("../../verification/pict/storage-probe-bucket-audit.tsv", import.meta.url), "utf8");
for (const line of table.trim().split("\n").slice(1)) {
  const [corpus, observation, supervisor] = line.split("\t");
  test(line.replaceAll("\t", " "), () => {
    const e = evidence();
    if (corpus === "OtherValue") e.matrix.programs[0].steps[0].value.status = 403;
    if (observation === "OfficialValue") e.observed.programs[allowance.differences[0].program].steps[allowance.differences[0].step] = allowance.differences[0].official;
    if (observation === "OtherRow") e.observed.programs.other.steps["step-0"].value = -1;
    if (supervisor === "OtherExit") e.exitCode = 0;
    if (corpus === "Recorded" && observation === "RustMatch" && supervisor === "ExpectedFailure") {
      assert.equal(auditStorageProbe(e).checked, 219);
    } else {
      assert.throws(() => auditStorageProbe(e));
    }
  });
}

const remaining = {
  "different reviewed ACL result": (e) => {
    const { program, step } = allowance.differences.find((row) => row.step === "acl-insert");
    e.observed.programs[program].steps[step].status = 501;
  },
  "different subsequent metageneration": (e) => {
    const { program, step } = allowance.differences.find((row) => row.step === "signed-url-style-query");
    const headers = e.observed.programs[program].steps[step].headers;
    assert.equal(headers["x-goog-metadatageneration"], "2");
    headers["x-goog-metadatageneration"] = "1";
  },
  "different Rust body": (e) => { e.observed.programs[allowance.differences[0].program].steps[allowance.differences[0].step].body.name = "other"; },
  "unreported documented drift": (e) => { e.observed.programs.other.steps["step-109"].value = -1; },
  "missing program": (e) => { delete e.observed.programs.other; },
  "unexpected program": (e) => { e.observed.programs.new = { order: [], steps: {} }; },
  "missing step": (e) => { delete e.observed.programs.other.steps["step-0"]; },
  "unexpected step": (e) => { e.observed.programs.other.steps.new = {}; },
  "duplicate order entry": (e) => { e.observed.programs.other.order[1] = "step-0"; },
  "program fault": (e) => { e.observed.programs.other.fault = "crash"; },
  "debt classification": (e) => { e.matrix.programs[1].steps[0].status = "debt"; },
  "unexpected stock failure": (e) => { e.log += "\n- other#step-0: parity drift\n"; },
  "misleading stock output": (e) => { e.log = e.log.replace(allowance.differences[0].step, "other-step"); },
  "different official value in stock output": (e) => { e.log = e.log.replace('"status":404', '"status":500'); },
};
for (const [name, mutate] of Object.entries(remaining)) {
  test(name, () => {
    const e = evidence();
    mutate(e);
    assert.throws(() => auditStorageProbe(e));
  });
}
