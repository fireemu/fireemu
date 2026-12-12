import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { auditStorageProbe, allowance } from "./storage-probe-audit.mjs";

function evidence() {
  const { project, firebaseTools, differences } = allowance;
  const other = Array.from({ length: 219 - differences.length }, (_, i) => {
    const id = "step-" + i;
    const body = { value: i };
    return i < 110 - differences.length ? { id, status: "parity", value: body } :
      { id, status: "documented-divergence", oracle: { value: "official" }, fireemu: body };
  });
  const matrix = { version: 1, recordedAgainst: { firebaseTools }, project, programs: [] };
  const observed = { project, programs: {} };
  let log = "5 storage-probe failure(s):\n\n";
  for (const program of ["gcs-unsupported-surface", "triggers"]) {
    const steps = [];
    const actual = { fault: null, order: [], steps: {} };
    for (const row of differences.filter((row) => row.program === program)) {
      const { step: id, status, documents, official, fireemu, rust } = structuredClone(row);
      log += `- ${program}#${id}: `;
      if (program === "triggers") {
        steps.push({ id, status, documents, oracle: official, fireemu });
        log += `documented divergence drifted from its recorded fireemu value\n  documents: ${documents}\n  matrix: ${JSON.stringify(fireemu)}\n`;
      } else {
        steps.push({ id, status, value: official });
        log += `parity drift\n  matrix: ${JSON.stringify(official)}\n`;
      }
      log += `  run:    ${JSON.stringify(rust)}\n\n`;
      actual.order.push(id);
      actual.steps[id] = rust;
    }
    matrix.programs.push({ id: program, faults: [], steps });
    observed.programs[program] = actual;
  }
  matrix.programs.push({ id: "other", faults: [], steps: other });
  observed.programs.other = { fault: null, order: other.map((row) => row.id),
    steps: Object.fromEntries(other.map((row) => [row.id, structuredClone(row.value ?? row.fireemu)])) };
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
  "debt classification": (e) => { e.matrix.programs.at(-1).steps[0].status = "debt"; },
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

const triggers = readFileSync(new URL("../../verification/pict/storage-audit.tsv", import.meta.url), "utf8");
for (const line of triggers.trim().split("\n").slice(1)) {
  const [write, api, source, change] = line.split("\t");
  test(line.replaceAll("\t", " "), () => {
    const e = evidence();
    const id = write === "Upload" ? "finalize-on-firebase-media-upload" : "finalize-on-overwrite";
    const recorded = e.observed.programs.triggers.steps[id];
    const payload = source === "Observed" ? recorded : structuredClone(recorded);
    const events = payload.events;
    assert.equal(events.length, write === "Upload" ? 2 : 4);
    const i = events.findIndex((event) => event.api === api.toLowerCase());
    assert.notEqual(i, -1);
    assert.match(events[i].eventType ?? events[i].type, write === "Upload" ? /\.finalized?$/ : /\.deleted?$/);
    assert.equal(events[i].data.contentDisposition, "inline; filename*=utf-8''doc.txt");
    if (change === "Omit") events.splice(i, 1);
    if (change === "Duplicate") events.push(events[i]);
    if (change === "Disposition") delete events[i].data.contentDisposition;
    if (change === "Digest") events[i].data.crc32c = "changed";
    if (source === "Log") e.log = e.log.replace(JSON.stringify(recorded), JSON.stringify(payload));
    if (change === "None") {
      assert.deepEqual(auditStorageProbe(e), { checked: 219, recordedMatches: 214, reviewed: 5 });
    } else {
      assert.throws(() => auditStorageProbe(e), /reviewed Rust response|stock storage probe reported different values/);
    }
  });
}

const invalidEvidence = {
  "changed trigger authority": (e, step) => { step.documents += " changed"; },
  "changed trigger classification": (e, step) => { step.status = "parity"; },
  "changed trigger oracle": (e, step) => { step.oracle.events.pop(); },
  "changed recorded fireemu events": (e, step) => { step.fireemu.events.pop(); },
  "old recorded events as current result": (e, step) => { e.observed.programs.triggers.steps[step.id] = step.fireemu; },
  "missing new generation finalize": (e) => { e.observed.programs.triggers.steps["finalize-on-overwrite"].events.pop(); },
  "wrong trigger authority in log": (e) => { e.log = e.log.replace("FN-EVT-1", "FN-EVT-2"); },
  "misclassified trigger in log": (e) => { e.log = e.log.replace(/documented divergence.*\n  documents: .*/, "parity drift"); },
  "missing trigger authority in log": (e) => { e.log = e.log.replace(/  documents: .*\n/, ""); },
  "wrong recorded payload in log": (e, step) => { e.log = e.log.replace(JSON.stringify(step.fireemu), "{}"); },
  "wrong summary count": (e) => { e.log = e.log.replace("5 storage", "3 storage"); },
  "duplicate trigger in log": (e) => { e.log = e.log.replace("finalize-on-overwrite", "finalize-on-firebase-media-upload"); },
};
for (const [name, mutate] of Object.entries(invalidEvidence)) {
  test(name, () => {
    const e = evidence();
    mutate(e, e.matrix.programs.find(({ id }) => id === "triggers").steps[0]);
    assert.throws(() => auditStorageProbe(e));
  });
}
