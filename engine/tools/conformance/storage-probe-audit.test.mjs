import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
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
  "changed schema version": (e) => { e.matrix.version++; },
  "changed tools version": (e) => { e.matrix.recordedAgainst.firebaseTools = "different"; },
  "changed matrix project": (e) => { e.matrix.project += "-other"; },
  "changed observed project": (e) => { e.observed.project += "-other"; },
  "faulted recording": (e) => { e.matrix.programs[0].faults.push("fault"); },
  "duplicate summary line": (e) => { e.log += "5 storage-probe failure(s):\n"; },
  "misclassified parity row": (e) => { e.matrix.programs[0].steps[0].status = "debt"; },
  "debt row retaining its recorded payload": (e) => { e.matrix.programs.at(-1).steps.at(-1).status = "debt"; },
  "incomplete corpus with matching step inventory": (e) => {
    const { id } = e.matrix.programs.at(-1).steps.pop();
    e.observed.programs.other.order.pop();
    delete e.observed.programs.other.steps[id];
  },
  "renamed reviewed row at the same coverage count": (e) => {
    const step = e.matrix.programs[0].steps[0];
    const actual = e.observed.programs[e.matrix.programs[0].id];
    delete actual.steps[step.id];
    step.id = actual.order[0] = "renamed";
    actual.steps[step.id] = step.value;
  },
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

test("checking the step inventory preserves the recorded order", () => {
  const e = evidence();
  const before = structuredClone(e.observed);
  auditStorageProbe(e);
  assert.deepEqual(e.observed, before);
});

test("import without a script argument has no side effects", () => {
  const url = new URL("./storage-probe-audit.mjs", import.meta.url);
  const result = spawnSync(process.execPath, ["--input-type=module", "-e", `import "${url}"`], { encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, "");
});

test("the audit CLI pins the matrix and emulator profile and records its evidence", (t) => {
  const folder = mkdtempSync(join(tmpdir(), "storage-audit-"));
  t.after(() => rmSync(folder, { recursive: true, force: true }));
  const save = (file, data) => writeFileSync(join(folder, file), JSON.stringify(data));
  const { matrix, observed, log } = evidence();
  const matrixSha256 = createHash("sha256").update(JSON.stringify(matrix)).digest("hex");
  const fixture = { ...allowance, matrixSha256 };
  const config = { schemaVersion: 1, profile: "emulator" };
  const script = "storage-probe-audit.mjs";
  copyFileSync(new URL(script, import.meta.url), join(folder, script));
  save("storage-probe-reviewed-differences.json", fixture);
  save("storage-matrix.json", matrix);
  save("observed.json", observed);
  writeFileSync(join(folder, "stock.log"), log);
  function run(profile) {
    save("storage-probe.fireemu.json", profile);
    return spawnSync(process.execPath, [script, folder, "1"], { cwd: folder, encoding: "utf8" });
  }
  const result = run(config);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /219 checks, 214 unchanged expectations, 5 reviewed Rust matches/);
  assert.match(result.stdout, /finalize-on-overwrite: Rust 4 events, recorded fireemu 2, official recording 2/);
  assert.match(result.stdout, /metageneration Rust 2, official 1/);
  assert.doesNotMatch(result.stdout, /undefined/);
  assert.deepEqual(JSON.parse(readFileSync(join(folder, "result.json"), "utf8")),
    { checked: 219, recordedMatches: 214, reviewed: 5, stockExit: 1, allowance: fixture });
  for (const bad of [{ ...config, profile: "other" }, { ...config, schemaVersion: 2 }]) {
    const failure = run(bad);
    assert.equal(failure.status, 1);
    assert.match(failure.stderr, /unexpected storage probe profile/);
  }
  save("storage-matrix.json", { ...matrix, extra: true });
  const failure = run(config);
  assert.equal(failure.status, 1);
  assert.match(failure.stderr, /official storage matrix differs/);
});
