import "./storage-signed-put/test-preload.mjs";

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { observe } from "./storage-rules-s9/observe.mjs";
import { XSVC_PLAN, XSVC_ROWS } from "./storage-rules-s9/plan-xsvc.mjs";
import { readXsvc } from "./storage-rules-s9/reading-xsvc.mjs";
import { createWorld } from "./storage-rules-s9/world.fake.mjs";

const project = "fireemu-oracle-query";
const bucket = "fireemu-oracle-query.firebasestorage.app";
const runId = "sr-0123abcd";
const baselineName = `projects/${project}/rulesets/22b746af-0000-4000-8000-000000000001`;
const target = { name: "production", bucket, project, rehearsal: true };
const owner = { authorization: "Bearer t", "x-goog-user-project": project };
const memoryOut = () => ({ journal() {}, save() {} });
const noSleep = async () => {};

// A world in which the v2 calls read an absent document (exists false, get null) and every other
// call errors: what the official emulator documents for rules_version 2.
const byId = Object.fromEntries(XSVC_ROWS.map((row) => [row.id, row]));
function documented(row) {
  const spec = byId[row.id];
  if (spec.control) return false;
  if (spec.role === "or-true") return true;
  if (spec.program !== "v2") return false;
  const isGet = spec.group === "v2-get-null";
  return spec.role === "x" ? isGet : !isGet;
}

async function run({ refuseSource, recordings, local = false } = {}) {
  const fake = createWorld({
    plan: XSVC_PLAN,
    project: local ? "demo-storage-xsvc" : project,
    bucket: local ? XSVC_PLAN.localBucket : bucket,
    baseline: local ? null : baselineName,
    lag: 0,
    allow: documented,
    ...(refuseSource ? { refuseSource } : {}),
  });
  const { report } = await observe({
    plan: XSVC_PLAN,
    target: local
      ? { name: "local", bucket: XSVC_PLAN.localBucket, origin: "http://127.0.0.1:9199" }
      : target,
    runId,
    baseline: local ? "local" : baselineName,
    deps: { net: fake.net, adminHeaders: () => owner, sleep: noSleep },
    out: memoryOut(),
    recordings,
  });
  return { ...fake, report };
}

const baselineRulesets = [
  `projects/${project}/rulesets/22b746af-0000-4000-8000-000000000001`,
  `projects/${project}/rulesets/d0abf7c6-0000-4000-8000-000000000002`,
];

describe("the xsvc family in the fake world", () => {
  it("runs both recordings with three rulesets each, with the request count the packet states, and leaves the sandbox as it found it", async () => {
    const { report, world } = await run();
    assert.equal(report.stopped, null);
    assert.equal(report.plan, "xsvc");
    assert.equal(report.closureReady, true, JSON.stringify(report.problems));
    assert.equal(report.requests, XSVC_PLAN.expectedRequests(2));
    assert.equal(report.requests, 336);
    assert.equal(report.rows.length, XSVC_ROWS.length * 2);
    assert.deepEqual(
      report.publications.filter((p) => p.program).map((p) => `${p.recording}/${p.program}`),
      ["1/v2", "1/v1", "1/bare", "2/v2", "2/v1", "2/bare"],
    );
    assert.equal(world.objects.size, 0);
    assert.deepEqual(world.release, { rulesetName: baselineName });
    assert.deepEqual([...world.rulesets.keys()].toSorted(), baselineRulesets);
    const reading = readXsvc(report.rows, XSVC_PLAN);
    assert.equal(reading.complete, true);
    assert.equal(reading.outcomes["v2-exists"], "false");
    assert.equal(reading.outcomes["v2-get-null"], "true");
    assert.equal(reading.outcomes["v1-exists"], "error");
    assert.equal(reading.outcomes["bare-getafter-null"], "error");
  });

  it("sends the v1 program without a rules_version line and the others with rules_version 2", async () => {
    const { world } = await run({ recordings: 1 });
    assert.equal(world.sources.length, 3);
    const [v2, v1, bare] = world.sources;
    assert.ok(v2.startsWith("rules_version = '2';\n"));
    assert.ok(bare.startsWith("rules_version = '2';\n"));
    assert.ok(v1.startsWith("service firebase.storage {\n"));
    assert.ok(v1.includes("firestore.exists(/databases/(default)/documents/storage-rules-xsvc/"));
  });

  it("records a refused v1 ruleset as a refused load, skips only its rows, reads the others and still cleans up", async () => {
    const { report, world } = await run({
      refuseSource: (source) => !source.startsWith("rules_version"),
    });
    assert.equal(report.stopped, null);
    assert.equal(report.closureReady, true, JSON.stringify(report.problems));
    assert.deepEqual(
      report.loads.map((load) => [load.recording, load.id, load.compiled, load.status]),
      [
        [1, "v1", false, 400],
        [2, "v1", false, 400],
      ],
    );
    assert.equal(report.loads[0].message, "Compilation failed");
    const v1Rows = report.rows.filter((row) => row.program === "v1");
    assert.equal(v1Rows.length, 14);
    assert.ok(v1Rows.every((row) => row.class === "not-evaluated"));
    const reading = readXsvc(report.rows, XSVC_PLAN);
    assert.deepEqual(reading.programs, { v2: "evaluated", v1: "refused", bare: "evaluated" });
    assert.equal(reading.outcomes["v1-exists"], "refused");
    assert.equal(reading.outcomes["v2-exists"], "false");
    assert.equal(reading.complete, true);
    assert.ok(report.requests < XSVC_PLAN.expectedRequests(2));
    assert.equal(world.objects.size, 0);
    assert.deepEqual(world.release, { rulesetName: baselineName });
    assert.deepEqual([...world.rulesets.keys()].toSorted(), baselineRulesets);
  });

  it("reads a local setRules refusal (the official emulator's answer to a rule it cannot load) as refused", async () => {
    const { report, world } = await run({
      local: true,
      refuseSource: (source) => source.includes("existsAfter("),
    });
    assert.equal(report.stopped, null, JSON.stringify(report.problems));
    assert.deepEqual(
      report.loads.map((load) => [load.recording, load.id, load.stage, load.compiled, load.status]),
      [
        [1, "bare", "released-program", false, 400],
        [2, "bare", "released-program", false, 400],
      ],
    );
    assert.equal(world.calls.filter((c) => new URL(c.url).pathname.startsWith("/v1/")).length, 0);
    const reading = readXsvc(report.rows, XSVC_PLAN);
    assert.deepEqual(reading.programs, { v2: "evaluated", v1: "evaluated", bare: "refused" });
    assert.equal(reading.outcomes["bare-getafter-null"], "refused");
    assert.equal(reading.outcomes["v1-exists"], "error");
  });
});
