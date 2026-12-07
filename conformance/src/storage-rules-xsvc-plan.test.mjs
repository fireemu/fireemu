import "./storage-signed-put/test-preload.mjs";

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, it } from "node:test";

import { LAUNCH_FAMILIES } from "./storage-rules-s9/deps.mjs";
import {
  GROUPS,
  PROGRAM_IDS,
  XSVC_PLAN,
  XSVC_ROWS,
  absentDocument,
  ruleSource,
} from "./storage-rules-s9/plan-xsvc.mjs";
import { PLANS, planFor, readingOf } from "./storage-rules-s9/run.mjs";
import { readXsvc, renderXsvc, trioOutcome } from "./storage-rules-s9/reading-xsvc.mjs";

const runId = "sr-0123abcd";
const P = XSVC_PLAN.recordingPrefix(runId, 1);
const D = `/databases/(default)/documents/storage-rules-xsvc/storage-rules-xsvc-${runId}-rec1`;

describe("the xsvc family plan", () => {
  it("is three released programs (rules_version 2, rules_version 1, bare calls), its own prefix and task", () => {
    assert.equal(XSVC_PLAN.id, "xsvc");
    assert.equal(XSVC_PLAN.taskId, "STORAGE-RULES-XSVC");
    assert.equal(XSVC_PLAN.prefixRoot, "storage-rules-xsvc");
    assert.deepEqual(PROGRAM_IDS, ["v2", "v1", "bare"]);
    assert.deepEqual(
      XSVC_PLAN.programs.map((p) => p.id),
      PROGRAM_IDS,
    );
    assert.deepEqual(XSVC_PLAN.loadOnly, []);
    assert.equal(P, `storage-rules-xsvc/${runId}/rec1`);
    assert.equal(absentDocument(P), D);
  });

  it("is a family the recorder and the launch flag know", () => {
    assert.equal(planFor("xsvc"), XSVC_PLAN);
    assert.equal(PLANS.xsvc, XSVC_PLAN);
    assert.ok(LAUNCH_FAMILIES.includes("xsvc"));
  });

  it("gives every call a trio: the expression, its negation and the expression || true", () => {
    for (const group of GROUPS) {
      const rows = XSVC_ROWS.filter((row) => row.group === group.id);
      assert.deepEqual(
        rows.map((row) => row.role),
        ["x", "not", "or-true"],
        group.id,
      );
      const [x, not, orTrue] = rows.map((row) => row.condition(P));
      assert.equal(not, `!(${x})`, group.id);
      assert.equal(orTrue, `${x} || true`, group.id);
    }
  });

  it("has exactly these calls per program, each on the run's absent document", () => {
    const byProgram = Object.fromEntries(
      PROGRAM_IDS.map((program) => [
        program,
        GROUPS.filter((g) => g.program === program).map((g) => g.expression(P)),
      ]),
    );
    const service = [`firestore.exists(${D})`, `firestore.get(${D}) == null`];
    assert.deepEqual(byProgram.v2, service);
    assert.deepEqual(byProgram.v1, service);
    assert.deepEqual(byProgram.bare, [
      `exists(${D})`,
      `get(${D}) == null`,
      `existsAfter(${D})`,
      `getAfter(${D}) == null`,
    ]);
  });

  it("has one false control per program and one object per row, all under the recording prefix", () => {
    for (const program of PROGRAM_IDS) {
      const controls = XSVC_ROWS.filter((row) => row.program === program && row.control);
      assert.deepEqual(
        controls.map((row) => [row.id, row.condition(P)]),
        [[`${program}-ctl-false`, "false"]],
      );
    }
    assert.equal(XSVC_ROWS.length, 3 + 3 * GROUPS.length);
    assert.equal(new Set(XSVC_ROWS.map((row) => row.id)).size, XSVC_ROWS.length);
    for (const id of Object.keys(XSVC_PLAN.objects))
      assert.ok(XSVC_PLAN.objectName(id, P).startsWith(`${P}/`), id);
    for (const row of XSVC_PLAN.rows) {
      assert.equal(row.op, "meta");
      assert.equal(XSVC_PLAN.objects[row.object].body, row.id);
      // A planning note only: the false control is planned to deny, the calls are the question.
      assert.equal(row.plan, row.control ? "deny" : "unknown", row.id);
      assert.equal(XSVC_PLAN.objectName(row.object, P), `${P}/${row.id}/x`);
    }
  });

  it("writes the rule sources exactly: v2 and bare declare rules_version 2, v1 declares none", () => {
    const v2 = ruleSource(P, "v2");
    const v1 = ruleSource(P, "v1");
    const bare = ruleSource(P, "bare");
    assert.ok(v2.startsWith("rules_version = '2';\nservice firebase.storage {\n"));
    assert.ok(bare.startsWith("rules_version = '2';\nservice firebase.storage {\n"));
    assert.ok(v1.startsWith("service firebase.storage {\n"));
    assert.ok(!v1.includes("rules_version"));
    // The two service programs differ only in the version line and in their own paths.
    assert.equal(
      v1,
      v2
        .replace("rules_version = '2';\n", "")
        .replaceAll(`${P}/v2-`, `${P}/v1-`)
        .replace(`${P}/mk/a`, `${P}/mk/b`),
    );
    assert.equal(
      v2,
      [
        "rules_version = '2';",
        "service firebase.storage {",
        "  match /b/{bucket}/o {",
        `    match /${P}/mk/a {`,
        "      allow read: if true;",
        "    }",
        `    match /${P}/v2-ctl-false/x {`,
        "      allow read: if false;",
        "    }",
        `    match /${P}/v2-exists/x {`,
        `      allow read: if firestore.exists(${D});`,
        "    }",
        `    match /${P}/v2-exists-not/x {`,
        `      allow read: if !(firestore.exists(${D}));`,
        "    }",
        `    match /${P}/v2-exists-or-true/x {`,
        `      allow read: if firestore.exists(${D}) || true;`,
        "    }",
        `    match /${P}/v2-get-null/x {`,
        `      allow read: if firestore.get(${D}) == null;`,
        "    }",
        `    match /${P}/v2-get-null-not/x {`,
        `      allow read: if !(firestore.get(${D}) == null);`,
        "    }",
        `    match /${P}/v2-get-null-or-true/x {`,
        `      allow read: if firestore.get(${D}) == null || true;`,
        "    }",
        "  }",
        "}",
        "",
      ].join("\n"),
    );
    assert.match(bare, /match \/storage-rules-xsvc\/sr-0123abcd\/rec1\/mk\/c \{/);
    for (const row of XSVC_ROWS.filter((r) => r.program === "bare"))
      assert.ok(bare.includes(`allow read: if ${row.condition(P)};`), row.id);
    assert.throws(() => ruleSource(P, "v3"), /unknown program/);
  });

  it("keeps the absent document per recording, so no recording can see another's", () => {
    const P2 = XSVC_PLAN.recordingPrefix(runId, 2);
    assert.notEqual(absentDocument(P), absentDocument(P2));
    assert.ok(ruleSource(P2, "v2").includes(absentDocument(P2)));
    assert.ok(!ruleSource(P2, "v2").includes(absentDocument(P)));
  });

  it("states its request counts: 30 objects per recording, three programs", () => {
    assert.equal(Object.keys(XSVC_PLAN.objects).length, 30);
    assert.equal(XSVC_PLAN.expectedRequests(), 336);
    assert.equal(XSVC_PLAN.staticBounds().total, 1148);
  });
});

const rowsOf = (classes, recordings = [1, 2], extra = {}) =>
  recordings.flatMap((recording) =>
    XSVC_PLAN.rows.map((row) => ({
      recording,
      id: row.id,
      program: row.program,
      class: classes[row.id] ?? "deny",
      ...extra[row.id],
    })),
  );

describe("the outcome of one trio", () => {
  const C = ["allow", "deny", "other", "unknown", "not-evaluated"];
  it("is read only from allow/deny, with || true as the in-force control, for every combination", () => {
    for (const x of C)
      for (const not of C)
        for (const orTrue of C) {
          const got = trioOutcome({ x, not, orTrue });
          const read = [x, not, orTrue].every((c) => c === "allow" || c === "deny");
          let want;
          if (!read) want = "unread";
          else if (orTrue === "deny") want = "controls-failed";
          else if (x === "allow" && not === "deny") want = "true";
          else if (x === "deny" && not === "allow") want = "false";
          else if (x === "deny" && not === "deny") want = "error";
          else want = "contradictory";
          assert.equal(got, want, `${x}/${not}/${orTrue}`);
        }
  });
});

describe("reading an xsvc run", () => {
  const working = {
    "v2-exists-not": "allow",
    "v2-exists-or-true": "allow",
    "v2-get-null": "allow",
    "v2-get-null-or-true": "allow",
  };
  for (const group of GROUPS.filter((g) => g.program !== "v2"))
    working[`${group.id}-or-true`] = "allow";

  it("reads a working v2 call and erroring v1 and bare calls", () => {
    const reading = readXsvc(rowsOf(working), XSVC_PLAN);
    assert.equal(reading.complete, true);
    assert.deepEqual(reading.programs, { v2: "evaluated", v1: "evaluated", bare: "evaluated" });
    assert.deepEqual(reading.outcomes, {
      "v2-exists": "false",
      "v2-get-null": "true",
      "v1-exists": "error",
      "v1-get-null": "error",
      "bare-exists": "error",
      "bare-get-null": "error",
      "bare-existsafter": "error",
      "bare-getafter-null": "error",
    });
  });

  it("reads a program whose ruleset was refused in every recording as refused, never as an error", () => {
    const extra = {};
    for (const row of XSVC_PLAN.rows.filter((r) => r.program === "v1"))
      extra[row.id] = { class: "not-evaluated", why: "ruleset refused at create" };
    const reading = readXsvc(rowsOf(working, [1, 2], extra), XSVC_PLAN);
    assert.equal(reading.programs.v1, "refused");
    assert.equal(reading.outcomes["v1-exists"], "refused");
    assert.equal(reading.outcomes["v1-get-null"], "refused");
    assert.equal(reading.outcomes["v2-exists"], "false");
    assert.equal(reading.complete, true);
  });

  it("treats a local setRules refusal and a release refusal as refused too", () => {
    for (const why of ["setRules answered 400", "release refused"]) {
      const extra = {};
      for (const row of XSVC_PLAN.rows.filter((r) => r.program === "bare"))
        extra[row.id] = { class: "not-evaluated", why };
      assert.equal(readXsvc(rowsOf(working, [1, 2], extra), XSVC_PLAN).programs.bare, "refused");
    }
  });

  it("reads as refused only a skipped row whose reason starts with a refusal", () => {
    for (const [cls, why] of [
      ["not-evaluated", "after ruleset refused at create"],
      ["deny", "ruleset refused at create"],
    ]) {
      const extra = {};
      for (const row of XSVC_PLAN.rows.filter((r) => r.program === "v1"))
        extra[row.id] = { class: cls, why };
      assert.equal(
        readXsvc(rowsOf(working, [1, 2], extra), XSVC_PLAN).programs.v1,
        "evaluated",
        `${cls}/${why}`,
      );
    }
  });

  it("does not read a program refused in one recording only, nor a row skipped for another reason", () => {
    const extra = {};
    for (const row of XSVC_PLAN.rows.filter((r) => r.program === "v1"))
      extra[row.id] = { class: "not-evaluated", why: "ruleset refused at create" };
    const half = [...rowsOf(working, [1], extra), ...rowsOf(working, [2])];
    const reading = readXsvc(half, XSVC_PLAN);
    assert.equal(reading.programs.v1, "disagree");
    assert.equal(reading.outcomes["v1-exists"], "disagree");
    assert.equal(reading.complete, false);
    const skipped = readXsvc(
      rowsOf(working, [1, 2], {
        "v2-exists": { class: "not-evaluated", why: "the object could not be created" },
      }),
      XSVC_PLAN,
    );
    assert.equal(skipped.outcomes["v2-exists"], "unread");
    assert.equal(skipped.complete, false);
  });

  it("reads a row the recordings answer differently as disagree, and a missing recording as unread", () => {
    const one = rowsOf(working).map((row) =>
      row.recording === 2 && row.id === "v2-exists-not" ? { ...row, class: "deny" } : row,
    );
    assert.equal(readXsvc(one, XSVC_PLAN).outcomes["v2-exists"], "disagree");
    const only1 = readXsvc(rowsOf(working, [1]), XSVC_PLAN);
    assert.equal(only1.complete, false);
    assert.equal(only1.outcomes["v2-exists"], "unread");
  });

  it("fails every call of a program whose false control allowed", () => {
    const reading = readXsvc(rowsOf({ ...working, "v2-ctl-false": "allow" }), XSVC_PLAN);
    assert.equal(reading.programs.v2, "controls-failed");
    assert.equal(reading.outcomes["v2-exists"], "controls-failed");
    assert.equal(reading.outcomes["v2-get-null"], "controls-failed");
    assert.equal(reading.outcomes["v1-exists"], "error");
  });

  it("renders one column per run", () => {
    const text = renderXsvc([
      { label: "official", reading: readXsvc(rowsOf(working), XSVC_PLAN) },
      { label: "production", reading: readXsvc(rowsOf({}), XSVC_PLAN) },
    ]);
    const lines = text.split("\n");
    assert.equal(lines[0], "call\tofficial\tproduction");
    assert.ok(lines.includes("v2-exists\tfalse\tcontrols-failed"));
    assert.ok(lines.includes("program v1\tevaluated\tevaluated"));
  });

  it("puts the reading into the report of an xsvc run", () => {
    const got = readingOf(XSVC_PLAN, { rows: rowsOf(working) });
    assert.equal(got.reading.outcomes["v2-exists"], "false");
    assert.equal(got.reading.complete, true);
  });

  it("prints the table of several runs from their results, with the refused loads", () => {
    const scratch = mkdtempSync(join(tmpdir(), "xsvc-table-"));
    after(() => rmSync(scratch, { recursive: true, force: true }));
    const write = (name, rows, loads) => {
      const dir = join(scratch, name);
      mkdirSync(dir);
      writeFileSync(join(dir, "results.json"), JSON.stringify({ rows, loads }));
      return dir;
    };
    const extra = {};
    for (const row of XSVC_PLAN.rows.filter((r) => r.program === "v1"))
      extra[row.id] = { class: "not-evaluated", why: "ruleset refused at create" };
    const refusedLoads = [1, 2].map((recording) => ({
      recording,
      id: "v1",
      stage: "released-program",
      compiled: false,
      status: 400,
    }));
    const a = write("a", rowsOf(working), []);
    const b = write("b", rowsOf(working, [1, 2], extra), refusedLoads);
    const c = write("c", rowsOf(working, [1]), []);
    const run = new URL("./storage-rules-s9/run.mjs", import.meta.url).pathname;
    const out = spawnSync(
      process.execPath,
      [run, "table", "--plan", "xsvc", "--run", `a=${a}`, "--run", `b=${b}`, "--run", `c=${c}`],
      { encoding: "utf8", env: { PATH: process.env.PATH } },
    );
    assert.equal(out.status, 0, out.stderr);
    const lines = out.stdout.split("\n");
    assert.equal(lines[0], "call\ta\tb\tc");
    assert.ok(lines.includes("program v1\tevaluated\trefused\tevaluated"), out.stdout);
    // A run with one recording is read as one recording, not as a run missing its second.
    assert.ok(lines.includes("v2-exists\tfalse\tfalse\tfalse"), out.stdout);
    assert.ok(lines.includes("v1-exists\terror\trefused\terror"), out.stdout);
    assert.ok(out.stdout.includes("\nload\ta\tb\tc\nv1\t-\trefused/400\t-"), out.stdout);
  });
});
