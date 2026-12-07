import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { validateCorpus } from "./fs-query-index/harness.mjs";
import { LANES } from "./fs-query-index/lanes.mjs";
import { LANE_ID, PROGRAMS } from "./fs-query-name-operand/corpus.mjs";

const SCALAR = [
  "EQUAL",
  "NOT_EQUAL",
  "LESS_THAN",
  "LESS_THAN_OR_EQUAL",
  "GREATER_THAN",
  "GREATER_THAN_OR_EQUAL",
];
const steps = PROGRAMS.flatMap((program) => program.steps);
const filterOf = (step) => step.body.structuredQuery.where.fieldFilter;

test("the lane records with the base lane's request layer, database and indexes", () => {
  const lane = LANES[LANE_ID];
  const base = LANES["fs-query-index"];
  assert.equal(lane.taskId, "FS-QUERY-NAME-OPERAND");
  assert.equal(lane.indexes, base.indexes);
  assert.equal(lane.localConfig, base.localConfig);
  assert.equal(lane.harness, base.harness);
  assert.equal(lane.database, undefined);
  assert.notEqual(lane.fixture, base.fixture);
});

test("the corpus is one program of 48 reviewed runQuery steps", () => {
  assert.equal(PROGRAMS.length, 1);
  assert.equal(validateCorpus(PROGRAMS, LANE_ID), 48);
  assert.ok(steps.every((step) => step.rpc === "runQuery"));
  assert.deepEqual(
    PROGRAMS[0].seed.map(([path]) => path),
    ["qna/d1", "qna/d2", "qna/d3"],
  );
});

test("every step filters __name__ in the seeded collection and nothing else", () => {
  for (const step of steps) {
    const { structuredQuery } = step.body;
    assert.deepEqual(structuredQuery.from, [{ collectionId: "qna" }], step.id);
    assert.equal(filterOf(step).field.fieldPath, "__name__", step.id);
  }
});

test("each single-value operator meets a reference and the five array shapes", () => {
  for (const op of SCALAR) {
    const rest = steps.filter((step) => filterOf(step).op === op && step.transport !== "grpc");
    const ordered = rest.filter((step) => step.body.structuredQuery.orderBy);
    const values = ordered.map((step) => filterOf(step).value);
    assert.equal(values.filter((value) => "referenceValue" in value).length, 1, op);
    const arrays = values.filter((value) => "arrayValue" in value).map((v) => v.arrayValue);
    assert.equal(arrays.length, 5, op);
    assert.equal(arrays.filter((a) => a.values === undefined).length, 1, `${op} empty`);
    assert.equal(arrays.filter((a) => a.values?.length === 2).length, 1, `${op} two`);
    assert.equal(arrays.filter((a) => a.values?.[0]?.integerValue).length, 1, `${op} int`);
    assert.equal(arrays.filter((a) => a.values?.[0]?.arrayValue).length, 1, `${op} nested`);
    assert.equal(
      arrays.filter((a) => a.values?.length === 1 && a.values[0].referenceValue).length,
      1,
      `${op} one reference`,
    );
  }
});

test("the array operators are controls with arrays of references only", () => {
  for (const op of ["IN", "NOT_IN", "ARRAY_CONTAINS", "ARRAY_CONTAINS_ANY"]) {
    const rows = steps.filter((step) => filterOf(step).op === op);
    assert.equal(rows.length, 2, op);
    for (const row of rows)
      assert.ok(
        row.body.structuredQuery.where.fieldFilter.value.arrayValue.values.every(
          (v) => v.referenceValue,
        ),
      );
  }
});

test("two shapes repeat without an order and over gRPC", () => {
  const ids = steps.map((step) => step.id);
  for (const id of [
    "eq-one-ref-unordered",
    "lt-one-ref-unordered",
    "eq-one-ref-grpc",
    "lt-one-ref-grpc",
  ])
    assert.ok(ids.includes(id), id);
  assert.equal(steps.filter((step) => step.transport === "grpc").length, 2);
  const unordered = steps.filter((step) => !step.body.structuredQuery.orderBy);
  assert.deepEqual(
    unordered.map((step) => step.id),
    ["eq-one-ref-unordered", "lt-one-ref-unordered"],
  );
});

test("the corpus names no project, number or host", () => {
  const text = readFileSync(new URL("./fs-query-name-operand/corpus.mjs", import.meta.url), "utf8");
  assert.doesNotMatch(text, /fireemu-oracle|googleapis|\d{9,}/);
});
