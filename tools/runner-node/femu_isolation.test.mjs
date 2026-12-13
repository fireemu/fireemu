import test from "node:test";
import assert from "node:assert/strict";
import { RestartBudget, signature } from "./femu_isolation.mjs";

test("worker start delay and cooldown belong to one function", () => {
  const alpha = new RestartBudget();
  const beta = new RestartBudget();
  assert.deepEqual([0, 10, 110, 310, 710].map(ms => alpha.next(ms)), [0, 100, 200, 400, 800]);
  assert.throws(() => alpha.next(29999), /restart limit/);
  assert.equal(beta.next(29999), 0);
  assert.equal(alpha.next(30000), 0);
  assert.equal(alpha.next(30001), 100);
});

test("signature types reflect the trigger and SDK generation", () => {
  for (const type of ["http", "tasks", "blockingAuth", "schedule", "pubsub"]) {
    for (const generation of [1, 2]) {
      const expected = type === "pubsub" ? (generation === 1 ? "event" : "cloudevent") :
        type === "schedule" && generation === 1 ? "event" : "http";
      assert.equal(signature({ generation, trigger: { type } }), expected);
    }
  }
});
