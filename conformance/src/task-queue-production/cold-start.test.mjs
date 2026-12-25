import assert from "node:assert/strict";
import test from "node:test";
import { onInit } from "firebase-functions/v2/core";
import { onTaskDispatched } from "firebase-functions/v2/tasks";
import { tasks } from "firebase-functions/v1";
import { installTaskAuthEnvironment, runWithTaskAuth } from "../../../tools/runner-node/task-auth.mjs";

test("the first task keeps its identity when SDK initialization reads the emulator flag", async () => {
  process.env.FUNCTIONS_EMULATOR = "true";
  installTaskAuthEnvironment();
  const seen = [];
  onInit(() => { seen.push(process.env.FUNCTIONS_EMULATOR); });
  const handler = async request => {
    seen.push(request.auth?.uid, process.env.FUNCTIONS_EMULATOR);
    await new Promise(resolve => setTimeout(() => {
      seen.push(process.env.FUNCTIONS_EMULATOR);
      resolve();
    }, 1));
  };
  const headers = { "content-type": "application/json", authorization: "Bearer e30.eyJzdWIiOiJ0YXNrIn0." };
  const req = { method: "POST", headers, header: name => headers[name.toLowerCase()], body: { data: {} } };
  const res = { status(code) { assert.equal(code, 204); return this; }, end() {} };
  for (const fn of [onTaskDispatched(handler), tasks.taskQueue().onDispatch((data, context) => handler(context))]) {
    await runWithTaskAuth(() => fn(req, res));
  }
  assert.deepEqual(seen, ["true", "task", "true", "true", "task", "true", "true"]);
});
