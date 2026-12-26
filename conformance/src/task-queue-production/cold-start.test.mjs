import "./record/isolation.mjs";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { onInit } from "firebase-functions/v2/core";
import { onTaskDispatched } from "firebase-functions/v2/tasks";
import { tasks } from "firebase-functions/v1";
import {
  installTaskAuthEnvironment,
  runWithTaskAuth,
} from "../../../tools/runner-node/task-auth.mjs";

test("the first task keeps its identity when SDK initialization reads the emulator flag", async (t) => {
  process.env.FUNCTIONS_EMULATOR = "true";
  installTaskAuthEnvironment();
  const seen = [];
  const dir = mkdtempSync(join(tmpdir(), "task-init-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const require = createRequire(import.meta.url);
  writeFileSync(join(dir, "outer.cjs"), 'module.exports = require("./inner.cjs");');
  writeFileSync(join(dir, "inner.cjs"), "module.exports = process.env.FUNCTIONS_EMULATOR;");
  onInit(async () => {
    seen.push(process.env.FUNCTIONS_EMULATOR, require(join(dir, "outer.cjs")));
    seen.push(
      await new Promise((resolve) => setTimeout(() => resolve(process.env.FUNCTIONS_EMULATOR), 1)),
    );
  });
  const handler = async (request) => {
    seen.push(request.auth?.uid, process.env.FUNCTIONS_EMULATOR);
    await new Promise((resolve) =>
      setTimeout(() => {
        seen.push(process.env.FUNCTIONS_EMULATOR);
        resolve();
      }, 1),
    );
  };
  const headers = {
    "content-type": "application/json",
    authorization: "Bearer e30.eyJzdWIiOiJ0YXNrIn0.",
  };
  const req = {
    method: "POST",
    headers,
    header: (name) => headers[name.toLowerCase()],
    body: { data: {} },
  };
  const res = {
    status(code) {
      assert.equal(code, 204);
      return this;
    },
    end() {},
  };
  for (const fn of [
    onTaskDispatched(handler),
    tasks.taskQueue().onDispatch((data, context) => handler(context)),
  ]) {
    await runWithTaskAuth(() => fn(req, res));
  }
  assert.deepEqual(seen, ["true", "true", "true", "task", "true", "true", "task", "true", "true"]);
});
