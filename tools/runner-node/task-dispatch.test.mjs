import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import http from "node:http";
import { syncBuiltinESMExports } from "node:module";
import test from "node:test";

test("task completion checks the effective deadline before accepting a response", async (t) => {
  let now = 10_000_000_000n;
  t.mock.method(process.hrtime, "bigint", () => now);
  let elapsed, status;
  // Inject 199 as a boundary status even though real HTTP treats it as non-final.
  t.mock.method(http, "request", (_options, accept) => {
    const request = new EventEmitter();
    request.destroy = (error) => request.emit("error", error);
    request.end = () => {
      const response = Object.assign(new EventEmitter(), { statusCode: status, resume() {} });
      accept(response);
      now += elapsed;
      response.emit("end");
    };
    return request;
  });
  syncBuiltinESMExports();
  t.after(() => {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  });
  const { invokeTask } = await import("./task-dispatch.mjs");
  const spec = { name: "work", region: "us-central1" };
  const event = { id: "job", body: "e30=", scheduleTime: "2026-01-01T00:00:00Z" };
  for (const taskTimeoutMs of [1000, 2000, null, undefined]) {
    const taskFunctionLimited = taskTimeoutMs === 1000;
    const msg = { event, taskStrict: true, dispatchDeadlineSeconds: "2", taskTimeoutMs, taskFunctionLimited };
    const invoke = () => invokeTask(spec, msg, 8080);
    elapsed = BigInt(taskTimeoutMs ?? 2000) * 1_000_000n - 1n;
    status = 200;
    assert.equal(await invoke(), 200);
    status = 299;
    assert.equal(await invoke(), 299);
    status = 199;
    await assert.rejects(invoke(), { taskStatus: status });
    status = 300;
    await assert.rejects(invoke(), { taskStatus: status });
    status = 204;
    elapsed++;
    await assert.rejects(invoke(), {
      message: taskFunctionLimited ? "task function execution timed out" : "task dispatch deadline exceeded",
      taskStatus: 504,
      taskTimedOut: true,
    });
  }
});
