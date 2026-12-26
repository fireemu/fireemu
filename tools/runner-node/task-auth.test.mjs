import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import test from "node:test";
import { TASK_IDENTITY_HEADER, takeTaskIdentityMarker, installTaskAuthEnvironment, runWithTaskAuth } from "./task-auth.mjs";

const target = () => ({ env: { FUNCTIONS_EMULATOR: "true", OTHER: "1" } });

test("takes only the exact marker and removes all raw copies", () => {
  for (const value of ["1", "true", "1, 1", "", undefined]) {
    const req = { headersDistinct: { [TASK_IDENTITY_HEADER]: [value] }, headers: { [TASK_IDENTITY_HEADER]: value }, rawHeaders: ["Other", "x", "X-Fireemu-Task-Identity", "1", TASK_IDENTITY_HEADER, "1"] };
    assert.equal(takeTaskIdentityMarker(req), value === "1");
    assert.equal(TASK_IDENTITY_HEADER in req.headers, false);
    assert.deepEqual(req.headersDistinct, {});
    assert.deepEqual(req.rawHeaders, ["Other", "x"]);
  }
  for (const rawHeaders of [undefined, null, "bad"]) {
    assert.equal(takeTaskIdentityMarker({ headers: {}, rawHeaders }), false);
  }
});

const sdkRead = (sdk, key = "FUNCTIONS_EMULATOR", suffix = "") => Function("env", `return env[${JSON.stringify(key)}];\n//# sourceURL=/node_modules/firebase-functions/lib/${sdk}/providers/tasks.js${suffix}`);
test("a cached CommonJS provider keeps the flag visible before the first SDK frame", (t) => {
  const { cache } = createRequire(import.meta.url);
  const provider = "/fixture/node_modules/firebase-functions/lib/common/providers/tasks.js";
  cache[provider] = { exports: {} };
  t.after(() => { delete cache[provider]; });
  const fake = target();
  installTaskAuthEnvironment(fake);
  runWithTaskAuth(() => {
    assert.equal(fake.env.FUNCTIONS_EMULATOR, "true");
    assert.equal(sdkRead("common")(fake.env), undefined);
  });
});

test("an ESM SDK frame keeps the provider check pending across an onInit timer", async () => {
  const fake = target();
  installTaskAuthEnvironment(fake);
  const init = Function("user", "return user();\n//# sourceURL=/node_modules/firebase-functions/lib/esm/common/onInit.mjs");
  const provider = Function("env", "return env.FUNCTIONS_EMULATOR;\n//# sourceURL=/node_modules/firebase-functions/lib/esm/common/providers/tasks.mjs");
  await runWithTaskAuth(async () => {
    assert.equal(init(() => fake.env.FUNCTIONS_EMULATOR), "true");
    const timer = await new Promise(resolve => setTimeout(() => resolve(fake.env.FUNCTIONS_EMULATOR), 1));
    assert.equal(timer, "true");
    assert.equal(provider(fake.env), undefined);
    assert.equal(provider(fake.env), "true");
  });
});

test("onInit reads cannot consume the provider check", async () => {
  const fake = target();
  installTaskAuthEnvironment(fake, { hasUnbundledSdk: true });
  for (const sdk of ["common", "v1", "v2"]) for (const reads of [0, 1, 5]) for (const pause of [false, true]) {
    await runWithTaskAuth(async function initCallback() {
      for (let i = 0; i < reads; i++) assert.equal(fake.env.FUNCTIONS_EMULATOR, "true");
      if (pause) await Promise.resolve();
      assert.equal(sdkRead(sdk, "OTHER")(fake.env), "1");
      assert.equal(sdkRead(sdk, "FUNCTIONS_EMULATOR", ":1:2-user")(fake.env), "true");
      assert.equal(sdkRead(sdk)(fake.env), undefined);
      assert.equal(sdkRead(sdk)(fake.env), "true");
      assert.equal(fake.env.FUNCTIONS_EMULATOR, "true");
    });
  }
});

test("only the first provider get is hidden, including across awaits and timers", async () => {
  const fake = target();
  installTaskAuthEnvironment(fake, { hasUnbundledSdk: true });
  assert.equal(fake.env.FUNCTIONS_EMULATOR, "true");
  await runWithTaskAuth(async () => {
    assert.equal("FUNCTIONS_EMULATOR" in fake.env, true);
    assert.ok(Object.keys(fake.env).includes("FUNCTIONS_EMULATOR"));
    assert.equal(Object.getOwnPropertyDescriptor(fake.env, "FUNCTIONS_EMULATOR").value, "true");
    assert.equal(fake.env.OTHER, "1");
    assert.equal(fake.env[Symbol.toStringTag], undefined);
    assert.equal(sdkRead("common")(fake.env), undefined);
    assert.equal(fake.env.FUNCTIONS_EMULATOR, "true");
    await Promise.resolve();
    assert.equal(fake.env.FUNCTIONS_EMULATOR, "true");
    const timer = await new Promise(resolve => setTimeout(() => resolve(fake.env.FUNCTIONS_EMULATOR), 1));
    assert.equal(timer, "true");
  });
  assert.equal(fake.env.FUNCTIONS_EMULATOR, "true");
});

test("concurrent scopes consume independent reads while a sibling sees the flag", async () => {
  const fake = target();
  installTaskAuthEnvironment(fake, { hasUnbundledSdk: true });
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  const run = () => runWithTaskAuth(async () => {
    await gate;
    return [sdkRead("common")(fake.env), fake.env.FUNCTIONS_EMULATOR];
  });
  const a = run(), b = run();
  assert.equal(fake.env.FUNCTIONS_EMULATOR, "true");
  release();
  assert.deepEqual(await Promise.all([a, b]), [[undefined, "true"], [undefined, "true"]]);
  assert.equal(fake.env.FUNCTIONS_EMULATOR, "true");
});

test("writes and deletes go to the real environment, and installing twice changes nothing", () => {
  const fake = target();
  const real = fake.env;
  installTaskAuthEnvironment(fake, { hasUnbundledSdk: true });
  const view = fake.env;
  installTaskAuthEnvironment(fake, { hasUnbundledSdk: true });
  assert.equal(fake.env, view);
  fake.env.NEW = "x";
  assert.equal(real.NEW, "x");
  delete fake.env.NEW;
  assert.equal("NEW" in real, false);
  fake.env.FUNCTIONS_EMULATOR = "false";
  assert.equal(real.FUNCTIONS_EMULATOR, "false");
});

test("on the real process.env writes, deletes and children still work, and the flag is hidden only in a scope", () => {
  const script = `
    import("${new URL("./task-auth.mjs", import.meta.url).href}").then(async (m) => {
      process.env.FUNCTIONS_EMULATOR = "true";
      m.installTaskAuthEnvironment();
      process.env.FUNCTION_TARGET = "t";
      process.env.K_SERVICE = "s";
      delete process.env.FUNCTION_TARGET;
      Object.defineProperty(process.env, "VIA_DEFINE", { value: "d", enumerable: true, configurable: true, writable: true });
      const outside = process.env.FUNCTIONS_EMULATOR;
      const inside = await m.runWithTaskAuth(async () => process.env.FUNCTIONS_EMULATOR);
      const child = (await import("node:child_process")).spawnSync(process.execPath, ["-e", "process.stdout.write(String(process.env.K_SERVICE) + process.env.VIA_DEFINE)"], { encoding: "utf8" });
      console.log(JSON.stringify({ outside, inside: inside ?? null, target: process.env.FUNCTION_TARGET ?? null, child: child.stdout }));
    });`;
  const run = spawnSync(process.execPath, ["-e", script], { encoding: "utf8" });
  assert.equal(run.status, 0, run.stderr);
  assert.deepEqual(JSON.parse(run.stdout), { outside: "true", inside: null, target: null, child: "sd" });
});

test("task auth survives custom V8 settings and bundled providers", () => {
  const { stackTraceLimit, prepareStackTrace } = Error;
  try {
    for (const hasUnbundledSdk of [true, false]) {
      const fake = target();
      installTaskAuthEnvironment(fake, { hasUnbundledSdk });
      const read = hasUnbundledSdk ? sdkRead("common") : env => env.FUNCTIONS_EMULATOR;
      for (const limit of [0, 1, 10]) for (const format of [prepareStackTrace, () => "custom", (_, sites) => sites]) {
        Error.stackTraceLimit = limit;
        Error.prepareStackTrace = format;
        runWithTaskAuth(() => {
          function initCallback() { return fake.env.FUNCTIONS_EMULATOR; }
          if (hasUnbundledSdk) assert.equal(initCallback(), "true");
          assert.equal(read(fake.env), undefined);
          assert.equal(read(fake.env), "true");
          assert.equal(Error.stackTraceLimit, limit);
          assert.equal(Error.prepareStackTrace, format);
        });
      }
    }
  } finally {
    Error.stackTraceLimit = stackTraceLimit;
    Error.prepareStackTrace = prepareStackTrace;
  }
});

test("user reads nested under an SDK provider leave its identity check pending", () => {
  const fake = target();
  installTaskAuthEnvironment(fake, { hasUnbundledSdk: true });
  const dispatch = Function("env", "user", `
    return [user(), env.FUNCTIONS_EMULATOR];
    //# sourceURL=/node_modules/firebase-functions/lib/esm/common/providers/tasks.mjs
  `);
  runWithTaskAuth(() => {
    assert.deepEqual(dispatch(fake.env, () => fake.env.FUNCTIONS_EMULATOR), ["true", undefined]);
  });
});

test("read-only stack formatter leaves the provider check pending", () => {
  const fake = target();
  installTaskAuthEnvironment(fake, { hasUnbundledSdk: true });
  const descriptor = Object.getOwnPropertyDescriptor(Error, "prepareStackTrace");
  const limit = Error.stackTraceLimit;
  runWithTaskAuth(() => {
    try {
      Object.defineProperty(Error, "prepareStackTrace", { writable: false, configurable: true });
      assert.equal(fake.env.FUNCTIONS_EMULATOR, "true");
      assert.equal(Error.stackTraceLimit, limit);
    } finally {
      if (descriptor) Object.defineProperty(Error, "prepareStackTrace", descriptor);
      else delete Error.prepareStackTrace;
    }
    assert.equal(sdkRead("common")(fake.env), undefined);
  });
});
