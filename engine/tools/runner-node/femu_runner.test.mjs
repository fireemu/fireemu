import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { symlink, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { request } from "node:http";
import { gzipSync } from "node:zlib";
import test from "node:test";
import { fileURLToPath } from "node:url";

const RUNNER = fileURLToPath(new URL("./femu_runner.mjs", import.meta.url));
const PROJECT = "demo-runner";
const SECRET = "runner-test-secret";

// Load `source` in a real runner and pass its manifest and a caller for its loopback port to `body`.
async function withRunner(source, body, env = {}, modules, entry = "index.cjs", runner = RUNNER) {
  const root = await mkdtemp(join(tmpdir(), "femu-runner-"));
  await writeFile(join(root, "package.json"), JSON.stringify({ main: entry }));
  await writeFile(join(root, entry), source);
  if (modules) await symlink(modules, join(root, "node_modules"));
  const child = spawn(process.execPath, [runner, "--source", root], {
    env: { ...process.env, ...env, GCLOUD_PROJECT: PROJECT, FIREEMU_RUNNER_SECRET: SECRET, FIREBASE_CONFIG: `{"projectId":"${PROJECT}"}` },
    stdio: ["pipe", "pipe", "pipe"],
  });
  const closed = new Promise((resolve) => child.once("close", resolve));
  try {
    let diagnostics = "";
    const results = new Map();
    child.once("close", code => {
      for (const resolve of results.values()) resolve({ exitCode: code, diagnostics });
    });
    const hello = await new Promise((resolve, reject) => {
      let buf = Buffer.alloc(0);
      child.stderr.on("data", (chunk) => { diagnostics += chunk; });
      child.once("error", reject);
      child.once("close", (code) => reject(new Error(`runner exited ${code}: ${diagnostics}`)));
      child.stdout.on("data", (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        for (let nl; (nl = buf.indexOf(10)) >= 0;) {
          const end = nl + 1 + Number(buf.subarray(0, nl));
          if (buf.length < end) return;
          const message = JSON.parse(buf.subarray(nl + 1, end));
          buf = buf.subarray(end);
          if (message.type === "hello") resolve(message);
          if (message.type === "result" || message.type === "clock:ran") results.get(message.invocationId)?.(message);
        }
      });
    });
    const call = async (region, name, data = {}, headers = {}) => {
      const response = await fetch(`http://127.0.0.1:${hello.httpPort}/${PROJECT}/${region}/${name}`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-fireemu-runner-secret": SECRET, ...headers },
        body: JSON.stringify({ data }),
      });
      return { status: response.status, body: await response.text() };
    };
    // Deliver one background event as the daemon does.
    const invoke = (name, trigger, event) => new Promise((resolve) => {
      const invocationId = `inv-${results.size}`;
      results.set(invocationId, resolve);
      const frame = JSON.stringify({ type: "invoke", invocationId, function: name, entryPoint: name, trigger, event });
      child.stdin.write(`${Buffer.byteLength(frame)}\n${frame}`);
    });
    const batch = (messages) => {
      const replies = [];
      const frames = messages.map((msg) => {
        const invocationId = msg.invocationId ?? 'clock-' + results.size;
        if (!results.has(invocationId)) replies.push(new Promise((resolve) => results.set(invocationId, resolve)));
        const frame = JSON.stringify({ ...msg, invocationId });
        return Buffer.byteLength(frame) + "\n" + frame;
      });
      child.stdin.write(frames.join(""));
      return Promise.all(replies);
    };
    await body(hello.manifest, call, hello.httpPort, () => diagnostics, invoke, batch, hello.appCheck);
  } finally {
    child.stdin.end();
    const timer = setTimeout(() => child.kill("SIGKILL"), 5000);
    await closed;
    clearTimeout(timer);
    await rm(root, { recursive: true, force: true });
  }
}

test("Test Lab v2 is a known unserved product", async () => {
  await withRunner(`
    exports.matrix = () => {};
    exports.matrix.__endpoint = { platform: "gcfv2", eventTrigger: {
      eventType: "google.firebase.testlab.testMatrix.v1.completed", eventFilters: {}
    }};
  `, async manifest => {
    assert.equal(manifest.ignored[0].triggerType, "testLab");
    assert.equal(manifest.ignored[0].scope, "notPlanned");
  });
});

const REGIONS = ["us-west1", "us-east1"];

test("every declared region of an export is registered and served", async () => {
  const source = `
    const regions = ${JSON.stringify(REGIONS)};
    const http = () => (req, res) => res.end("http");
    const callable = () => Object.assign(() => {}, { run: () => "callable" });
    const list = (value) => ({ value: () => value });
    exports.http2 = Object.assign(http(), { __endpoint: { platform: "gcfv2", region: regions, httpsTrigger: {} } });
    exports.call2 = Object.assign(callable(), { __endpoint: { platform: "gcfv2", region: regions, callableTrigger: {} } });
    exports.http1 = Object.assign(http(), { __endpoint: { platform: "gcfv1", region: regions, httpsTrigger: {} } });
    exports.call1 = Object.assign(callable(), { __endpoint: { platform: "gcfv1", region: regions, callableTrigger: {} } });
    exports.old1 = Object.assign(http(), { __trigger: { regions, httpsTrigger: {} } });
    exports.oldcall1 = Object.assign(callable(), {
      __trigger: { regions, httpsTrigger: {}, labels: { "deployment-callable": "true" } } });
    exports.direct = Object.assign(http(), { __femuTrigger: { region: regions, trigger: { type: "http" } } });
    exports.param = Object.assign(http(), { __endpoint: { platform: "gcfv2", region: list(regions), httpsTrigger: {} } });
    exports.repeated = Object.assign(http(), {
      __endpoint: { platform: "gcfv2", region: [...regions, regions[0]], httpsTrigger: {} } });
    exports.single = Object.assign(http(), { __endpoint: { platform: "gcfv2", region: "us-west1", httpsTrigger: {} } });
    exports.none = Object.assign(http(), { __endpoint: { platform: "gcfv2", region: [], httpsTrigger: {} } });
    exports.queue2 = Object.assign(http(), { __endpoint: { platform: "gcfv2", region: regions, taskQueueTrigger: {} } });
    exports.queue1 = Object.assign(http(), { __trigger: { regions, taskQueueTrigger: {} } });
  `;
  await withRunner(source, async (manifest, call) => {
    const placed = {};
    for (const fn of manifest.functions) (placed[fn.name] ??= []).push(fn.region);
    const both = ["http2", "call2", "http1", "call1", "old1", "oldcall1", "direct", "param", "repeated", "queue2", "queue1"];
    assert.deepEqual(placed, {
      ...Object.fromEntries(both.map((name) => [name, REGIONS])), single: ["us-west1"], none: ["us-central1"],
    });
    assert(manifest.functions.every((fn) => !("regions" in fn)));

    for (const name of both.filter((entry) => !entry.startsWith("queue"))) {
      const expected = name.includes("call") ? '{"result":"callable"}' : "http";
      for (const region of REGIONS) assert.deepEqual(await call(region, name), { status: 200, body: expected }, `${name} ${region}`);
      assert.equal((await call("us-central1", name)).status, 404, name);
    }
    assert.equal((await call("us-east1", "single")).status, 404);
    assert.equal((await call("us-central1", "none")).status, 200);
  });
});

test("a trigger without a regional address keeps one registration, so one event runs it once", async () => {
  const source = `
    const regions = ${JSON.stringify(REGIONS)};
    const define = (name, options) => { exports[name] = Object.assign(
      async () => { throw new Error("ran"); }, options); };
    const pubsub = { eventType: "google.pubsub.topic.publish", resource: "projects/${PROJECT}/topics/t" };
    define("topic1", { __endpoint: { platform: "gcfv1", region: regions,
      eventTrigger: { eventType: pubsub.eventType, eventFilters: { resource: pubsub.resource } } } });
    define("topic2", { __endpoint: { platform: "gcfv2", region: regions,
      eventTrigger: { eventType: "google.cloud.pubsub.topic.v1.messagePublished", eventFilters: { topic: "t" } } } });
    define("old", { __trigger: { regions, eventTrigger: pubsub } });
    define("direct", { __femuTrigger: { region: regions, trigger: { type: "pubsub", topic: "t" } } });
    define("tick", { __endpoint: { platform: "gcfv2", region: regions, scheduleTrigger: { schedule: "every 5 minutes" } } });
    define("before", { __endpoint: { platform: "gcfv2", region: regions,
      blockingTrigger: { eventType: "providers/cloud.auth/eventTypes/user.beforeCreate", options: {} } } });
  `;
  await withRunner(source, async (manifest) => {
    assert.deepEqual(manifest.functions.map((fn) => [fn.name, fn.region, fn.trigger.type]), [
      ["topic1", "pubsub"], ["topic2", "pubsub"], ["old", "pubsub"], ["direct", "pubsub"], ["tick", "schedule"],
      ["before", "blockingAuth"],
    ].map(([name, type]) => [name, REGIONS[0], type]));
    assert(manifest.functions.every((fn) => !("regions" in fn)));
    assert.deepEqual(manifest.ignored ?? [], []);
  });
});

test("2nd gen Auth user events keep their tenant filter and reach the handler as CloudEvents", async () => {
  const created = "google.firebase.auth.user.v2.created";
  const deleted = "google.firebase.auth.user.v2.deleted";
  const source = `
    // A rejected event is the way a handler hands its argument back.
    const define = (name, eventTrigger) => { exports[name] = Object.assign(
      async (event) => { throw new Error("got " + JSON.stringify(event)); },
      { __endpoint: { platform: "gcfv2", region: ["us-central1"], eventTrigger } }); };
    define("created", { eventType: "${created}", eventFilters: {}, retry: true, region: "global" });
    define("deleted", { eventType: "${deleted}", eventFilters: { tenantid: "acme-1" }, retry: false, region: "global" });
    define("param", { eventType: "${created}", eventFilters: { tenantid: { value: () => "acme-2" } }, retry: false });
    define("empty", { eventType: "${created}", eventFilters: { tenantid: "" }, retry: false });
    define("custom", { eventType: "${created}", channel: "locations/us-central1/channels/c", eventFilters: {} });
  `;
  await withRunner(source, async (manifest, _call, _port, _diagnostics, invoke) => {
    const spec = (name) => manifest.functions.find((fn) => fn.name === name);
    assert.deepEqual(spec("created").trigger, { type: "auth", eventType: created });
    assert.equal(spec("created").retry, true);
    assert.equal(spec("created").region, "us-central1");
    assert.deepEqual(spec("deleted").trigger, { type: "auth", eventType: deleted, tenantId: "acme-1" });
    assert.deepEqual(spec("param").trigger, { type: "auth", eventType: created, tenantId: "acme-2" });
    assert.deepEqual(spec("empty").trigger, { type: "auth", eventType: created });
    assert.equal(spec("custom").trigger.type, "eventarc");
    assert.deepEqual(manifest.ignored ?? [], []);

    const event = { specversion: "1.0", id: "e1", source: `//identitytoolkit.googleapis.com/projects/${PROJECT}`,
      type: deleted, time: "2026-01-02T03:04:05.000Z", subject: "users/u1", tenantid: "acme-1",
      data: { oldValue: { uid: "u1", metadata: { createTime: "2026-01-02T03:04:05Z" } } } };
    const result = await invoke("deleted", "auth", event);
    assert.equal(result.ok, false);
    assert.deepEqual(JSON.parse(JSON.stringify(result).match(/got (\{.*?\}\}\}\})/)[1].replaceAll('\\"', '"')), event);
  });
});

const BLOCKING = `
  const events = "providers/cloud.auth/eventTypes/user.";
  exports.blockSms = Object.assign(() => ({ recaptchaActionOverride: "BLOCK" }), {
    __endpoint: { platform: "gcfv2", blockingTrigger: { eventType: events + "beforeSendSms" } } });
  // A rejected call is the only way a handler can hand its arguments back.
  const echo = (...args) => { throw Object.assign(new Error(JSON.stringify({ count: args.length, args })),
    { code: "invalid-argument", httpErrorCode: { canonicalName: "INVALID_ARGUMENT", status: 400 } }); };
  for (const generation of [1, 2]) {
    for (const event of ["beforeCreate", "beforeSignIn", "beforeSendEmail", "beforeSendSms"]) {
      exports[event + generation] = Object.assign((...args) => echo(...args), {
        __endpoint: { platform: "gcfv" + generation, blockingTrigger: { eventType: events + event } } });
    }
  }
`;

function jwt(claims) {
  const part = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
  return `${part({ alg: "none" })}.${part(claims)}.`;
}

async function received(call, name, data) {
  const { status, body } = await call("us-central1", name, data);
  assert.equal(status, 400, body);
  const { count, args } = JSON.parse(JSON.parse(body).error.message);
  return { count, args, event: args.at(-1) };
}

test("blocking events carry additionalUserInfo and the sign-in method", async () => {
  await withRunner(BLOCKING, async (_manifest, call) => {
    const signIn = async (name, method, rawUserInfo, extra = {}) => {
      const token = { jwt: jwt({ event_id: "e", event_type: name.slice(0, -1), sign_in_method: method, raw_user_info: rawUserInfo,
        user_record: { uid: "u", email: "a@example.com" }, ...extra }) };
      const plain = { user: { uid: "u", email: "a@example.com" }, context: {
        eventType: `providers/cloud.auth/eventTypes/user.${name.slice(0, -1)}`, signInMethod: method, rawUserInfo } };
      const fromToken = await received(call, name, token);
      const fromPlain = await received(call, name, plain);
      assert.equal(fromToken.count, name.endsWith("1") ? 2 : 1);
      assert.equal((name.endsWith("1") ? fromToken.args[0] : fromToken.event.data).uid, "u");
      assert.equal(fromPlain.event.eventType, fromToken.event.eventType);
      const { recaptchaScore, ...info } = fromToken.event.additionalUserInfo;
      assert.deepEqual(fromPlain.event.additionalUserInfo, info);
      return fromToken.event;
    };
    const prefix = "providers/cloud.auth/eventTypes/user.";
    for (const generation of [1, 2]) {
      const created = await signIn(`beforeCreate${generation}`, "password", undefined, { recaptcha_score: 0.5 });
      assert.equal(created.eventType, `${prefix}beforeCreate:password`);
      assert.deepEqual(created.additionalUserInfo, { providerId: "password", isNewUser: true, recaptchaScore: 0.5 });

      const github = await signIn(`beforeSignIn${generation}`, "github.com", '{"login":"octo","id":1}');
      assert.equal(github.eventType, `${prefix}beforeSignIn:github.com`);
      assert.deepEqual(github.additionalUserInfo,
        { providerId: "github.com", profile: { login: "octo", id: 1 }, username: "octo", isNewUser: false });
    }
    const twitter = await signIn("beforeCreate2", "twitter.com", '{"screen_name":"bird"}');
    assert.equal(twitter.additionalUserInfo.username, "bird");
    const link = await signIn("beforeSignIn2", "emailLink", "not json");
    assert.equal(link.eventType, `${prefix}beforeSignIn:emailLink`);
    assert.deepEqual(link.additionalUserInfo, { providerId: "password", isNewUser: false });
    const bare = await signIn("beforeCreate2", undefined, undefined);
    assert.equal(bare.eventType, `${prefix}beforeCreate`);
  });
});

test("email and SMS handlers receive only the SDK event context", async () => {
  await withRunner(BLOCKING, async (_manifest, call) => {
    const blocked = await call("us-central1", "blockSms", { jwt: jwt({ event_type: "beforeSendSms" }) });
    assert.equal(blocked.status, 200);
    assert.deepEqual(JSON.parse(blocked.body), { recaptchaActionOverride: "BLOCK" });
    const prefix = "providers/cloud.auth/eventTypes/user.";
    for (const generation of [1, 2]) {
      const token = { jwt: jwt({ event_id: "e", event_type: "beforeSendEmail", email: "a@example.com", email_type: "PASSWORD_RESET" }) };
      const plain = { user: {}, context: { eventType: `${prefix}beforeSendEmail`, email: "a@example.com", emailType: "PASSWORD_RESET" } };
      for (const data of [token, plain]) {
        const { count, event } = await received(call, `beforeSendEmail${generation}`, data);
        assert.equal(count, 1);
        assert.equal(event.eventType, `${prefix}beforeSendEmail`);
        assert.equal(event.emailType, "PASSWORD_RESET");
        assert.equal(event.data, undefined);
        assert.deepEqual(event.additionalUserInfo, { isNewUser: false, email: "a@example.com" });
      }
      const plainSms = await received(call, `beforeSendSms${generation}`, {
        user: { uid: "m1" }, context: { tenantId: "t", phoneNumber: "+16505550109", smsType: "MULTI_FACTOR_ENROLLMENT" },
      });
      assert.deepEqual(plainSms.event.additionalUserInfo, { phoneNumber: "+16505550109" });
      assert.equal(Object.hasOwn(plainSms.event, "phoneNumber"), false);
      assert.equal(plainSms.event.data, undefined);
      assert.equal(Object.hasOwn(plainSms.event, "tenantId"), false);
      assert.equal(plainSms.event.resource.name, `projects/${PROJECT}/tenants/t`);
      for (const tenant_id of [undefined, "tenant-a"]) {
        for (const sms_type of ["SIGN_IN_OR_SIGN_UP", "MULTI_FACTOR_ENROLLMENT", "MULTI_FACTOR_SIGN_IN"]) {
          const sms = await received(call, `beforeSendSms${generation}`,
            { jwt: jwt({ event_type: "beforeSendSms", sign_in_method: "phone", phone_number: "+15550100",
              sms_type, tenant_id, user_record: { uid: "m1", provider_data: [] } }) });
          assert.equal(sms.count, 1);
          assert.equal(sms.event.smsType, sms_type);
          assert.equal(Object.hasOwn(sms.event, "tenantId"), false);
          assert.equal(sms.event.resource.name, `projects/${PROJECT}${tenant_id ? "/tenants/tenant-a" : ""}`);
          assert.equal(sms.event.data, undefined);
          assert.equal(sms.event.eventType, `${prefix}beforeSendSms:phone`);
          assert.deepEqual(sms.event.additionalUserInfo, { providerId: "phone", isNewUser: false, phoneNumber: "+15550100" });
        }
      }
    }
  });
});

const modules = process.env.FIREEMU_TEST_NODE_MODULES;
test("callable CORS errors leave the worker available", { skip: !modules }, async () => {
  await withRunner(`
    const { onCall } = require("firebase-functions/v2/https");
    exports.denied = onCall({ cors: (origin, cb) => cb(new Error("CORS denied")) }, () => "unexpected");
    exports.ready = onCall(() => "ready");
  `, async (_, call, port) => {
    for (const method of ["POST", "OPTIONS"]) {
      const response = await fetch(`http://127.0.0.1:${port}/${PROJECT}/us-central1/denied`, {
        method, headers: { origin: "https://app.example", "x-fireemu-runner-secret": SECRET, "content-type": "application/json" },
        body: method === "POST" ? '{"data":{}}' : undefined,
      });
      assert.equal(response.status, 500);
      await response.text();
      assert.equal((await call("us-central1", "ready")).status, 200);
    }
  }, { FIREEMU_HTTP_PROFILE: "strict" }, modules);
});

for (const enabled of [false, true]) {
  test(`strict SDK CORS with loopback extension ${enabled}`, { skip: !modules && "Set FIREEMU_TEST_NODE_MODULES to the SDK smoke node_modules directory" }, async () => {
    await withRunner(`
      const {onRequest, onCall} = require("firebase-functions/v2/https");
      const handler = (req, res) => res.end("ok");
      const cors = ["https://prod.example"];
      exports.http = onRequest({cors}, handler);
      exports.wild = onRequest({cors: "*"}, handler);
      exports.allowed = onRequest({cors: /^https?:/}, handler);
      exports.multiple = onRequest({cors: [...cors, "https://other.example"]}, handler);
      exports.text = onRequest({cors: cors[0]}, handler);
      exports.regex = onRequest({cors: /^https:\\/\\/prod[.]example$/}, handler);
      exports.off = onRequest({cors: false}, handler);
      exports.plain = onRequest(handler);
      exports.call = onCall({cors}, () => "ok");
      exports.disabled = onCall({cors: false}, () => "ok");
    `, async (_, __, port, diagnostics) => {
      const local = ["http://localhost:3000", "http://127.0.0.1:5173", "http://[::1]:3000", "https://localhost", "https://localhost:65535"];
      for (const name of ["wild", "allowed"]) {
        const response = await fetch(`http://127.0.0.1:${port}/${PROJECT}/us-central1/${name}`, {
          headers: { origin: local[0], "x-fireemu-runner-secret": SECRET },
        });
        await response.text();
        assert.equal(response.headers.get("access-control-allow-origin"), name === "wild" ? "*" : local[0]);
      }
      for (const name of ["off", "plain", "disabled", "http", "multiple", "text", "regex", "call"]) {
        const active = !["off", "plain", "disabled"].includes(name);
        for (const origin of ["https://evil.example", "http://localhost.evil.example", "http://127.0.0.1.evil.com",
          "http://localhost:65536", "http://localhost/", "https://prod.example", ...local]) {
          for (const method of ["OPTIONS", name === "call" || name === "disabled" ? "POST" : "GET"]) {
            const r = await fetch(`http://127.0.0.1:${port}/${PROJECT}/us-central1/${name}`, {
              method, headers: { origin, "x-fireemu-runner-secret": SECRET, "content-type": "application/json" },
              body: method === "POST" ? '{"data":{}}' : undefined,
            });
            await r.text();
            const granted = active && (origin === "https://prod.example" || enabled && local.includes(origin));
            assert.equal(r.headers.get("access-control-allow-origin") === origin, granted, JSON.stringify({name, origin, method}));
            if (granted && local.includes(origin)) assert.match(r.headers.get("vary"), /\bOrigin\b/i);
            if (!active) assert.equal(r.headers.get("access-control-allow-origin"), null);
          }
        }
        if (!active) assert.doesNotMatch(diagnostics(), /allowLocalhostOrigins/);
      }
      assert.equal(diagnostics().split("functions.allowLocalhostOrigins").length - 1, enabled ? 0 : 1);
    }, { FIREEMU_HTTP_PROFILE: "strict", FIREEMU_FN_ALLOW_LOCALHOST_ORIGINS: String(Number(enabled)) }, modules);
  });
}

test("overlapping drains each check due timers after the prior budget", async () => {
  await withRunner(`
    setTimeout(() => {}, 1);
    setTimeout(() => {}, 2);
    exports.http = Object.assign((req, res) => res.end("ok"), {
      __endpoint: { platform: "gcfv2", region: ["us-east1"], httpsTrigger: {} }
    });
  `, async (_manifest, _call, _port, _log, _invoke, batch) => {
    const [, ...runs] = await batch([
      { type: "clock:set", instantNanos: "10000000", elapsedNanos: "10000000", following: false },
      ...Array.from({ length: 3 }, () => ({ type: "clock:runDue", budget: 1 })),
    ]);
    for (const run of runs) assert.equal(run.error, undefined);
    assert.deepEqual(runs.map(run => run.timers.executed), [1, 1, 0]);
  }, { FIREEMU_CLOCK_FOLLOWING: "0", FIREEMU_CLOCK_ELAPSED_NANOS: "0" });
});

test("queued drains run after a timer throws", async () => {
  await withRunner(`
    setTimeout(() => { throw new Error("timer failed"); }, 1);
    setTimeout(() => {}, 2);
    exports.http = Object.assign((req, res) => res.end("ok"), {
      __endpoint: { platform: "gcfv2", region: ["us-east1"], httpsTrigger: {} }
    });
  `, async (_manifest, _call, _port, _log, _invoke, batch) => {
    const [, ...runs] = await batch([
      { type: "clock:set", instantNanos: "10000000", elapsedNanos: "10000000", following: false },
      ...Array.from({ length: 3 }, () => ({ type: "clock:runDue", budget: 1 })),
    ]);
    assert.match(runs.shift().error, /timer failed/);
    for (const run of runs) assert.equal(run.error, undefined);
    assert.deepEqual(runs.map(run => run.timers.executed), [1, 0]);
  }, { FIREEMU_CLOCK_FOLLOWING: "0", FIREEMU_CLOCK_ELAPSED_NANOS: "0" });
});

test("bundled cold task hides only the first read under custom stack settings", async () => {
  await withRunner(`
    exports.queue = Object.assign((req, res) => {
      Error.stackTraceLimit = 1;
      Error.prepareStackTrace = (_, sites) => sites;
      const auth = !process.env.FUNCTIONS_EMULATOR && req.headers.authorization;
      res.end(JSON.stringify([auth, process.env.FUNCTIONS_EMULATOR]));
    }, { __endpoint: { platform: "gcfv2", taskQueueTrigger: {} } });
  `, async (_, call) => {
    const result = await call("us-central1", "queue", {}, { "x-fireemu-task-dispatch": "1", "x-fireemu-task-identity": "1", authorization: "Bearer task" });
    assert.deepEqual(JSON.parse(result.body), ["Bearer task", "true"]);
  }, { FIREEMU_HTTP_PROFILE: "strict", FUNCTIONS_EMULATOR: "true" });
});

test("headersDistinct preserves duplicate fields and hides all runner headers", async () => {
  const source = `
    exports.inspect = Object.assign((req, res) => {
      const { headers, rawHeaders, headersDistinct } = req;
      res.end(JSON.stringify({ headers, rawHeaders, headersDistinct }));
    }, { __endpoint: { platform: "gcfv2", httpsTrigger: {} } });
  `;
  await withRunner(source, async (_, _call, port) => {
    const { get } = await import("node:http");
    const internal = ["runner-secret", "task-dispatch", "task-identity", "verified-auth", "verified-appcheck", "invocation-id"];
    const headers = Object.fromEntries(internal.map(name => ["X-Fireemu-" + name, name === "runner-secret" ? SECRET : "0"]));
    const response = await new Promise((resolve, reject) => {
      get(`http://127.0.0.1:${port}/${PROJECT}/us-central1/inspect`, {
        headers: { "X-Before": "keep", ...headers, "X-Repeat": ["one", "two"] },
      }, resolve).on("error", reject);
    });
    let body = "";
    for await (const chunk of response) body += chunk;
    assert.equal(response.statusCode, 200, body);
    const result = JSON.parse(body);
    assert.deepEqual(result.headersDistinct["x-before"], ["keep"]);
    assert.deepEqual(result.headersDistinct["x-repeat"], ["one", "two"]);
    const raw = {};
    for (let i = 0; i < result.rawHeaders.length; i += 2) {
      const name = result.rawHeaders[i].toLowerCase();
      (raw[name] ??= []).push(result.rawHeaders[i + 1]);
    }
    assert.deepEqual(raw, result.headersDistinct);
    for (const view of [result.headers, raw, result.headersDistinct]) {
      assert.deepEqual(Object.keys(view).filter(name => /^x-fireemu-/i.test(name)), []);
    }
  });
});

test("prototype-colliding header names do not crash runner with or without reading headersDistinct", async () => {
  const source = `
    exports.plain = Object.assign((req, res) => {
      res.end(JSON.stringify({ ok: true, hasOwn: Object.prototype.hasOwnProperty.call(req, "headersDistinct"), isGetter: typeof Object.getOwnPropertyDescriptor(req, "headersDistinct")?.get === "function" }));
    }, { __endpoint: { platform: "gcfv2", httpsTrigger: {} } });
    exports.distinct = Object.assign((req, res) => {
      const d = req.headersDistinct;
      res.end(JSON.stringify({ ctor: d["constructor"], proto: d["__proto__"], ok: d["x-ok"], secret: d["x-fireemu-runner-secret"] ?? null }));
    }, { __endpoint: { platform: "gcfv2", httpsTrigger: {} } });
    exports.assign = Object.assign((req, res) => {
      "use strict";
      req.headersDistinct = { custom: ["v"] };
      res.end(JSON.stringify(req.headersDistinct));
    }, { __endpoint: { platform: "gcfv2", httpsTrigger: {} } });
  `;
  await withRunner(source, async (_, _call, port) => {
    const { get } = await import("node:http");
    const send = (fn, extraHeaders) => new Promise((resolve, reject) => {
      get(`http://127.0.0.1:${port}/${PROJECT}/us-central1/${fn}`, {
        headers: { "X-Fireemu-Runner-Secret": SECRET, ...extraHeaders },
      }, async (res) => {
        let body = "";
        for await (const chunk of res) body += chunk;
        resolve({ status: res.statusCode, body });
      }).on("error", reject);
    });
    const r1 = await send("plain", { constructor: "1", ["__proto__"]: "2", toString: "3" });
    assert.equal(r1.status, 200, r1.body);
    assert.deepEqual(JSON.parse(r1.body), { ok: true, hasOwn: true, isGetter: true });

    const r2 = await send("distinct", { constructor: "1", ["__proto__"]: "2", "X-Ok": "yes" });
    assert.equal(r2.status, 200, r2.body);
    assert.deepEqual(JSON.parse(r2.body), { ctor: ["1"], proto: ["2"], ok: ["yes"], secret: null });

    const r3 = await send("assign", {});
    assert.equal(r3.status, 200, r3.body);
    assert.deepEqual(JSON.parse(r3.body), { custom: ["v"] });

    const r4 = await send("plain", { "X-After": "alive" });
    assert.equal(r4.status, 200, r4.body);
  });
});

test("blocking tokens carry the timestamp and SAML claims", async () => {
  await withRunner(BLOCKING, async (_, call) => {
    const { event } = await received(call, "beforeSignIn2", { jwt: jwt({
      event_type: "beforeSignIn", iat: 1, user_record: { uid: "u" },
      sign_in_method: "saml.test", sign_in_attributes: { employeeid: "42" },
    }) });
    assert.equal(event.timestamp, new Date(1000).toUTCString());
    assert.equal(event.credential.claims.employeeid, "42");
    assert.equal(event.credential.providerId, "saml.test");
  });
});

test("verified callable identity includes rawToken and token.uid", async () => {
  await withRunner(`
    exports.echo = Object.assign(req => req.auth, {__endpoint:{platform:"gcfv2", callableTrigger:{}}});
  `, async (_, call) => {
    const { body } = await call("us-central1", "echo", {}, {
      authorization: "Bearer abc", "x-fireemu-verified-auth": Buffer.from('{"uid":"u","token":{"sub":"u"}}').toString("base64"),
    });
    assert.deepEqual(JSON.parse(body).result, { uid: "u", token: { uid: "u", sub: "u" }, rawToken: "abc" });
  });
});

test("form fields preserve duplicates and nested names", async () => {
  await withRunner(`
    exports.echo = Object.assign((req,res) => res.end(JSON.stringify(req.body)), {__endpoint:{platform:"gcfv2", httpsTrigger:{}}});
  `, async (_, call, port) => {
    const response = await fetch(`http://127.0.0.1:${port}/${PROJECT}/us-central1/echo`, {
      method: "POST", headers: { "x-fireemu-runner-secret": SECRET, "content-type": "application/x-www-form-urlencoded" },
      body: "a=1&a=2&user[name]=Ann",
    });
    assert.deepEqual(await response.json(), { a: ["1", "2"], user: { name: "Ann" } });
  });
});

for (const sdk of [false, true]) {
  test(`HTTP body media types (SDK ${sdk})`, { skip: sdk && !modules }, async () => {
    await withRunner(`
      exports.api = Object.assign((req, res) => res.json({
        buffer: Buffer.isBuffer(req.body), raw: req.rawBody.toString("hex"),
        body: Buffer.isBuffer(req.body) ? req.body.toString("hex") : req.body
      }), { __endpoint: { platform: "gcfv2", httpsTrigger: {} } });
    `, async (_, call, port) => {
      for (const framing of ["none", "zero", "chunked"]) {
        const method = framing === "none" ? "GET" : "POST";
        for (const type of [null, "text/plain", "application/octet-stream", "application/json", "application/x-www-form-urlencoded"]) {
          const headers = { "x-fireemu-runner-secret": SECRET };
          if (type) headers["content-type"] = type;
          if (framing === "zero") headers["content-length"] = "0";
          if (framing === "chunked") headers["transfer-encoding"] = "chunked";
          const result = await new Promise((resolve, reject) => {
            request({ host: "127.0.0.1", port, path: `/${PROJECT}/us-central1/api`, method, headers }, res => {
              let data = "";
              res.on("data", chunk => { data += chunk; });
              res.on("end", () => resolve(data));
              res.on("error", reject);
            }).on("error", reject).end();
          });
          const buffer = method === "POST" && type === "application/octet-stream";
          const text = method === "POST" && type === "text/plain";
          assert.deepEqual(JSON.parse(result), { buffer, raw: "", body: buffer || text ? "" : {} }, framing + " " + type);
        }
      }
      if (sdk) {
        for (const body of ["42", '{"a":1}']) {
          const response = await fetch(`http://127.0.0.1:${port}/${PROJECT}/us-central1/api`, {
            method: "POST", body: gzipSync(body),
            headers: { "x-fireemu-runner-secret": SECRET, "content-type": "application/cloudevents+json", "content-encoding": "gzip" },
          });
          assert.equal(response.status, body === "42" ? 400 : 200);
          if (response.ok) assert.deepEqual((await response.json()).body, { a: 1 });
        }
      }
      for (const [type, body, expected] of [
        [null, Buffer.from("raw")], ["application/json", "", {}], ["text/xml", "<x/>"], ["text/csv", "a,b"], ["application/vnd.api+json", "{}"],
        ["application/ld+json", "[]"], ["application/vnd.api+json", "{"],
        ["application/octet-stream", ""], ["application/octet-stream", Buffer.from([0, 255])], ["application/jsonp", "{"],
        ["application/json; charset=utf-8", '{"a":1}', { a: 1 }],
        ["application/cloudevents+json", '{"a":2}', { a: 2 }],
        ["Application/CloudEvents+JSON; charset=utf-8", "{}", {}],
        ["text/plain; charset=utf-8", "hello", "hello"],
        ["application/x-www-form-urlencoded", "a=b+c", { a: "b c" }],
        ["application/json", "{", 400], ["application/cloudevents+json", "{", 400],
      ]) {
        const response = await fetch(`http://127.0.0.1:${port}/${PROJECT}/us-central1/api`, {
          method: "POST", headers: { ...(type && { "content-type": type }), "x-fireemu-runner-secret": SECRET }, body,
        });
        const result = await response.text();
        assert.equal(response.status, expected === 400 ? 400 : 200, type);
        const raw = Buffer.from(body).toString("hex");
        if (expected !== 400) assert.deepEqual(JSON.parse(result), { buffer: expected === undefined, raw, body: expected ?? raw }, type);
      }
    }, {}, sdk ? modules : undefined);
  });
}

for (const profile of ["strict", "emulator"]) {
  for (const ext of ["cjs", "mjs"]) {
    for (const trigger of ["beforeUserCreated", "beforeUserSignedIn", "beforeEmailSent", "beforeSmsSent", "schedule"]) {
      test(`SDK onInit ${profile} ${ext} ${trigger}`, { skip: !modules }, async () => {
        const schedule = trigger === "schedule";
        const provider = schedule ? "scheduler" : "identity";
        const name = schedule ? "onSchedule" : trigger;
        const load = (symbol, path) => ext === "mjs"
          ? `import { ${symbol} } from "firebase-functions/v2/${path}";`
          : `const { ${symbol} } = require("firebase-functions/v2/${path}");`;
        const expose = ext === "mjs" ? "export const " : "exports.";
        await withRunner(`
          ${load("onInit", "core")}
          ${load(name, provider)}
          const seen = [];
          onInit(async () => { await new Promise(resolve => setImmediate(resolve)); seen.push("init"); });
          ${expose}sample = ${name}(${schedule ? '"every day 00:00",' : ""} event => {
            seen.push(${schedule ? "{ ...event, context: event.context }" : "event.data?.uid ?? null"});
          });
          ${expose}report = Object.assign((req, res) => res.json(seen), {
            __endpoint: { platform: "gcfv2", httpsTrigger: {} }
          });
        `, async (_, call, port, diagnostics, invoke, batch, appCheck) => {
          if (!schedule) assert.equal(appCheck.instrumentation, "ok");
          const data = { jobName: "projects/demo-runner/locations/us-central1/jobs/test", scheduleTime: "2025-01-01T08:00:00.123400Z" };
          for (let i = 0; i < 2; i++) {
            if (schedule) {
              const result = await invoke("sample", "schedule", { data });
              assert.equal(result.ok, true, JSON.stringify(result) + diagnostics());
            } else {
              const result = await call("us-central1", "sample", { user: { uid: "u" } });
              assert.equal(result.status, 200, result.body);
            }
          }
          const jobName = profile === "strict" ? "test" : data.jobName;
          const scheduleTime = profile === "strict" ? "2025-01-01T00:00:00.1234-08:00" : data.scheduleTime;
          const expected = schedule ? {
            jobName, scheduleTime,
            context: {
              eventId: jobName, timestamp: scheduleTime, eventType: "google.pubsub.topic.publish",
              resource: { service: "pubsub.googleapis.com", name: "projects/demo-runner/topics/" + jobName }, params: {},
            },
          } : trigger.startsWith("beforeUser") ? "u" : null;
          assert.deepEqual(JSON.parse((await call("us-central1", "report")).body), ["init", expected, expected]);
        }, { FIREEMU_HTTP_PROFILE: profile }, modules, "index." + ext);
      });
    }
  }
}

for (const failing of ["cjs", "esm"]) {
  test(`mixed Blocking isolates failing ${failing} onInit`, { skip: !modules }, async () => {
    await withRunner(`
      import { createRequire } from "node:module";
      import { onInit } from "firebase-functions/v2/core";
      import { beforeUserCreated } from "firebase-functions/v2/identity";
      const require = createRequire(import.meta.url);
      const init = kind => () => { if (kind === "${failing}") throw Error(kind + " failed"); };
      onInit(init("esm"));
      require("firebase-functions/v2/core").onInit(init("cjs"));
      const shared = () => ({});
      export const esm = beforeUserCreated(shared);
      export const cjs = require("firebase-functions/v2/identity").beforeUserCreated(shared);
    `, async (_, call) => {
      for (const name of ["cjs", "esm"]) {
        const result = await call("us-central1", name, { user: { uid: "u" } });
        assert.equal(result.status, name === failing ? 503 : 200, result.body);
      }
    }, {}, modules, "index.mjs");
  });
}

test("ESM Blocking keeps onInit when the callable loader cannot transform it", { skip: !modules }, async () => {
  // Change only whitespace in the SDK declaration to defeat the exact source match.
  const moduleUrl = source => "data:text/javascript;base64," + Buffer.from(source).toString("base64");
  const loader = moduleUrl(`
    export async function load(url, context, next) {
      const result = await next(url, context);
      if (!url.endsWith("/esm/common/onInit.mjs")) return result;
      return { ...result, source: String(result.source).replace("function withInit(", "function withInit (") };
    }
  `);
  const preload = moduleUrl(`import { register } from "node:module"; register("${loader}");`);
  await withRunner(`
    import { onInit } from "firebase-functions/v2/core";
    import { beforeUserCreated } from "firebase-functions/v2/identity";
    let ready = false;
    onInit(() => { ready = true; });
    export const sample = beforeUserCreated(() => { if (!ready) throw Error("missing init"); });
  `, async (_, call, port, diagnostics, invoke, batch, appCheck) => {
    assert.match(appCheck.instrumentation, /failed: onInit/);
    const result = await call("us-central1", "sample", { user: { uid: "u" } });
    assert.equal(result.status, 200, result.body);
  }, { NODE_OPTIONS: "--import=" + preload }, modules, "index.mjs");
});

test("SDK v1 blocking keeps user and context arguments", { skip: !modules }, async () => {
  await withRunner(`
    exports.create = require("firebase-functions/v1").auth.user().beforeCreate((user, context) => {
      if (user.uid !== "u" || context.eventId !== "e") throw Error("wrong arguments");
    });
  `, async (_, call) => {
    const result = await call("us-central1", "create", { user: { uid: "u" }, context: { eventId: "e" } });
    assert.equal(result.status, 200, result.body);
  }, {}, modules);
});

test("standalone schedules receive the original data without an SDK wrapper", async () => {
  await withRunner(`
    for (const name of ["plain", "self"]) {
      const fn = async data => {
        await new Promise(resolve => setImmediate(resolve));
        if (data.jobName !== "job") throw Error("expected schedule data");
      };
      fn.__endpoint = { platform: "gcfv2", scheduleTrigger: { schedule: "* * * * *" } };
      if (name === "self") fn.run = fn;
      exports[name] = fn;
    }
  `, async (_, call, port, diagnostics, invoke) => {
    for (const name of ["plain", "self"]) {
      const result = await invoke(name, "schedule", { data: { jobName: "job" } });
      assert.equal(result.ok, true, JSON.stringify(result));
      const failure = await invoke(name, "schedule", { data: {} });
      assert.equal(failure.ok, false, JSON.stringify(failure));
    }
  });
});

test("event capacity keeps explicit concurrency separate", async () => {
  await withRunner(`exports.work=()=>{};
    exports.work.__endpoint={platform:"gcfv2",httpsTrigger:{},concurrency:6,maxInstances:3};`, manifest => {
    const [work] = manifest.functions;
    assert.equal(work.eventConcurrency, 6);
    assert.equal(work.configuredConcurrency, 6);
    assert.equal(work.platformOptions.maxInstances, 3);
  });
});

test("maxInstances resolves once per descriptor and ignores unsupported values", async () => {
  await withRunner(`
    class ResetValue { toJSON(){return null} }
    const values = [null,new ResetValue(),-1,NaN,2**53,Promise.reject(Error("async")),0];
    for (const [i,maxInstances] of values.entries()) {
      const fn = exports["skip"+i] = ()=>{};
      fn.__endpoint = {platform:"gcfv2",httpsTrigger:{},maxInstances};
    }
    for (const key of ["__endpoint","__trigger","__femuTrigger"]) {
      const fn = exports[key.slice(2)] = ()=>{};
      let reads=0, access=0, calls=0;
      fn[key] = {platform:"gcfv2",httpsTrigger:{},trigger:{type:"http"},
        get maxInstances(){if(++reads>1) throw Error("read twice");
          return {get value(){
            if(++access>1) throw Error("value getter read twice");
            return function(){if(++calls>1) throw Error("called twice");return 3;};
          }};}};
    }`, manifest => {
    const byName = Object.fromEntries(manifest.functions.map(f=>[f.name,f.platformOptions?.maxInstances]));
    for (const name of ["endpoint","trigger","femuTrigger"]) assert.equal(byName[name],3);
    for (let i=0;i<7;i++) assert.equal(byName["skip"+i],i===6 ? 0 : undefined);
  });
});

test("both runners ignore fractional CPU concurrency and keep siblings", async () => {
  for (const runner of [RUNNER, fileURLToPath(new URL("../../../tools/runner-node/index.mjs", import.meta.url))]) {
    await withRunner(`
      for (const [name, cpu, availableMemoryMb, concurrency] of [
        ["small", 0.5, 256, 5], ["legacy", "gcf_gen1", 1024, 5],
        ["large", "gcf_gen1", 2048, 5], ["serial", 0.5, 256, 1], ["full", 1, 256, 5]
      ]) {
        exports[name] = (req, res) => res.end("ok");
        exports[name].__endpoint = { platform: "gcfv2", httpsTrigger: {}, cpu, availableMemoryMb, concurrency };
      }
    `, async (manifest, call) => {
      assert.deepEqual(manifest.functions.map(f => f.name).sort(), ["full", "large", "serial"]);
      assert.deepEqual(manifest.ignored.map(f => f.name).sort(), ["legacy", "small"]);
      for (const f of manifest.ignored) assert.match(f.reason, /concurrency requires at least one CPU/);
      if (runner === RUNNER) assert.equal((await call("us-central1", "full")).body, "ok");
    }, {}, undefined, "index.cjs", runner);
  }
});

for (const dimension of ["count", "bytes"]) {
  test("active invocation " + dimension + " rejection is recoverable", async () => {
    // Scale the shared budget down inside this child so two frames exercise the real admission path.
    const protocol = new URL("../../../tools/runner-node/protocol.mjs", import.meta.url);
    await withRunner(`
      import { InvocationBudget } from "${protocol.href}";
      const budget = new InvocationBudget(${dimension === "count" ? "{maxCount: 1}" : "{maxBytes: 300}"});
      InvocationBudget.prototype.reserve = InvocationBudget.prototype.reserve.bind(budget);
      export async function tick(data) {
        if (data.fail) throw Error("handler failed");
      }
      tick.__endpoint = { platform: "gcfv2", scheduleTrigger: { schedule: "* * * * *" } };
    `, async (_, call, port, diagnostics, invoke, batch) => {
      const msg = { type: "invoke", function: "tick", entryPoint: "tick", trigger: "schedule",
        event: { data: { jobName: "界".repeat(20) } } };
      const [first, rejected] = await batch([msg, msg]);
      assert.equal(first.ok, true);
      assert.deepEqual(rejected, { type: "result", invocationId: "clock-1", ok: false, error: "active invocation " + dimension });
      assert.match((await invoke("tick", "schedule", { data: { fail: true } })).error, /handler failed/);
      assert.equal((await invoke("tick", "schedule", msg.event)).ok, true);
    }, {}, undefined, "index.mjs");
  });
}

test("duplicate active invocation IDs close the protocol", async () => {
  await withRunner(`
    exports.tick = () => new Promise(() => {});
    exports.tick.__endpoint = { platform: "gcfv2", scheduleTrigger: { schedule: "* * * * *" } };
  `, async (_, call, port, diagnostics, invoke, batch) => {
    const msg = { type: "invoke", invocationId: "same", function: "tick", entryPoint: "tick",
      trigger: "schedule", event: { data: {} } };
    const [exit] = await batch([msg, msg]);
    assert.equal(exit.exitCode, 2);
    assert.match(exit.diagnostics, /duplicate active invocation/);
  });
});

test("CPU validation preserves default, serial and first-generation concurrency", async () => {
  await withRunner(`
    for (const [name, options] of Object.entries({
      legacy: { platform: "gcfv1" }, explicit: { platform: "gcfv1", concurrency: 3, cpu: 0.5 },
      small: { cpu: 0.5 }, full: {}, serial: { concurrency: 1, get cpu() { throw Error("unused"); } },
      asyncCpu: { cpu: Promise.resolve(1) }, asyncMemory: { availableMemoryMb: Promise.resolve(256) }
    })) {
      exports[name] = () => {};
      exports[name].__endpoint = { platform: "gcfv2", httpsTrigger: {} };
      Object.defineProperties(exports[name].__endpoint, Object.getOwnPropertyDescriptors(options));
    }
  `, manifest => {
    assert.deepEqual(Object.fromEntries(manifest.functions.map(f => [f.name, f.eventConcurrency])),
      { legacy: 1, explicit: 3, small: 1, full: 80, serial: 1, asyncCpu: undefined, asyncMemory: 80 });
  });
});

test("both metadata formats preserve invalid numeric timeouts for manifest validation", async () => {
  await withRunner(`
    class ResetValue { toJSON() { return null; } }
    for (const [name, timeoutSeconds] of Object.entries({ reset: new ResetValue(), nan: NaN, inf: Infinity })) {
      exports[name] = () => {};
      exports[name].__endpoint = { platform: "gcfv2", httpsTrigger: {}, timeoutSeconds };
    }
    for (const [i, seconds] of [-1, 540.5, 3601.0, 4e3, 1e30].entries()) {
      exports["ep" + i] = () => {};
      exports["ep" + i].__endpoint = { platform: "gcfv2", httpsTrigger: {}, timeoutSeconds: seconds };
      exports["tr" + i] = () => {};
      exports["tr" + i].__trigger = { httpsTrigger: {}, timeout: seconds + "s" };
    }
  `, manifest => {
    const values = Object.fromEntries(manifest.functions.map(f => [f.name, f.timeoutSeconds]));
    assert.equal(values.reset, undefined);
    assert.ok(values.nan < 0 && values.inf > 3600);
    for (const [i, seconds] of [-1, 540.5, 3601.0, 4e3, 1e30].entries()) {
      assert.equal(values["ep" + i], seconds);
      assert.equal(values["tr" + i], seconds);
    }
  });
});

test("async memory only defers memory-derived CPU validation", async () => {
  await withRunner(`
    for (const [name, cpu] of Object.entries({ bad: 0.5, good: 1, derived: "gcf_gen1" })) {
      exports[name] = () => {};
      exports[name].__endpoint = { platform: "gcfv2", httpsTrigger: {}, cpu, concurrency: 5,
        availableMemoryMb: Promise.resolve(256) };
    }
  `, manifest => {
    assert.deepEqual(manifest.functions.map(f => f.name).sort(), ["derived", "good"]);
    assert.deepEqual(manifest.ignored.map(f => f.name), ["bad"]);
  });
});
