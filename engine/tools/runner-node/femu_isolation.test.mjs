import test from "node:test";
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { createServer, request } from "node:http";
import { spawn, spawnSync } from "node:child_process";
import { discoveryTimeoutMs, RestartBudget, rawHeadersObject, signature, supervise } from "./femu_isolation.mjs";

test("discovery timeout accepts bounded decimal seconds", () => {
  for (const value of ["", "0", "01", "-1", "abc", "123ms", "1\n", "1\r", "1\r\n", "1 ", 1, "4294967296", "9".repeat(5000)]) {
    assert.equal(discoveryTimeoutMs(value), 15000);
  }
  assert.equal(discoveryTimeoutMs("1"), 1000);
  assert.equal(discoveryTimeoutMs("60"), 60000);
  assert.equal(discoveryTimeoutMs("600"), 600000);
  assert.equal(discoveryTimeoutMs("9999"), 600000);
  assert.equal(discoveryTimeoutMs("4294967295"), 600000);
});

test("a silent worker times out at FUNCTIONS_DISCOVERY_TIMEOUT", async t => {
  const previous = process.env.FUNCTIONS_DISCOVERY_TIMEOUT;
  t.after(() => {
    if (previous === undefined) delete process.env.FUNCTIONS_DISCOVERY_TIMEOUT;
    else process.env.FUNCTIONS_DISCOVERY_TIMEOUT = previous;
  });
  process.env.FUNCTIONS_DISCOVERY_TIMEOUT = "1";
  const start = performance.now();
  await assert.rejects(supervise({
    Reader: TestReader, send: () => {}, localSecrets: new Map(), admitted: () => true,
    spawnImpl: () => spawn(process.execPath, ["-e", "process.stdin.resume()"], { stdio: "pipe" }),
    stdin: new PassThrough(), exit: () => {}, onSigterm: () => {},
  }), { message: "Functions worker startup timed out after 1000ms (set FUNCTIONS_DISCOVERY_TIMEOUT in seconds to increase)" });
  const elapsed = performance.now() - start;
  assert.ok(elapsed >= 950 && elapsed < 3000, String(elapsed));
});

function encodeFrame(msg) {
  const text = JSON.stringify(msg);
  return Buffer.from(`${Buffer.byteLength(text)}\n${text}`, "utf8");
}

class TestReader {
  constructor(onMessage, isStopped = () => false) {
    this.onMessage = onMessage;
    this.isStopped = isStopped;
    this.buf = Buffer.alloc(0);
  }
  push(chunk) {
    this.buf = Buffer.concat([this.buf, Buffer.from(chunk)]);
    while (!this.isStopped() && this.buf.length > 0) {
      const nl = this.buf.indexOf(10);
      if (nl < 0) return;
      const lenStr = this.buf.subarray(0, nl).toString("utf8");
      if (!/^[1-9][0-9]*$/.test(lenStr)) throw new Error("invalid frame length");
      const len = Number(lenStr);
      if (this.buf.length < nl + 1 + len) return;
      const body = this.buf.subarray(nl + 1, nl + 1 + len).toString("utf8");
      this.buf = this.buf.subarray(nl + 1 + len);
      this.onMessage(JSON.parse(body), body);
    }
  }
}

function makeFakeChild(onWrite) {
  const child = new EventEmitter();
  child.stdout = new PassThrough();
  child.stdin = new PassThrough();
  child.killed = false;
  child.kill = () => {
    if (child.killed) return true;
    child.killed = true;
    queueMicrotask(() => child.emit("close", null, "SIGKILL"));
    return true;
  };
  const inReader = new TestReader(msg => onWrite?.(msg, child));
  child.stdin.on("data", chunk => inReader.push(chunk));
  child.sendToParent = msg => child.stdout.write(encodeFrame(msg));
  return child;
}

test("worker start delay and cooldown belong to one function", () => {
  const alpha = new RestartBudget();
  const beta = new RestartBudget();
  for (let i = 0; i < 5; ++i) assert.equal(beta.crash(100 + i), 0);
  assert.equal(beta.crash(30099.75), 1);
  assert.equal(beta.paused(30099.99), true);
  assert.equal(beta.paused(30100), false);
  beta.reset();
  assert.deepEqual([0, 10, 110, 310, 710].map(ms => alpha.next(ms)), [0, 100, 200, 400, 800]);
  assert.throws(() => alpha.next(29999), /restart limit/);
  assert.equal(alpha.paused(29999), true);
  assert.equal(alpha.paused(30000), false);
  assert.equal(beta.next(29999), 0);
  assert.equal(alpha.next(30000), 0);
  assert.equal(alpha.next(30001), 100);
  alpha.reset();
  assert.equal(alpha.next(30002), 0);
});

test("the sixth crash pauses until expiry or a new generation", () => {
  const budget = new RestartBudget();
  for (const reset of [false, true]) {
    assert.equal(budget.restartDelay(0), 0);
    for (let i = 0; i < 5; i++) {
      assert.equal(budget.crash(i), 0);
      assert.equal(budget.restartDelay(i), 100 * 2 ** i);
    }
    assert.equal(budget.crash(5), 29995);
    assert.throws(() => budget.restartDelay(29999), /restart limit/);
    if (reset) budget.reset();
    assert.equal(budget.restartDelay(reset ? 6 : 30000), 0);
  }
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

test("rawHeadersObject preserves header casing and duplicate header values", () => {
  const headers = rawHeadersObject(["X-Custom", "one", "x-custom", "two", "Content-Type", "text/plain"]);
  assert.deepEqual(headers["X-Custom"], ["one", "two"]);
  assert.equal(headers["Content-Type"], "text/plain");
});

test("manifest mismatch removes dead worker synchronously so the next invoke restarts cleanly", async () => {
  const stdin = new PassThrough();
  const sent = [];
  const children = [];
  let workerAttempts = 0;
  const manifest = {
    codebase: "default",
    functions: [{ name: "alpha", generation: 2, trigger: { type: "pubsub" } }],
  };
  const spawnImpl = (_cmd, args) => {
    const fnIdx = args.indexOf("--function");
    const fnName = fnIdx >= 0 ? args[fnIdx + 1] : null;
    const child = makeFakeChild((msg, c) => {
      if (msg.type === "invoke") {
        c.sendToParent({ type: "result", invocationId: msg.invocationId, ok: true });
      }
    });
    children.push({ fnName, child });
    queueMicrotask(() => {
      if (!fnName) {
        child.sendToParent({ type: "hello", httpPort: 0, manifest });
      } else {
        workerAttempts++;
        const fnList = workerAttempts === 1 ? [] : manifest.functions;
        child.sendToParent({ type: "hello", httpPort: 0, manifest: { codebase: "default", functions: fnList } });
      }
    });
    return child;
  };
  const exits = [];
  const ready = supervise({
    Reader: TestReader,
    send: m => sent.push(m),
    localSecrets: new Map(),
    admitted: () => true,
    spawnImpl,
    stdin,
    exit: code => exits.push(code),
    onSigterm: () => {},
    restartDelay: () => 0,
  });
  await new Promise(r => setTimeout(r, 10));
  stdin.write(encodeFrame({ type: "isolation:plan", names: ["alpha"] }));
  await ready;

  stdin.write(encodeFrame({ type: "invoke", invocationId: "inv-1", function: "alpha" }));
  await new Promise(r => setTimeout(r, 20));
  const first = sent.find(m => m.invocationId === "inv-1");
  assert.equal(first?.ok, false);
  assert.match(first?.error ?? "", /missing from worker manifest/);

  stdin.write(encodeFrame({ type: "invoke", invocationId: "inv-2", function: "alpha" }));
  await new Promise(r => setTimeout(r, 20));
  const second = sent.find(m => m.invocationId === "inv-2");
  assert.equal(second?.ok, true);
  assert.equal(workerAttempts, 2);

  stdin.write(encodeFrame({ type: "shutdown" }));
});

test("worker exit racing with invoke and clock:runDue rejects immediately without hanging", async () => {
  const stdin = new PassThrough();
  const sent = [];
  let alphaChild = null;
  const manifest = {
    codebase: "default",
    functions: [{ name: "alpha", generation: 2, trigger: { type: "pubsub" } }],
  };
  const spawnImpl = (_cmd, args) => {
    const fnName = args.includes("--function") ? args[args.indexOf("--function") + 1] : null;
    const child = makeFakeChild((msg, c) => {
      if (msg.type === "invoke" && msg.invocationId === "warm") {
        c.sendToParent({ type: "result", invocationId: msg.invocationId, ok: true });
      } else if (msg.type === "clock:runDue") {
        // Crash right as clock:runDue arrives
        c.kill("SIGKILL");
      }
    });
    if (fnName === "alpha") alphaChild = child;
    queueMicrotask(() => child.sendToParent({ type: "hello", httpPort: 0, manifest }));
    return child;
  };
  const ready = supervise({
    Reader: TestReader,
    send: m => sent.push(m),
    localSecrets: new Map(),
    admitted: () => true,
    spawnImpl,
    stdin,
    exit: () => {},
    onSigterm: () => {},
    restartDelay: () => 0,
  });
  await new Promise(r => setTimeout(r, 10));
  stdin.write(encodeFrame({ type: "isolation:plan", names: ["alpha"] }));
  await ready;

  stdin.write(encodeFrame({ type: "invoke", invocationId: "warm", function: "alpha" }));
  await new Promise(r => setTimeout(r, 20));
  assert.equal(sent.find(m => m.invocationId === "warm")?.ok, true);
  assert.ok(alphaChild);

  stdin.write(encodeFrame({ type: "invoke", invocationId: "pending", function: "alpha" }));
  await new Promise(resolve => setImmediate(resolve));
  stdin.write(encodeFrame({ type: "clock:runDue", invocationId: "due-1", budget: 100 }));
  await new Promise(r => setTimeout(r, 25));
  alphaChild.sendToParent({ type: "result", invocationId: "pending", ok: true });
  assert.deepEqual(sent.filter(m => m.invocationId === "pending").map(m => m.ok), [false]);
  const due = sent.find(m => m.invocationId === "due-1");
  assert.equal(due?.type, "clock:ran");
  assert.equal(due?.ok, false);

  stdin.write(encodeFrame({ type: "shutdown" }));
});

test("stop suppresses buffered frames, post-stop sends, and pending restart timers", async () => {
  const stdin = new PassThrough();
  const sent = [];
  let spawns = 0;
  const manifest = {
    codebase: "default",
    functions: [{ name: "alpha", generation: 2, trigger: { type: "pubsub" } }],
  };
  const spawnImpl = (_cmd, args) => {
    const fnName = args.includes("--function") ? args[args.indexOf("--function") + 1] : null;
    if (fnName) spawns++;
    const child = makeFakeChild();
    queueMicrotask(() => {
      if (!fnName) child.sendToParent({ type: "hello", httpPort: 0, manifest });
      else child.kill("SIGKILL"); // fail first start so second start hits backoff
    });
    return child;
  };
  const ready = supervise({
    Reader: TestReader,
    send: m => sent.push(m),
    localSecrets: new Map(),
    admitted: () => true,
    spawnImpl,
    stdin,
    exit: () => {},
    onSigterm: () => {},
    restartDelay: ms => (ms > 0 ? 500 : 0),
  });
  await new Promise(r => setTimeout(r, 10));
  stdin.write(encodeFrame({ type: "isolation:plan", names: ["alpha"] }));
  await ready;

  // First invoke fails (consumes attempt 0, next attempt has 500ms backoff)
  stdin.write(encodeFrame({ type: "invoke", invocationId: "fail-1", function: "alpha" }));
  await new Promise(r => setTimeout(r, 20));
  assert.equal(spawns, 1);

  // Second invoke enters 500ms backoff sleep
  stdin.write(encodeFrame({ type: "invoke", invocationId: "backoff-2", function: "alpha" }));
  await new Promise(r => setTimeout(r, 10));
  const sentBeforeStop = sent.length;

  // Send shutdown + a buffered clock:set in the exact same stdin chunk
  stdin.write(Buffer.concat([
    encodeFrame({ type: "shutdown" }),
    encodeFrame({ type: "clock:set", invocationId: "after-stop", instantNanos: "1", elapsedNanos: "1", following: false }),
  ]));
  await new Promise(r => setTimeout(r, 60));

  assert.equal(sent.length, sentBeforeStop, "no frames emitted after stop()");
  assert.equal(spawns, 1, "backoff timer canceled, no restart spawned after stop()");
});

test("invalid stdin frame stops supervisor, kills children, and exits with code 2", async () => {
  const stdin = new PassThrough();
  const sent = [];
  let alphaChild = null;
  const exits = [];
  const manifest = {
    codebase: "default",
    functions: [{ name: "alpha", generation: 2, trigger: { type: "pubsub" } }],
  };
  const spawnImpl = (_cmd, args) => {
    const fnName = args.includes("--function") ? args[args.indexOf("--function") + 1] : null;
    const child = makeFakeChild((msg, c) => {
      if (msg.type === "invoke") c.sendToParent({ type: "result", invocationId: msg.invocationId, ok: true });
    });
    if (fnName === "alpha") alphaChild = child;
    queueMicrotask(() => child.sendToParent({ type: "hello", httpPort: 0, manifest }));
    return child;
  };
  const ready = supervise({
    Reader: TestReader,
    send: m => sent.push(m),
    localSecrets: new Map(),
    admitted: () => true,
    spawnImpl,
    stdin,
    exit: code => exits.push(code),
    onSigterm: () => {},
  });
  await new Promise(r => setTimeout(r, 10));
  stdin.write(encodeFrame({ type: "isolation:plan", names: ["alpha"] }));
  await ready;

  stdin.write(encodeFrame({ type: "invoke", invocationId: "warm", function: "alpha" }));
  await new Promise(r => setTimeout(r, 15));
  assert.equal(alphaChild.killed, false);

  stdin.write(Buffer.from("not-a-length\n{}", "utf8"));
  await new Promise(r => setTimeout(r, 40));
  assert.equal(alphaChild.killed, true);
  assert.deepEqual(exits, [2]);
});

test("WorkerCalls stop on stdin error ignores late input and worker output", async () => {
  const stdin = new PassThrough();
  const sent = [];
  const child = makeFakeChild();
  const ready = supervise({
    Reader: TestReader, stdin, send: message => sent.push(message),
    localSecrets: new Map(), admitted: () => true, spawnImpl: () => child,
    exit: () => {}, onSigterm: () => {},
  });
  child.sendToParent({ type: "hello", httpPort: 0, manifest: { functions: [] } });
  stdin.write(encodeFrame({ type: "isolation:plan", names: [] }));
  await ready;
  stdin.write(encodeFrame({ type: "clock:runDue", invocationId: "pending" }));
  await new Promise(resolve => setImmediate(resolve));
  const before = sent.length;
  stdin.emit("error", new Error("input lost"));
  stdin.emit("data", encodeFrame({ type: "clock:set", invocationId: "late" }));
  child.sendToParent({ type: "clock:ran", invocationId: "pending" });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(child.killed, true);
  assert.equal(sent.length, before);
});

test("HTTP client disconnect during acquire or body upload does not crash supervisor", async () => {
  const stdin = new PassThrough();
  const sent = [];
  let betaChild;
  let betaCount = 0;
  const upstreamBeta = createServer((req, res) => {
    req.on("error", () => {});
    if (req.url.endsWith("?exit")) {
      // Keep the socket open (and omit close) so only the child exit can settle this request.
      betaChild.emit("exit", 1, null);
      return;
    }
    if (req.url.endsWith("/beta")) betaCount++;
    req.resume();
    req.on("end", () => res.writeHead(200, { "content-type": "text/plain" }).end(`beta:${betaCount}:${req.rawHeaders.join(",")}`));
  });
  await new Promise(r => upstreamBeta.listen(0, "127.0.0.1", r));
  const betaPort = upstreamBeta.address().port;

  let resolveAlphaHello;
  let alphaSpawned;
  const alphaStarted = new Promise(r => { alphaSpawned = r; });
  const manifest = {
    codebase: "default",
    functions: [
      { name: "alpha", generation: 2, trigger: { type: "http" } },
      { name: "beta", generation: 2, trigger: { type: "http" } },
    ],
  };
  const spawnImpl = (_cmd, args) => {
    const fnName = args.includes("--function") ? args[args.indexOf("--function") + 1] : null;
    const child = makeFakeChild();
    if (!fnName) {
      queueMicrotask(() => child.sendToParent({ type: "hello", httpPort: 1, manifest }));
    } else if (fnName === "beta") {
      betaChild = child;
      queueMicrotask(() => child.sendToParent({ type: "hello", httpPort: betaPort, manifest }));
    } else {
      resolveAlphaHello = () => child.sendToParent({ type: "hello", httpPort: betaPort, manifest });
      alphaSpawned();
    }
    return child;
  };
  const ready = supervise({
    Reader: TestReader,
    send: m => sent.push(m),
    localSecrets: new Map(),
    admitted: () => true,
    spawnImpl,
    stdin,
    exit: () => {},
    onSigterm: () => {},
  });
  try {
    await new Promise(r => setTimeout(r, 10));
    stdin.write(encodeFrame({ type: "isolation:plan", names: ["alpha", "beta"] }));
    await ready;

    const hello = sent.find(m => m.type === "hello");
    assert.ok(hello?.httpPort > 0);

    // Abort a POST request while alpha is still cold-starting
    const abortedReq = request({
      host: "127.0.0.1",
      port: hello.httpPort,
      method: "POST",
      path: "/proj/us-central1/alpha",
      headers: { "content-length": "1048576" },
    });
    abortedReq.on("error", () => {});
    abortedReq.write(Buffer.alloc(65536, 65));
    await alphaStarted;
    abortedReq.destroy();
    await new Promise(r => setTimeout(r, 30));
    resolveAlphaHello?.();
    await new Promise(r => setTimeout(r, 20));

    // Sibling beta still serves requests cleanly and preserves rawHeaders
    const body = await new Promise((resolve, reject) => {
      const req = request({
        host: "127.0.0.1",
        port: hello.httpPort,
        method: "GET",
        path: "/proj/us-central1/beta",
        headers: { "X-Case-Check": ["a", "b"] },
      }, res => {
        let data = "";
        res.on("data", d => { data += d; });
        res.on("end", () => resolve({ status: res.statusCode, data }));
      });
      req.on("error", reject);
      req.end();
    });
    assert.equal(body.status, 200);
    assert.match(body.data, /beta:1:/);
    assert.match(body.data, /X-Case-Check,a,X-Case-Check,b/);

    // Also abort AFTER proxy has already started streaming to a warm worker (alpha)
    let upstreamSawAbort = false;
    let resolveUpstreamReq;
    const upstreamStarted = new Promise(r => { resolveUpstreamReq = r; });
    upstreamBeta.once("request", req => {
      if (req.url.endsWith("/alpha")) {
        resolveUpstreamReq();
        req.once("aborted", () => { upstreamSawAbort = true; });
        req.once("close", () => { if (!req.complete) upstreamSawAbort = true; });
      }
    });
    const streamingReq = request({
      host: "127.0.0.1",
      port: hello.httpPort,
      method: "POST",
      path: "/proj/us-central1/alpha",
      headers: { "content-length": "1048576" },
    });
    streamingReq.on("error", () => {});
    streamingReq.write(Buffer.alloc(16384, 66));
    await upstreamStarted;
    streamingReq.destroy();
    await new Promise(r => setTimeout(r, 30));
    assert.equal(upstreamSawAbort, true, "upstream must observe abort when client disconnects mid-upload");

    // Sibling beta still serves cleanly after mid-stream abort
    const body2 = await new Promise((resolve, reject) => {
      const req = request({
        host: "127.0.0.1",
        port: hello.httpPort,
        method: "GET",
        path: "/proj/us-central1/beta",
      }, res => {
        let data = "";
        res.on("data", d => { data += d; });
        res.on("end", () => resolve({ status: res.statusCode, data }));
      });
      req.on("error", reject);
      req.end();
    });
    assert.equal(body2.status, 200);
    assert.match(body2.data, /beta:2:/);

    const status = await new Promise((resolve, reject) => {
      const req = request({
        host: "127.0.0.1", port: hello.httpPort, path: "/proj/us-central1/beta?exit",
        signal: AbortSignal.timeout(2000),
      }, res => {
        res.resume();
        res.on("end", () => resolve(res.statusCode));
      });
      req.on("error", reject);
      req.end();
    });
    assert.equal(status, 502);
  } finally {
    stdin.write(encodeFrame({ type: "shutdown" }));
    upstreamBeta.closeAllConnections?.();
    await new Promise(r => upstreamBeta.close(r));
  }
});

test("declared secret names are scrubbed from dotenv unless backed by .secret.local (Rust isolation.rs)", async () => {
  const stdin = new PassThrough();
  const sent = [];
  const seenEnvs = new Map();
  process.env.FEMU_TEST_DOTENV_ONLY = "from-dotenv";
  process.env.FEMU_TEST_DECLARED_DOTENV = "dotenv-shadowed";
  process.env.FEMU_TEST_SECRET_KEY = "from-secret";
  const manifest = {
    codebase: "default",
    functions: [
      { name: "alpha", generation: 2, trigger: { type: "pubsub" }, secrets: ["FEMU_TEST_DECLARED_DOTENV", "FEMU_TEST_SECRET_KEY"] },
      { name: "beta", generation: 2, trigger: { type: "pubsub" }, secrets: [] },
    ],
  };
  try {
    const spawnImpl = (_cmd, args, opts) => {
      const fnName = args.includes("--function") ? args[args.indexOf("--function") + 1] : null;
      if (fnName) seenEnvs.set(fnName, { ...opts.env });
      const child = makeFakeChild((msg, c) => {
        if (msg.type === "invoke") c.sendToParent({ type: "result", invocationId: msg.invocationId, ok: true });
      });
      queueMicrotask(() => child.sendToParent({ type: "hello", httpPort: 0, manifest }));
      return child;
    };
    const ready = supervise({
      Reader: TestReader,
      send: m => sent.push(m),
      localSecrets: new Map([["FEMU_TEST_SECRET_KEY", "from-secret"]]),
      admitted: () => true,
      spawnImpl,
      stdin,
      exit: () => {},
      onSigterm: () => {},
    });
    await new Promise(r => setTimeout(r, 10));
    stdin.write(encodeFrame({
      type: "isolation:plan",
      functions: [
        { name: "alpha", entryPoint: "group.alpha", signature: "cloudevent", blockingAuth: false, secrets: ["FEMU_TEST_DECLARED_DOTENV", "FEMU_TEST_SECRET_KEY"] },
        { name: "beta", entryPoint: "beta", signature: "cloudevent", blockingAuth: false, secrets: [] },
      ],
    }));
    await ready;

    stdin.write(encodeFrame({ type: "invoke", invocationId: "i1", function: "alpha" }));
    stdin.write(encodeFrame({ type: "invoke", invocationId: "i2", function: "beta" }));
    await new Promise(r => setTimeout(r, 25));

    assert.equal(seenEnvs.get("alpha").FUNCTION_TARGET, "group.alpha");
    assert.equal(seenEnvs.get("alpha").K_SERVICE, "alpha");
    assert.equal(seenEnvs.get("alpha").FEMU_TEST_DOTENV_ONLY, "from-dotenv");
    assert.equal(seenEnvs.get("alpha").FEMU_TEST_DECLARED_DOTENV, undefined);
    assert.equal(seenEnvs.get("alpha").FEMU_TEST_SECRET_KEY, "from-secret");
    assert.equal(seenEnvs.get("beta").FEMU_TEST_DOTENV_ONLY, "from-dotenv");
    assert.equal(seenEnvs.get("beta").FEMU_TEST_DECLARED_DOTENV, "dotenv-shadowed");
    assert.equal(seenEnvs.get("beta").FEMU_TEST_SECRET_KEY, undefined);
    stdin.write(encodeFrame({ type: "shutdown" }));
  } finally {
    delete process.env.FEMU_TEST_DOTENV_ONLY;
    delete process.env.FEMU_TEST_DECLARED_DOTENV;
    delete process.env.FEMU_TEST_SECRET_KEY;
  }
});

test("discovery exiting before plan does not hang non-empty plan and rejects empty plan", async () => {
  const manifest = {
    codebase: "default",
    functions: [{ name: "alpha", generation: 2, trigger: { type: "pubsub" } }],
  };
  // Case 1: discovery exits before non-empty plan arrives
  {
    const stdin = new PassThrough();
    const sent = [];
    let discoveryChild = null;
    const spawnImpl = (_cmd, args) => {
      const fnName = args.includes("--function") ? args[args.indexOf("--function") + 1] : null;
      const child = makeFakeChild();
      if (!fnName) discoveryChild = child;
      queueMicrotask(() => child.sendToParent({ type: "hello", httpPort: 0, manifest }));
      return child;
    };
    const ready = supervise({
      Reader: TestReader,
      send: m => sent.push(m),
      localSecrets: new Map(),
      admitted: () => true,
      spawnImpl,
      stdin,
      exit: () => {},
      onSigterm: () => {},
    });
    await new Promise(r => setTimeout(r, 15));
    discoveryChild.kill("SIGKILL");
    await new Promise(r => setTimeout(r, 15));
    stdin.write(encodeFrame({ type: "isolation:plan", names: ["alpha"] }));
    await ready;
    assert.ok(sent.some(m => m.type === "hello"));
    stdin.write(encodeFrame({ type: "shutdown" }));
  }
  // Case 2: discovery exits before empty plan arrives -> must reject instead of publishing dead discovery
  {
    const stdin = new PassThrough();
    const sent = [];
    let discoveryChild = null;
    const spawnImpl = () => {
      const child = makeFakeChild();
      discoveryChild = child;
      queueMicrotask(() => child.sendToParent({ type: "hello", httpPort: 0, manifest: { codebase: "default", functions: [] } }));
      return child;
    };
    const ready = supervise({
      Reader: TestReader,
      send: m => sent.push(m),
      localSecrets: new Map(),
      admitted: () => true,
      spawnImpl,
      stdin,
      exit: () => {},
      onSigterm: () => {},
    });
    await new Promise(r => setTimeout(r, 15));
    discoveryChild.kill("SIGKILL");
    await new Promise(r => setTimeout(r, 15));
    stdin.write(encodeFrame({ type: "isolation:plan", names: [] }));
    await assert.rejects(ready, /discovery worker exited/);
    assert.ok(!sent.some(m => m.type === "hello"));
  }
});

test("cold-start worker waits for clock:set ack before serving the first HTTP request", async () => {
  const stdin = new PassThrough();
  const sent = [];
  const events = [];
  let ackClockSync = null;
  const upstream = createServer((req, res) => {
    events.push("http");
    res.writeHead(200, { "content-type": "text/plain" }).end("ok");
  });
  await new Promise(r => upstream.listen(0, "127.0.0.1", r));
  const port = upstream.address().port;
  const manifest = {
    codebase: "default",
    functions: [{ name: "alpha", generation: 2, trigger: { type: "http" } }],
  };
  const spawnImpl = (_cmd, args) => {
    const fnName = args.includes("--function") ? args[args.indexOf("--function") + 1] : null;
    const child = makeFakeChild((msg, c) => {
      if (msg.type === "clock:set") {
        if (!fnName) {
          c.sendToParent({ type: "result", invocationId: msg.invocationId, ok: true });
        } else {
          ackClockSync = () => {
            events.push("clock-ack");
            c.sendToParent({ type: "result", invocationId: msg.invocationId, ok: true });
          };
        }
      }
    });
    queueMicrotask(() => child.sendToParent({ type: "hello", httpPort: fnName ? port : 1, manifest }));
    return child;
  };
  const ready = supervise({
    Reader: TestReader,
    send: m => sent.push(m),
    localSecrets: new Map(),
    admitted: () => true,
    spawnImpl,
    stdin,
    exit: () => {},
    onSigterm: () => {},
  });
  try {
    await new Promise(r => setTimeout(r, 10));
    stdin.write(encodeFrame({ type: "clock:set", invocationId: "c1", instantNanos: "100", elapsedNanos: "0", following: false }));
    stdin.write(encodeFrame({ type: "isolation:plan", names: ["alpha"] }));
    await ready;
    const hello = sent.find(m => m.type === "hello");
    const responsePromise = new Promise((resolve, reject) => {
      const req = request({ host: "127.0.0.1", port: hello.httpPort, method: "GET", path: "/p/us-central1/alpha" }, res => {
        let b = "";
        res.on("data", d => { b += d; });
        res.on("end", () => resolve({ status: res.statusCode, b }));
      });
      req.on("error", reject);
      req.end();
    });
    await new Promise(r => setTimeout(r, 40));
    assert.deepEqual(events, [], "HTTP must not reach upstream before clock:set ack");
    assert.ok(ackClockSync, "worker must have received clock:set");
    ackClockSync();
    const res = await responsePromise;
    assert.equal(res.status, 200);
    assert.deepEqual(events, ["clock-ack", "http"]);
  } finally {
    stdin.write(encodeFrame({ type: "shutdown" }));
    upstream.closeAllConnections?.();
    await new Promise(r => upstream.close(r));
  }
});

test("stop reaps a real spawned child process", async () => {
  const stdin = new PassThrough();
  const sent = [];
  let realChild = null;
  const manifest = {
    codebase: "default",
    functions: [{ name: "alpha", generation: 2, trigger: { type: "pubsub" } }],
  };
  const spawnImpl = (_cmd, args) => {
    const fnName = args.includes("--function") ? args[args.indexOf("--function") + 1] : null;
    if (!fnName) {
      const child = makeFakeChild();
      queueMicrotask(() => child.sendToParent({ type: "hello", httpPort: 0, manifest }));
      return child;
    }
    const script = [
      `const m = ${JSON.stringify({ type: "hello", httpPort: 0, manifest })};`,
      `const s = JSON.stringify(m);`,
      `process.stdout.write(Buffer.byteLength(s) + "\\n" + s);`,
      `setInterval(() => {}, 10000);`,
    ].join("");
    realChild = spawn(process.execPath, ["-e", script], { stdio: ["pipe", "pipe", "inherit"] });
    return realChild;
  };
  const ready = supervise({
    Reader: TestReader,
    send: m => sent.push(m),
    localSecrets: new Map(),
    admitted: () => true,
    spawnImpl,
    stdin,
    exit: () => {},
    onSigterm: () => {},
  });
  await new Promise(r => setTimeout(r, 10));
  stdin.write(encodeFrame({ type: "isolation:plan", names: ["alpha"] }));
  await ready;

  stdin.write(encodeFrame({ type: "invoke", invocationId: "i1", function: "alpha" }));
  await new Promise(r => setTimeout(r, 150));
  assert.ok(realChild?.pid > 0);
  const closed = new Promise(resolve => realChild.once("close", (code, sig) => resolve({ code, sig })));
  stdin.write(encodeFrame({ type: "shutdown" }));
  const res = await closed;
  assert.equal(res.sig, "SIGKILL");
});

test("worker:recycle kills only the target function worker and preserves siblings", async () => {
  const stdin = new PassThrough();
  const sent = [];
  const children = new Map();
  let alphaSpawns = 0;
  let betaSpawns = 0;
  const manifest = {
    codebase: "default",
    functions: [
      { name: "alpha", generation: 2, trigger: { type: "blockingAuth" } },
      { name: "beta", generation: 2, trigger: { type: "pubsub" } },
    ],
  };
  const spawnImpl = (_cmd, args) => {
    const fnName = args.includes("--function") ? args[args.indexOf("--function") + 1] : null;
    if (fnName === "alpha") alphaSpawns++;
    if (fnName === "beta") betaSpawns++;
    const child = makeFakeChild((msg, c) => {
      if (msg.type === "invoke") c.sendToParent({ type: "result", invocationId: msg.invocationId, ok: true });
    });
    if (fnName) children.set(fnName, child);
    queueMicrotask(() => child.sendToParent({ type: "hello", httpPort: 0, manifest }));
    return child;
  };
  const ready = supervise({
    Reader: TestReader,
    send: m => sent.push(m),
    localSecrets: new Map(),
    admitted: () => true,
    spawnImpl,
    stdin,
    exit: () => {},
    onSigterm: () => {},
    restartDelay: () => 0,
  });
  await new Promise(r => setTimeout(r, 10));
  stdin.write(encodeFrame({
    type: "isolation:plan",
    functions: [
      { name: "alpha", blockingAuth: true },
      { name: "beta", blockingAuth: false },
    ],
  }));
  await ready;

  stdin.write(encodeFrame({ type: "invoke", invocationId: "b1", function: "beta" }));
  await new Promise(r => setTimeout(r, 20));
  const alphaBefore = children.get("alpha");
  const betaBefore = children.get("beta");
  assert.equal(alphaSpawns, 1);
  assert.equal(betaSpawns, 1);

  const alphaState = sent.find(m => m.type === "worker:state" && m.name === "alpha" && m.alive === true);
  assert.ok(alphaState && alphaState.generation > 0, "worker:state must report generation");

  stdin.write(encodeFrame({ type: "worker:recycle", function: "alpha", generation: alphaState.generation }));
  await new Promise(r => setTimeout(r, 30));
  assert.equal(alphaBefore.killed, true, "target blocking worker must be killed");
  assert.equal(betaBefore.killed, false, "sibling worker must stay alive");
  assert.equal(alphaSpawns, 2, "blocking worker must respawn in background");
  const alphaAfter = children.get("alpha");
  assert.notEqual(alphaAfter, alphaBefore);

  // Stale recycle for the old generation must NOT kill the successor worker.
  stdin.write(encodeFrame({ type: "worker:recycle", function: "alpha", generation: alphaState.generation }));
  await new Promise(r => setTimeout(r, 20));
  assert.equal(alphaAfter.killed, false, "stale recycle must not kill successor worker");
  assert.equal(alphaSpawns, 2);

  // Sibling beta still responds without respawn; successor alpha responds cleanly.
  stdin.write(encodeFrame({ type: "invoke", invocationId: "b2", function: "beta" }));
  stdin.write(encodeFrame({ type: "invoke", invocationId: "a2", function: "alpha" }));
  await new Promise(r => setTimeout(r, 30));
  assert.equal(betaSpawns, 1, "sibling beta must not respawn");
  assert.equal(alphaSpawns, 2, "successor alpha must stay alive");
  assert.ok(sent.some(m => m.type === "result" && m.invocationId === "b2" && m.ok === true));
  assert.ok(sent.some(m => m.type === "result" && m.invocationId === "a2" && m.ok === true));
  stdin.write(encodeFrame({ type: "shutdown" }));
});

test("worker:recycle with requestId targets only the worker that actually served that request", async () => {
  const { createServer, request: httpRequest } = await import("node:http");
  const stdin = new PassThrough();
  const sent = [];
  const children = [];
  const servers = [];
  const manifest = {
    codebase: "default",
    functions: [{ name: "alpha", generation: 2, trigger: { type: "blockingAuth" } }],
  };
  const spawnImpl = (_cmd, args) => {
    const fnName = args.includes("--function") ? args[args.indexOf("--function") + 1] : null;
    const child = makeFakeChild(() => {});
    if (fnName) children.push(child);
    const srv = createServer((req, res) => {
      assert.equal(req.headers["x-fireemu-blocking-request-id"], undefined, "internal header must be stripped");
      res.writeHead(200, { "content-length": "2" }).end("{}");
    });
    servers.push(srv);
    srv.listen(0, "127.0.0.1", () => {
      child.sendToParent({ type: "hello", httpPort: srv.address().port, manifest });
    });
    return child;
  };
  const ready = supervise({
    Reader: TestReader,
    send: m => sent.push(m),
    localSecrets: new Map(),
    admitted: () => true,
    spawnImpl,
    stdin,
    exit: () => {},
    onSigterm: () => {},
    restartDelay: () => 0,
  });
  await new Promise(r => setTimeout(r, 10));
  stdin.write(encodeFrame({ type: "isolation:plan", functions: [{ name: "alpha", blockingAuth: true }] }));
  await ready;
  const hello = sent.find(m => m.type === "hello");
  assert.ok(hello && hello.httpPort > 0);
  assert.equal(children.length, 1);

  // Send request #1 to G1 via supervisor HTTP proxy.
  await new Promise((resolve, reject) => {
    const req = httpRequest({
      host: "127.0.0.1",
      port: hello.httpPort,
      method: "POST",
      path: "/p/us-central1/alpha",
      headers: { "x-fireemu-blocking-request-id": "req-1", "content-length": "2" },
    }, res => { res.resume(); res.once("end", resolve); });
    req.on("error", reject);
    req.end("{}");
  });

  // Recycle by requestId "req-1" kills G1 and respawns G2.
  stdin.write(encodeFrame({ type: "worker:recycle", function: "alpha", requestId: "req-1" }));
  await new Promise(r => setTimeout(r, 40));
  assert.equal(children[0].killed, true);
  assert.equal(children.length, 2);
  assert.equal(children[1].killed, false);

  // Stale recycle for "req-1" must NOT kill G2.
  stdin.write(encodeFrame({ type: "worker:recycle", function: "alpha", requestId: "req-1" }));
  await new Promise(r => setTimeout(r, 20));
  assert.equal(children[1].killed, false);

  // Unknown requestId must NOT kill G2.
  stdin.write(encodeFrame({ type: "worker:recycle", function: "alpha", requestId: "req-unknown" }));
  await new Promise(r => setTimeout(r, 20));
  assert.equal(children[1].killed, false);

  stdin.write(encodeFrame({ type: "shutdown" }));
  for (const s of servers) s.close();
});

// A worker whose sockets close before its exit is reported, as a loaded machine shows it.
async function crashingWorkers(options, source) {
  const stdin = new PassThrough();
  const servers = [];
  let hello, reportExit, exited, killed;
  const said = new Promise(resolve => { hello = resolve; });
  const gone = new Promise(resolve => { exited = resolve; });
  const manifest = { codebase: "default", functions: [{ name: "alpha", generation: 2, trigger: { type: "http" } }] };
  const spawnImpl = () => {
    const child = makeFakeChild((msg, c) => {
      if (msg.type === "clock:set") c.sendToParent({ type: "result", invocationId: msg.invocationId, ok: true });
    });
    const server = createServer((req, res) => {
      if (req.url.endsWith("?drop")) return req.socket.destroy();
      if (req.url.endsWith("?partial")) res.write("half");
      else if (!req.url.endsWith("?crash")) return res.end("ok");
      killed = new Promise(resolve => { child.kill = () => { resolve(); return true; }; });
      reportExit = () => { child.emit("exit", 33, null); };
      server.close();
      setTimeout(() => server.closeAllConnections(), req.url.endsWith("?partial") ? 30 : 0);
    });
    servers.push(server);
    server.listen(0, "127.0.0.1", () => child.sendToParent({ type: "hello", httpPort: server.address().port, manifest }));
    return child;
  };
  const ready = supervise({
    ...options, Reader: TestReader, localSecrets: new Map(), admitted: () => true, spawnImpl, stdin,
    onSigterm: () => {}, exit: exited,
    send: message => {
      if (message.type === "hello") hello(message);
      if (message.type === "sources:refresh") queueMicrotask(() => stdin.write(encodeFrame({ type: "sources:plan", sources: [source] })));
      if (message.type === "isolation:discovery") queueMicrotask(() => stdin.write(encodeFrame({ type: "isolation:plan", names: ["alpha"] })));
    },
  });
  const { httpPort } = await said;
  await ready;
  return {
    gone, exit: () => reportExit(), killed: () => killed,
    get: (query, withBody = false) => new Promise(resolve => {
      const req = request({ host: "127.0.0.1", port: httpPort, path: "/p/us-central1/alpha" + query, agent: false },
        res => {
          let body = "";
          res.setEncoding("utf8").on("data", chunk => { body += chunk; });
          res.on("end", () => resolve(withBody ? [res.statusCode, body] : res.statusCode));
          res.on("error", () => resolve("cut"));
        });
      req.on("error", () => resolve("closed"));
      req.end();
    }),
    async close() {
      stdin.write(encodeFrame({ type: "shutdown" }));
      for (const server of servers) { server.close(); server.closeAllConnections(); }
    },
  };
}

test("a caller is told of a crash only when the dead worker can no longer be chosen", async () => {
  const fixture = await crashingWorkers({});
  try {
    assert.equal(await fixture.get(""), 200);
    // The exit may be reported long after the sockets close, and part of an answer may have been sent.
    for (const [query, answer, delay] of [["?crash", 502, 60], ["?crash", 502, 600], ["?partial", "cut", 600]]) {
      const crash = fixture.get(query);
      const early = await Promise.race([crash, new Promise(r => setTimeout(r, delay, "waiting"))]);
      assert.equal(early, "waiting", `${query} after ${delay} ms`);
      fixture.exit();
      assert.equal(await crash, answer);
      assert.equal(await fixture.get(""), 200);
    }
    // One that closes its port but never ends is killed, and only its exit releases the caller.
    let released = false;
    const stuck = fixture.get("?crash", true).then(status => { released = true; return status; });
    await new Promise(r => setTimeout(r, 100)); // the request has reached the worker
    await fixture.killed();
    await new Promise(r => setTimeout(r, 100));
    assert.equal(released, false);
    fixture.exit();
    assert.deepEqual(await stuck, [502, "functions runner exited unexpectedly"]);
    assert.equal(await fixture.get(""), 200);
    // A worker that only drops the connection stays alive, and its caller is answered without an exit.
    const started = Date.now();
    assert.deepEqual(await fixture.get("?drop", true), [502, "malformed response from the functions runner"]);
    assert.ok(Date.now() - started < 3000);
    assert.equal(await fixture.get(""), 200);
  } finally {
    await fixture.close();
  }
});

test("the callers of a lone shared worker stay connected until the supervisor exits", async () => {
  const folder = await mkdtemp(join(tmpdir(), "femu-shared-"));
  const fixture = await crashingWorkers({ managed: true, isolated: false }, { name: "default", source: folder, ignore: [], secrets: {} });
  try {
    assert.equal(await fixture.get(""), 200);
    let answer = "waiting";
    const crash = fixture.get("?crash").then(status => { answer = status; });
    await new Promise(r => setTimeout(r, 60));
    fixture.exit();
    assert.equal(await fixture.gone, 1);
    assert.equal(answer, "waiting");
    await crash;
  } finally {
    await fixture.close();
    await rm(folder, { recursive: true });
  }
});

test("codebases can share a name only in disjoint regions", async () => {
  const folder = await mkdtemp(join(tmpdir(), "femu-regions-"));
  const functions = ["us-west1", "us-east1"].map(region => ({ name: "alpha", region, generation: 2, trigger: { type: "http" } }));
  const start = async (names, split = false) => {
    const stdin = new PassThrough();
    const sent = [];
    const sources = names.map(name => ({ name, source: folder, ignore: [], secrets: {} }));
    const spawnImpl = (_, args) => {
      const other = args.includes("other");
      const entries = split ? [{ ...functions[0], region: other ? "europe-west1" : "us-central1",
        trigger: other ? { type: "firestore" } : { type: "http", callable: true } }] : functions;
      const child = makeFakeChild();
      queueMicrotask(() => child.sendToParent({ type: "hello", httpPort: 0, appCheck: { instrumentation: other ? "partial" : "ok" }, manifest: { codebase: "default", functions: entries } }));
      return child;
    };
    try {
      await supervise({
        managed: true, isolated: false, Reader: TestReader, localSecrets: new Map(), admitted: () => true, spawnImpl, stdin,
        onSigterm: () => {}, exit: () => {},
        send: message => {
          sent.push(message);
          if (message.type === "sources:refresh") queueMicrotask(() => stdin.write(encodeFrame({ type: "sources:plan", sources })));
        },
      });
      const hello = sent.find(message => message.type === "hello");
      if (split) assert.equal(hello.appCheck.instrumentation, "ok");
      return hello.manifest.functions;
    } finally {
      stdin.write(encodeFrame({ type: "shutdown" }));
    }
  };
  try {
    assert.deepEqual(await start(["default"]), functions);
    assert.deepEqual((await start(["default", "other"], true)).map(fn => fn.region), ["us-central1", "europe-west1"]);
    await assert.rejects(start(["default", "other"]), /Duplicate function name across codebases: alpha/);
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
});

test("Python reload failures identify the managed codebase without publishing it", async () => {
  const source = await mkdtemp(join(tmpdir(), "femu-python-"));
  const stdin = new PassThrough();
  const sent = [];
  const base = { name: "analytics", python: "runner.py", source, ignore: [], secrets: {},
    variables: { FIREBASE_CONFIG: '{"projectId":"demo-test"}' } };
  let initial = true;
  try {
    await symlink("venv", join(source, "venv"));
    const hidden = join(source, ".venv");
    await mkdir(join(hidden, "bin"), { recursive: true });
    await writeFile(join(hidden, "bin/python"), "");
    await supervise({
      managed: true, isolated: false, Reader: TestReader, localSecrets: new Map(), admitted: () => true, stdin,
      onSigterm: () => {}, exit: () => {},
      spawnImpl: (executable, args, { env }) => {
        assert.equal(executable, join(hidden, "bin/python"));
        assert.equal(env.VIRTUAL_ENV, hidden);
        const child = makeFakeChild();
        const message = initial ? { type: "hello", httpPort: 0, manifest: { functions: [] } }
          : { type: "python:failure", message: "main.py:7: SyntaxError" };
        initial = false;
        queueMicrotask(() => {
          if (message.type === "python:failure") child.emit("exit", 1, null);
          child.sendToParent(message);
          if (message.type === "python:failure") child.emit("close", 1, null);
        });
        return child;
      },
      send: message => {
        sent.push(message);
        if (message.type === "sources:refresh") queueMicrotask(() => stdin.write(encodeFrame({ type: "sources:plan", sources: [base] })));
      },
    });
    await writeFile(join(source, "main.py"), "if :");
    for (let i = 0; i < 50 && !sent.some(m => m.failure); i++) await new Promise(r => setTimeout(r, 50));
    assert.deepEqual(sent.filter(m => m.failure), [{ type: "python:refresh", index: 0, failure: "main.py:7: SyntaxError" }]);
    assert.ok(!sent.some(m => m.type === "sources:published"));
  } finally {
    stdin.write(encodeFrame({ type: "shutdown" }));
    await rm(source, { recursive: true, force: true });
  }
});

test("Node reload failures identify the managed codebase without publishing it", async () => {
  const source = await mkdtemp(join(tmpdir(), "femu-node-"));
  const stdin = new PassThrough();
  const sent = [];
  const base = { name: "analytics", source, ignore: [], secrets: {},
    variables: { FIREBASE_CONFIG: '{"projectId":"demo-test"}' } };
  let initial = true;
  try {
    await supervise({
      managed: true, isolated: false, Reader: TestReader, localSecrets: new Map(), admitted: () => true, stdin,
      onSigterm: () => {}, exit: () => {},
      spawnImpl: () => {
        const child = makeFakeChild();
        const message = initial ? { type: "hello", httpPort: 0, manifest: { functions: [] } }
          : { type: "hello", httpPort: 0, manifest: { functions: [] }, appCheck: { changed: true } };
        initial = false;
        queueMicrotask(() => {
          child.sendToParent(message);
        });
        return child;
      },
      send: message => {
        sent.push(message);
        if (message.type === "sources:refresh") queueMicrotask(() => stdin.write(encodeFrame({ type: "sources:plan", sources: [base] })));
      },
    });
    await writeFile(join(source, "index.js"), "if :");
    for (let i = 0; i < 50 && !sent.some(m => m.failure); i++) await new Promise(r => setTimeout(r, 50));
    assert.deepEqual(sent.filter(m => m.failure), [{ type: "sources:rejected", index: 0, failure: "trigger manifest changed" }]);
    assert.ok(!sent.some(m => m.type === "sources:published"));
  } finally {
    stdin.write(encodeFrame({ type: "shutdown" }));
    await rm(source, { recursive: true, force: true });
  }
});

for (const scenario of ["Python event numbers", "draining Node timers", "unresponsive draining Node", "Node retires during runDue"]) test(`mixed codebases: ${scenario}`, async t => {
  const precision = scenario === "Python event numbers";
  const racing = scenario === "Node retires during runDue";
  const silent = scenario === "unresponsive draining Node";
  const stdin = new PassThrough();
  const sent = [];
  const sources = await Promise.all(["node", "analytics"].map(async name => ({
    name, source: await mkdtemp(join(tmpdir(), "femu-mixed-")), ignore: [], secrets: {},
    variables: { FIREBASE_CONFIG: '{"projectId":"demo-test"}' },
    ...(name === "analytics" ? { python: "runner.py" } : {}),
  })));
  t.after(async () => {
    stdin.write(encodeFrame({ type: "shutdown" }));
    for (const { source } of sources) await rm(source, { recursive: true, force: true });
  });
  const deliver = msg => stdin.write(encodeFrame(msg));
  const clocks = [];
  let received, original;
  await supervise({
    managed: true, isolated: false, Reader: TestReader, stdin, admitted: () => true, exit() {}, onSigterm() {},
    send(msg) {
      sent.push(msg);
      if (msg.type === "sources:refresh") queueMicrotask(() => deliver({ type: "sources:plan", sources }));
    },
    spawnImpl(_exe, args) {
      const python = args.includes("runner.py");
      const child = makeFakeChild((msg, c) => {
        if (msg.type.startsWith("clock:")) {
          if (c === original) {
            clocks.push(msg.type);
            if (silent || racing) return;
          }
          c.sendToParent({ type: msg.type === "clock:set" ? "result" : "clock:ran", invocationId: msg.invocationId, ok: true, timers: { due: c === original ? 2 : 1 } });
        }
      });
      if (python === precision && !original) {
        original = child;
        child.stdin.once("data", chunk => { received = chunk; });
      }
      const functions = python === precision ? [{ name: "event", generation: 2, trigger: { type: "eventarc" } }] : [];
      queueMicrotask(() => child.sendToParent({ type: "hello", httpPort: 1, manifest: { functions } }));
      return child;
    },
  });
  const raw = '{"type":"invoke","function":"event","invocationId":"hold","data":{"id":9007199254740993,"amount":1.0}}';
  stdin.write(Buffer.byteLength(raw) + "\n" + raw);
  await new Promise(resolve => setImmediate(resolve));
  assert.ok(received);
  if (precision) {
    const check = spawnSync("python3", ["-c", `
import json, sys
size = int(sys.stdin.buffer.readline())
data = json.loads(sys.stdin.buffer.read(size))["data"]
assert data["id"] == 9007199254740993 and type(data["amount"]) is float and data["amount"] == 1
`], { input: received, timeout: 3000 });
    assert.equal(check.status, 0, check.stderr.toString());
    return;
  }
  if (racing) {
    deliver({ type: "clock:runDue", invocationId: "race" });
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(clocks, ["clock:runDue"]);
  }
  await writeFile(join(sources[0].source, "index.js"), "// next");
  for (let i = 0; i < 80 && !sent.some(m => m.type === "sources:published"); i++)
    await new Promise(resolve => setTimeout(resolve, 25));
  assert.ok(sent.some(m => m.type === "sources:published"));
  if (racing) {
    original.sendToParent({ type: "clock:ran", invocationId: "race", timers: { due: 2 } });
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(clocks, ["clock:runDue"]);
    assert.ok(sent.find(m => m.invocationId === "race")?.codebases);
    return;
  }
  deliver({ type: "clock:set", invocationId: "set", instantNanos: "1000000000", elapsedNanos: "1000000000" });
  for (let i = 0; i < 100 && !sent.some(m => m.invocationId === "set"); i++)
    await new Promise(resolve => setTimeout(resolve, 10));
  assert.equal(sent.find(m => m.invocationId === "set")?.ok, true);
  deliver({ type: "clock:runDue", invocationId: "due" });
  for (let i = 0; i < 100 && !sent.some(m => m.invocationId === "due"); i++)
    await new Promise(resolve => setTimeout(resolve, 10));
  const rows = sent.find(m => m.invocationId === "due")?.codebases;
  assert.equal(rows?.find(row => row.codebase === "node")?.timers.due, silent ? 1 : 3);
  assert.deepEqual(clocks, ["clock:set", "clock:runDue"]);
});

for (const isolated of [false, true]) test(`publishing one source resets only its budget (isolated=${isolated})`, async t => {
  const stdin = new PassThrough();
  const sent = [];
  const sources = await Promise.all(["alpha", "beta"].map(async name => ({
    name, source: await mkdtemp(join(tmpdir(), "femu-budget-")), ignore: [], secrets: {},
    variables: { TZ: name === "alpha" ? "Asia/Tokyo" : "UTC" },
  })));
  const spec = name => ({ name, generation: 2, trigger: { type: "http" } });
  const children = new Map();
  const deliver = msg => queueMicrotask(() => stdin.write(encodeFrame(msg)));
  const cooldowns = [];
  const schedule = globalThis.setTimeout;
  t.mock.method(globalThis, "setTimeout", (fn, ms, ...args) => {
    if (ms > 25000 && ms <= 30000) {
      cooldowns.push(fn);
      return;
    }
    return schedule(fn, ms, ...args);
  });
  t.after(async () => {
    stdin.write(encodeFrame({ type: "shutdown" }));
    for (const { source } of sources) await rm(source, { recursive: true, force: true });
  });
  await supervise({
    managed: true, isolated, Reader: TestReader, stdin, admitted: () => true, exit() {}, onSigterm() {},
    restartDelay: () => 0,
    send(msg) {
      sent.push(msg);
      if (msg.type === "sources:refresh") deliver({ type: "sources:plan", sources });
      if (msg.type === "isolation:discovery") deliver({ type: "isolation:plan", names: ["alpha", "beta", "warm", "cold"] });
    },
    spawnImpl(_exe, args, { env }) {
      const base = args[args.indexOf("--codebase") + 1];
      assert.equal(env.TZ, base === "alpha" ? "Asia/Tokyo" : "UTC");
      const name = args.includes("--function") && args.at(-1);
      const names = name ? [name] : base === "alpha" ? ["alpha", "warm", "cold"] : ["beta"];
      const child = makeFakeChild((msg, c) => {
        if (msg.type === "invoke") c.sendToParent({ type: "result", invocationId: msg.invocationId, ok: true });
      });
      children.set(name || base, child);
      queueMicrotask(() => child.sendToParent({ type: "hello", httpPort: 1, manifest: { functions: names.map(spec) } }));
      return child;
    },
  });
  const invoke = async name => {
    deliver({ type: "invoke", function: name, invocationId: name });
    await new Promise(resolve => setImmediate(resolve));
    return sent.at(-1);
  };
  const publish = async () => {
    await writeFile(join(sources[0].source, "index.js"), "// next");
    for (let i = 0; i < 60 && !sent.some(m => m.type === "sources:published"); i++)
      await new Promise(resolve => setTimeout(resolve, 25));
    assert.ok(sent.some(m => m.type === "sources:published"));
  };
  if (!isolated) {
    children.get("alpha").kill();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal((await invoke("alpha")).ok, true);
    await publish();
    assert.ok(!sent.some(m => m.type === "worker:state"));
    return;
  }
  assert.equal((await invoke("warm")).ok, true);
  for (const name of ["alpha", "beta"]) {
    for (let i = 1; i <= 6; i++) {
      assert.equal((await invoke(name)).ok, true);
      children.get(name).kill();
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(Boolean(sent.at(-1).restartPaused), i === 6);
    }
    const port = sent.find(msg => msg.type === "hello").httpPort;
    const response = await fetch(`http://127.0.0.1:${port}/demo/us/${name}`);
    assert.equal(response.status, 503);
    assert.match((await response.json()).error.message, /restart limit/);
  }
  const before = sent.length;
  await publish();
  assert.deepEqual(sent.slice(before).filter(m => m.type === "worker:state").map(m => [m.name, m.alive]),
    [["warm", true], ["alpha", false]]);
  assert.equal(sent.findLast(m => m.name === "alpha").started, false);
  assert.equal((await invoke("alpha")).ok, true);
  assert.match((await invoke("beta")).error, /restart limit/);
  // A late expiry from alpha's old generation must not clear its replacement's pause.
  for (let i = 0; i < 6; ++i) {
    if (i) assert.equal((await invoke("alpha")).ok, true);
    children.get("alpha").kill();
    await new Promise(resolve => setImmediate(resolve));
  }
  assert.equal(cooldowns.length, 3);
  cooldowns[0]();
  cooldowns[1]();
  await new Promise(resolve => setImmediate(resolve));
  assert.match((await invoke("alpha")).error, /restart limit/);
  assert.equal((await invoke("beta")).ok, true);
  // A request can beat the queued expiry callback once the window has elapsed.
  const afterExpiry = performance.now() + 30001;
  t.mock.method(performance, "now", () => afterExpiry);
  assert.equal((await invoke("alpha")).ok, true);
  children.get("alpha").kill();
  await new Promise(resolve => setImmediate(resolve));
  const reports = sent.length;
  cooldowns[2]();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(sent.length, reports);
  for (let i = 2; i <= 6; ++i) {
    assert.equal((await invoke("alpha")).ok, true);
    children.get("alpha").kill();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(Boolean(sent.at(-1).restartPaused), i === 6);
  }
  // Also ignore expiry if the replacement is still serving.
  t.mock.method(performance, "now", () => afterExpiry + 30001);
  assert.equal((await invoke("alpha")).ok, true);
  const liveReports = sent.length;
  cooldowns[3]();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(sent.length, liveReports);
});

for (const [scenario, regions, plan, expected] of [
  ["distinct secrets", ["us-central1", "us-east1"],
    [{ region: "us-central1", secrets: ["WEST"] }, { region: "us-east1", secrets: ["EAST"] }],
    [["us-central1", "west", undefined], ["us-east1", undefined, "east"]]],
  ["omitted secrets", ["us-central1", "us-east1"],
    [{ region: "us-central1", secrets: ["WEST"] }, { region: "us-east1" }],
    [["us-central1", "west", undefined], ["us-east1", undefined, undefined]]],
  ["default region with a single export", ["us-east1"],
    [{ region: "us-central1", secrets: ["WEST"] }], [["us-east1", "west", undefined]]],
]) test("configured regions receive only their own secrets: " + scenario, async () => {
  const stdin = new PassThrough();
  const observed = [];
  const functions = regions.map(region => ({
    name: "alpha", region, generation: 2, trigger: { type: "pubsub" },
  }));
  await supervise({
    Reader: TestReader, stdin, admitted: () => true, exit: () => {}, onSigterm: () => {},
    localSecrets: new Map([["WEST", "west"], ["EAST", "east"]]),
    send: message => {
      if (message.type === "isolation:discovery") stdin.write(encodeFrame({
        type: "isolation:plan", functions: plan.map(entry => ({ name: "alpha", ...entry })),
      }));
    },
    spawnImpl: (_, args, { env }) => {
      const child = makeFakeChild((msg, worker) => {
        if (msg.type !== "invoke") return;
        observed.push([msg.region, env.WEST, env.EAST]);
        worker.sendToParent({ type: "result", invocationId: msg.invocationId, ok: true });
      });
      queueMicrotask(() => child.sendToParent({ type: "hello", httpPort: 0, manifest: { functions } }));
      return child;
    },
  });
  try {
    for (const { region } of functions)
      stdin.write(encodeFrame({ type: "invoke", invocationId: region, function: "alpha", region }));
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(observed.sort(), expected);
  } finally {
    stdin.write(encodeFrame({ type: "shutdown" }));
  }
});
