// Keep the daemon's single runner interface while giving each SDK function its own process.
import { spawn } from "node:child_process";
import { createServer, request } from "node:http";

export class RestartBudget {
  #since;
  #attempts = 0;

  next(now) {
    if (this.#since === undefined || now - this.#since >= 30000) {
      this.#since = now;
      this.#attempts = 0;
    }
    if (this.#attempts >= 5) throw new Error("functions runner restart limit reached");
    const index = this.#attempts++;
    return index === 0 ? 0 : 100 * 2 ** (index - 1);
  }
}

export function signature(spec) {
  const type = spec.trigger.type;
  if (["http", "blockingAuth", "tasks"].includes(type) || (type === "schedule" && spec.generation !== 1)) return "http";
  return spec.generation === 1 ? "event" : "cloudevent";
}

function frame(message) {
  const text = JSON.stringify(message);
  return Buffer.byteLength(text) + "\n" + text;
}

export async function supervise({ Reader, send, localSecrets, admitted }) {
  const workers = new Map();
  const pendingAdmin = new Map();
  const starts = new Map();
  const budgets = new Map();
  let published = false;
  function report(name, alive) {
    if (published && name) send({ type: "worker:state", name, alive });
  }
  let serial = 0;
  let latestClock = {
    instantNanos: process.env.FIREEMU_CLOCK_INSTANT_NANOS,
    elapsedNanos: process.env.FIREEMU_CLOCK_ELAPSED_NANOS,
    following: process.env.FIREEMU_CLOCK_FOLLOWING === "1",
  };
  let sampled = process.hrtime.bigint();
  function sample() {
    const delta = latestClock.following ? process.hrtime.bigint() - sampled : 0n;
    return { ...latestClock, instantNanos: String(BigInt(latestClock.instantNanos) + delta),
      elapsedNanos: String(BigInt(latestClock.elapsedNanos) + delta) };
  }
  let stopped = false;
  let server;
  const specs = new Map();
  let resolvePlan;
  const plan = new Promise(resolve => { resolvePlan = resolve; });

  function start(spec) {
    if (stopped) throw new Error("Functions runtime is stopping");
    const env = { ...process.env };
    const clock = sample();
    env.FIREEMU_CLOCK_INSTANT_NANOS = clock.instantNanos;
    env.FIREEMU_CLOCK_ELAPSED_NANOS = clock.elapsedNanos;
    env.FIREEMU_CLOCK_FOLLOWING = clock.following ? "1" : "0";
    if (spec) {
      for (const name of localSecrets.keys()) delete env[name];
      for (const name of spec.secrets ?? []) delete env[name];
      for (const key of spec.secrets ?? []) {
        if (localSecrets.has(key)) env[key] = localSecrets.get(key);
      }
      env.FUNCTION_TARGET = spec.name;
      env.K_SERVICE = spec.name;
      env.FUNCTION_SIGNATURE_TYPE = signature(spec);
    }
    const args = process.argv.slice(1, -1);
    if (spec) args.push("--function", spec.name);
    const child = spawn(process.execPath, args, { env, stdio: ["pipe", "pipe", "inherit"] });
    const pending = new Map();
    const key = spec?.name;
    let resolveHello, rejectHello;
    const ready = new Promise((resolve, reject) => { resolveHello = resolve; rejectHello = reject; });
    const worker = { child, ready, pending, write: msg => child.stdin.write(frame(msg)) };
    workers.set(key, worker);
    const deadline = setTimeout(() => child.kill("SIGKILL"), 15000);
    let failed = false;
    const fail = error => {
      if (failed) return;
      failed = true;
      report(key, false);
      clearTimeout(deadline);
      if (workers.get(key) === worker) workers.delete(key);
      rejectHello(error);
      for (const { reject } of pending.values()) reject(error);
      pending.clear();
      for (const [id, route] of pendingAdmin) if (route.worker === worker) pendingAdmin.delete(id);
    };
    child.once("error", fail);
    child.once("close", () => fail(new Error("Functions worker exited")));
    child.stdin.on("error", () => child.kill("SIGKILL"));
    const reader = new Reader(message => {
      if (message.type === "hello") {
        clearTimeout(deadline);
        if (spec && !message.manifest.functions.some(f => f.name === key)) {
          child.kill("SIGKILL");
          rejectHello(new Error("Function missing from worker manifest"));
          return;
        }
        worker.port = message.httpPort;
        report(key, true);
        if (latestClock.type) worker.write(sample());
        resolveHello(message);
      } else if (message.type === "appCheck:verify") {
        const requestId = "worker-" + ++serial;
        pendingAdmin.set(requestId, { worker, id: message.requestId });
        send({ ...message, requestId });
      } else if (message.type === "result" || message.type === "clock:ran") {
        const job = pending.get(message.invocationId);
        pending.delete(message.invocationId);
        job?.resolve(message);
      } else {
        send(message);
      }
    });
    child.stdout.on("data", chunk => {
      try { reader.push(chunk); } catch (error) { child.kill("SIGKILL"); fail(error); }
    });
    return worker;
  }

  async function launch(spec) {
    let budget = budgets.get(spec.name);
    if (!budget) {
      budget = new RestartBudget();
      budgets.set(spec.name, budget);
    }
    const delay = budget.next(performance.now());
    if (delay) await new Promise(resolve => setTimeout(resolve, delay));
    const worker = start(spec);
    await worker.ready;
    return worker;
  }

  async function acquire(name) {
    const spec = specs.get(name);
    if (!spec) throw new Error("Unknown function");
    if (starts.has(name)) return starts.get(name);
    if (workers.has(name)) return workers.get(name);
    const job = launch(spec);
    starts.set(name, job);
    try {
      return await job;
    } finally {
      starts.delete(name);
    }
  }

  function invoke(worker, message) {
    return new Promise((resolve, reject) => {
      worker.pending.set(message.invocationId, { resolve, reject });
      worker.write(message);
    });
  }

  async function dispatch(message) {
    const { type, invocationId } = message;
    if (type === "isolation:plan") {
      resolvePlan(message.names);
    } else if (type === "appCheck:verdict") {
      const route = pendingAdmin.get(message.requestId);
      pendingAdmin.delete(message.requestId);
      if (route) route.worker.write({ ...message, requestId: route.id });
    } else if (type === "shutdown") {
      stop();
    } else if (type === "invoke") {
      send(await invoke(await acquire(message.function), message));
    } else if (type === "clock:set") {
      latestClock = message;
      sampled = process.hrtime.bigint();
      for (const worker of workers.values()) if (worker.port !== undefined) worker.write(message);
      send({ type: "result", invocationId, ok: true });
    } else if (type === "clock:runDue") {
      if (!specs.size) {
        send(await invoke(discovery, message));
        return;
      }
      const codebases = [];
      for (const name of specs.keys()) {
        const worker = workers.get(name);
        const row = { codebase: hello.manifest.codebase, function: name, timers: null };
        if (worker) {
          await worker.ready;
          const reply = await invoke(worker, message);
          if (reply.error) throw new Error(reply.error);
          row.timers = reply.timers;
        }
        codebases.push(row);
      }
      send({ type: "clock:ran", invocationId, codebases });
    }
  }

  function stop() {
    if (stopped) return;
    stopped = true;
    server?.close();
    for (const { child } of workers.values()) child.kill("SIGKILL");
    process.stdin.pause();
  }

  const reader = new Reader(message => {
    dispatch(message).catch(error => send({ type: message.type === "clock:runDue" ? "clock:ran" : "result",
      invocationId: message.invocationId, ok: false, error: error.message }));
  });
  process.stdin.on("data", chunk => reader.push(chunk));
  process.stdin.once("end", stop);
  process.once("SIGTERM", stop);

  const discovery = start(null);
  const hello = await discovery.ready;
  send({ ...hello, type: "isolation:discovery" });
  const names = await plan;
  if (stopped) return;
  if (!names.length) {
    send(hello);
    return;
  }
  const retired = new Promise(resolve => discovery.child.once("close", resolve));
  discovery.child.kill("SIGKILL");
  await retired;
  const exported = new Map(hello.manifest.functions.map(spec => [spec.name, spec]));
  for (const name of names) {
    const spec = exported.get(name);
    if (!spec) throw new Error("Configured function missing from worker manifest: " + name);
    specs.set(name, spec);
  }
  await Promise.all([...specs.values()].filter(spec => spec.trigger.type === "blockingAuth").map(spec => acquire(spec.name)));
  if (stopped) return;
  if (hello.httpPort) {
    server = createServer(async (req, res) => {
      if (!admitted(req)) return res.writeHead(403).end();
      try {
        const name = decodeURIComponent(req.url.split("?")[0].split("/")[3] ?? "");
        if (!specs.has(name)) return res.writeHead(404).end();
        const worker = await acquire(name);
        if (res.destroyed) return;
        if (!worker.port) return res.writeHead(503).end();
        const proxy = request({ host: "127.0.0.1", port: worker.port, method: req.method,
          path: req.url, headers: req.headers, agent: false }, upstream => {
          res.writeHead(upstream.statusCode, upstream.rawHeaders);
          upstream.on("error", () => res.destroy());
          upstream.pipe(res);
        });
        proxy.on("error", () => res.headersSent ? res.destroy() : res.writeHead(502, { "content-type": "text/plain; charset=utf-8" }).end("malformed response from the functions runner"));
        res.once("close", () => proxy.destroy());
        req.pipe(proxy);
      } catch {
        res.writeHead(503).end();
      }
    });
    await new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", resolve);
    });
    hello.httpPort = server.address().port;
  }
  published = true;
  send(hello);
  for (const name of workers.keys()) report(name, true);
}
