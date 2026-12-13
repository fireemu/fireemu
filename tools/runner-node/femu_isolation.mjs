// Keep the daemon's single runner interface while giving each SDK function its own process.
import { spawn } from "node:child_process";
import { createServer, request } from "node:http";

function signature(spec) {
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
  let serial = 0;
  let latestClock;
  let stopped = false;
  let server;
  const specs = new Map();

  function start(spec) {
    if (stopped) throw new Error("Functions runtime is stopping");
    const env = { ...process.env };
    if (spec) {
      for (const key of spec.secrets ?? []) {
        if (localSecrets.has(key)) env[key] = localSecrets.get(key);
      }
      env.FUNCTION_TARGET = spec.name;
      env.K_SERVICE = spec.name;
      env.FUNCTION_SIGNATURE_TYPE = signature(spec);
    }
    const args = process.argv.slice(1).filter(arg => arg !== "--isolate");
    const child = spawn(process.execPath, args, { env, stdio: ["pipe", "pipe", "inherit"] });
    const pending = new Map();
    const key = spec?.name;
    let resolveHello, rejectHello;
    const ready = new Promise((resolve, reject) => { resolveHello = resolve; rejectHello = reject; });
    const worker = { child, ready, pending, write: msg => child.stdin.write(frame(msg)) };
    workers.set(key, worker);
    const deadline = setTimeout(() => child.kill("SIGKILL"), 15000);
    const fail = error => {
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
        if (latestClock) worker.write(latestClock);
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

  async function acquire(name) {
    const spec = specs.get(name);
    if (!spec) throw new Error("Unknown function");
    const worker = workers.get(name) ?? start(spec);
    await worker.ready;
    return worker;
  }

  function invoke(worker, message) {
    return new Promise((resolve, reject) => {
      worker.pending.set(message.invocationId, { resolve, reject });
      worker.write(message);
    });
  }

  async function dispatch(message) {
    const { type, invocationId } = message;
    if (type === "appCheck:verdict") {
      const route = pendingAdmin.get(message.requestId);
      pendingAdmin.delete(message.requestId);
      if (route) route.worker.write({ ...message, requestId: route.id });
    } else if (type === "shutdown") {
      stop();
    } else if (type === "invoke") {
      send(await invoke(await acquire(message.function), message));
    } else if (type === "clock:set") {
      latestClock = message;
      for (const worker of workers.values()) if (worker.port !== undefined) worker.write(message);
      send({ type: "result", invocationId, ok: true });
    } else if (type === "clock:runDue") {
      const timers = { executed: 0, pending: 0, due: 0, elapsedNanos: latestClock?.elapsedNanos ?? "0",
        instantNanos: latestClock?.instantNanos ?? "0" };
      for (const name of specs.keys()) {
        const worker = workers.get(name);
        if (!worker) continue;
        await worker.ready;
        const budget = (message.budget ?? 1000) - timers.executed;
        const reply = await invoke(worker, { ...message, budget });
        if (reply.error) throw new Error(reply.error);
        for (const k of ["executed", "pending", "due"]) timers[k] += reply.timers[k];
        timers.elapsedNanos = reply.timers.elapsedNanos;
        timers.instantNanos = reply.timers.instantNanos;
      }
      send({ type: "clock:ran", invocationId, timers });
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
  const retired = new Promise(resolve => discovery.child.once("close", resolve));
  discovery.child.kill("SIGKILL");
  await retired;
  for (const spec of hello.manifest.functions) specs.set(spec.name, spec);
  if (specs.size > 64) throw new Error('functions.isolation "function" supports at most 64 functions');
  await Promise.all([...specs.values()].filter(spec => spec.trigger.type === "blockingAuth").map(spec => acquire(spec.name)));
  if (stopped) return;
  if (hello.httpPort) {
    server = createServer(async (req, res) => {
      if (!admitted(req)) return res.writeHead(403).end();
      try {
        const name = decodeURIComponent(req.url.split("?")[0].split("/")[3] ?? "");
        if (!specs.has(name)) return res.writeHead(404).end();
        const worker = await acquire(name);
        if (!worker.port || res.destroyed) return res.writeHead(503).end();
        const proxy = request({ host: "127.0.0.1", port: worker.port, method: req.method,
          path: req.url, headers: req.headers, agent: false }, upstream => {
          res.writeHead(upstream.statusCode, upstream.rawHeaders);
          upstream.on("error", () => res.destroy());
          upstream.pipe(res);
        });
        proxy.on("error", () => res.headersSent ? res.destroy() : res.writeHead(503).end());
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
  send(hello);
}
