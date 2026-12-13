// Keep the daemon's single runner interface while giving each SDK function its own process.
import { spawn as defaultSpawn } from "node:child_process";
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

export function rawHeadersObject(raw) {
  const out = Object.create(null);
  const canonical = new Map();
  for (let i = 0; i + 1 < raw.length; i += 2) {
    const name = raw[i];
    const value = raw[i + 1];
    const lower = name.toLowerCase();
    const key = canonical.get(lower) ?? name;
    if (!canonical.has(lower)) {
      canonical.set(lower, key);
      out[key] = value;
    } else if (Array.isArray(out[key])) {
      out[key].push(value);
    } else {
      out[key] = [out[key], value];
    }
  }
  return out;
}

const defaultExit = code => process.exit(code);

export async function supervise({
  Reader,
  send,
  localSecrets,
  admitted,
  spawnImpl = defaultSpawn,
  stdin = process.stdin,
  exit = defaultExit,
  onSigterm = fn => process.once("SIGTERM", fn),
  restartDelay = null,
}) {
  const workers = new Map();
  const pendingAdmin = new Map();
  const starts = new Map();
  const budgets = new Map();
  const timers = new Set();
  const detachedPids = new Set();
  const activeRequests = new Map();
  const recentRequests = new Map();
  let published = false;
  let stopped = false;
  let server;
  const specs = new Map();
  let resolvePlan;
  const plan = new Promise(resolve => { resolvePlan = resolve; });

  function emit(message) {
    if (!stopped) send(message);
  }
  function killWorkerGroup(child) {
    if (child && typeof child.pid === "number" && child.pid > 0) {
      try { process.kill(-child.pid, "SIGKILL"); return; } catch {}
    }
    try { child?.kill("SIGKILL"); } catch {}
  }
  function report(name, alive, generation, pid) {
    if (published && name) {
      const msg = { type: "worker:state", name, alive };
      if (generation !== undefined) msg.generation = generation;
      if (typeof pid === "number" && pid > 0) msg.pid = pid;
      emit(msg);
    }
  }
  function recordRecentRequest(reqId, worker) {
    recentRequests.set(reqId, worker);
    if (recentRequests.size > 256) {
      const oldest = recentRequests.keys().next().value;
      if (oldest !== undefined) recentRequests.delete(oldest);
    }
  }
  let serial = 0;
  let workerGen = 0;
  let clockVersion = 0;
  let latestClock = {
    instantNanos: process.env.FIREEMU_CLOCK_INSTANT_NANOS ?? "0",
    elapsedNanos: process.env.FIREEMU_CLOCK_ELAPSED_NANOS ?? "0",
    following: process.env.FIREEMU_CLOCK_FOLLOWING === "1",
  };
  let sampled = process.hrtime.bigint();
  function sample() {
    const delta = latestClock.following ? process.hrtime.bigint() - sampled : 0n;
    return {
      ...latestClock,
      instantNanos: String(BigInt(latestClock.instantNanos) + delta),
      elapsedNanos: String(BigInt(latestClock.elapsedNanos) + delta),
    };
  }

  function sleep(ms) {
    return new Promise((resolve, reject) => {
      if (stopped) return reject(new Error("Functions runtime is stopping"));
      const entry = { timer: null, reject };
      entry.timer = setTimeout(() => {
        timers.delete(entry);
        if (stopped) reject(new Error("Functions runtime is stopping"));
        else resolve();
      }, ms);
      timers.add(entry);
    });
  }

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
      env.FUNCTION_TARGET = spec.entryPoint ?? spec.name;
      env.K_SERVICE = spec.name;
      env.FUNCTION_SIGNATURE_TYPE = spec.signature ?? signature(spec);
    }
    const args = process.argv.slice(1, -1);
    if (spec) args.push("--function", spec.name);
    const child = spawnImpl(process.execPath, args, { env, stdio: ["pipe", "pipe", "inherit"], detached: Boolean(spec) });
    if (spec && typeof child.pid === "number" && child.pid > 0) {
      detachedPids.add(child.pid);
      emit({ type: "worker:pid", pid: child.pid, alive: true });
    }
    const exited = new Promise(resolve => {
      child.once("exit", resolve);
      child.once("close", resolve);
    });
    const pending = new Map();
    const key = spec?.name;
    const generation = ++workerGen;
    let resolveHello, rejectHello;
    const ready = new Promise((resolve, reject) => { resolveHello = resolve; rejectHello = reject; });
    ready.catch(() => {});
    const worker = {
      key,
      generation,
      detached: Boolean(spec),
      child,
      exited,
      ready,
      pending,
      proxies: new Set(),
      clockPromise: Promise.resolve(),
      failed: false,
      fail: null,
      write: msg => child.stdin.write(frame(msg)),
    };
    workers.set(key, worker);
    const deadline = setTimeout(() => {
      fail(new Error("Functions worker startup timed out"));
    }, 15000);
    const fail = error => {
      if (worker.failed) return;
      worker.failed = true;
      if (worker.detached) {
        killWorkerGroup(child);
        if (typeof child.pid === "number" && child.pid > 0) {
          detachedPids.delete(child.pid);
          emit({ type: "worker:pid", pid: child.pid, alive: false });
        }
      } else {
        try { child.kill("SIGKILL"); } catch {}
      }
      report(key, false, generation, child.pid);
      clearTimeout(deadline);
      if (workers.get(key) === worker) workers.delete(key);
      rejectHello(error);
      for (const { reject } of pending.values()) reject(error);
      pending.clear();
      for (const proxy of worker.proxies) proxy.destroy(error);
      worker.proxies.clear();
      for (const [id, owner] of recentRequests) if (owner === worker) recentRequests.delete(id);
      for (const [id, route] of pendingAdmin) if (route.worker === worker) pendingAdmin.delete(id);
    };
    worker.fail = fail;
    child.once("error", fail);
    child.once("exit", () => fail(new Error("Functions worker exited")));
    child.once("close", () => fail(new Error("Functions worker exited")));
    child.stdin.on("error", error => fail(error));
    const syncClockLoop = helloMsg => {
      const targetVersion = clockVersion;
      if (!latestClock.type) {
        clearTimeout(deadline);
        resolveHello(helloMsg);
        return;
      }
      const syncId = "sync-" + ++serial;
      pending.set(syncId, {
        resolve: reply => {
          if (stopped || worker.failed) return;
          if (reply && reply.ok === false) {
            fail(new Error(reply.error || "Functions worker clock sync failed"));
            return;
          }
          if (clockVersion !== targetVersion) {
            syncClockLoop(helloMsg);
            return;
          }
          clearTimeout(deadline);
          resolveHello(helloMsg);
        },
        reject: error => fail(error),
      });
      try {
        worker.write({ ...sample(), invocationId: syncId });
      } catch (error) {
        pending.delete(syncId);
        fail(error);
      }
    };
    const reader = new Reader(message => {
      if (stopped || worker.failed) return;
      if (message.type === "hello") {
        if (spec && !message.manifest.functions.some(f => f.name === key)) {
          fail(new Error("Function missing from worker manifest"));
          return;
        }
        worker.port = message.httpPort;
        report(key, true, generation, child.pid);
        syncClockLoop(message);
      } else if (message.type === "appCheck:verify") {
        const requestId = "worker-" + ++serial;
        pendingAdmin.set(requestId, { worker, id: message.requestId });
        emit({ ...message, requestId });
      } else if (message.type === "result" || message.type === "clock:ran") {
        const job = pending.get(message.invocationId);
        pending.delete(message.invocationId);
        job?.resolve(message);
      } else {
        emit(message);
      }
    }, () => stopped || worker.failed);
    child.stdout.on("data", chunk => {
      if (stopped || worker.failed) return;
      try { reader.push(chunk); } catch (error) {
        fail(error);
      }
    });
    return worker;
  }

  async function launch(spec, { consumeBudget = true } = {}) {
    if (stopped) throw new Error("Functions runtime is stopping");
    let budget = budgets.get(spec.name);
    if (!budget) {
      budget = new RestartBudget();
      budgets.set(spec.name, budget);
    }
    if (consumeBudget) {
      const rawDelay = budget.next(performance.now());
      const delay = restartDelay ? restartDelay(rawDelay) : rawDelay;
      if (delay) await sleep(delay);
    }
    if (stopped) throw new Error("Functions runtime is stopping");
    const worker = start(spec);
    await worker.ready;
    if (stopped) throw new Error("Functions runtime is stopping");
    return worker;
  }

  async function acquire(name, opts) {
    if (stopped) throw new Error("Functions runtime is stopping");
    const spec = specs.get(name);
    if (!spec) throw new Error("Unknown function");
    if (starts.has(name)) return starts.get(name);
    const existing = workers.get(name);
    if (existing && !existing.failed) return existing;
    const job = launch(spec, opts);
    starts.set(name, job);
    try {
      return await job;
    } finally {
      if (starts.get(name) === job) starts.delete(name);
    }
  }

  function invoke(worker, message) {
    if (stopped || !worker || worker.failed || worker.port === undefined || workers.get(worker.key) !== worker) {
      return Promise.reject(new Error(stopped ? "Functions runtime is stopping" : "Functions worker exited"));
    }
    return new Promise((resolve, reject) => {
      worker.pending.set(message.invocationId, { resolve, reject });
      try {
        worker.write(message);
      } catch (error) {
        worker.pending.delete(message.invocationId);
        reject(error);
      }
    });
  }

  async function dispatch(message) {
    if (stopped) return;
    const { type, invocationId } = message;
    if (type === "isolation:plan") {
      resolvePlan(message.functions ?? (message.names ?? []).map(name => ({ name })));
    } else if (type === "appCheck:verdict") {
      const route = pendingAdmin.get(message.requestId);
      pendingAdmin.delete(message.requestId);
      if (route && !route.worker.failed && workers.get(route.worker.key) === route.worker) {
        try { route.worker.write({ ...message, requestId: route.id }); } catch {}
      }
    } else if (type === "shutdown") {
      stop();
    } else if (type === "worker:recycle") {
      const current = workers.get(message.function);
      let target = null;
      if (message.requestId !== undefined) {
        const routed = activeRequests.get(message.requestId) ?? recentRequests.get(message.requestId);
        if (routed && routed === current) target = routed;
      } else if (message.generation !== undefined && current && current.generation === message.generation) {
        target = current;
      }
      if (target && !target.failed) {
        target.fail(new Error("Functions worker recycled"));
        const spec = specs.get(message.function);
        if (spec && (spec.blockingAuth ?? spec.trigger?.type === "blockingAuth")) {
          acquire(message.function).catch(() => {});
        }
      }
    } else if (type === "invoke") {
      const worker = await acquire(message.function);
      await worker.clockPromise;
      emit(await invoke(worker, message));
    } else if (type === "clock:set") {
      clockVersion++;
      latestClock = message;
      sampled = process.hrtime.bigint();
      const acks = [];
      for (const worker of workers.values()) {
        if (!worker.failed && worker.port !== undefined) {
          const step = worker.clockPromise.catch(() => {}).then(async () => {
            if (stopped || worker.failed || workers.get(worker.key) !== worker) return;
            let timer = null;
            try {
              const reply = await Promise.race([
                invoke(worker, { ...message, invocationId: "clk-" + ++serial }),
                new Promise((_, reject) => {
                  timer = setTimeout(() => reject(new Error("Functions worker clock sync timed out")), 5000);
                }),
              ]);
              if (reply && reply.ok === false) throw new Error(reply.error || "Functions worker clock sync failed");
            } catch (error) {
              worker.fail(error);
              throw error;
            } finally {
              if (timer) clearTimeout(timer);
            }
          });
          worker.clockPromise = step;
          acks.push(step);
        }
      }
      await Promise.all(acks);
      emit({ type: "result", invocationId, ok: true });
    } else if (type === "clock:runDue") {
      if (!specs.size) {
        await discovery.clockPromise;
        emit(await invoke(discovery, message));
        return;
      }
      const codebases = [];
      for (const name of specs.keys()) {
        if (stopped) return;
        const worker = workers.get(name);
        const row = { codebase: hello.manifest.codebase, function: name, timers: null };
        if (worker && !worker.failed) {
          await worker.ready;
          await worker.clockPromise;
          const reply = await invoke(worker, message);
          if (reply.error) throw new Error(reply.error);
          row.timers = reply.timers;
        }
        codebases.push(row);
      }
      emit({ type: "clock:ran", invocationId, codebases });
    }
  }

  function stop(exitCode = 0) {
    if (stopped) return;
    stopped = true;
    resolvePlan(null);
    for (const entry of timers) {
      clearTimeout(entry.timer);
      entry.reject(new Error("Functions runtime is stopping"));
    }
    timers.clear();
    if (server) {
      try { server.close(); } catch {}
      try { server.closeAllConnections?.(); } catch {}
    }
    const active = [...workers.values()];
    workers.clear();
    const stopError = new Error("Functions runtime is stopping");
    for (const worker of active) {
      worker.fail(stopError);
    }
    for (const pid of detachedPids) killWorkerGroup({ pid });
    detachedPids.clear();
    stdin.pause?.();
    if (exit === defaultExit) process.exitCode = exitCode;
    setTimeout(() => exit(exitCode), 20).unref?.();
  }

  const reader = new Reader(message => {
    if (stopped) return;
    dispatch(message).catch(error => emit({
      type: message.type === "clock:runDue" ? "clock:ran" : "result",
      invocationId: message.invocationId,
      ok: false,
      error: error.message,
    }));
  }, () => stopped);
  stdin.on("data", chunk => {
    if (stopped) return;
    try {
      reader.push(chunk);
    } catch {
      stop(2);
    }
  });
  stdin.on("error", () => stop(2));
  stdin.once("end", () => stop(0));
  stdin.once("close", () => stop(0));
  onSigterm(() => stop(0));

  const discovery = start(null);
  let hello;
  try {
    hello = await discovery.ready;
  } catch (err) {
    if (stopped) return;
    throw err;
  }
  if (stopped) return;
  emit({ ...hello, type: "isolation:discovery" });
  const entries = await plan;
  if (stopped || !entries) return;
  if (!entries.length) {
    if (discovery.failed) throw new Error("Functions discovery worker exited");
    emit(hello);
    return;
  }
  try { discovery.child.kill("SIGKILL"); } catch {}
  await Promise.race([discovery.exited, sleep(2000).catch(() => {})]);
  discovery.child.stdout?.destroy?.();
  discovery.child.stdin?.destroy?.();
  if (stopped) return;
  const exported = new Map(hello.manifest.functions.map(spec => [spec.name, spec]));
  for (const entry of entries) {
    const base = exported.get(entry.name);
    if (!base) throw new Error("Configured function missing from worker manifest: " + entry.name);
    const spec = { ...base };
    if (entry.entryPoint !== undefined) spec.entryPoint = entry.entryPoint;
    if (entry.signature !== undefined) spec.signature = entry.signature;
    if (entry.blockingAuth !== undefined) spec.blockingAuth = entry.blockingAuth;
    if (entry.secrets !== undefined) spec.secrets = entry.secrets;
    specs.set(entry.name, spec);
  }
  try {
    await Promise.all([...specs.values()]
      .filter(spec => spec.blockingAuth ?? spec.trigger?.type === "blockingAuth")
      .map(spec => acquire(spec.name, { consumeBudget: false })));
  } catch (err) {
    for (const worker of [...workers.values()]) worker.fail(err);
    for (const pid of detachedPids) killWorkerGroup({ pid });
    detachedPids.clear();
    if (stopped) return;
    throw err;
  }
  if (stopped) return;
  if (hello.httpPort) {
    server = createServer(async (req, res) => {
      if (!admitted(req)) return res.writeHead(403, { "content-length": "0" }).end();
      let worker;
      let proxy = null;
      let aborted = false;
      const abort = () => {
        if (aborted) return;
        aborted = true;
        cleanup();
        proxy?.destroy();
      };
      const onSocketClose = () => {
        if (!res.writableEnded) abort();
      };
      const rawBlockingReqId = typeof req.headers["x-fireemu-blocking-request-id"] === "string"
        ? req.headers["x-fireemu-blocking-request-id"]
        : null;
      let trackedBlockingReqId = null;
      const cleanup = () => {
        req.socket?.off("close", onSocketClose);
        worker?.proxies.delete(proxy);
        if (trackedBlockingReqId && activeRequests.get(trackedBlockingReqId) === worker) {
          activeRequests.delete(trackedBlockingReqId);
        }
      };
      res.on("error", abort);
      req.on("error", abort);
      req.on("aborted", abort);
      req.socket?.once("close", onSocketClose);
      res.once("finish", cleanup);
      res.once("close", () => {
        cleanup();
        if (!res.writableEnded) abort();
      });
      try {
        let name = "";
        try {
          name = decodeURIComponent(req.url.split("?")[0].split("/")[3] ?? "");
        } catch {
          if (!aborted && !res.destroyed) res.writeHead(404, { "content-length": "0" }).end();
          return;
        }
        const spec = specs.get(name);
        if (!spec) {
          if (!aborted && !res.destroyed) res.writeHead(404, { "content-length": "0" }).end();
          return;
        }
        const isBlocking = Boolean(spec.blockingAuth ?? spec.trigger?.type === "blockingAuth");
        worker = await acquire(name);
        await worker.clockPromise;
        if (aborted || req.destroyed || req.socket?.destroyed || res.destroyed || stopped) return;
        if (!worker.port || worker.failed) {
          res.writeHead(503, { "content-length": "0" }).end();
          return;
        }
        if (isBlocking && rawBlockingReqId) {
          trackedBlockingReqId = rawBlockingReqId;
          activeRequests.set(trackedBlockingReqId, worker);
          recordRecentRequest(trackedBlockingReqId, worker);
        }
        const fwdHeaders = rawHeadersObject(req.rawHeaders);
        for (const k of Object.keys(fwdHeaders)) {
          if (k.toLowerCase() === "x-fireemu-blocking-request-id") delete fwdHeaders[k];
        }
        proxy = request({
          host: "127.0.0.1",
          port: worker.port,
          method: req.method,
          path: req.url,
          headers: fwdHeaders,
          agent: false,
        }, upstream => {
          upstream.on("error", () => res.destroy());
          if (aborted || stopped || worker.failed || res.destroyed) return upstream.destroy();
          res.writeHead(upstream.statusCode, upstream.rawHeaders);
          upstream.pipe(res);
        });
        proxy.on("error", () => {
          if (aborted || stopped || res.destroyed || res.writableEnded) return;
          if (res.headersSent) {
            res.destroy();
          } else {
            const body = "malformed response from the functions runner";
            res.writeHead(502, {
              "content-type": "text/plain; charset=utf-8",
              "content-length": String(Buffer.byteLength(body)),
            }).end(body);
          }
        });
        worker.proxies.add(proxy);
        req.pipe(proxy);
      } catch {
        if (!stopped && !aborted && !res.destroyed && !res.headersSent) {
          res.writeHead(503, { "content-length": "0" }).end();
        }
      }
    });
    await new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", resolve);
    });
    hello.httpPort = server.address().port;
  }
  if (stopped) {
    try { server?.close(); } catch {}
    try { server?.closeAllConnections?.(); } catch {}
    return;
  }
  published = true;
  emit(hello);
  for (const [name, worker] of workers.entries()) report(name, true, worker.generation, worker.child?.pid);
}
