// Keep the daemon's single runner interface while giving each SDK function its own process.
import { spawn as defaultSpawn } from "node:child_process";
import { statSync } from "node:fs";
import { readdir, stat } from "node:fs/promises";
import { join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { createServer, request } from "node:http";
import { connect } from "node:net";

export function discoveryTimeoutMs(value = process.env.FUNCTIONS_DISCOVERY_TIMEOUT) {
  if (typeof value !== "string" || value.length > 10 || value.includes("\n") || value.includes("\r") ||
      !/^[1-9][0-9]*$/.test(value)) return 15000;
  const secs = Number(value);
  return secs > 0xffffffff ? 15000 : Math.min(secs, 600) * 1000;
}

// Use nanosecond timestamps and file identities to notice rapid writes and atomic renames.
async function fingerprint(base) {
  const entries = [];
  const ignores = base.ignore.map(pattern => pattern.replace(/^(?:\.\/)*(?:\*\*\/)*/, ""));
  async function visit(dir) {
    for (const entry of await readdir(join(base.source, dir), { withFileTypes: true })) {
      if ((base.python && !dir && ["venv", ".venv"].includes(entry.name)) || entry.name === ".git" || entry.name === "node_modules" || entry.isSymbolicLink()) continue;
      const path = join(dir, entry.name);
      if (ignores.some(pattern => pattern.startsWith("*") ? path.endsWith(pattern.slice(1)) : path === pattern)) continue;
      if (entry.isDirectory()) await visit(path);
      if (entry.isFile()) {
        const file = await stat(join(base.source, path), { bigint: true });
        entries.push([path, String(file.ino), String(file.size), String(file.mtimeNs), String(file.ctimeNs)]);
      }
    }
  }
  await visit("");
  return JSON.stringify(entries.sort());
}

class RestartLimit extends Error {
  constructor() { super("functions runner restart limit reached"); }
}

export class RestartBudget {
  #until = -Infinity;
  #attempts = 0;
  #window = Symbol();

  get windowToken() {
    return this.#window;
  }

  reset() {
    this.#window = Symbol();
    this.#until = -Infinity;
    this.#attempts = 0;
  }

  paused(now) {
    return this.#attempts > 5 && now < this.#until;
  }

  #record(now) {
    if (now >= this.#until) {
      this.reset();
      this.#until = now + 30000;
    }
    return ++this.#attempts;
  }

  // Isolated workers charge failures, so the initial cold start is free.
  crash(now) {
    return this.#record(now) > 5 ? Math.min(30000, Math.ceil(this.#until - now)) : 0;
  }

  restartDelay(now) {
    if (this.paused(now)) throw new RestartLimit();
    if (now >= this.#until) this.reset();
    return this.#attempts === 0 ? 0 : 100 * 2 ** (this.#attempts - 1);
  }

  // Shared workers retain their launch-based budget.
  next(now) {
    const attempt = this.#record(now);
    if (attempt > 5) throw new RestartLimit();
    return attempt === 1 ? 0 : 100 * 2 ** (attempt - 2);
  }
}

export function signature(spec) {
  const type = spec.trigger.type;
  if (["http", "blockingAuth", "tasks"].includes(type) || (type === "schedule" && spec.generation !== 1)) return "http";
  return spec.generation === 1 ? "event" : "cloudevent";
}

function frame(message, text = JSON.stringify(message)) {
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
  managed = false,
  isolated = true,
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
  const owners = new Map();
  // Regions of a single export share a worker unless their configured environments differ.
  const routes = new Map();
  const endpoint = (name, region) => (region || "us-central1") + "/" + name;
  const route = (name, region) => routes.get(endpoint(name, region)) ?? name;
  function identity(key) {
    const owner = owners.get(key);
    return owner ? { name: specs.get(key).name, owner: bases.indexOf(owner) } : { name: specs.get(key)?.name ?? key };
  }
  const bases = [];
  let refresh, watcher;
  function sourcePlan() {
    return new Promise(resolve => {
      refresh = resolve;
      emit({ type: "sources:refresh" });
    });
  }
  function keyFor(name) {
    return isolated ? name : owners.get(name)?.key;
  }
  const draining = new Set();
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
  function report(name, alive, generation, pid, paused = false) {
    if (published && typeof name === "string" && name) {
      const msg = { type: "worker:state", ...identity(name), alive };
      if (paused) msg.restartPaused = true;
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

  function start(spec, base = owners.get(spec?.key), key = spec?.key) {
    if (stopped) throw new Error("Functions runtime is stopping");
    if (base?.error) throw new Error(base.error);
    const env = { ...base?.variables, ...process.env };
    if (base?.variables?.TZ !== undefined) env.TZ = base.variables.TZ;
    const database = base?.variables?.FIREBASE_DATABASE_EMULATOR_HOST;
    if (database && process.env.FIREBASE_DATABASE_EMULATOR_HOST === "127.0.0.1:1") {
      env.FIREBASE_DATABASE_EMULATOR_HOST = database;
      const config = JSON.parse(env.FIREBASE_CONFIG);
      config.databaseURL = `http://${database}/?ns=${config.projectId}-default-rtdb`;
      env.FIREBASE_CONFIG = JSON.stringify(config);
    }
    const secrets = base ? new Map(Object.entries(base.secrets)) : localSecrets;
    if (base && !spec) env.FIREEMU_LOCAL_SECRETS_JSON = JSON.stringify(base.secrets);
    const clock = sample();
    env.FIREEMU_CLOCK_INSTANT_NANOS = clock.instantNanos;
    env.FIREEMU_CLOCK_ELAPSED_NANOS = clock.elapsedNanos;
    env.FIREEMU_CLOCK_FOLLOWING = clock.following ? "1" : "0";
    if (spec) {
      for (const name of secrets.keys()) delete env[name];
      for (const name of spec.secrets ?? []) delete env[name];
      for (const key of spec.secrets ?? []) {
        if (secrets.has(key)) env[key] = secrets.get(key);
      }
      env.FUNCTION_TARGET = spec.entryPoint ?? spec.name;
      env.K_SERVICE = spec.name;
      env.FUNCTION_SIGNATURE_TYPE = spec.signature ?? signature(spec);
    }
    let executable = process.execPath;
    let args = process.argv.slice(1, -1);
    if (base) {
      if (base.command) {
        [executable, ...args] = base.command;
      } else if (base.python) {
        const conventional = join(base.source, "venv");
        let venv = join(base.source, ".venv");
        try {
          if (statSync(join(conventional, "bin/python"), { throwIfNoEntry: false })?.isFile()) venv = conventional;
        } catch {
          // Match native preflight when stat fails, including ELOOP and EACCES.
        }
        executable = join(venv, "bin/python");
        args = [base.python];
        delete env.FIREEMU_PYTHON_WATCH;
        env.FIREEMU_PYTHON_REPORT_DISCOVERY = "1";
        const config = JSON.parse(env.FIREBASE_CONFIG);
        if (env.FIREBASE_DATABASE_EMULATOR_HOST !== "127.0.0.1:1") config.databaseURL = "https://" + config.projectId + "-default-rtdb.firebaseio.com";
        Object.assign(env, {
          PATH: join(venv, "bin") + ":" + env.PATH, VIRTUAL_ENV: venv, PYTHONPATH: base.source,
          PYTHONDONTWRITEBYTECODE: "1", PYTHONUNBUFFERED: "1", METADATA_SERVER_DETECTION: "none",
          GOOGLE_CLOUD_QUOTA_PROJECT: config.projectId, FIREBASE_CONFIG: JSON.stringify(config),
          K_REVISION: "1", PORT: "80", TZ: "UTC",
          FIREEMU_CLOCK_JSON: JSON.stringify({ ...clock, date: env.FIREEMU_DATE_MODE ?? "real" }),
        });
        if (base.inspect) env.FIREEMU_PYTHON_INSPECT_PORT = base.inspect.slice("--inspect=".length);
        if (base.appCheckHost) {
          env.FIREEMU_APP_CHECK_EMULATOR_HOST = base.appCheckHost;
          env.FIREEMU_APP_CHECK_JWKS_URL = "http://" + base.appCheckHost + "/v1/jwks";
        }
      } else {
        if (published) env.FIREEMU_NODE_REPORT_DISCOVERY = "1";
        args = base.inspect ? [base.inspect, process.argv[1]] : [process.argv[1]];
      }
      args.push("--source", base.source, "--codebase", base.name);
    }
    if (spec) args.push("--function", spec.name);
    const child = spawnImpl(executable, args, { env, cwd: base?.source, stdio: ["pipe", "pipe", "inherit"], detached: Boolean(spec) });
    if (spec && typeof child.pid === "number" && child.pid > 0) {
      detachedPids.add(child.pid);
      emit({ type: "worker:pid", pid: child.pid, alive: true });
    }
    const exited = new Promise(resolve => {
      child.once("exit", resolve);
      child.once("close", resolve);
    });
    const pending = new Map();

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
      onRetire: new Set(),
      clockPromise: Promise.resolve(),
      failed: false,
      fail: null,
      write: (msg, raw) => child.stdin.write(frame(msg, base?.python ? raw : undefined)),
    };
    workers.set(key, worker);
    const startupTimeoutMs = discoveryTimeoutMs();
    const deadline = setTimeout(() => {
      fail(new Error(`Functions worker startup timed out after ${startupTimeoutMs}ms (set FUNCTIONS_DISCOVERY_TIMEOUT in seconds to increase)`));
    }, startupTimeoutMs);
    let exitDrainTimer = null;
    const fail = error => {
      if (worker.failed) return;
      worker.failed = true;
      if (exitDrainTimer) {
        clearTimeout(exitDrainTimer);
        exitDrainTimer = null;
      }
      draining.delete(worker);
      if (worker.detached) {
        killWorkerGroup(child);
        if (typeof child.pid === "number" && child.pid > 0) {
          detachedPids.delete(child.pid);
          emit({ type: "worker:pid", pid: child.pid, alive: false });
        }
      } else {
        try { child.kill("SIGKILL"); } catch {}
      }
      if (workers.get(worker.key) === worker) {
        // Discovery, staged workers and shared codebases use symbol keys. Only published
        // isolated workers have a matching function budget.
        const budget = budgets.get(worker.key);
        let paused = false;
        if (budget) {
          const cooldown = budget.crash(performance.now());
          if (cooldown) {
            paused = true;
            const token = budget.windowToken;
            sleep(cooldown).then(() => {
              if (budgets.get(worker.key)?.windowToken !== token) return;
              budgets.delete(worker.key);
              report(worker.key, false);
            }).catch(() => {});
          }
        }
        report(worker.key, false, generation, child.pid, paused);
      }
      clearTimeout(deadline);
      if (workers.get(worker.key) === worker) workers.delete(worker.key);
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
    child.once("exit", () => {
      // A lone shared worker uses the daemon's established restart and manifest reconciliation path.
      const restart = published && !isolated && bases.length === 1 && workers.get(bases[0].key) === worker;
      // A startup failure frame may still be buffered until close.
      if ((base?.python || env.FIREEMU_NODE_REPORT_DISCOVERY) && worker.port === undefined && !restart) {
        exitDrainTimer = setTimeout(() => fail(new Error("Functions worker exited")), 100);
        exitDrainTimer.unref?.();
      } else {
        fail(new Error("Functions worker exited"));
      }
      if (restart) stop(1, true);
    });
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
      if (message.type === "sources:refresh" || message.type === "sources:published" || message.type === "sources:rejected" || message.type === "python:refresh") return;
      if (worker.port === undefined && env.FIREEMU_NODE_REPORT_DISCOVERY && message.type === "node:failure")
        return fail(new Error(message.message));
      if (base?.python && message.type === "python:failure") return fail(new Error(message.message));
      if (message.type === "hello") {
        if (spec && !message.manifest.functions.some(f => f.name === spec.name)) {
          fail(new Error("Function missing from worker manifest"));
          return;
        }
        if (worker.port !== undefined) return fail(new Error("Repeated worker hello"));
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

  function compatibleWorker(manifest, base, name) {
    if (!isolated) return isDeepStrictEqual(manifest, base.manifest);
    return isDeepStrictEqual(manifest.functions, base.manifest.functions.filter(fn => fn.name === name));
  }

  async function launch(spec, { consumeBudget = true } = {}) {
    if (stopped) throw new Error("Functions runtime is stopping");
    let budget = budgets.get(spec.key);
    if (!budget) {
      budget = new RestartBudget();
      budgets.set(spec.key, budget);
    }
    if (consumeBudget) {
      const rawDelay = isolated ? budget.restartDelay(performance.now()) : budget.next(performance.now());
      const delay = restartDelay ? restartDelay(rawDelay) : rawDelay;
      if (delay) await sleep(delay);
    }
    if (stopped) throw new Error("Functions runtime is stopping");
    const base = owners.get(spec.key);
    const worker = isolated ? start(spec) : start(null, base, base.key);
    const ready = await worker.ready;
    if (base && !compatibleWorker(ready.manifest, base, spec.name)) {
      worker.fail(new Error("Functions manifest changed"));
      throw new Error("Functions manifest changed");
    }
    if (stopped) throw new Error("Functions runtime is stopping");
    return worker;
  }

  // A crash closes the worker's sockets before its exit is reported. A caller that learns of the crash may ask
  // again at once, so it learns only when the dead worker can no longer be chosen. A worker that still accepts
  // connections merely dropped this one, and its caller need not wait for an exit.
  async function crashSettled(worker) {
    const within = ms => {
      let timer;
      return Promise.race([worker.exited, new Promise(resolve => { timer = setTimeout(resolve, ms); })])
        .finally(() => clearTimeout(timer));
    };
    if (worker.failed) return;
    await within(250);
    if (worker.failed) return;
    const accepts = await new Promise(resolve => {
      const probe = connect({ host: "127.0.0.1", port: worker.port });
      probe.once("connect", () => { probe.destroy(); resolve(true); });
      probe.once("error", () => resolve(false));
    });
    if (accepts || worker.failed) return;
    await within(2000);
    // It neither accepts connections nor ends. Once it is killed, its exit takes the usual path.
    if (worker.failed) return;
    if (worker.detached) killWorkerGroup(worker.child);
    else try { worker.child.kill("SIGKILL"); } catch {}
    await worker.exited;
  }

  async function acquire(name, opts) {
    if (stopped) throw new Error("Functions runtime is stopping");
    const spec = specs.get(name);
    if (!spec) throw new Error("Unknown function");
    const key = keyFor(name);
    if (starts.has(key)) return starts.get(key);
    const existing = workers.get(key);
    if (existing && !existing.failed) return existing;
    const job = launch(spec, opts);
    starts.set(key, job);
    try {
      return await job;
    } finally {
      if (starts.get(key) === job) starts.delete(key);
    }
  }

  function invoke(worker, message, raw) {
    const clock = message.type === "clock:set" || message.type === "clock:runDue";
    if (stopped || !worker || worker.failed || worker.port === undefined ||
        (workers.get(worker.key) !== worker && !(clock && draining.has(worker)))) {
      return Promise.reject(new Error(stopped ? "Functions runtime is stopping" : "Functions worker exited"));
    }
    return new Promise((resolve, reject) => {
      worker.pending.set(message.invocationId, { resolve, reject });
      try {
        worker.write(message, raw);
      } catch (error) {
        worker.pending.delete(message.invocationId);
        reject(error);
      }
    });
  }

  // Bound the entire wait, including a preceding clock update and retirement mid-request.
  async function clockReply(worker, message, previous) {
    let timer, onRetire, expire, expired = false;
    const deadline = new Promise((_, reject) => {
      expire = () => {
        expired = true;
        worker.pending.delete(message.invocationId);
        reject(new Error("Functions worker clock sync timed out"));
      };
      onRetire = () => {
        clearTimeout(timer);
        timer = setTimeout(expire, 250);
      };
      if (worker.retired) onRetire();
      else worker.onRetire.add(onRetire);
    });
    try {
      const request = async () => {
        await previous;
        if (expired) return;
        if (!worker.retired && message.type === "clock:set") {
          timer = setTimeout(expire, 5000);
        }
        const reply = await invoke(worker, message);
        if (reply.error || reply.ok === false) throw new Error(reply.error || "Functions worker clock sync failed");
        return reply;
      };
      return await Promise.race([request(), deadline]);
    } catch (error) {
      if (worker.retired) return;
      if (message.type === "clock:set") worker.fail(error);
      throw error;
    } finally {
      clearTimeout(timer);
      worker.onRetire.delete(onRetire);
    }
  }

  async function dispatch(message, raw) {
    if (stopped) return;
    const { type, invocationId } = message;
    if (type === "sources:plan") {
      refresh?.(message.sources);
      refresh = null;
    } else if (type === "isolation:plan") {
      resolvePlan(message.functions ?? (message.names ?? []).map(name => ({ name })));
    } else if (type === "appCheck:verdict") {
      const route = pendingAdmin.get(message.requestId);
      pendingAdmin.delete(message.requestId);
      if (route && !route.worker.failed && (workers.get(route.worker.key) === route.worker || draining.has(route.worker))) {
        try { route.worker.write({ ...message, requestId: route.id }); } catch {}
      }
    } else if (type === "shutdown") {
      stop();
    } else if (type === "worker:recycle") {
      const current = workers.get(keyFor(route(message.function, message.region)));
      let target = null;
      if (message.requestId !== undefined) {
        const routed = activeRequests.get(message.requestId) ?? recentRequests.get(message.requestId);
        if (routed && routed === current) target = routed;
      } else if (message.generation !== undefined && current && current.generation === message.generation) {
        target = current;
      }
      if (target && !target.failed) {
        target.fail(new Error("Functions worker recycled"));
        const spec = specs.get(route(message.function, message.region));
        if (spec && (spec.blockingAuth ?? spec.trigger?.type === "blockingAuth")) {
          acquire(route(message.function, message.region)).catch(() => {});
        }
      }
    } else if (type === "invoke") {
      const worker = await acquire(route(message.function, message.region));
      await worker.clockPromise;
      // Python needs the original integer precision and float notation.
      emit(await invoke(worker, message, raw));
    } else if (type === "clock:set") {
      clockVersion++;
      latestClock = message;
      sampled = process.hrtime.bigint();
      const acks = [];
      // Retired workers only finish requests admitted before publication.
      for (const worker of [...workers.values(), ...draining]) {
        if (!worker.failed && worker.port !== undefined) {
          const step = clockReply(worker, { ...message, invocationId: "clk-" + ++serial }, worker.clockPromise.catch(() => {}));
          worker.clockPromise = step;
          acks.push(step);
        }
      }
      await Promise.all(acks);
      emit({ type: "result", invocationId, ok: true });
    } else if (type === "clock:runDue") {
      if (!managed && !specs.size) {
        await discovery.clockPromise;
        emit(await invoke(discovery, message));
        return;
      }
      const codebases = [];
      const rows = new Map();
      const seen = new Set();
      const targets = isolated && specs.size ? specs.keys() : bases.map(base => base.key);
      for (const name of targets) {
        if (stopped) return;
        const worker = workers.get(name);
        const base = owners.get(name) ?? bases.find(entry => entry.key === name);
        const row = { codebase: base?.name ?? hello.manifest.codebase, timers: null };
        if (typeof name === "string") row.function = specs.get(name).name;
        rows.set(name, row);
        if (worker && !worker.failed && !seen.has(worker)) {
          seen.add(worker);
          const reply = await clockReply(worker, message, worker.ready.then(() => worker.clockPromise));
          row.timers = reply?.timers ?? null;
        }
        codebases.push(row);
      }
      await Promise.all([...draining].map(async worker => {
        if (stopped || worker.failed || worker.port === undefined || seen.has(worker)) return;
        seen.add(worker);
        const reply = await clockReply(worker, message, worker.ready.then(() => worker.clockPromise));
        const row = rows.get(worker.key);
        if (row && reply?.timers && (reply.timers.due > 0 || reply.timers.executed > 0 || reply.timers.pending > 0)) {
          row.timers = {
            executed: (row.timers?.executed ?? 0) + (reply.timers.executed ?? 0),
            pending: (row.timers?.pending ?? 0) + (reply.timers.pending ?? 0),
            due: (row.timers?.due ?? 0) + (reply.timers.due ?? 0),
          };
        }
      }));
      emit({ type: "clock:ran", invocationId, codebases });
    }
  }

  function stop(exitCode = 0, restarting = false) {
    if (stopped) return;
    stopped = true;
    resolvePlan(null);
    clearTimeout(watcher);
    refresh?.([]);
    for (const entry of timers) {
      clearTimeout(entry.timer);
      entry.reject(new Error("Functions runtime is stopping"));
    }
    timers.clear();
    // Before a restart the callers stay connected until this process is gone: a closed connection answers
    // them, and the daemon replaces the runner only when it sees the process end.
    const disconnect = () => {
      try { server?.close(); } catch {}
      try { server?.closeAllConnections?.(); } catch {}
    };
    if (!restarting) disconnect();
    const active = [...workers.values(), ...draining];
    workers.clear();
    const stopError = new Error("Functions runtime is stopping");
    for (const worker of active) {
      worker.fail(stopError);
    }
    for (const pid of detachedPids) killWorkerGroup({ pid });
    detachedPids.clear();
    stdin.pause?.();
    if (exit === defaultExit) process.exitCode = exitCode;
    setTimeout(() => { exit(exitCode); disconnect(); }, 20).unref?.();
  }

  const reader = new Reader((message, raw) => {
    if (stopped) return;
    dispatch(message, raw).catch(error => emit({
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

  let discovery, hello;
  async function discover(base) {
    base.key = Symbol(base.name);
    base.stamp = await fingerprint(base);
    const worker = start(null, base, base.key);
    const response = await worker.ready;
    base.manifest = response.manifest;
    base.appCheck = response.appCheck;
    base.localJwks = response.localJwks;
    return response;
  }

  if (managed) {
    bases.push(...await sourcePlan());
    if (stopped) return;
    const replies = await Promise.all(bases.map(async base => {
      try {
        return await discover(base);
      } catch (error) {
        throw new Error(`the Functions codebase "${base.name}": ${error.message}`, { cause: error });
      }
    }));
    if (stopped) return;
    const functions = [], ignored = [];
    const indices = Object.create(null);
    for (const [index, base] of bases.entries()) {
      for (const fn of base.manifest.functions) {
        const address = endpoint(fn.name, fn.region);
        const previous = owners.get(routes.get(address));
        if (previous && previous !== base) {
          throw new Error(`Duplicate function name across codebases: ${fn.name} ("${previous.name}" and "${base.name}")`);
        }
        const key = owners.has(fn.name) && owners.get(fn.name) !== base ? index + "/" + fn.name : fn.name;
        routes.set(address, key);
        owners.set(key, base);
        indices[address] = index;
        indices[fn.name] ??= index;
        functions.push(fn);
      }
      ignored.push(...base.manifest.ignored ?? []);
    }
    const callableReplies = replies.filter((reply, i) =>
      !bases[i].python && reply.manifest.functions.some(fn => fn.trigger?.callable));
    hello = { ...replies[0], owners: indices, httpPort: replies.find(reply => reply.httpPort)?.httpPort ?? 0,
      appCheck: callableReplies.every(reply => reply.appCheck)
        ? callableReplies.find(reply => reply.appCheck.instrumentation !== "ok")?.appCheck ?? { instrumentation: "ok" }
        : undefined,
      manifest: { ...replies[0].manifest, functions, ignored } };
  } else {
    discovery = start(null);
    try {
      hello = await discovery.ready;
    } catch (err) {
      if (stopped) return;
      throw err;
    }
  }
  if (stopped) return;
  let entries = hello.manifest.functions;
  if (isolated) {
    emit({ ...hello, type: "isolation:discovery" });
    entries = await plan;
    if (stopped || !entries) return;
    if (!entries.length && !managed) {
      if (discovery.failed) throw new Error("Functions discovery worker exited");
      emit(hello);
      return;
    }
    if (entries.length) {
      for (const worker of [...workers.values()]) worker.fail(new Error("Discovery complete"));
    }
  }
  const exported = new Map(hello.manifest.functions.map(spec => [endpoint(spec.name, spec.region), spec]));
  for (const entry of entries) {
    let base = exported.get(endpoint(entry.name, entry.region));
    if (!base) {
      const candidates = hello.manifest.functions.filter(fn => fn.name === entry.name);
      if (candidates.length !== 1) throw new Error("Configured function missing from worker manifest: " + entry.name);
      base = candidates[0];
    }
    const address = endpoint(entry.name, entry.region ?? base.region);
    const key = route(base.name, base.region);
    const spec = { ...base, key };
    if (entry.entryPoint !== undefined) spec.entryPoint = entry.entryPoint;
    if (entry.signature !== undefined) spec.signature = entry.signature;
    if (entry.blockingAuth !== undefined) spec.blockingAuth = entry.blockingAuth;
    if (entry.secrets !== undefined) spec.secrets = entry.secrets;
    const previous = specs.get(key);
    if (isolated && previous &&
        (!isDeepStrictEqual(previous.secrets, spec.secrets) || previous.entryPoint !== spec.entryPoint ||
         previous.signature !== spec.signature || previous.blockingAuth !== spec.blockingAuth)) {
      spec.key = address;
      routes.set(address, address);
      if (owners.has(key)) owners.set(address, owners.get(key));
    } else if (!routes.has(address)) {
      routes.set(address, key);
    }
    specs.set(spec.key, spec);
  }
  if (isolated) {
    // The daemon counts shared exports. Check the actual worker count after splitting regional settings.
    const counts = new Map();
    for (const key of specs.keys()) {
      const owner = owners.get(key);
      const count = (counts.get(owner) ?? 0) + 1;
      if (count > 64) throw new Error("functions.isolation=function supports at most 64 workers per codebase");
      counts.set(owner, count);
    }
  }
  try {
    await Promise.all([...specs.values()]
      .filter(spec => spec.blockingAuth ?? spec.trigger?.type === "blockingAuth")
      .map(spec => acquire(spec.key, { consumeBudget: false })));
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
          const parts = req.url.split("?")[0].split("/");
          name = route(decodeURIComponent(parts[3] ?? ""), decodeURIComponent(parts[2] ?? ""));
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
          upstream.on("error", async () => {
            await crashSettled(worker);
            if (!stopped) res.destroy();
          });
          if (aborted || stopped || worker.failed || res.destroyed) return upstream.destroy();
          res.writeHead(upstream.statusCode, upstream.rawHeaders);
          upstream.pipe(res);
        });
        proxy.on("error", async () => {
          await crashSettled(worker);
          if (aborted || stopped || res.destroyed || res.writableEnded) return;
          if (res.headersSent) {
            res.destroy();
          } else {
            const body = worker.failed ? "functions runner exited unexpectedly" : "malformed response from the functions runner";
            res.writeHead(502, {
              "content-type": "text/plain; charset=utf-8",
              "content-length": String(Buffer.byteLength(body)),
            }).end(body);
          }
        });
        worker.proxies.add(proxy);
        req.pipe(proxy);
      } catch (error) {
        if (!stopped && !aborted && !res.destroyed && !res.headersSent) {
          if (error instanceof RestartLimit) {
            const body = JSON.stringify({ error: { code: 503, status: "UNAVAILABLE", message: error.message } });
            res.writeHead(503, { "content-type": "application/json", "content-length": Buffer.byteLength(body) }).end(body);
            return;
          }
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
  // Publish a replacement only after every warm worker has passed discovery.
  async function reload(base, index, stamp) {
    const next = (await sourcePlan())[index];
    if (stopped) return;
    const staged = new Map();
    try {
      await discover(next);
      if (!isDeepStrictEqual(next.manifest, base.manifest) || !isDeepStrictEqual(next.appCheck, base.appCheck) || next.localJwks !== base.localJwks)
        throw new Error("trigger manifest changed");
      if (isolated && specs.size) {
        for (const [name, owner] of owners) {
          if (owner !== base || !workers.has(name)) continue;
          staged.set(name, start(specs.get(name), next, Symbol(name)));
        }
        for (const [name, worker] of staged) {
          if (!compatibleWorker((await worker.ready).manifest, base, specs.get(name).name))
            throw new Error("isolated manifest changed");
        }
        workers.get(next.key)?.fail(new Error("Discovery complete"));
      } else {
        staged.set(base.key, workers.get(next.key));
      }
      if (stamp !== await fingerprint(next) || [...staged.values()].some(worker => !worker || worker.failed) ||
          (isolated && [...owners].some(([name, owner]) => owner === base && workers.has(name) && !staged.has(name))))
        throw new Error("source changed during reload");
      for (const [key, worker] of staged) {
        const old = workers.get(key);
        workers.delete(worker.key);
        worker.key = key;
        workers.set(key, worker);
        report(key, true, worker.generation, worker.child.pid);
        if (old) retire(old);
      }
      for (const [name, owner] of owners) {
        if (owner !== base) continue;
        if (!budgets.has(name)) continue;
        budgets.set(name, new RestartBudget());
        if (isolated && !workers.has(name)) emit({ type: "worker:state", ...identity(name), alive: false, started: false });
      }
      Object.assign(base, next, { key: base.key });
      emit({ type: "sources:published", index });
    } catch (error) {
      workers.get(next.key)?.fail(error);
      for (const worker of staged.values()) worker?.fail(error);
      throw error;
    }
  }

  function retire(worker) {
    worker.retired = true;
    draining.add(worker);
    for (const notify of worker.onRetire) notify();
    const deadline = Date.now() + 30000;
    const drain = () => {
      if (worker.failed) {
        draining.delete(worker);
        return;
      }
      if (!stopped && Date.now() < deadline && (worker.pending.size || worker.proxies.size)) {
        setTimeout(drain, 100).unref();
      } else {
        draining.delete(worker);
        worker.fail(new Error("Source superseded"));
      }
    };
    drain();
  }

  async function scan() {
    for (const [index, base] of bases.entries()) {
      if (stopped) return;
      try {
        const stamp = await fingerprint(base);
        if (stamp === base.stamp) continue;
        const previous = base.stamp;
        base.stamp = stamp;
        try {
          await reload(base, index, stamp);
        } catch (error) {
          if (error.message === "source changed during reload") base.stamp = previous;
          throw error;
        }
      } catch (error) {
        if (stopped) return;
        if (!base.python) console.error("[functions] reload refused:", base.name, error.message);
        emit({ type: base.python ? "python:refresh" : "sources:rejected", index, failure: String(error?.message ?? error).slice(0, 1024).toWellFormed() });
      }
    }
    if (!stopped) watcher = setTimeout(scan, 300);
  }

  if (managed) watcher = setTimeout(scan, 300);
  published = true;
  emit(hello);
  for (const [name, worker] of workers.entries()) report(name, true, worker.generation, worker.child?.pid);
}
