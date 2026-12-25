// The daemon sets this marker only for strict-profile dispatches and removes caller-supplied copies.
// The runner removes it before the function sees the request. Only the SDK's first read is hidden,
// so the handler and its timers continue to see "true".
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { AsyncLocalStorage } from "node:async_hooks";

export const TASK_IDENTITY_HEADER = "x-fireemu-task-identity";
const scope = new AsyncLocalStorage();
const installed = new WeakSet();

export function takeTaskIdentityMarker(req) {
  const marker = req.headers?.[TASK_IDENTITY_HEADER];
  if (req.headers) delete req.headers[TASK_IDENTITY_HEADER];
  if (Array.isArray(req.rawHeaders)) {
    const kept = [];
    for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
      if (String(req.rawHeaders[i]).toLowerCase() !== TASK_IDENTITY_HEADER) {
        kept.push(req.rawHeaders[i], req.rawHeaders[i + 1]);
      }
    }
    req.rawHeaders = kept;
  }
  return marker === "1";
}

export function runWithTaskAuth(run) {
  return scope.run({ hideNext: true }, run);
}

const TASK_PROVIDER_RE = /\/firebase-functions\/lib\/(?:[^/]+\/)*providers\/tasks\.[cm]?js$/;
const FIREBASE_SDK_LIB_RE = /\/firebase-functions\/lib\//;

function hasLoadedTaskProvider(sourceDir) {
  try {
    const req = createRequire(join(sourceDir, "package.json"));
    return Object.keys(req.cache).some((id) => TASK_PROVIDER_RE.test(id.replaceAll("\\", "/")));
  } catch {
    return false;
  }
}

function shouldHideTaskEmulatorFlag(explicitUnbundled, sourceDir) {
  let frames;
  try {
    const { stackTraceLimit, prepareStackTrace } = Error;
    try {
      Error.stackTraceLimit = 32;
      Error.prepareStackTrace = (_, sites) => sites;
      const trace = {};
      Error.captureStackTrace(trace, shouldHideTaskEmulatorFlag);
      frames = Array.isArray(trace.stack) ? trace.stack : [];
    } finally {
      try {
        Error.stackTraceLimit = stackTraceLimit;
      } finally {
        Error.prepareStackTrace = prepareStackTrace;
      }
    }
  } catch {
    // Hardened runtimes may disallow stack inspection. Keep the flag visible when unbundled is forced.
    return explicitUnbundled === false;
  }
  const caller = frames[1]; // Skip the proxy getter.
  const callerFile = (caller?.getFileName() ?? caller?.getScriptNameOrSourceURL() ?? "").replaceAll("\\", "/");
  if (TASK_PROVIDER_RE.test(callerFile)) return true;
  if (explicitUnbundled === true) return false;
  if (explicitUnbundled === undefined) {
    if (hasLoadedTaskProvider(sourceDir)) return false;
    for (let i = 1; i < frames.length; i++) {
      const f = (frames[i]?.getFileName() ?? frames[i]?.getScriptNameOrSourceURL() ?? "").replaceAll("\\", "/");
      if (FIREBASE_SDK_LIB_RE.test(f)) return false;
    }
  }
  return true;
}

export function installTaskAuthEnvironment(target = process, {
  sourceDir = process.argv[1] ? dirname(resolve(process.argv[1])) : process.cwd(),
  hasUnbundledSdk = undefined,
} = {}) {
  if (installed.has(target)) return;
  const real = target.env;
  target.env = new Proxy(real, {
    get: (env, prop) => {
      const store = scope.getStore();
      if (prop === "FUNCTIONS_EMULATOR" && store?.hideNext) {
        if (!shouldHideTaskEmulatorFlag(hasUnbundledSdk, sourceDir)) return env[prop];
        store.hideNext = false;
        return undefined;
      }
      return env[prop];
    },
    // Writes go to the real environment by plain assignment: the real `process.env` refuses a descriptor-based write.
    set: (env, prop, value) => {
      env[prop] = value;
      return true;
    },
    deleteProperty: (env, prop) => delete env[prop],
    defineProperty: (env, prop, descriptor) => {
      if ("value" in descriptor) env[prop] = descriptor.value;
      return true;
    },
  });
  installed.add(target);
}
