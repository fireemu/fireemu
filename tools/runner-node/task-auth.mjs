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

function hasTaskSdk(sourceDir) {
  const require = createRequire(join(sourceDir, "package.json"));
  try {
    require.resolve("firebase-functions");
    return true;
  } catch {
    return false;
  }
}

function isTaskProviderRead() {
  try {
    const { stackTraceLimit, prepareStackTrace } = Error;
    try {
      Error.stackTraceLimit = 2;
      Error.prepareStackTrace = (_, frames) => frames;
      const trace = {};
      Error.captureStackTrace(trace, isTaskProviderRead);
      const caller = trace.stack[1]; // Skip the proxy getter.
      const file = caller?.getFileName() ?? caller?.getScriptNameOrSourceURL() ?? "";
      return /\/firebase-functions\/lib\/(?:[^/]+\/)*providers\/tasks\.[cm]?js$/.test(file.replaceAll("\\", "/"));
    } finally {
      try {
        Error.stackTraceLimit = stackTraceLimit;
      } finally {
        Error.prepareStackTrace = prepareStackTrace;
      }
    }
  } catch {
    // Hardened runtimes may disallow stack inspection. Keep the flag visible.
    return false;
  }
}

export function installTaskAuthEnvironment(target = process, {
  sourceDir = process.argv[1] ? dirname(resolve(process.argv[1])) : process.cwd(),
  hasUnbundledSdk = hasTaskSdk(sourceDir),
} = {}) {
  if (installed.has(target)) return;
  const real = target.env;
  target.env = new Proxy(real, {
    get: (env, prop) => {
      const store = scope.getStore();
      if (prop === "FUNCTIONS_EMULATOR" && store?.hideNext) {
        if (hasUnbundledSdk && !isTaskProviderRead()) return env[prop];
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
