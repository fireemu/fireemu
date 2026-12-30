// Observes the App Check options of callables as they are declared (after the reference runner's
// `tools/runner-node/callable-app-check.mjs`).
//
// `enforceAppCheck` and `consumeAppCheckToken` never reach the deployed endpoint: both v1 and v2 of
// `firebase-functions` keep them inside the callable wrapper's closure, and `__endpoint.callableTrigger` is an
// empty object. The one place every `onCall` spelling passes through is `onCallHandler` in
// `lib/common/providers/https.js`, which receives the options already resolved (global options folded in,
// parameter expressions evaluated). This module wraps it, and carries what it saw through the two wrappers the
// SDK puts around the handler before it becomes the export (`withInit` and `wrapTraceContext`):
//
//   v2 onCall  ->  onCallHandler -> withInit -> wrapTraceContext
//   v1 onCall  ->  onCallHandler -> wrapTraceContext
//
// The CommonJS build is patched in place. The ES module build (`lib/esm/...mjs`, which an ES module codebase
// imports) cannot be patched from outside, so a loader hook (`femu_callable_app_check_loader.mjs`) rewrites
// the same three functions in those modules' source and reports to a registry on `globalThis`.
//
// Everything here is bounded by the supported majors plus structural checks. When any of them fails the answer
// is "undetermined", never a guess: the runner marks such a callable `undetermined`, and the C runtime refuses
// to start Functions with App Check enabled, and otherwise refuses every call to it.

import { readFileSync } from "node:fs";
import { createRequire, register } from "node:module";
import { dirname, join, parse as parsePath } from "node:path";
import { pathToFileURL } from "node:url";

/// `firebase-functions` majors whose callable internals this instrumentation is written for.
const SUPPORTED_MAJORS = [6, 7];

const MODULES = {
  commonHttps: ["lib/common/providers/https.js", "onCallHandler"],
  trace: ["lib/v2/trace.js", "wrapTraceContext"],
  onInit: ["lib/common/onInit.js", "withInit"],
};

/// The same three modules in the ES module build, transformed by the loader hook.
const ESM_MODULES = {
  commonHttps: "lib/esm/common/providers/https.mjs",
  trace: "lib/esm/v2/trace.mjs",
  onInit: "lib/esm/common/onInit.mjs",
};

const REGISTRY_SYMBOL = Symbol.for("femu.callableAppCheck");

function packageRootOf(entry) {
  let dir = dirname(entry);
  const { root: filesystemRoot } = parsePath(dir);
  for (;;) {
    try {
      const pkg = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
      if (pkg.name === "firebase-functions") return dir;
    } catch {
      // Not a package directory; keep walking up.
    }
    if (dir === filesystemRoot) break;
    dir = dirname(dir);
  }
  throw new Error(`no firebase-functions package directory above ${entry}`);
}

function unsupported(reason) {
  return { supported: false, reason, version: null, optionsOf: () => undefined, sdkInstalled: true };
}

/// Whether `name` is an own, replaceable function-valued data property of `target`.
function isPatchable(target, name) {
  const d = Object.getOwnPropertyDescriptor(target, name);
  return !!d && typeof d.value === "function" && d.writable !== false && d.configurable !== false;
}

/// Installs the hooks before any user code loads. `optionsOf(exportedFunction)` then answers
/// `{ enforceAppCheck, consumeAppCheckToken }` for a callable declared through the instrumented SDK, and
/// `undefined` for anything else.
export function instrumentCallables(sourceDir, wrapCors) {
  let root;
  let version;
  let require;
  try {
    require = createRequire(join(sourceDir, "package.json"));
    // `firebase-functions` does not publish `./package.json` in its `exports` map, so the package root is found
    // from its resolved entry point.
    root = packageRootOf(require.resolve("firebase-functions"));
    version = String(JSON.parse(readFileSync(join(root, "package.json"), "utf8")).version ?? "");
  } catch (e) {
    return {
      ...unsupported(`firebase-functions is not installed in ${sourceDir}: ${e?.message ?? e}`),
      sdkInstalled: false,
    };
  }
  const major = Number.parseInt(version.split(".")[0], 10);
  if (!SUPPORTED_MAJORS.includes(major)) {
    return unsupported(`firebase-functions ${version} is outside the supported majors ${SUPPORTED_MAJORS.join(", ")}`);
  }
  const loaded = {};
  for (const [key, [relative, name]] of Object.entries(MODULES)) {
    try {
      // By absolute path on purpose: these internal modules are not in the package's `exports` map, and the
      // realpath is the same module instance the provider modules hold.
      loaded[key] = require(join(root, relative));
    } catch (e) {
      return unsupported(`firebase-functions ${version} has no ${relative}: ${e?.message ?? e}`);
    }
    if (!isPatchable(loaded[key], name)) {
      return unsupported(`firebase-functions ${version} does not export a patchable ${name}`);
    }
  }

  const options = new WeakMap();
  const carry = (from, to) => {
    if (typeof to === "function" && !options.has(to) && options.has(from)) options.set(to, options.get(from));
  };

  const observe = (fn, opts) => {
    if (typeof fn === "function" && !options.has(fn)) {
      options.set(
        fn,
        Object.freeze({
          enforceAppCheck: (opts ?? {}).enforceAppCheck === true,
          consumeAppCheckToken: (opts ?? {}).consumeAppCheckToken === true,
          // Read by the runner's own callable protocol (the wrapper itself is not run): the heartbeat interval
          // (`undefined` is the SDK default) and the v2 `authPolicy`.
          cors: opts?.cors?.origin,
          heartbeatSeconds: (opts ?? {}).heartbeatSeconds,
          authPolicy: typeof (opts ?? {}).authPolicy === "function" ? opts.authPolicy : undefined,
        }),
      );
    }
    return fn;
  };

  const originalOnCallHandler = loaded.commonHttps.onCallHandler;
  loaded.commonHttps.onCallHandler = function onCallHandler(opts, handler, version_) {
    return observe(originalOnCallHandler.call(this, opts, handler, version_), opts);
  };
  // Identity exports the trace wrapper. Its .run may be shared by both SDK builds.
  const cjsWrappers = new WeakSet();
  const originalWrapTrace = loaded.trace.wrapTraceContext;
  loaded.trace.wrapTraceContext = function wrapTraceContext(handler) {
    const fn = originalWrapTrace.call(this, handler);
    cjsWrappers.add(fn);
    carry(handler, fn);
    return fn;
  };
  const originalWithInit = loaded.onInit.withInit;
  loaded.onInit.withInit = function withInit(func) {
    const fn = originalWithInit.call(this, func);
    carry(func, fn);
    return fn;
  };

  // Bind only the SDK provider to the wrapper, restoring the application's cors export immediately.
  let cors;
  if (wrapCors) {
    const provider = join(root, "lib/v2/providers/https.js");
    const sdkRequire = createRequire(provider);
    const original = sdkRequire("cors");
    const entry = sdkRequire.cache[sdkRequire.resolve("cors")];
    cors = wrapCors(original);
    try {
      entry.exports = cors;
      sdkRequire(provider);
    } finally {
      entry.exports = original;
    }
  }

  // The ES module build: the loader hook reports each target module as transformed or not.
  const esmLoaded = new Set();
  const esmFailed = new Map();
  Object.defineProperty(globalThis, REGISTRY_SYMBOL, {
    value: Object.freeze({
      wrapCors,
      observe,
      carry,
      moduleLoaded(name) {
        esmLoaded.add(name);
      },
      moduleFailed(name, reason) {
        esmFailed.set(name, reason);
      },
    }),
    writable: false,
    configurable: false,
    enumerable: false,
  });
  const esmTargets = Object.fromEntries(
    Object.entries(ESM_MODULES).map(([name, relative]) => [pathToFileURL(join(root, relative)).href, name]),
  );
  if (wrapCors) esmTargets[pathToFileURL(join(root, "lib/esm/v2/providers/https.mjs")).href] = "httpCors";
  try {
    register(new URL("./femu_callable_app_check_loader.mjs", import.meta.url), { data: { targets: esmTargets } });
  } catch (e) {
    esmFailed.set("loader", e?.message ?? String(e));
  }
  const esmStatus = () => {
    if (esmFailed.size > 0) {
      return `failed: ${[...esmFailed.entries()].map(([name, reason]) => `${name} (${reason})`).join(", ")}`;
    }
    if (esmLoaded.size === 0) return "not-loaded";
    if (esmLoaded.size !== Object.keys(ESM_MODULES).length) return `partial: ${[...esmLoaded].sort().join(", ")}`;
    return "instrumented";
  };

  return {
    get supported() {
      const status = esmStatus();
      return status === "not-loaded" || status === "instrumented";
    },
    get reason() {
      const status = esmStatus();
      return status === "not-loaded" || status === "instrumented"
        ? null
        : `firebase-functions ${version} ESM callable instrumentation ${status}`;
    },
    version,
    cors,
    sdkInstalled: true,
    // Blocking delivery calls fn.run directly. Reuse the SDK guards without loading
    // the ESM build into a CommonJS-only application during discovery.
    async withSdkInit(handler) {
      const wrapped = originalWithInit(handler);
      if (!esmLoaded.has("onInit") && !esmFailed.has("onInit") && !esmFailed.has("loader")) return wrapped;
      const { withInit } = await import(pathToFileURL(join(root, ESM_MODULES.onInit)).href);
      const esm = withInit(handler);
      return (fn, ...args) => (cjsWrappers.has(fn) ? wrapped : esm)(fn, ...args);
    },
    optionsOf: (fn) => options.get(fn),
  };
}
