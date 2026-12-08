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
// Only the CommonJS build is instrumented. A codebase that imports the ESM build of `firebase-functions`, an
// SDK outside the supported majors, or a layout without the three patchable functions gets `supported: false`
// with a reason, and the runner falls back to what `__endpoint.callableTrigger` says.

import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, parse as parsePath } from "node:path";

/// `firebase-functions` majors whose callable internals this instrumentation is written for.
const SUPPORTED_MAJORS = [6, 7];

const MODULES = {
  commonHttps: ["lib/common/providers/https.js", "onCallHandler"],
  trace: ["lib/v2/trace.js", "wrapTraceContext"],
  onInit: ["lib/common/onInit.js", "withInit"],
};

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
  return { supported: false, reason, version: null, optionsOf: () => undefined };
}

/// Whether `name` is an own, replaceable function-valued data property of `target`.
function isPatchable(target, name) {
  const d = Object.getOwnPropertyDescriptor(target, name);
  return !!d && typeof d.value === "function" && d.writable !== false && d.configurable !== false;
}

/// Installs the hooks before any user code loads. `optionsOf(exportedFunction)` then answers
/// `{ enforceAppCheck, consumeAppCheckToken }` for a callable declared through the instrumented SDK, and
/// `undefined` for anything else.
export function instrumentCallables(sourceDir) {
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
    return unsupported(`firebase-functions is not installed in ${sourceDir}: ${e?.message ?? e}`);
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

  const originalOnCallHandler = loaded.commonHttps.onCallHandler;
  loaded.commonHttps.onCallHandler = function onCallHandler(opts, handler, version_) {
    const fn = originalOnCallHandler.call(this, opts, handler, version_);
    if (typeof fn === "function" && !options.has(fn)) {
      options.set(
        fn,
        Object.freeze({
          enforceAppCheck: (opts ?? {}).enforceAppCheck === true,
          consumeAppCheckToken: (opts ?? {}).consumeAppCheckToken === true,
        }),
      );
    }
    return fn;
  };
  const originalWrapTrace = loaded.trace.wrapTraceContext;
  loaded.trace.wrapTraceContext = function wrapTraceContext(handler) {
    const fn = originalWrapTrace.call(this, handler);
    carry(handler, fn);
    return fn;
  };
  const originalWithInit = loaded.onInit.withInit;
  loaded.onInit.withInit = function withInit(func) {
    const fn = originalWithInit.call(this, func);
    carry(func, fn);
    return fn;
  };

  return { supported: true, reason: null, version, optionsOf: (fn) => options.get(fn) };
}
