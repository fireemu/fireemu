// Node ESM loader hook for the callable App Check instrumentation of the ES module build of `firebase-functions`
// (after the reference runner's `tools/runner-node/callable-app-check-loader.mjs`).
//
// An ES module codebase imports `firebase-functions/v2/https` through the `import` condition of the package's
// `exports` map, i.e. `lib/esm/...mjs`, which never touches the CommonJS modules `femu_callable_app_check.mjs`
// patches. ES module bindings cannot be replaced from outside, so the three functions are renamed in the module
// source and re-declared as wrappers that report to the registry. Only the exact module URLs handed over in
// `initialize` are transformed. A source that does not have the expected declarations exactly once is loaded
// untouched and reported as failed, so the callables it declares stay unobserved ("undetermined"), never guessed.

const REGISTRY = 'globalThis[Symbol.for("femu.callableAppCheck")]';

let targets = new Map();

export function initialize(data) {
  targets = new Map(Object.entries(data?.targets ?? {}));
}

function replaceOnce(source, before, after, name) {
  const first = source.indexOf(before);
  if (first < 0 || source.indexOf(before, first + before.length) >= 0) {
    throw new Error(`expected exactly one ${name} declaration`);
  }
  return source.slice(0, first) + after + source.slice(first + before.length);
}

function transform(source, name) {
  if (name === "commonHttps") {
    let next = replaceOnce(
      source,
      "function onCallHandler(options, handler, version) {",
      "function femuOriginalOnCallHandler(options, handler, version) {",
      "onCallHandler",
    );
    next = replaceOnce(
      next,
      "function encodeSSE(data) {",
      `function onCallHandler(options, handler, version) {\n\tconst fn = femuOriginalOnCallHandler(options, handler, version);\n\treturn ${REGISTRY}.observe(fn, options);\n}\nfunction encodeSSE(data) {`,
      "encodeSSE",
    );
    return next;
  }
  if (name === "trace") {
    let next = replaceOnce(
      source,
      "function wrapTraceContext(handler) {",
      "function femuOriginalWrapTraceContext(handler) {",
      "wrapTraceContext",
    );
    next = replaceOnce(
      next,
      "//#endregion\nexport { wrapTraceContext };",
      `function wrapTraceContext(handler) {\n\tconst fn = femuOriginalWrapTraceContext(handler);\n\t${REGISTRY}.carry(handler, fn);\n\treturn fn;\n}\n\n//#endregion\nexport { wrapTraceContext };`,
      "wrapTraceContext export",
    );
    return next;
  }
  if (name === "onInit") {
    let next = replaceOnce(source, "function withInit(func) {", "function femuOriginalWithInit(func) {", "withInit");
    next = replaceOnce(
      next,
      "//#endregion\nexport { onInit, withInit };",
      `function withInit(func) {\n\tconst fn = femuOriginalWithInit(func);\n\t${REGISTRY}.carry(func, fn);\n\treturn fn;\n}\n\n//#endregion\nexport { onInit, withInit };`,
      "withInit export",
    );
    return next;
  }
  throw new Error(`unknown callable instrumentation module ${name}`);
}

function sourceText(source) {
  if (typeof source === "string") return source;
  if (source instanceof Uint8Array) return new TextDecoder().decode(source);
  if (source instanceof ArrayBuffer) return new TextDecoder().decode(new Uint8Array(source));
  return String(source ?? "");
}

export async function load(url, context, nextLoad) {
  const result = await nextLoad(url, context);
  const name = targets.get(url);
  if (!name) return result;
  const source = sourceText(result.source);
  if (name === "httpCors") {
    return { ...result, source: source.replace('import cors from "cors";',
      `import originalCors from "cors"; const cors = ${REGISTRY}.wrapCors(originalCors);`) };
  }
  try {
    const transformed = transform(source, name);
    return { ...result, source: `${REGISTRY}.moduleLoaded(${JSON.stringify(name)});\n${transformed}` };
  } catch (error) {
    return {
      ...result,
      source: `${REGISTRY}.moduleFailed(${JSON.stringify(name)}, ${JSON.stringify(
        error?.message ?? String(error),
      )});\n${source}`,
    };
  }
}
