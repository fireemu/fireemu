// Runs the Firestore semantics programs against one side and records what it answered.
//
// Each emulator program wipes the database through the emulator's own
// `DELETE /emulator/v1/projects/{project}/databases/(default)/documents` route (the same
// route on both sides), seeds its documents with the privileged `Bearer owner` credential,
// then runs its steps in order. Every step is one REST request; a step may refer to a value
// an earlier step returned (`{ "$from": "<step id>", "path": "a.b.0" }`), which is how a
// transaction id or an `updateTime` precondition reaches the request that needs it.
//
// The recorded value is the HTTP status, the canonical error status and the normalized body:
// server-generated instants and transaction ids are replaced by placeholders, everything
// else -- documents, field values, result order, write results, error messages -- is kept
// as the side produced it.

import { readFile, writeFile } from "node:fs/promises";
import { credentialMetadata, selectCredential } from "./credentials.mjs";

const HOST = process.env.FIRESTORE_PROBE_HOST;
const PROJECT = process.env.FIRESTORE_PROBE_PROJECT ?? "demo-conformance";
const IN = process.env.FIRESTORE_PROBE_IN;
const OUT = process.env.FIRESTORE_PROBE_OUT;
const REQUEST_TIMEOUT_MS = Number(process.env.FIRESTORE_PROBE_TIMEOUT_MS ?? 20_000);
// Production target: `https`, an OAuth bearer token instead of the emulator's `owner`, no
// emulator wipe route (documents are deleted through the public API instead), and the real
// project id normalized back to the recording project so a production run compares row by
// row with the emulator matrices without ever recording the production identifier.
const SCHEME = process.env.FIRESTORE_PROBE_SCHEME ?? "http";
const TOKEN = process.env.FIRESTORE_PROBE_TOKEN ?? "owner";
const USER_TOKEN = process.env.FIRESTORE_PROBE_USER_TOKEN;
const PRODUCTION = process.env.FIRESTORE_PROBE_TARGET === "production";
const RECORD_PROJECT = process.env.FIRESTORE_PROBE_RECORD_PROJECT ?? PROJECT;

const url = (path) => `${SCHEME}://${HOST}${path.replaceAll("PROJECT", PROJECT)}`;
const substituteProject = (value) =>
  JSON.parse(JSON.stringify(value ?? null).replaceAll("PROJECT", PROJECT));
const authorized = (headers = {}) => ({ ...headers, authorization: `Bearer ${TOKEN}` });
const timeoutSignal = () => AbortSignal.timeout(REQUEST_TIMEOUT_MS);

/** Wipes the emulator's documents so one program never sees another's writes. */
async function clear(database = "(default)") {
  await fetch(`http://${HOST}/emulator/v1/projects/${PROJECT}/databases/${database}/documents`, {
    method: "DELETE",
    signal: timeoutSignal(),
  });
}

// Only an exclusive create response establishes ownership. Check the incarnation before
// cleanup and condition the delete on the version just read, including after probe writes.
async function cleanup(owned) {
  const errors = [];
  for (const [href, created] of owned) {
    try {
      const init = { headers: authorized(), redirect: "error", signal: timeoutSignal() };
      const current = await fetch(href, { ...init, method: "GET" });
      if (current.status === 404) continue;
      if (!current.ok) throw new Error(`cleanup read: ${current.status}`);
      const { createTime, updateTime } = await current.json();
      if (createTime !== created) continue;
      if (!updateTime) throw new Error("missing cleanup version");
      const target = new URL(href);
      target.searchParams.set("currentDocument.updateTime", updateTime);
      const deleted = await fetch(target, { ...init, method: "DELETE" });
      if (!deleted.ok && deleted.status !== 404)
        throw new Error(`cleanup delete: ${deleted.status}`);
    } catch (error) {
      errors.push(error);
    }
  }
  if (errors.length) throw new AggregateError(errors, errors.map(String).join("; "));
}

async function seed(documents, owned) {
  for (const document of documents ?? []) {
    const target = new URL(url(document.path));
    if (owned) target.searchParams.set("currentDocument.exists", "false");
    const response = await fetch(target, {
      redirect: "error",
      method: "PATCH",
      headers: authorized({ "content-type": "application/json" }),
      body: JSON.stringify({ fields: substituteProject(document.fields) }),
      signal: timeoutSignal(),
    });
    if (!response.ok) {
      throw new Error(`seed ${document.path}: ${response.status} ${await response.text()}`);
    }
    if (owned) {
      const { createTime, name } = await response.json();
      if (!createTime || name !== decodeURIComponent(target.pathname.slice(4)))
        throw new Error("unconfirmed seed");
      target.search = "";
      owned.set(target.href, createTime);
    }
  }
}

/** `a.b.0` into a recorded value; `undefined` when the path does not resolve. */
function lookup(value, path) {
  let current = value;
  for (const segment of path.split(".")) {
    if (current === null || current === undefined) return undefined;
    current = current[segment];
  }
  return current;
}

/** Replaces every `{ "$from": id, "path": p }` with the raw value step `id` recorded there. */
function resolve(value, raw) {
  if (Array.isArray(value)) return value.map((v) => resolve(v, raw));
  if (value && typeof value === "object") {
    if (typeof value.$from === "string") {
      const source = raw.get(value.$from);
      const found = lookup(source, value.path);
      if (found === undefined) {
        throw new Error(`step ${value.$from} recorded nothing at ${value.path}`);
      }
      return found;
    }
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, resolve(v, raw)]));
  }
  return value;
}

const INSTANT = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$/;

/**
 * Server-generated values become placeholders. An instant is server-generated when its
 * year is 2026 or later: every seeded timestamp in the corpus is dated before 2025, the
 * official emulator runs on the wall clock and fireemu's probe configuration pins its clock
 * to 2026, so the rule separates the two without a list of key names. Transaction ids are
 * opaque on both sides. Programs with precision:true retain exact instants.
 */
function normalize(value, key = "") {
  if (typeof value === "string") {
    if (PROJECT !== RECORD_PROJECT) value = value.replaceAll(PROJECT, RECORD_PROJECT);
    if (INSTANT.test(value) && Number(value.slice(0, 4)) >= 2026) return "<now>";
    if (key === "transaction") return "<txn>";
    // Page tokens are opaque and shaped differently by each side; a generated document id
    // is twenty alphanumerics that no seeded id in this corpus has.
    if (key === "nextPageToken") return "<token>";
    if (key === "name") return value.replace(/\/[A-Za-z0-9]{20}$/, "/<auto-id>");
    return value;
  }
  if (Array.isArray(value)) return value.map((v) => normalize(v, key));
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, normalize(v, k)]));
  }
  return value;
}

function normalizePrecision(value, key = "") {
  if (typeof value === "string") {
    if (PROJECT !== RECORD_PROJECT) value = value.replaceAll(PROJECT, RECORD_PROJECT);
    if (key === "transaction") return "<txn>";
    if (key === "nextPageToken") return "<token>";
    if (key === "name") return value.replace(/\/[A-Za-z0-9]{20}$/, "/<auto-id>");
    return value;
  }
  if (Array.isArray(value)) return value.map((v) => normalizePrecision(v, key));
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, normalizePrecision(v, k)]));
  }
  return value;
}

/**
 * `{{step.a.b}}` in a request path becomes the URL-encoded raw value step `step` recorded at
 * `a.b`; a bare `{{step}}` is that step's `transaction`.
 */
function resolvePath(path, raw) {
  return path.replaceAll(/\{\{([^}]+)\}\}/g, (_, expression) => {
    const [id, ...rest] = expression.split(".");
    const found = lookup(raw.get(id), rest.length === 0 ? "transaction" : rest.join("."));
    if (found === undefined) throw new Error(`step ${id} recorded nothing at ${expression}`);
    return encodeURIComponent(String(found));
  });
}

// CreateDocument names the new child in its response, including server-assigned IDs.
// Unconditional upserts never prove ownership.
function rememberCreate(owned, request, body) {
  const target = new URL(request);
  const parent = decodeURIComponent(target.pathname.slice(4));
  const id = body.name.split("/").at(-1);
  if (!id || id === "." || id === ".." || body.name !== parent + "/" + id)
    throw new Error("unexpected created document name");
  const requested = target.searchParams.get("documentId");
  if (requested !== null && requested !== id) throw new Error("unexpected created document id");
  target.search = "";
  target.pathname += "/" + encodeURIComponent(id);
  owned.set(target.href, body.createTime);
}

// Only an exclusive insert may touch an unknown name. Pin later mutations to
// the version of the same incarnation so a concurrent replacement survives.
async function guardWrite(owned, href, deleting, condition = {}) {
  const created = owned.get(href);
  if (!created) {
    if (deleting || condition.exists === true || condition.updateTime !== undefined)
      throw new Error("refusing mutation of unowned document");
    return { exists: false };
  }
  if (condition.exists === false) return condition;
  const current = await fetch(href, {
    method: "GET",
    headers: authorized(),
    redirect: "error",
    signal: timeoutSignal(),
  });
  if (!current.ok) throw new Error(`ownership read: ${current.status}`);
  const { createTime, updateTime } = await current.json();
  if (createTime !== created || !updateTime) throw new Error("unconfirmed document ownership");
  if (condition.updateTime !== undefined && condition.updateTime !== updateTime)
    throw new Error("stale document version");
  return { updateTime };
}

async function guardMutations(owned, target, init) {
  init.redirect = "error";
  const method = init.method.toUpperCase();
  if (method === "PATCH" || method === "DELETE") {
    const href = target.origin + target.pathname;
    const params = target.searchParams;
    const exists = params.get("currentDocument.exists");
    const condition = await guardWrite(owned, href, method === "DELETE", {
      exists: exists === null ? undefined : exists === "true",
      updateTime: params.get("currentDocument.updateTime") ?? undefined,
    });
    params.delete("currentDocument.exists");
    params.delete("currentDocument.updateTime");
    for (const [key, value] of Object.entries(condition))
      params.set("currentDocument." + key, value);
    return (body) => {
      if (method === "DELETE") owned.delete(href);
      else if (condition.exists === false) {
        if (!body?.createTime || body.name !== decodeURIComponent(target.pathname.slice(4)))
          throw new Error("unconfirmed patch");
        owned.set(href, body.createTime);
      }
    };
  }
  if (method !== "POST" || !/:(commit|batchWrite)$/.test(decodeURIComponent(target.pathname)))
    return;
  const payload = JSON.parse(init.body);
  const endpoint = decodeURIComponent(target.pathname.slice(4));
  const prefix = endpoint.slice(0, endpoint.lastIndexOf(":")) + "/";
  const changes = [];
  const atomic = endpoint.endsWith(":commit");
  for (const [index, write] of (payload.writes ?? []).entries()) {
    if (write.verify && !write.update && !write.delete && !write.transform) continue;
    const name = write.update?.name ?? write.delete ?? write.transform?.document;
    if (!name?.startsWith(prefix)) throw new Error("unexpected write target");
    const href = target.origin + "/v1/" + name.split("/").map(encodeURIComponent).join("/");
    const deleting = write.delete !== undefined;
    // An atomic commit may write the same document twice. A second exists:false
    // would reject the very document the first write just created.
    const previous = atomic ? changes.findLast((change) => change.href === href) : undefined;
    if (previous?.deleting && !deleting) {
      write.currentDocument ??= { exists: false };
    } else if (!previous) {
      write.currentDocument = await guardWrite(owned, href, deleting, write.currentDocument);
    }
    changes.push({ index, href, deleting, creating: write.currentDocument?.exists === false });
  }
  init.body = JSON.stringify(payload);
  return (body) => {
    for (const { index, href, deleting, creating } of changes) {
      if (body.status?.[index]?.code) continue;
      if (deleting) owned.delete(href);
      // For an exclusive insert the first updateTime is also the createTime.
      const version = body.writeResults?.[index]?.updateTime;
      if (creating && version) owned.set(href, version);
    }
  };
}

async function step(spec, raw, precision, owned) {
  const init = { method: spec.method, headers: { ...spec.headers } };
  const credential = selectCredential(spec, { ownerToken: TOKEN, userToken: USER_TOKEN });
  for (const name of spec.credential === undefined ? [] : Object.keys(init.headers)) {
    if (name.toLowerCase() === "authorization") delete init.headers[name];
  }
  if (spec.body !== undefined) {
    init.headers["content-type"] = "application/json";
    init.body =
      typeof spec.body === "string"
        ? spec.body
        : JSON.stringify(resolve(substituteProject(spec.body), raw));
  }
  if (credential.authorization !== null) init.headers.authorization = credential.authorization;
  // A request the side never answers is recorded as such rather than hanging the run: the
  // official emulator's REST adapter drops the connection on a bytes-typed query parameter
  // (`?transaction=`) without writing a response.
  init.signal = AbortSignal.timeout(REQUEST_TIMEOUT_MS);
  const path = url(resolvePath(spec.path, raw));
  const request = owned ? new URL(path) : null;
  const remember = request && (await guardMutations(owned, request, init));
  let response;
  try {
    response = await fetch(request?.href ?? path, init);
  } catch (error) {
    if (error?.name === "TimeoutError" || error?.name === "AbortError") {
      return {
        recorded: { status: 0, code: "no-response", message: "no response within the timeout" },
        raw: null,
      };
    }
    throw error;
  }
  const text = await response.text();
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    return {
      recorded: { status: response.status, code: "non-json", message: text.slice(0, 200) },
      raw: null,
    };
  }
  // `runQuery` and `batchGet` stream an array; an error arrives as its single element.
  const error = Array.isArray(body) ? body.find((e) => e?.error)?.error : body?.error;
  if (error) {
    return {
      recorded: {
        status: response.status,
        code: error.status ?? String(error.code ?? ""),
        message: normalize(String(error.message ?? "").slice(0, 400)),
      },
      raw: body,
    };
  }
  if (response.ok) remember?.(body);
  if (owned && response.ok && spec.method === "POST" && body?.name && body.createTime)
    rememberCreate(owned, request, body);
  return {
    recorded: {
      status: response.status,
      code: "OK",
      body: precision ? normalizePrecision(body) : normalize(body),
    },
    raw: body,
  };
}

async function main() {
  if (!HOST || !IN || !OUT) {
    throw new Error(
      "FIRESTORE_PROBE_HOST, FIRESTORE_PROBE_IN and FIRESTORE_PROBE_OUT are required",
    );
  }
  const programs = JSON.parse(await readFile(IN, "utf8"));
  const save = (results) => writeFile(OUT, `${JSON.stringify(results, null, 2)}\n`);
  await save(await runPrograms(programs, PRODUCTION, save));
}

export async function runPrograms(programs, production, onCleanupError) {
  const results = {};
  for (const program of programs) {
    const owned = production ? new Map() : null;
    try {
      if (!owned) {
        await clear();
        for (const database of program.databases ?? []) await clear(database);
      }
      try {
        await seed(program.seed, owned);
      } catch (error) {
        results[program.id] = { seedError: String(error.message ?? error).slice(0, 400) };
        continue;
      }
      const raw = new Map();
      const steps = {};
      for (const spec of program.steps) {
        let outcome;
        try {
          outcome = await step(spec, raw, program.precision, owned);
        } catch (error) {
          outcome = {
            recorded: { status: 0, code: "probe-error", message: String(error.message ?? error) },
            raw: null,
          };
        }
        raw.set(spec.id, outcome.raw);
        steps[spec.id] = {
          ...outcome.recorded,
          ...(spec.credential === undefined
            ? {}
            : { credential: credentialMetadata({ kind: spec.credential }) }),
        };
      }
      results[program.id] = { steps };
    } finally {
      if (owned) {
        try {
          await cleanup(owned);
        } catch (error) {
          await onCleanupError?.(results);
          throw error;
        }
      }
    }
  }
  return results;
}

if (import.meta.main) await main();
