#!/usr/bin/env node
// fireemu-fstar supervised Node.js Functions worker runner (Milestone 7).
// Protocol channel: length-prefixed UTF-8 JSON frames (`<decimal_byte_len>\n<json>`) on fd 1.
// User stdout is redirected to stderr so user `console.log` / `process.stdout.write` never
// corrupts the IPC framing stream. HTTP, Callable, and Blocking Auth triggers are served on
// a loopback-only (`127.0.0.1:0`) HTTP server guarded by constant-time `X-Fireemu-Runner-Secret`.

import { AsyncLocalStorage } from "node:async_hooks";
import { timingSafeEqual } from "node:crypto";
import { spawnSync } from "node:child_process";
import { existsSync, statSync, readFileSync, writeSync } from "node:fs";
import { STATUS_CODES, createServer, request as localHttpRequest } from "node:http";
import { createRequire, syncBuiltinESMExports } from "node:module";
import { dirname, join, resolve } from "node:path";
import timers from "node:timers";
import timerPromises from "node:timers/promises";
import { pathToFileURL } from "node:url";
import { TextDecoder, format as utilFormat, promisify } from "node:util";

import { signature, supervise } from "./femu_isolation.mjs";
import { createAdminChannel, instrumentAdminAppCheck } from "./femu_admin_app_check.mjs";
import { instrumentCallables } from "./femu_callable_app_check.mjs";
import { scheduleTaskDeadline } from "./femu_task_deadline.mjs";
import { localTaskAuthorization } from "./femu_task_identity.mjs";
// Platform packages place both runners in the same directory.
const sharedRunner = existsSync(new URL("./params.mjs", import.meta.url))
  ? new URL("./", import.meta.url) : new URL("../../../tools/runner-node/", import.meta.url);
const { validateCodebaseParams, resolveWhenDeclared } = await import(new URL("params.mjs", sharedRunner));
const { blockingEvent, loadIdentityParsers, plainSmsContext, portedIdentityParsers } = await import(new URL("blocking-event.mjs", sharedRunner));
const { InvocationBudget, InvocationCapacityError } = await import(new URL("protocol.mjs", sharedRunner));
let identityParsers;


const {
  setImmediate: nativeImmediate,
  setTimeout: nativeSetTimeout,
  clearTimeout: nativeClearTimeout,
  setInterval: nativeSetInterval,
  clearInterval: nativeClearInterval,
} = timers;
const { setTimeout: nativePromiseTimeout, setInterval: nativePromiseInterval } = timerPromises;
const NativeDate = Date;

const MAX_FRAME_BYTES = 16 * 1024 * 1024;
const MAX_HEADER_DIGITS = 8;
const MAX_HTTP_BODY_BYTES = 32 * 1024 * 1024;
const MAX_LOG_MESSAGE_BYTES = 256 * 1024;

const DISCOVERY_LIMITS = Object.freeze({
  maxDepth: 128,
  maxEntries: 10_000,
  maxNameBytes: 1024,
});

// Capture raw protocol stdout writer before redirecting `process.stdout.write` to stderr.
const rawStdoutWrite = process.stdout.write.bind(process.stdout);
process.stdout.write = (chunk, encoding, cb) => process.stderr.write(chunk, encoding, cb);

let shuttingDown = false;
let protocolFailed = false;

function sendFrame(obj) {
  if (protocolFailed) return;
  try {
    const json = JSON.stringify(obj);
    const byteLen = Buffer.byteLength(json, "utf8");
    if (byteLen === 0 || byteLen > MAX_FRAME_BYTES) {
      return;
    }
    rawStdoutWrite(`${byteLen}\n${json}`);
  } catch {
    protocolFailed = true;
    process.exit(2);
  }
}

function boundUtf8(text, maxBytes) {
  const str = typeof text === "string" ? text : String(text ?? "");
  if (Buffer.byteLength(str, "utf8") <= maxBytes) return str;
  const buf = Buffer.from(str, "utf8");
  return buf.subarray(0, maxBytes).toString("utf8");
}

const TRUNCATION_MARKER = "... [truncated]";

// The CloudEvent types of the 2nd gen `onUserCreated` and `onUserDeleted`.
const AUTH_USER_V2_EVENTS = new Set([
  "google.firebase.auth.user.v2.created",
  "google.firebase.auth.user.v2.deleted",
]);

const STRUCTURED_SEVERITIES = new Set([
  "DEBUG",
  "INFO",
  "NOTICE",
  "WARNING",
  "ERROR",
  "CRITICAL",
  "ALERT",
  "EMERGENCY",
]);
const MAX_STRUCTURED_LOG_DEPTH = 64;

// Cloud Logging documents an approximate 256 KiB limit for the whole LogEntry. Applying that
// value conservatively to the message also leaves ample room below the 16 MiB protocol limit.

function boundLogMessage(value, maxBytes = MAX_LOG_MESSAGE_BYTES) {
  const bytes = Buffer.from(String(value), "utf8");
  // A UTF-8 round trip replaces lone UTF-16 surrogates while preserving valid pairs. Without
  // this, JSON.stringify emits an escape that serde_json correctly refuses on the protocol side.
  if (bytes.length <= maxBytes) return bytes.toString("utf8");
  const marker = Buffer.from(TRUNCATION_MARKER, "utf8");
  if (maxBytes <= marker.length) return marker.subarray(0, maxBytes).toString("utf8");
  let end = maxBytes - marker.length;
  while (end > 0 && (bytes[end] & 0xc0) === 0x80) end -= 1;
  return `${bytes.subarray(0, end).toString("utf8")}${TRUNCATION_MARKER}`;
}

// Match the timer failure rendered by Rust's Debug implementation for strings.
function timerFailure(error) {
  let text = "Function invocation failed";
  if (typeof error === "string") {
    text = error;
  } else {
    try {
      const message = error?.message;
      if (typeof message === "string") text = message;
    } catch {
      // The callback may have thrown an object whose accessors also throw.
    }
  }
  const escapes = { "\0": "\\0", "\n": "\\n", "\t": "\\t", "\r": "\\r", '"': '\\"', "\\": "\\\\" };
  let detail = "";
  for (const ch of boundLogMessage(text, 4096)) {
    if (Object.hasOwn(escapes, ch)) detail += escapes[ch];
    else if (ch !== " " && /[\p{C}\p{Z}\p{Grapheme_Extend}]/u.test(ch)) detail += "\\u{" + ch.codePointAt(0).toString(16) + "}";
    else detail += ch;
  }
  return 'runner timer batch failed: Failed("' + detail + '")';
}

function hasUnpairedSurrogate(text) {
  for (let index = 0; index < text.length; index += 1) {
    const unit = text.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = text.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return true;
      index += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      return true;
    }
  }
  return false;
}

function isSafeStructuredValue(root) {
  const pending = [{ value: root, depth: 1 }];
  while (pending.length > 0) {
    const { value, depth } = pending.pop();
    if (depth > MAX_STRUCTURED_LOG_DEPTH) return false;
    if (typeof value === "string" && hasUnpairedSurrogate(value)) return false;
    if (value && typeof value === "object") {
      for (const [key, child] of Object.entries(value)) {
        if (hasUnpairedSurrogate(key)) return false;
        pending.push({ value: child, depth: depth + 1 });
      }
    }
  }
  return true;
}

function structuredEntry(message, fallbackLevel) {
  if (message[0] !== "{" && !/^[ \t\r\n]*\{/.test(message)) {
    return { level: fallbackLevel, message };
  }
  try {
    const parsed = JSON.parse(message);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { level: fallbackLevel, message };
    }
    const severity = typeof parsed?.severity === "string" ? parsed.severity.toUpperCase() : "";
    if (!STRUCTURED_SEVERITIES.has(severity) || !isSafeStructuredValue(parsed)) {
      return { level: fallbackLevel, message };
    }
    const { severity: _severity, message: structuredMessage, ...fields } = parsed;
    return {
      level: severity.toLowerCase(),
      message: typeof structuredMessage === "string" ? structuredMessage : "",
      fields,
    };
  } catch {
    // Plain console output is not structured logging.
  }
  return { level: fallbackLevel, message };
}

const invocationAls = new AsyncLocalStorage();

function emitLog(level, message, user = true, explicitFn = undefined, explicitInv = undefined, displayLevel = undefined, fields = undefined) {
  const ctx = invocationAls.getStore();
  sendFrame({
    type: "log",
    level,
    message: boundLogMessage(message),
    invocationId: explicitInv ?? (ctx?.invocationId || undefined),
    functionName: explicitFn ?? ctx?.functionName,
    displayLevel,
    fields,
    user,
  });
}

// Intercept `console.*` so user logs travel as structured `log` IPC frames with invocation context.
for (const [method, level, displayLevel] of [
  ["log", "INFO", "info"],
  ["info", "INFO", "info"],
  ["debug", "DEBUG", "debug"],
  ["warn", "WARNING", "error"],
  ["error", "ERROR", "error"],
]) {
  const orig = console[method].bind(console);
  console[method] = (...args) => {
    if (!invocationAls.getStore()?.functionName) {
      orig(...args);
      return;
    }
    const formatted = boundLogMessage(utilFormat(...args));
    const entry = args.length === 1 ? structuredEntry(formatted, displayLevel) :
      { level: displayLevel, message: formatted };
    emitLog(entry.fields ? entry.level.toUpperCase() : level, entry.message, true, undefined, undefined,
      entry.level, entry.fields);
  };
}

// --- 17-Code `FunctionsErrorCode` / `HttpsError` Table (`FemuFunctionsSpec.fst` & `blocking-error.mjs`) ---
const FUNCTION_ERROR_CODES = new Map([
  ["ok", { canonicalName: "OK", status: 200 }],
  ["cancelled", { canonicalName: "CANCELLED", status: 499 }],
  ["unknown", { canonicalName: "UNKNOWN", status: 500 }],
  ["invalid-argument", { canonicalName: "INVALID_ARGUMENT", status: 400 }],
  ["deadline-exceeded", { canonicalName: "DEADLINE_EXCEEDED", status: 504 }],
  ["not-found", { canonicalName: "NOT_FOUND", status: 404 }],
  ["already-exists", { canonicalName: "ALREADY_EXISTS", status: 409 }],
  ["permission-denied", { canonicalName: "PERMISSION_DENIED", status: 403 }],
  ["unauthenticated", { canonicalName: "UNAUTHENTICATED", status: 401 }],
  ["resource-exhausted", { canonicalName: "RESOURCE_EXHAUSTED", status: 429 }],
  ["failed-precondition", { canonicalName: "FAILED_PRECONDITION", status: 400 }],
  ["aborted", { canonicalName: "ABORTED", status: 409 }],
  ["out-of-range", { canonicalName: "OUT_OF_RANGE", status: 400 }],
  ["unimplemented", { canonicalName: "UNIMPLEMENTED", status: 501 }],
  ["internal", { canonicalName: "INTERNAL", status: 500 }],
  ["unavailable", { canonicalName: "UNAVAILABLE", status: 503 }],
  ["data-loss", { canonicalName: "DATA_LOSS", status: 500 }],
]);

export class BuiltinHttpsError extends Error {
  constructor(code, message, details) {
    super(typeof message === "string" ? message : "");
    this.name = "HttpsError";
    const entry = FUNCTION_ERROR_CODES.get(code) || { canonicalName: "INTERNAL", status: 500 };
    this.code = FUNCTION_ERROR_CODES.has(code) ? code : "internal";
    this.details = details;
    this.httpErrorCode = { canonicalName: entry.canonicalName, status: entry.status };
  }
}

// Make `BuiltinHttpsError` available globally for standalone zero-dependency Functions fixtures.
globalThis.FemuHttpsError = BuiltinHttpsError;

function safeErrorMessage(value) {
  return (
    typeof value === "string" &&
    Buffer.byteLength(value, "utf8") <= 4096 &&
    !/\p{Cc}|[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/u.test(value)
  );
}

function isHttpsErrorInstance(err, ctors) {
  if (!err || typeof err !== "object") return false;
  if (err instanceof BuiltinHttpsError) return true;
  if (Array.isArray(ctors)) {
    for (const Ctor of ctors) {
      if (typeof Ctor === "function" && err instanceof Ctor) return true;
    }
  }
  if (
    typeof err.code === "string" &&
    FUNCTION_ERROR_CODES.has(err.code) &&
    err.httpErrorCode &&
    typeof err.httpErrorCode.canonicalName === "string" &&
    typeof err.httpErrorCode.status === "number"
  ) {
    return true;
  }
  return false;
}

function classifyBlockingError(error, httpsErrorCtors) {
  const fallback = {
    canonicalName: "UNAVAILABLE",
    message: "An unexpected error occurred.",
    status: 503,
  };
  try {
    if (!isHttpsErrorInstance(error, httpsErrorCtors)) return fallback;
    const rawCode = error.code;
    const meta = error.httpErrorCode;
    const msg = error.message;
    const code = typeof rawCode === "string" ? FUNCTION_ERROR_CODES.get(rawCode) : undefined;
    if (
      !code ||
      code.canonicalName === "OK" ||
      (meta && (meta.canonicalName !== code.canonicalName || meta.status !== code.status)) ||
      !safeErrorMessage(msg)
    ) {
      return fallback;
    }
    return { canonicalName: code.canonicalName, status: code.status, message: msg };
  } catch {
    return fallback;
  }
}

function classifyCallableError(error, httpsErrorCtors) {
  try {
    if (isHttpsErrorInstance(error, httpsErrorCtors)) {
      const rawCode = error.code;
      const code = FUNCTION_ERROR_CODES.get(rawCode);
      // `ok` is a valid code too: the SDK sends its envelope with the status 200 (`errorCodeMap.ok`).
      if (code) {
        // The order of `HttpsError.toJSON` in `firebase-functions`: `details` (when set), `message`, `status`.
        const body = {
          error: {
            ...(error.details === undefined ? {} : { details: error.details }),
            message: typeof error.message === "string" ? error.message : "",
            status: code.canonicalName,
          },
        };
        return { status: code.status, body };
      }
    }
  } catch {
    // Fall through to 500 INTERNAL.
  }
  return {
    status: 500,
    body: {
      error: {
        message: "INTERNAL",
        status: "INTERNAL",
      },
    },
  };
}

function formatDiagnostic(err) {
  try {
    if (err instanceof Error) {
      return boundUtf8(err.stack || err.message || String(err), 8192);
    }
    return boundUtf8(typeof err === "string" ? err : JSON.stringify(err), 8192);
  } catch {
    return "unprintable thrown error";
  }
}

// --- Blocking Auth Response Validator (`blocking-response.mjs`) ---
const DISALLOWED_CLAIMS = [
  "acr",
  "amr",
  "at_hash",
  "aud",
  "auth_time",
  "azp",
  "cnf",
  "c_hash",
  "exp",
  "iat",
  "iss",
  "jti",
  "nbf",
  "nonce",
  "firebase",
];
const CLAIMS_MAX_PAYLOAD_SIZE = 1000;

function validateClaimsMap(label, claims) {
  if (claims === undefined || claims === null) return;
  if (typeof claims !== "object" || Array.isArray(claims)) {
    throw new BuiltinHttpsError("invalid-argument", `The ${label} response must be an object or null.`);
  }
  const invalid = DISALLOWED_CLAIMS.filter((c) => Object.prototype.hasOwnProperty.call(claims, c));
  if (invalid.length > 0) {
    throw new BuiltinHttpsError(
      "invalid-argument",
      `The ${label} claims "${invalid.join(",")}" are reserved and cannot be specified.`,
    );
  }
  if (JSON.stringify(claims).length > CLAIMS_MAX_PAYLOAD_SIZE) {
    throw new BuiltinHttpsError(
      "invalid-argument",
      `The ${label} payload should not exceed ${CLAIMS_MAX_PAYLOAD_SIZE} characters.`,
    );
  }
}

// The event type and `additionalUserInfo` as firebase-functions builds them from a blocking token
// (`common/providers/identity` `parseAuthEventContext` and `parseAdditionalUserInfo`). The trigger names
// the event as `beforeCreate` or by its full type. The sign-in method, when there is one, follows it.
function blockingEventDetails(triggerType, { signInMethod, rawUserInfo, email, phoneNumber, recaptchaScore }) {
  const event = String(triggerType).split(/[./]/).at(-1);
  let profile;
  if (rawUserInfo) {
    try {
      profile = JSON.parse(rawUserInfo);
    } catch {
      // The SDK also delivers the event without a profile it cannot parse.
    }
  }
  const username = signInMethod === "github.com" ? profile?.login
    : signInMethod === "twitter.com" ? profile?.screen_name : undefined;
  return {
    eventType: `providers/cloud.auth/eventTypes/user.${event}${signInMethod ? `:${signInMethod}` : ""}`,
    additionalUserInfo: {
      providerId: signInMethod === "emailLink" ? "password" : signInMethod,
      profile,
      username,
      isNewUser: event === "beforeCreate",
      recaptchaScore,
      email,
      phoneNumber,
    },
  };
}

function buildBlockingResponse(value, eventType) {
  if (value === undefined || value === null) return {};
  if (typeof value !== "object" || Array.isArray(value)) {
    throw new BuiltinHttpsError("invalid-argument", "The userRecord response must be an object.");
  }
  let candidate;
  if (String(eventType).endsWith("beforeSendSms") && Object.hasOwn(value, "recaptchaActionOverride") && value.recaptchaActionOverride === "BLOCK") {
    return Object.freeze({ recaptchaActionOverride: "BLOCK" });
  } else if (Object.prototype.hasOwnProperty.call(value, "userRecord")) {
    candidate = value;
  } else {
    const userRecord = {};
    const updateMask = [];
    for (const name of [
      "displayName",
      "photoURL",
      "photoUrl",
      "disabled",
      "emailVerified",
      "customClaims",
      "sessionClaims",
    ]) {
      if (Object.prototype.hasOwnProperty.call(value, name)) {
        const field = value[name];
        if (field === undefined) continue;
        userRecord[name] = field;
        updateMask.push(name);
      }
    }
    if (updateMask.length === 0) return {};
    candidate = { userRecord: { ...userRecord, updateMask: updateMask.join(",") } };
  }
  let snapshot;
  try {
    snapshot = JSON.parse(JSON.stringify(candidate));
  } catch {
    throw new BuiltinHttpsError("invalid-argument", "The blocking response must be JSON serializable.");
  }
  if (
    !snapshot ||
    typeof snapshot !== "object" ||
    Array.isArray(snapshot) ||
    !snapshot.userRecord ||
    typeof snapshot.userRecord !== "object" ||
    Array.isArray(snapshot.userRecord)
  ) {
    throw new BuiltinHttpsError("invalid-argument", "The userRecord response must be an object.");
  }
  const ur = snapshot.userRecord;
  validateClaimsMap("customClaims", ur.customClaims);
  if (String(eventType).includes("beforeSignIn")) {
    validateClaimsMap("sessionClaims", ur.sessionClaims);
    if (ur.sessionClaims !== undefined && ur.sessionClaims !== null) {
      const combined = { ...(ur.customClaims || {}), ...ur.sessionClaims };
      if (JSON.stringify(combined).length > CLAIMS_MAX_PAYLOAD_SIZE) {
        throw new BuiltinHttpsError(
          "invalid-argument",
          `The customClaims and sessionClaims payloads should not exceed ${CLAIMS_MAX_PAYLOAD_SIZE} characters combined.`,
        );
      }
    }
  }
  if (ur.customClaims !== undefined && ur.customClaims !== null) {
    snapshot.fireemuCustomClaimsText = JSON.stringify(ur.customClaims);
  }
  return snapshot;
}

// --- Virtual Clock & Deterministic Timer Queue (`clock:set`, `clock:runDue`) ---
function createVirtualClock() {
  const mode = process.env.FIREEMU_CLOCK_MODE || "virtual";
  let instantNanos = BigInt(process.env.FIREEMU_CLOCK_INSTANT_NANOS || `${BigInt(NativeDate.now()) * 1_000_000n}`);
  let elapsedNanos = BigInt(process.env.FIREEMU_CLOCK_ELAPSED_NANOS || "0");
  let following = (process.env.FIREEMU_CLOCK_FOLLOWING ?? "1") === "1";
  let anchorHr = process.hrtime.bigint();
  let nextTimerId = 1;
  const timersMap = new Map();
  let elapsedFloor = elapsedNanos;
  let lastMillis = -Infinity;
  let wakeup;
  let draining = null;

  // Keep virtual timers in one queue across freeze and resume. Only its wakeup uses real time.
  function scheduleWakeup() {
    if (wakeup !== undefined) {
      nativeClearTimeout(wakeup);
      wakeup = undefined;
    }
    if (!following || draining || !timersMap.size) return;
    let earliest;
    for (const { dueNanos } of timersMap.values()) {
      if (earliest === undefined || dueNanos < earliest) earliest = dueNanos;
    }
    const remaining = earliest - currentElapsedNanos();
    const delay = remaining <= 0n ? 0 : Number((remaining + 999_999n) / 1_000_000n);
    wakeup = nativeSetTimeout(() => {
      wakeup = undefined;
      void runDue().catch(() => {});
    }, Math.min(delay, 2147483647));
    wakeup.unref();
  }

  function currentMillis() {
    const live = following ? process.hrtime.bigint() - anchorHr : 0n;
    const nanos = instantNanos + live;
    // BigInt truncates toward zero. A negative partial millisecond belongs to the preceding millisecond.
    const millis = Number((nanos < 0n ? nanos - 999_999n : nanos) / 1_000_000n);
    if (following) lastMillis = Math.max(lastMillis, millis);
    return Math.max(lastMillis, millis);
  }

  function currentElapsedNanos() {
    const live = following ? process.hrtime.bigint() - anchorHr : 0n;
    const elapsed = elapsedNanos + live;
    return elapsed > elapsedFloor ? elapsed : elapsedFloor;
  }

  function isTransportStack() {
    const st = new Error().stack;
    if (typeof st !== "string") return false;
    const lines = st.split("\n");
    for (let i = 1; i < lines.length; i++) {
      const line = lines[i].replace(/\\/g, "/");
      if (line.includes("femu_runner.mjs")) continue;
      if (line.startsWith("    at node:") || line.includes("(node:")) return true;
      return (
        line.includes("node_modules/") &&
        /(?:@grpc[+/]grpc-js|google-gax|@google-cloud[+/](?:firestore|storage)|gaxios|google-auth-library|undici)\//.test(line)
      );
    }
    return false;
  }

  class VirtualTimer {
    constructor(cb, ms, args, repeat) {
      if (typeof cb !== "function") throw new TypeError("timer callback must be a function");
      this.id = nextTimerId++;
      const delay = Number(ms ?? 1);
      const millis = delay >= 1 && delay <= 2147483647 ? Math.trunc(delay) : 1;
      this.durNanos = BigInt(millis) * 1_000_000n;
      this.cb = cb;
      this.args = args;
      this.repeat = repeat;
      this.cancelled = false;
      this.referenced = true;
      this.refresh();
    }

    refresh() {
      if (!this.cancelled) {
        this.dueNanos = currentElapsedNanos() + this.durNanos;
        this.order = nextTimerId++;
        timersMap.set(this.id, this);
        scheduleWakeup();
      }
      return this;
    }

    close() {
      this.cancelled = true;
      timersMap.delete(this.id);
      scheduleWakeup();
      return this;
    }

    ref() { this.referenced = true; return this; }
    unref() { this.referenced = false; return this; }
    hasRef() { return this.referenced; }
    [Symbol.toPrimitive]() { return this.id; }
    [Symbol.dispose]() { this.close(); }
  }

  function clearTimer(value, nativeClear) {
    const handle = typeof value === "object" && value !== null ? value : timersMap.get(Number(value));
    if (handle instanceof VirtualTimer) handle.close();
    else nativeClear(value);
  }

  function validateTimerOptions(options) {
    if (!options || typeof options !== "object") throw new TypeError("timer options must be an object");
    if (options.signal !== undefined && !(options.signal instanceof AbortSignal)) throw new TypeError("invalid AbortSignal");
    if (options.ref !== undefined && typeof options.ref !== "boolean") throw new TypeError("timer ref must be boolean");
    if (options.signal?.aborted) throw timerAbort(options.signal);
  }

  function timerAbort(signal) {
    const error = new Error("The operation was aborted", { cause: signal.reason });
    error.name = "AbortError";
    return error;
  }

  function waitForTimeout(ms, value, options = {}) {
    if (isTransportStack()) return nativePromiseTimeout(ms, value, options);
    return new Promise((resolve, reject) => {
      validateTimerOptions(options);
      const { signal } = options;
      const handle = new VirtualTimer(() => {
        signal?.removeEventListener("abort", cancel);
        resolve(value);
      }, ms, [], false);
      function cancel() {
        handle.close();
        reject(timerAbort(signal));
      }
      if (options.ref === false) handle.unref();
      signal?.addEventListener("abort", cancel, { once: true });
    });
  }

  function waitForInterval(ms, value, options = {}) {
    if (isTransportStack()) return nativePromiseInterval(ms, value, options);
    return ticks(ms, value, options);
  }

  async function* ticks(ms, value, options) {
    validateTimerOptions(options);
    const { signal } = options;
    let pending = 0;
    let notify;
    const handle = new VirtualTimer(() => {
      pending++;
      notify?.();
    }, ms, [], true);
    if (options.ref === false) handle.unref();
    function cancel() {
      handle.close();
      notify?.();
    }
    signal?.addEventListener("abort", cancel, { once: true });
    try {
      while (!signal?.aborted) {
        if (!pending) await new Promise(resolve => { notify = resolve; });
        notify = undefined;
        if (signal?.aborted) break;
        pending--;
        yield value;
      }
      throw timerAbort(signal);
    } finally {
      handle.close();
      signal?.removeEventListener("abort", cancel);
    }
  }

  function install() {
    if (mode !== "virtual") return;
    if (process.env.FIREEMU_DATE_MODE !== "real") {
      globalThis.Date = new Proxy(NativeDate, {
        apply: () => new NativeDate(currentMillis()).toString(),
        construct(target, args, newTarget) {
          return Reflect.construct(target, args.length ? args : [currentMillis()], newTarget);
        },
        get(target, key, receiver) {
          return key === "now" ? currentMillis : Reflect.get(target, key, receiver);
        },
      });
      NativeDate.prototype.constructor = globalThis.Date;
    }

    if (process.env.FIREEMU_TIMERS_MODE === "real") return;
    globalThis.setTimeout = (cb, ms = 1, ...args) => {
      if (isTransportStack()) {
        return nativeSetTimeout(cb, ms, ...args);
      }
      return new VirtualTimer(cb, ms, args, false);
    };
    globalThis.clearTimeout = (handle) => clearTimer(handle, nativeClearTimeout);

    globalThis.setInterval = (cb, ms = 1, ...args) => {
      if (isTransportStack()) {
        return nativeSetInterval(cb, ms, ...args);
      }
      return new VirtualTimer(cb, ms, args, true);
    };
    globalThis.clearInterval = (handle) => clearTimer(handle, nativeClearInterval);
    Object.defineProperty(globalThis.setTimeout, promisify.custom, { value: waitForTimeout });
    for (const name of ["setTimeout", "setInterval", "clearTimeout", "clearInterval"]) timers[name] = globalThis[name];
    timerPromises.setTimeout = waitForTimeout;
    timerPromises.setInterval = waitForInterval;
    syncBuiltinESMExports();
  }

  function setClock(msg) {
    elapsedFloor = currentElapsedNanos();
    if (BigInt(msg.instantNanos) - instantNanos < BigInt(msg.elapsedNanos) - elapsedNanos) lastMillis = -Infinity;
    instantNanos = BigInt(msg.instantNanos);
    elapsedNanos = BigInt(msg.elapsedNanos);
    if (typeof msg.following === "boolean") {
      following = msg.following;
    }
    anchorHr = process.hrtime.bigint();
    scheduleWakeup();
  }

  async function runDue(budget = 1000) {
    // Serialize wakeups and explicit requests. Each caller gets a fresh budget and due count.
    while (draining) {
      try { await draining; } catch { /* The caller that started this drain reports its error. */ }
    }
    draining = Promise.resolve().then(() => executeDue(budget));
    try {
      return await draining;
    } finally {
      draining = null;
      scheduleWakeup();
    }
  }

  async function executeDue(budget) {
    let ran = 0;
    const cap = Math.min(Math.max(1, budget), 10_000);
    while (ran < cap) {
      const nowEl = currentElapsedNanos();
      let nextEntry = null;
      for (const entry of timersMap.values()) {
        if (entry.cancelled) continue;
        if (entry.dueNanos <= nowEl) {
          if (!nextEntry || entry.dueNanos < nextEntry.dueNanos || (entry.dueNanos === nextEntry.dueNanos && entry.order < nextEntry.order)) {
            nextEntry = entry;
          }
        }
      }
      if (!nextEntry) break;
      if (nextEntry.repeat) {
        nextEntry.dueNanos += nextEntry.durNanos;
      } else {
        timersMap.delete(nextEntry.id);
      }
      ran++;
      Reflect.apply(nextEntry.cb, nextEntry, nextEntry.args);
      await new Promise((resolve) => nativeImmediate(resolve));
    }
    const elapsed = currentElapsedNanos();
    let due = 0;
    for (const entry of timersMap.values()) if (entry.dueNanos <= elapsed) due++;
    return { executed: ran, pending: timersMap.size, due, elapsedNanos: String(elapsed),
      instantNanos: String(instantNanos + (following ? process.hrtime.bigint() - anchorHr : 0n)) };
  }

  return { install, setClock, runDue };
}

// --- Export Group Discovery (`discovery.mjs` parity) ---
function exportNamespace(modNs) {
  const ns = Object.create(null);
  const aliases = new Set(["default", "module.exports"]);
  const hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
  let count = 0;
  function add(src) {
    const keys = Object.keys(src);
    if (keys.length > DISCOVERY_LIMITS.maxEntries) {
      throw new Error("function export discovery failed (entry limit)");
    }
    for (const key of keys) {
      if (aliases.has(key) || hasOwn(ns, key)) continue;
      if (++count > DISCOVERY_LIMITS.maxEntries) {
        throw new Error("function export discovery failed (entry limit)");
      }
      Object.defineProperty(ns, key, {
        enumerable: true,
        get: () => {
          if (!Object.getOwnPropertyDescriptor(src, key)?.enumerable) return undefined;
          return Reflect.get(src, key);
        },
      });
    }
  }
  const primary = hasOwn(modNs, "default") ? Reflect.get(modNs, "default") : undefined;
  if (primary !== null && typeof primary === "object") add(primary);
  add(modNs);
  return { ns, roots: [modNs, ...(primary !== null && typeof primary === "object" ? [primary] : [])] };
}

function collectFunctions(modNs) {
  const { ns, roots } = exportNamespace(modNs);
  const functions = new Map();
  const broken = new Map();
  const claimed = new Map();
  const ancestors = new Set(roots);
  const stack = [];
  let entries = 0;

  function record(name, pathArr, fn, reason) {
    const origin = JSON.stringify(pathArr);
    if (claimed.has(name)) {
      functions.delete(name);
      broken.set(name, `ambiguous flattened export name: ${claimed.get(name)} and ${origin}`);
      return;
    }
    claimed.set(name, origin);
    if (reason !== undefined) broken.set(name, reason);
    else functions.set(name, { fn, entryPoint: pathArr.join(".") });
  }

  function enter(group, pathArr, name) {
    if (ancestors.has(group)) {
      record(name, pathArr, undefined, "cyclic export group");
      return;
    }
    if (pathArr.length > DISCOVERY_LIMITS.maxDepth) {
      throw new Error("function export discovery failed (depth limit)");
    }
    let keys;
    try {
      keys = Object.keys(group);
    } catch (err) {
      if (pathArr.length === 0) throw new Error("function export discovery failed (root enumeration)");
      record(name, pathArr, undefined, `the export could not be read: ${formatDiagnostic(err).split("\n")[0]}`);
      return;
    }
    if (keys.length > DISCOVERY_LIMITS.maxEntries) {
      throw new Error("function export discovery failed (entry limit)");
    }
    ancestors.add(group);
    stack.push({ group, pathArr, keys, next: 0 });
  }

  enter(ns, [], "");
  while (stack.length > 0) {
    const cur = stack[stack.length - 1];
    if (cur.next === cur.keys.length) {
      ancestors.delete(cur.group);
      stack.pop();
      continue;
    }
    if (++entries > DISCOVERY_LIMITS.maxEntries) {
      throw new Error("function export discovery failed (entry limit)");
    }
    const key = cur.keys[cur.next++];
    const pathArr = [...cur.pathArr, key];
    const name = pathArr.join("-");
    if (Buffer.byteLength(name, "utf8") > DISCOVERY_LIMITS.maxNameBytes) {
      throw new Error("function export discovery failed (name limit)");
    }
    let val;
    let isGroup = false;
    let marked = false;
    try {
      if (!Object.getOwnPropertyDescriptor(cur.group, key)?.enumerable) continue;
      val = Reflect.get(cur.group, key);
      if (typeof val === "function") {
        marked = Boolean(val.__endpoint || val.__trigger || val.__femuTrigger);
      } else {
        isGroup = val !== null && typeof val === "object" && !Array.isArray(val);
      }
    } catch (err) {
      record(name, pathArr, undefined, `the export could not be read: ${formatDiagnostic(err).split("\n")[0]}`);
      continue;
    }
    if (marked) record(name, pathArr, val);
    else if (isGroup) enter(val, pathArr, name);
  }
  return { functions, broken };
}

// --- Function Manifest Description (`__endpoint`, `__trigger`, `__femuTrigger`) ---
function resolveVal(v) {
  if (v && typeof v === "object" && typeof v.value === "function") {
    return v.value();
  }
  return v;
}

// Observe unsupported asynchronous options before discarding the export.
function observeAsyncTaskOption(value) {
  try {
    if (value instanceof Promise) {
      void Promise.prototype.then.call(value, undefined, () => {});
      return true;
    }
    if ((typeof value === "object" && value !== null) || typeof value === "function") {
      const then = value.then;
      if (typeof then === "function") {
        void Promise.resolve({
          then(resolve, reject) { Reflect.apply(then, value, [resolve, reject]); },
        }).catch(() => {});
        return true;
      }
    }
  } catch {
    // Diagnostics must also accept a thrown value that cannot be inspected.
  }
  return false;
}

function isTaskReset(value) {
  return value != null && typeof value === "object" &&
    (value[Symbol.for("firebase-functions:ResetValue:Tag")] === true ||
     (value.constructor?.name === "ResetValue" && typeof value.toJSON === "function" && value.toJSON() === null));
}

function triggerNumbers(input, fields, label, durations) {
  if (input == null || isTaskReset(input)) return {};
  if (observeAsyncTaskOption(input)) throw new Error(`${label} expression returned an asynchronous value`);
  if (typeof input !== "object" || Array.isArray(input)) throw new Error(`${label} must be an object`);
  const numbers = Object.create(null);
  for (const [key, value] of Object.entries(input)) {
    const alias = durations && Object.hasOwn(durations, key) ? durations[key] : undefined;
    const field = alias ?? key;
    if (!fields.includes(field)) {
      observeAsyncTaskOption(value);
      throw new Error(`${label}.${key} is not supported`);
    }
    if (value === undefined) continue;
    if (Object.hasOwn(numbers, field)) throw new Error(`${label}.${field} is specified twice`);
    if (value === null || isTaskReset(value)) {
      numbers[field] = null;
      continue;
    }
    let resolved = resolveVal(value);
    if (observeAsyncTaskOption(resolved)) throw new Error(`${label}.${key} expression returned an asynchronous value`);
    if (alias) {
      if (typeof resolved !== "string" || !/^(?:0|[1-9][0-9]*)(?:\.[0-9]{1,9})?s$/.test(resolved)) {
        throw new Error(`${label}.${key} did not resolve to a seconds duration`);
      }
      resolved = Number(resolved.slice(0, -1));
    }
    if (typeof resolved !== "number" || !Number.isFinite(resolved)) {
      throw new Error(`${label}.${key} did not resolve to a finite number`);
    }
    numbers[field] = resolved;
  }
  return numbers;
}

function describeTaskQueue(base, queue) {
  if (observeAsyncTaskOption(queue) || typeof queue !== "object" || Array.isArray(queue)) {
    throw new Error("taskQueueTrigger must be an object");
  }
  const retryConfig = triggerNumbers(queue.retryConfig,
    ["maxAttempts", "maxRetrySeconds", "maxBackoffSeconds", "maxDoublings", "minBackoffSeconds"],
    "taskQueueTrigger.retryConfig");
  const rateLimits = triggerNumbers(queue.rateLimits, ["maxConcurrentDispatches", "maxDispatchesPerSecond"],
    "taskQueueTrigger.rateLimits");
  return { ...base, trigger: { type: "tasks", retryConfig, rateLimits } };
}

const unservedProducts = [
  ["remoteconfig", "remoteConfig", "deferred", "deferred: only Remote Config update triggers are served by the local injection action"],
  ["dataconnect", "dataconnect", "deferred", "deferred: the Data Connect emulator is not in the active supported surface"],
  ["ailogic", "ai", "notPlanned", "not planned: Firebase AI Logic blocking triggers have no local emulator"],
  ["analytics", "analytics", "notPlanned", "not planned: Google Analytics triggers have no local emulator"],
  ["testing", "testLab", "notPlanned", "not planned: Test Lab triggers have no local emulator"],
  ["google.firebase.testlab.", "testLab", "notPlanned", "not planned: Test Lab triggers have no local emulator"],
];

function unservedEvent(base, type, kind) {
  for (const [marker, triggerType, scope, reason] of unservedProducts) {
    if (type.includes(marker)) return { ...base, ignored: { triggerType, scope, reason } };
  }
  const blocking = kind === "blocking";
  const reason = blocking ? `blocking identity event ${type} is not served`
    : `${kind === "v1" ? "v1 " : ""}event type ${type} is not recognised`;
  return { ...base, ignored: { triggerType: blocking ? "blocking" : "unknown", scope: "unsupported", reason } };
}

function isIdentityEvent(type) {
  return ["beforeCreate", "beforeSignIn", "beforeSendEmail", "beforeSendSms"].some(suffix => type.endsWith(suffix));
}

function scheduleString(value, field) {
  if (value == null || isEndpointResetValue(value)) {
    if (field === "timeZone") return undefined;
  } else {
    const evaluate = typeof value === "object" && value.value;
    if (typeof evaluate === "function") {
      value = evaluate.call(value);
      if (value == null) throw new Error(`scheduleTrigger.${field} expression did not resolve to a value`);
    }
    if (observeAsyncTaskOption(value)) throw new Error(`scheduleTrigger.${field} expression returned an asynchronous value`);
    if (typeof value === "string" && value.length > 0) return value;
  }
  throw new Error(`scheduleTrigger.${field} did not resolve to a non-empty string`);
}

const v1ScheduleDurations = {
  maxRetryDuration: "maxRetrySeconds",
  maxBackoffDuration: "maxBackoffSeconds",
  minBackoffDuration: "minBackoffSeconds",
};

function describeSchedule(base, input) {
  if (observeAsyncTaskOption(input)) throw new Error("scheduleTrigger expression returned an asynchronous value");
  if (typeof input !== "object" || Array.isArray(input)) throw new Error("scheduleTrigger must be an object");
  const schedule = scheduleString(input.schedule, "schedule");
  const timeZone = scheduleString(input.timeZone, "timeZone");
  if (schedule.includes("{{") || timeZone?.includes("{{")) {
    throw new Error("scheduleTrigger contains an unresolved deployment expression");
  }
  const retryConfig = triggerNumbers(input.retryConfig,
    ["retryCount", "maxRetrySeconds", "maxBackoffSeconds", "maxDoublings", "minBackoffSeconds"],
    "scheduleTrigger.retryConfig", base.generation === 1 ? v1ScheduleDurations : undefined);
  return {
    ...base,
    retry: base.generation !== 1 && (retryConfig.retryCount > 0 || retryConfig.maxRetrySeconds > 0),
    trigger: {
      type: "schedule",
      schedule,
      timeZone,
      retryConfig,
    },
  };
}

function describeV1Event(base, type, resource, schedule, retry) {
  const db = type.match(/^providers\/google\.firebase\.database\/eventTypes\/ref\.(create|update|delete|write)$/);
  if (db) {
    const match = String(resolveVal(resource) || "").match(/^projects\/_\/instances\/([^/]+)\/refs(?:\/(.*))?$/s);
    if (!match) return { ...base, ignored: { triggerType: "database", scope: "unsupported", reason: "Invalid database resource" } };
    const kind = { create: "created", update: "updated", delete: "deleted", write: "written" }[db[1]];
    return { ...base, generation: 1, retry: Boolean(retry), trigger: {
      type: "database", instance: match[1], ref: "/" + (match[2] || ""), eventType: "google.firebase.database.ref.v1." + kind,
    }};
  }
  const fsMatch = type.match(/^providers\/cloud\.firestore\/eventTypes\/document\.(create|update|delete|write)$/);
  if (fsMatch) {
    const resStr = String(resolveVal(resource) || "");
    const m = resStr.match(/^projects\/[^/]+\/databases\/([^/]+)\/documents\/(.+)$/s);
    if (!m) {
      return { ...base, ignored: { triggerType: "firestore", scope: "unsupported", reason: "v1 Firestore resource shape unsupported" } };
    }
    const mapEv = { create: "created", update: "updated", delete: "deleted", write: "written" };
    return {
      ...base,
      generation: 1,
      retry: Boolean(retry),
      trigger: {
        type: "firestore",
        eventType: `google.cloud.firestore.document.v1.${mapEv[fsMatch[1]]}`,
        database: m[1],
        document: m[2],
      },
    };
  }
  const stMatch = type.match(/^google\.storage\.object\.(finalize|delete|metadataUpdate|archive)$/);
  if (stMatch) {
    const resStr = String(resolveVal(resource) || "");
    const m = resStr.match(/^projects\/[^/]+\/buckets\/([^/]+)$/);
    if (!m) {
      return { ...base, ignored: { triggerType: "storage", scope: "unsupported", reason: "v1 Storage resource shape unsupported" } };
    }
    const mapEv = {
      finalize: "finalized",
      delete: "deleted",
      metadataUpdate: "metadataUpdated",
      archive: "archived",
    };
    return {
      ...base,
      generation: 1,
      retry: Boolean(retry),
      trigger: {
        type: "storage",
        eventType: `google.cloud.storage.object.v1.${mapEv[stMatch[1]]}`,
        bucket: m[1],
      },
    };
  }
  if (schedule) return describeSchedule(base, schedule);
  const authMatch = type.match(/^providers\/firebase\.auth\/eventTypes\/user\.(create|delete)$/);
  if (authMatch) {
    return {
      ...base,
      generation: 1,
      retry: Boolean(retry),
      trigger: {
        type: "auth",
        eventType: `google.firebase.auth.user.v1.${authMatch[1] === "create" ? "created" : "deleted"}`,
      },
    };
  }
  if (type === "providers/cloud.pubsub/eventTypes/topic.publish" || type === "google.pubsub.topic.publish") {
    const resStr = String(resolveVal(resource) || "");
    const tm = resStr.match(/\/topics\/([^/]+)$/);
    return {
      ...base,
      generation: 1,
      retry: Boolean(retry),
      trigger: {
        type: "pubsub",
        topic: tm ? tm[1] : resStr,
      },
    };
  }
  if (type !== "google.firebase.remoteconfig.update") return unservedEvent(base, type, "v1");
  if (resolveVal(resource) !== "projects/" + process.env.GCLOUD_PROJECT) {
    return { ...base, ignored: { triggerType: "remoteConfig", scope: "unsupported", reason: "Remote Config resource must name the runtime project" } };
  }
  return { ...base, generation: 1, retry: Boolean(retry), trigger: { type: "remoteConfig" } };
}

// The App Check options a callable declared, as observed by `instrumentCallables` while the user's code loaded.
// `undefined` when the SDK was not instrumented or the export did not pass through it.
let callableAppCheckOptionsOf = () => undefined;
// Whether `firebase-functions` resolves from the codebase. Every SDK keeps `enforceAppCheck` and
// `consumeAppCheckToken` in the callable wrapper's closure, so with an SDK installed an unobserved callable's
// options are unknown, whatever `__endpoint.callableTrigger` says.
let callableSdkInstalled = false;

// The manifest value of a callable's App Check options. Observed options win. A callable declared through an
// installed SDK that was not observed (an SDK or build the instrumentation could not hook) is `undetermined`
// on both fields, never a guessed `false`: the runtime then refuses to serve it as one that needs no App Check.
// Without an SDK the endpoint object is the only declaration there is (stand-in codebases), so it is read.
function callableAppCheck(fn, ep) {
  const observed = callableAppCheckOptionsOf(fn);
  if (observed) {
    return { enforceAppCheck: observed.enforceAppCheck, consumeAppCheckToken: observed.consumeAppCheckToken };
  }
  if (callableSdkInstalled) return { enforceAppCheck: "undetermined", consumeAppCheckToken: "undetermined" };
  return {
    enforceAppCheck: Boolean(resolveVal(ep.callableTrigger.enforceAppCheck)),
    consumeAppCheckToken: Boolean(resolveVal(ep.callableTrigger.consumeAppCheckToken)),
  };
}

function isEndpointResetValue(value) {
  if (value == null || typeof value !== "object") return false;
  if (value[Symbol.for("firebase-functions:ResetValue:Tag")] === true) return true;
  return value.constructor?.name === "ResetValue" &&
    typeof value.toJSON === "function" && value.toJSON() === null;
}

// Ordinary events use effective per-instance concurrency. The HTTP instance limit is a separate policy.
function instanceOptions(raw) {
  if (isEndpointResetValue(raw)) return undefined;
  const value = raw?.value;
  const maxInstances = typeof value === "function" ? value.call(raw) : raw;
  if (observeAsyncTaskOption(maxInstances) || !Number.isSafeInteger(maxInstances) || maxInstances < 0)
    return undefined;
  return { maxInstances };
}

function configuredFunctionConcurrency(options) {
  const concurrency = resolveVal(options.concurrency);
  if (!observeAsyncTaskOption(concurrency) &&
      Number.isInteger(concurrency) && concurrency > 0 && concurrency <= 1000) return concurrency;
  return undefined;
}

function functionEventConcurrency(options, generation, configured) {
  if (generation === 1) return configured ?? 1;
  if (configured === 1) return 1;
  const rawCpu = options.cpu;
  const cpu = isEndpointResetValue(rawCpu) ? undefined : resolveVal(rawCpu);
  const memory = resolveVal(options.availableMemoryMb) ?? 256;
  const asyncCpu = observeAsyncTaskOption(cpu);
  const asyncMemory = observeAsyncTaskOption(memory);
  if (asyncCpu || (cpu === "gcf_gen1" && asyncMemory)) return configured;
  const hasCpu = cpu === undefined || cpu === null || (cpu === "gcf_gen1" ? memory >= 2048 : Number(cpu) >= 1);
  if (!hasCpu && configured > 1) throw new Error("concurrency requires at least one CPU");
  return configured ?? (hasCpu ? 80 : 1);
}

// Every region an export is deployed to, in declaration order and once each.
function declaredRegions(raw) {
  const declared = Array.isArray(raw) ? raw : [raw];
  const named = declared.map((region) => String(resolveVal(region) || "us-central1"));
  return named.length > 0 ? [...new Set(named)] : ["us-central1"];
}

// An export that callers reach by URL gets one manifest entry for each region it declares, because the region is part of
// the URL or of the queue name. An event, a schedule and a blocking call have no regional address here. They keep one
// entry, in the first region, so that one event runs the handler once.
const REGIONAL_TRIGGERS = new Set(["http", "tasks"]);

function regionalSpecs({ regions, ...spec }) {
  if (!REGIONAL_TRIGGERS.has(spec.trigger?.type)) return [spec];
  return regions.map((region) => ({ ...spec, region }));
}

// JSON would turn non-finite numbers into null. Keep them outside every deployment limit.
function manifestTimeout(seconds) {
  if (seconds === 0) return {};
  return { timeoutSeconds: Number.isFinite(seconds) ? seconds : seconds > 0 ? Number.MAX_VALUE : -1 };
}

// `region` is the first declared region. `regions` lists all of them for `regionalSpecs` and never reaches the manifest.
function describeFunction(name, entryPoint, fn) {
  // Support direct standalone `__femuTrigger` descriptor for lightweight zero-dependency tests.
  if (fn.__femuTrigger && typeof fn.__femuTrigger === "object") {
    const ft = fn.__femuTrigger;
    const configuredConcurrency = configuredFunctionConcurrency(ft);
    const regions = declaredRegions(ft.region);
    return {
      name,
      entryPoint,
      generation: ft.generation === 1 ? 1 : 2,
      platformOptions: instanceOptions(ft.maxInstances),
      eventConcurrency: functionEventConcurrency(ft, ft.generation === 1 ? 1 : 2, configuredConcurrency),
      configuredConcurrency,
      region: regions[0],
      regions,
      ...(ft.timeoutSeconds ? { timeoutSeconds: Number(ft.timeoutSeconds) } : {}),
      retry: Boolean(ft.retry),
      ...(ft.secrets ? { secrets: ft.secrets } : {}),
      trigger: ft.trigger?.type === "firestore" ? {...ft.trigger, standalone: true} : ft.trigger,
    };
  }

  const ep = fn.__endpoint;
  if (ep && typeof ep === "object" && Object.keys(ep).length > 0) {
    const platform = ep.platform;
    const generation = platform === "gcfv2" ? 2 : 1;
    const regions = declaredRegions(resolveVal(ep.region));
    const timeout = resolveVal(ep.timeoutSeconds);
    const timeoutSec = isEndpointResetValue(timeout) ? 0 : Number(timeout ?? 0);
    const secrets = Array.isArray(ep.secretEnvironmentVariables)
      ? ep.secretEnvironmentVariables.map((s) => s?.key).filter(Boolean)
      : undefined;
    const configuredConcurrency = configuredFunctionConcurrency(ep);
    const base = {
      name,
      entryPoint,
      generation,
      region: regions[0],
      regions,
      platformOptions: instanceOptions(ep.maxInstances),
      eventConcurrency: functionEventConcurrency(ep, generation, configuredConcurrency),
      configuredConcurrency,
      ...manifestTimeout(timeoutSec),
      ...(secrets && secrets.length > 0 ? { secrets } : {}),
    };

    if (resolveVal(ep.omit) === true) return { ...base, omitted: true };
    if (platform !== "gcfv1" && platform !== "gcfv2" && ("scheduleTrigger" in ep || ep.taskQueueTrigger)) {
      observeAsyncTaskOption(ep.taskQueueTrigger);
      return { ...base, region: "us-central1", ignored: { triggerType: "unknown", scope: "unsupported",
        reason: "endpoint platform is not recognised" } };
    }
    if (ep.taskQueueTrigger) return describeTaskQueue(base, ep.taskQueueTrigger);
    if (ep.httpsTrigger) {
      const invoker = resolveVal(ep.httpsTrigger.invoker);
      const invokers = Array.isArray(invoker) ? invoker.map((v) => String(resolveVal(v)))
        : (typeof invoker === "string" ? [invoker] : []);
      return { ...base, trigger: { type: "http", callable: false, ...(invokers.length > 0 ? { invoker: invokers } : {}) } };
    }
    if (ep.callableTrigger) {
      return {
        ...base,
        trigger: { type: "http", callable: true, ...callableAppCheck(fn, ep) },
      };
    }
    if (ep.blockingTrigger) {
      const eventType = String(ep.blockingTrigger.eventType || "");
      if (!isIdentityEvent(eventType)) return unservedEvent(base, eventType, "blocking");
      const opts = ep.blockingTrigger.options || {};
      return {
        ...base,
        trigger: {
          type: "blockingAuth",
          eventType,
          idToken: opts.idToken === true,
          accessToken: opts.accessToken === true,
          refreshToken: opts.refreshToken === true,
        },
      };
    }
    if (ep.scheduleTrigger) return describeSchedule(base, ep.scheduleTrigger);
    if ("scheduleTrigger" in ep && !ep.eventTrigger) {
      if (generation === 1) return unservedEvent(base, "", "v1");
      return { ...base, ignored: { triggerType: "unknown", scope: "unsupported",
        reason: "the endpoint declares no trigger this runner recognises" } };
    }
    if (ep.eventTrigger) {
      const et = ep.eventTrigger;
      const evType = String(et.eventType || "");
      const retry = Boolean(resolveVal(et.retry));
      if (generation === 1) {
        return describeV1Event(base, evType, et.eventFilters?.resource, ep.scheduleTrigger, retry);
      }
      const filters = et.eventFilters || {};
      const patterns = et.eventFilterPathPatterns || {};
      if (evType.startsWith("google.firebase.database.ref.v1.")) {
        const ref = resolveVal(patterns.ref) ?? resolveVal(filters.ref);
        if (typeof ref !== "string") throw new Error("Missing database reference");
        return { ...base, retry, trigger: {
          type: "database", eventType: evType, ref: "/" + ref.replace(/^\/+|\/+$/g, ""),
          instance: resolveVal(patterns.instance) ?? resolveVal(filters.instance) ?? "*",
        }};
      }
      if (evType.startsWith("google.cloud.firestore.")) {
        const docPat = resolveVal(patterns.document) ?? resolveVal(filters.document) ?? "";
        const db = resolveVal(filters.database) ?? "(default)";
        const ns = resolveVal(filters.namespace) ?? "(default)";
        return {
          ...base,
          retry,
          trigger: {
            type: "firestore",
            eventType: evType,
            database: String(db),
            namespace: String(ns),
            document: String(docPat),
          },
        };
      }
      if (evType.startsWith("google.cloud.storage.")) {
        const bucket = resolveVal(filters.bucket);
        return {
          ...base,
          retry,
          trigger: {
            type: "storage",
            eventType: evType,
            ...(bucket ? { bucket: String(bucket) } : {}),
          },
        };
      }
      if (evType === "google.cloud.pubsub.topic.v1.messagePublished") {
        const rawTopic = String(resolveVal(filters.topic) || "");
        const topic = rawTopic.replace(/^.*\/topics\//, "");
        return {
          ...base,
          retry,
          trigger: {
            type: "pubsub",
            topic,
          },
        };
      }
      if (et.channel === undefined && AUTH_USER_V2_EVENTS.has(evType)) {
        // The SDK itself skips tenant users for `IS_NOT_TENANT` and declares no filter for it.
        const tenantId = resolveVal(filters.tenantid);
        return { ...base, retry, trigger: {
          type: "auth", eventType: evType,
          ...(typeof tenantId === "string" && tenantId !== "" ? { tenantId } : {}),
        } };
      }
      if (et.channel === undefined && evType === "google.firebase.remoteconfig.remoteConfig.v1.updated") {
        return { ...base, retry, trigger: { type: "remoteConfig" } };
      }
      if (et.channel !== undefined) {
        const ch = resolveVal(et.channel);
        if (typeof ch === "string" && ch.length > 0) {
          const ef = {};
          if (filters && typeof filters === "object") {
            for (const [k, v] of Object.entries(filters)) {
              const rv = resolveVal(v);
              if (typeof rv === "string") ef[k] = rv;
            }
          }
          return { ...base, retry, trigger: { type: "eventarc", eventType: evType, channel: ch, filters: ef } };
        }
      }
      if (et.channel === undefined && evType === "google.firebase.firebasealerts.alerts.v1.published") {
        const alertFilters = { alerttype: resolveVal(filters.alerttype) };
        if (filters.appid !== undefined) alertFilters.appid = resolveVal(filters.appid);
        return { ...base, retry, trigger: { type: "eventarc", eventType: evType, channel: "google", filters: alertFilters } };
      }
      if (et.channel === undefined && !evType.includes("firebasealerts")) {
        return unservedEvent(base, evType, "v2");
      }
    }
  }

  const tr = fn.__trigger;
  if (tr && typeof tr === "object") {
    const regions = declaredRegions(tr.regions);
    const timeoutSec = Number(String(tr.timeout ?? tr.timeoutSeconds ?? 0).replace(/s$/, ""));
    const base = {
      name,
      entryPoint,
      generation: 1,
      region: regions[0],
      regions,
      platformOptions: instanceOptions(tr.maxInstances),
      eventConcurrency: functionEventConcurrency(tr, 1, configuredFunctionConcurrency(tr)),
      ...manifestTimeout(timeoutSec),
    };
    if (tr.taskQueueTrigger) return describeTaskQueue(base, tr.taskQueueTrigger);
    if (tr.httpsTrigger) {
      const isCallable = Boolean(tr.labels?.["deployment-callable"]);
      return { ...base, trigger: { type: "http", callable: isCallable } };
    }
    if (tr.blockingTrigger) {
      const eventType = String(tr.blockingTrigger.eventType || "");
      if (!isIdentityEvent(eventType)) return unservedEvent(base, eventType, "blocking");
      const opts = tr.blockingTrigger.options || {};
      return {
        ...base,
        trigger: {
          type: "blockingAuth",
          eventType,
          idToken: opts.idToken === true,
          accessToken: opts.accessToken === true,
          refreshToken: opts.refreshToken === true,
        },
      };
    }
    if (tr.eventTrigger) {
      const et = tr.eventTrigger;
      return describeV1Event(
        base,
        String(et.eventType || ""),
        et.resource,
        tr.schedule,
        Boolean(et.failurePolicy || tr.failurePolicy),
      );
    }
  }

  return {
    name,
    entryPoint,
    generation: 1,
    ignored: { triggerType: "unknown", scope: "unsupported", reason: "unsupported function export" },
  };
}

// --- Storage Object Recorded Key Order & Legacy v1 Context Builder ---
const STORAGE_OBJECT_MEMBERS = [
  "kind",
  "id",
  "selfLink",
  "name",
  "bucket",
  "generation",
  "metageneration",
  "contentType",
  "timeCreated",
  "updated",
  "timeDeleted",
  "storageClass",
  "timeStorageClassUpdated",
  "size",
  "md5Hash",
  "mediaLink",
  "metadata",
  "crc32c",
  "etag",
];
const STORAGE_OBJECT_KEY_SET = new Set(STORAGE_OBJECT_MEMBERS);

function storageObjectInRecordedOrder(data) {
  if (!data || typeof data !== "object" || Array.isArray(data)) return data;
  const ordered = {};
  for (const key of STORAGE_OBJECT_MEMBERS) {
    if (Object.hasOwn(data, key)) ordered[key] = data[key];
  }
  for (const key of Object.keys(data).filter((k) => !STORAGE_OBJECT_KEY_SET.has(k)).sort()) {
    ordered[key] = data[key];
  }
  return ordered;
}

function buildV1Context(msg) {
  if (msg.trigger === "remoteConfig") return msg.event.context;
  const event = msg.event;
  switch (msg.trigger) {
    case "database": {
      const kind = { created: "create", updated: "update", deleted: "delete", written: "write" }[event.type.split(".").at(-1)];
      const authType = { admin: "ADMIN", app_user: "USER", unauthenticated: "UNAUTHENTICATED" }[event.authtype];
      return {
        eventId: event.id, timestamp: event.time, eventType: "providers/google.firebase.database/eventTypes/ref." + kind,
        resource: "projects/_/instances/" + event.instance + "/refs/" + event.ref,
        domain: event.firebasedatabasehost, authType,
        ...(authType === "USER" ? { auth: { variable: event.auth } } : authType === "ADMIN" ? { auth: { admin: true } } : {}),
      };
    }
    case "firestore": {
      const baseType = String(event.type || "").replace(/\.withAuthContext$/, "");
      const legacy = {
        "google.cloud.firestore.document.v1.created": "providers/cloud.firestore/eventTypes/document.create",
        "google.cloud.firestore.document.v1.updated": "providers/cloud.firestore/eventTypes/document.update",
        "google.cloud.firestore.document.v1.deleted": "providers/cloud.firestore/eventTypes/document.delete",
        "google.cloud.firestore.document.v1.written": "providers/cloud.firestore/eventTypes/document.write",
      }[baseType];
      return {
        eventId: `${event.id}-0`,
        timestamp: event.time,
        eventType: legacy,
        resource:
          event.project && event.database && event.document
            ? `projects/${event.project}/databases/${event.database}/documents/${event.document}`
            : event.source,
        params: msg.params || event.params || {},
        notSupported: {},
      };
    }
    case "storage": {
      const o = event.data || {};
      return {
        eventId: event.id,
        timestamp: event.time,
        eventType: {
          "google.cloud.storage.object.v1.finalized": "google.storage.object.finalize",
          "google.cloud.storage.object.v1.deleted": "google.storage.object.delete",
          "google.cloud.storage.object.v1.metadataUpdated": "google.storage.object.metadataUpdate",
          "google.cloud.storage.object.v1.archived": "google.storage.object.archive",
        }[event.type],
        resource: {
          name: `projects/_/buckets/${o.bucket}/objects/${o.name}`,
          service: "storage.googleapis.com",
          type: "storage#object",
        },
        params: {},
      };
    }
    case "auth": {
      const project = String(event.source || "").replace(/^\/\/firebaseauth\.googleapis\.com\//, "");
      return {
        eventId: event.id,
        timestamp: event.time,
        eventType:
          event.type === "google.firebase.auth.user.v1.deleted"
            ? "providers/firebase.auth/eventTypes/user.delete"
            : "providers/firebase.auth/eventTypes/user.create",
        resource: project,
        params: {},
        notSupported: {},
      };
    }
    case "pubsub": {
      const topic = String(event.source || "").replace(/^\/\/pubsub\.googleapis\.com\//, "");
      return {
        eventId: event.id,
        timestamp: event.time,
        eventType: "google.pubsub.topic.publish",
        resource: {
          name: topic,
          service: "pubsub.googleapis.com",
          type: "type.googleapis.com/google.pubsub.v1.PubsubMessage",
        },
        params: {},
      };
    }
    case "schedule": {
      if (event.data?.messageId) {
        return {
          eventId: event.data.messageId,
          timestamp: event.time,
          eventType: "google.pubsub.topic.publish",
          resource: {
            name: event.data.jobName.replace(/\/locations\/[^/]+\/jobs\//, "/topics/"),
            service: "pubsub.googleapis.com",
            type: "type.googleapis.com/google.pubsub.v1.PubsubMessage",
          },
          params: {},
        };
      }
      return {
        eventId: event.id,
        timestamp: event.time,
        eventType: "google.pubsub.topic.publish",
        resource: { service: "pubsub.googleapis.com", name: event.data?.jobName || "" },
        params: {},
      };
    }
    default:
      return {
        eventId: event.id,
        timestamp: event.time,
        eventType: event.type,
        resource: event.source,
        params: {},
      };
  }
}

// --- Secret Environment Scoping ---
const localSecrets = (() => {
  const raw = process.env.FIREEMU_LOCAL_SECRETS_JSON;
  delete process.env.FIREEMU_LOCAL_SECRETS_JSON;
  if (!raw) return new Map();
  try {
    const parsed = JSON.parse(raw);
    return new Map(Object.entries(parsed).filter(([, v]) => typeof v === "string"));
  } catch {
    return new Map();
  }
})();

// `process.env` is shared by every invocation in this worker, so a secret placed there for one function is
// readable by whatever else runs meanwhile. Invocations therefore enter the environment through one queue:
//   - a function bound to at least one local secret runs alone (its secrets set, all others hidden);
//   - functions bound to none may overlap each other, with every local secret hidden, and a queued
//     secret-bound invocation waits for that whole group to finish before it starts.
// With no local secrets at all there is nothing to protect and invocations run without queueing.
let functionEnvironmentQueue = Promise.resolve();
const sharedInvocations = new Set();
let activeSharedEnvironments = 0;
let sharedSavedSecrets;

function hideLocalSecrets() {
  const saved = new Map();
  for (const [name] of localSecrets) {
    saved.set(
      name,
      Object.prototype.hasOwnProperty.call(process.env, name) ? process.env[name] : undefined,
    );
    delete process.env[name];
  }
  return saved;
}

function restoreLocalSecrets(saved) {
  for (const [name, value] of saved) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
}

const dedicatedTarget = process.argv.at(-2) === "--function" ? process.argv.at(-1) : null;

function withScopedExecution(spec, invocationId, taskFn) {
  const boundSecrets = (Array.isArray(spec.secrets) ? spec.secrets : []).filter((name) =>
    localSecrets.has(name),
  );
  const runInvocation = () => {
    if (!dedicatedTarget) {
      process.env.FUNCTION_TARGET = spec.name;
      process.env.K_SERVICE = spec.name;
      process.env.FUNCTION_SIGNATURE_TYPE = signature(spec);
    }
    return invocationAls.run({ functionName: spec.name, invocationId: invocationId || "" }, taskFn);
  };
  if (localSecrets.size === 0) return runInvocation();

  const shared = boundSecrets.length === 0;
  const run = async () => {
    let saved;
    if (shared) {
      if (activeSharedEnvironments === 0) sharedSavedSecrets = hideLocalSecrets();
      activeSharedEnvironments += 1;
    } else {
      saved = hideLocalSecrets();
      for (const name of boundSecrets) process.env[name] = localSecrets.get(name);
    }
    try {
      return await runInvocation();
    } finally {
      if (shared) {
        activeSharedEnvironments -= 1;
        if (activeSharedEnvironments === 0) {
          restoreLocalSecrets(sharedSavedSecrets);
          sharedSavedSecrets = undefined;
        }
      } else {
        restoreLocalSecrets(saved);
      }
    }
  };

  const previous = functionEnvironmentQueue;
  if (shared) {
    const result = previous.then(run);
    sharedInvocations.add(result);
    const forget = () => sharedInvocations.delete(result);
    void result.then(forget, forget);
    return result;
  }
  const pendingShared = [...sharedInvocations];
  sharedInvocations.clear();
  const result = Promise.allSettled([previous, ...pendingShared]).then(run);
  functionEnvironmentQueue = result.catch(() => {});
  return result;
}

// --- Built-in Express-Compatible Request/Response Adapter on `node:http` ---
function constantTimeSecretMatch(headerVal, expectedBuf) {
  if (typeof headerVal !== "string" || expectedBuf.length === 0) return false;
  const candidate = Buffer.from(headerVal, "utf8");
  if (candidate.length !== expectedBuf.length) return false;
  return timingSafeEqual(candidate, expectedBuf);
}

// Use the codebase's Express installation, including SDK-local dependencies under pnpm.
function loadExpress(require) {
  let express;
  try {
    express = require("express");
  } catch {
    try {
      express = createRequire(require.resolve("firebase-functions"))("express");
    } catch {
      return null;
    }
  }
  return express;
}

function parseFormFields(bytes) {
  const form = Object.create(null);
  for (const [name, value] of new URLSearchParams(bytes.toString("utf8"))) {
    const keys = name.replace(/\[\]$/, "").split(/\[|\]\[?/).filter(Boolean);
    if (!keys.length || keys.length > 33) continue;
    let parent = form;
    for (const key of keys.slice(0, -1)) {
      if (!parent[key] || typeof parent[key] !== "object" || Array.isArray(parent[key])) parent[key] = Object.create(null);
      parent = parent[key];
    }
    const key = keys.at(-1);
    const prev = parent[key];
    if (Array.isArray(prev)) prev.push(value);
    else parent[key] = prev === undefined ? value : [prev, value];
  }
  return form;
}

const jsonTypes = ["application/json", "application/cloudevents+json"];

function bodyMiddleware(express, form = false) {
  return (form ? express.urlencoded : express.json)({
    ...(form ? { extended: true } : { type: jsonTypes }),
    limit: MAX_HTTP_BODY_BYTES,
    verify(req, _res, bytes) {
      req.rawBody = bytes;
    },
  });
}

function readHttpBody(req, maxBytes) {
  return new Promise((resolveBody, rejectBody) => {
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        rejectBody(Object.assign(new Error("Payload Too Large"), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolveBody(Buffer.concat(chunks)));
    req.on("error", rejectBody);
  });
}

/** Whether the daemon runs the strict profile (production's behaviour where the official emulator differs). */
function strictProfile() {
  return process.env.FIREEMU_HTTP_PROFILE === "strict";
}

// The answer to a body the parser refuses. The strict profile answers the fixed page of the reference runner's error
// middleware (production recorded `Bad Request` there); the emulator profile answers what Express's `finalhandler`
// sends outside production: the error's stack in its development page, with its two security fields.
function sendBodyParseFailure(req, res, err) {
  const page = (message) => {
    const body = escapeHtml(message).replaceAll("\n", "<br>").replaceAll("  ", " &nbsp;");
    return '<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n<title>Error</title>\n</head>\n<body>\n' +
      `<pre>${body}</pre>\n</body>\n</html>\n`;
  };
  res.statusCode = 400;
  let body;
  if (strictProfile()) {
    body = page("Bad Request");
  } else {
    body = page((err && (err.stack || String(err))) || "Bad Request");
    res.setHeader("Content-Security-Policy", "default-src 'none'");
    res.setHeader("X-Content-Type-Options", "nosniff");
  }
  res.setHeader("content-type", "text/html; charset=utf-8");
  res.setHeader("content-length", String(Buffer.byteLength(body, "utf8")));
  res.end(req.method === "HEAD" ? undefined : body);
}

// `escape-html`.
function escapeHtml(text) {
  return String(text).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}

// --- Content types as Express 5 writes them (`content-type` 1.0.5 and `mime-types` 3.0.2) ---

const MEDIA_TYPE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+\/[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const MEDIA_TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const MEDIA_TEXT = /^[\u000b -~\u0080-ÿ]+$/;
const MEDIA_PARAM_SOURCE =
  "; *([!#$%&'*+.^_`|~0-9A-Za-z-]+) *= *(\"(?:[\\u000b\\u0020\\u0021\\u0023-\\u005b\\u005d-\\u007e\\u0080-\\u00ff]|\\\\[\\u000b\\u0020-\\u00ff])*\"|[!#$%&'*+.^_`|~0-9A-Za-z-]+) *";

// `content-type` `parse`: a TypeError for anything that is not a media type with well-formed parameters.
function parseMediaType(header) {
  if (typeof header !== "string" || header.length === 0) throw new TypeError("argument string is required");
  let index = header.indexOf(";");
  const type = index !== -1 ? header.slice(0, index).trim() : header.trim();
  if (!MEDIA_TYPE.test(type)) throw new TypeError("invalid media type");
  const parameters = Object.create(null);
  if (index !== -1) {
    const params = new RegExp(MEDIA_PARAM_SOURCE, "g");
    params.lastIndex = index;
    let match;
    while ((match = params.exec(header))) {
      if (match.index !== index) throw new TypeError("invalid parameter format");
      index += match[0].length;
      let value = match[2];
      if (value.charCodeAt(0) === 0x22) {
        value = value.slice(1, -1);
        if (value.indexOf("\\") !== -1) value = value.replace(/\\([\u000b -ÿ])/g, "$1");
      }
      parameters[match[1].toLowerCase()] = value;
    }
    if (index !== header.length) throw new TypeError("invalid parameter format");
  }
  return { type: type.toLowerCase(), parameters };
}

// `content-type` `format`: parameters in name order, quoted unless they are tokens.
function formatMediaType({ type, parameters }) {
  let text = type;
  for (const name of Object.keys(parameters).sort()) {
    if (!MEDIA_TOKEN.test(name)) throw new TypeError("invalid parameter name");
    const value = String(parameters[name]);
    if (MEDIA_TOKEN.test(value)) {
      text += `; ${name}=${value}`;
    } else {
      if (value.length > 0 && !MEDIA_TEXT.test(value)) throw new TypeError("invalid parameter value");
      text += `; ${name}="${value.replace(/([\\"])/g, "\\$1")}"`;
    }
  }
  return text;
}

// Express's `setCharset`.
function withCharset(type, charset) {
  const parsed = parseMediaType(type);
  parsed.parameters.charset = charset;
  return formatMediaType(parsed);
}

// The extensions `res.type` resolves most often (`mime-db`, the type `mime-types` picks for each). Any other
// extension is unknown here, which Express answers with `application/octet-stream`.
const MIME_BY_EXTENSION = {
  bin: "application/octet-stream", css: "text/css", csv: "text/csv", gif: "image/gif", htm: "text/html",
  html: "text/html", ico: "image/x-icon", jpeg: "image/jpeg", jpg: "image/jpeg", js: "text/javascript",
  json: "application/json", map: "application/json", md: "text/markdown", mjs: "text/javascript",
  pdf: "application/pdf", png: "image/png", svg: "image/svg+xml", text: "text/plain", txt: "text/plain",
  wasm: "application/wasm", webp: "image/webp", xml: "application/xml", yaml: "text/yaml", yml: "text/yaml",
  zip: "application/zip",
};
// The types other than `text/*` that `mime-db` gives a charset.
const MIME_CHARSETS = {
  "application/3gpdash-qoe-report+xml": "UTF-8", "application/beep+xml": "UTF-8", "application/cda+xml": "UTF-8",
  "application/elm+json": "UTF-8", "application/emergencycalldata.cap+xml": "UTF-8", "application/fhir+json": "UTF-8",
  "application/fhir+xml": "UTF-8", "application/hl7v2+xml": "UTF-8", "application/im-iscomposing+xml": "UTF-8",
  "application/javascript": "UTF-8", "application/json": "UTF-8", "application/manifest+json": "UTF-8",
  "application/msc-ivr+xml": "UTF-8", "application/msc-mixer+xml": "UTF-8", "application/news-checkgroups": "US-ASCII",
  "application/news-groupinfo": "US-ASCII", "application/pidf+xml": "UTF-8", "application/pidf-diff+xml": "UTF-8",
  "application/poc-settings+xml": "UTF-8", "application/prs.cyn": "7-BIT",
  "application/vnd.fdsn.stationxml+xml": "XML-BASED", "application/vnd.omads-email+xml": "UTF-8",
  "application/vnd.omads-file+xml": "UTF-8", "application/vnd.omads-folder+xml": "UTF-8",
  "application/vnd.syncml+xml": "UTF-8", "application/vnd.syncml.dm+wbxml": "UTF-8",
  "application/vnd.syncml.dm+xml": "UTF-8", "application/vnd.syncml.dmddf+xml": "UTF-8",
  "application/vnd.syncml.dmtnds+xml": "UTF-8", "application/vnd.wap.wbxml": "UTF-8",
};

// `mime-types` `lookup`: the type of an extension or file name, or false.
function mimeLookup(path) {
  if (!path || typeof path !== "string") return false;
  const name = `x.${path}`;
  const extension = name.slice(name.lastIndexOf(".") + 1).toLowerCase();
  return (extension && Object.hasOwn(MIME_BY_EXTENSION, extension) && MIME_BY_EXTENSION[extension]) || false;
}

// `mime-types` `contentType`: a type (or extension) with its default charset, or false.
function mimeContentType(text) {
  if (!text || typeof text !== "string") return false;
  let mime = text.indexOf("/") === -1 ? mimeLookup(text) : text;
  if (!mime) return false;
  if (mime.indexOf("charset") === -1) {
    const match = /^\s*([^;\s]*)(?:;|\s|$)/.exec(mime);
    const essence = match ? match[1].toLowerCase() : "";
    const charset = Object.hasOwn(MIME_CHARSETS, essence) ? MIME_CHARSETS[essence] : (/^text\//.test(essence) ? "UTF-8" : false);
    if (charset) mime += `; charset=${charset.toLowerCase()}`;
  }
  return mime;
}

function matchesMediaType(pattern, value) {
  const [type, subtype] = pattern.toLowerCase().split("/");
  const [major, minor] = value.toLowerCase().split("/");
  return (type === "*" || type === major) && (subtype === "*" || subtype === minor);
}

function fallbackHttp(req, res) {
  const host = req.get("host");
  req.hostname = host?.replace(/:\d+$/, "");
  req.ip = req.socket.remoteAddress;
  req.secure = !!req.socket.encrypted;
  req.protocol = req.secure ? "https" : "http";
  req.xhr = req.get("x-requested-with")?.toLowerCase() === "xmlhttprequest";
  req.is = (...types) => {
    if (!req.headers["transfer-encoding"] && !req.headers["content-length"]) return null;
    const actual = req.get("content-type")?.split(";")[0].trim();
    if (!actual) return false;
    for (const type of types.flat()) {
      if (matchesMediaType(type.includes("/") ? type : mimeLookup(type) || "", actual))
        return type.includes("*") ? actual : type;
    }
    return false;
  };
  req.accepts = (...types) => {
    const ranges = (req.get("accept") || "*/*").split(",").map(item => {
      const [range, ...params] = item.trim().split(/\s*;\s*/);
      const q = Number(params.find(p => p.startsWith("q="))?.slice(2) ?? 1);
      return { range, q, specificity: range.split("/").filter(part => part !== "*").length };
    });
    if (!types.length) return ranges.filter(r => r.q > 0).sort((a, b) => b.q - a.q).map(r => r.range);
    let best = false, quality = 0;
    for (const type of types.flat()) {
      const mime = type.includes("/") ? type : mimeLookup(type);
      if (!mime) continue;
      const match = ranges.filter(r => matchesMediaType(r.range, mime))
        .sort((a, b) => b.specificity - a.specificity || b.q - a.q)[0];
      if (match?.q > quality) {
        quality = match.q;
        best = type;
      }
    }
    return best;
  };
  res.sendStatus = code => res.status(code).type("txt").send(STATUS_CODES[code] || String(code));
  res.location = url => res.set("Location", encodeURI(String(url)).replace(/%25([\da-f]{2})/gi, "%$1"));
  res.append = (name, value) => {
    const old = res.get(name);
    return res.set(name, old === undefined ? value : [].concat(old, value));
  };
  res.vary = field => {
    const fields = String(res.get("Vary") || "").split(/,\s*/).filter(Boolean);
    for (const name of [].concat(field)) {
      if (!fields.some(f => f.toLowerCase() === name.toLowerCase())) fields.push(name);
    }
    return res.set("Vary", fields.includes("*") ? "*" : fields.join(", "));
  };
  res.cookie = (name, value, options = {}) => {
    if (!/^[!#$%&'*+.^_`|~0-9a-z-]+$/i.test(name)) throw new TypeError("Invalid cookie name");
    if (options.signed) throw new Error("Signed cookies require Express and a secret");
    const text = typeof value === "object" ? "j:" + JSON.stringify(value) : String(value);
    const parts = [name + "=" + encodeURIComponent(text)];
    let expires = options.expires;
    if (options.maxAge != null) {
      expires = new Date(Date.now() + Number(options.maxAge));
      parts.push("Max-Age=" + Math.floor(options.maxAge / 1000));
    }
    if (options.domain) parts.push("Domain=" + options.domain);
    parts.push("Path=" + (options.path ?? "/"));
    if (expires) parts.push("Expires=" + expires.toUTCString());
    if (options.httpOnly) parts.push("HttpOnly");
    if (options.secure) parts.push("Secure");
    if (options.sameSite) parts.push("SameSite=" + (options.sameSite === true ? "Strict" : options.sameSite));
    return res.append("Set-Cookie", parts.join("; "));
  };
  res.clearCookie = (name, options) => res.cookie(name, "", { ...options, maxAge: undefined, expires: new Date(1) });
  res.jsonp = value => {
    const name = req.query.callback;
    const callback = (Array.isArray(name) ? name[0] : name)?.replace(/[^\[\]\w$.]/g, "");
    if (!callback) return res.json(value);
    const json = JSON.stringify(value)?.replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029") ?? "";
    return res.set("X-Content-Type-Options", "nosniff").type("text/javascript")
      .send(`/**/ typeof ${callback} === 'function' && ${callback}(${json});`);
  };
}

function decorateExpressLike(req, res, rawBody, mime) {
  req.rawBody = rawBody;
  const length = req.headers["content-length"];
  const hasBody = req.headers["transfer-encoding"] !== undefined ||
    (length !== undefined && String(length).trim() !== "" && !Number.isNaN(Number(length)));
  if (!hasBody || (rawBody.length === 0 && !mime)) {
    req.body ??= {};
  } else if (jsonTypes.includes(mime)) {
    req.body ??= rawBody.length ? JSON.parse(rawBody.toString("utf8")) : {};
  } else if (mime === "application/x-www-form-urlencoded") {
    // SDK-free fixtures have no Express middleware.
    req.body ??= parseFormFields(rawBody);
  } else if (mime === "text/plain") {
    req.body = rawBody.toString("utf8");
  } else {
    req.body = rawBody;
  }

  req.res = res;
  res.req = req;
  req.baseUrl = "";
  req.params = {};
  res.locals = Object.create(null);
  if (expressApp) {
    Object.setPrototypeOf(req, expressApp.request);
    Object.setPrototypeOf(res, expressApp.response);
    // Express 4 fills query in router middleware. Express 5 provides a getter.
    if (!("query" in req)) {
      const parse = expressApp.get("query parser fn");
      const query = req.url.indexOf("?");
      req.query = parse && query >= 0 ? parse(req.url.slice(query + 1)) : {};
    }
    return;
  }

  const qIdx = req.url.indexOf("?");
  req.path = qIdx >= 0 ? req.url.slice(0, qIdx) : req.url;
  const qs = qIdx >= 0 ? req.url.slice(qIdx + 1) : "";
  const queryObj = {};
  for (const [k, v] of new URLSearchParams(qs).entries()) {
    if (Object.hasOwn(queryObj, k)) {
      queryObj[k] = Array.isArray(queryObj[k]) ? [...queryObj[k], v] : [queryObj[k], v];
    } else {
      queryObj[k] = v;
    }
  }
  req.query = queryObj;
  req.get = req.header = (name) => {
    const lower = String(name).toLowerCase();
    if (lower === "referer" || lower === "referrer") {
      return req.headers.referer || req.headers.referrer;
    }
    return req.headers[lower];
  };

  fallbackHttp(req, res);
  res.status = (code) => {
    res.statusCode = code;
    return res;
  };
  // Express 5 `res.set`: a `Content-Type` goes through `mime.contentType` (an array is refused there).
  res.set = res.header = function header(field, val) {
    if (arguments.length === 2) {
      let value = Array.isArray(val) ? val.map(String) : String(val);
      if (String(field).toLowerCase() === "content-type") {
        if (Array.isArray(value)) throw new TypeError("Content-Type cannot be set to an Array");
        value = mimeContentType(value);
      }
      res.setHeader(field, value);
    } else {
      for (const key in field) res.set(key, field[key]);
    }
    return res;
  };
  res.get = (field) => res.getHeader(field);
  res.type = res.contentType = (type) =>
    res.set("Content-Type", type.indexOf("/") === -1 ? (mimeContentType(type) || "application/octet-stream") : type);
  res.json = (payload) => {
    const body = JSON.stringify(payload);
    if (!res.get("Content-Type")) res.set("Content-Type", "application/json");
    return res.send(body);
  };
  // Express 5 `res.send` without ETags and freshness: a string defaults to HTML and is written as UTF-8 (which the
  // `Content-Type` then says), an object other than a byte view is JSON, and a 204 or 304 drops the content fields.
  res.send = (payload) => {
    let chunk = payload;
    switch (typeof chunk) {
      case "string":
        if (!res.get("Content-Type")) res.type("html");
        break;
      case "boolean":
      case "number":
      case "object":
        if (chunk === null) {
          chunk = "";
        } else if (ArrayBuffer.isView(chunk)) {
          if (!res.get("Content-Type")) res.type("bin");
        } else {
          return res.json(chunk);
        }
        break;
      default:
        break;
    }
    if (typeof chunk === "string") {
      const type = res.get("Content-Type");
      if (typeof type === "string") res.set("Content-Type", withCharset(type, "utf-8"));
      chunk = Buffer.from(chunk, "utf8");
    } else if (chunk !== undefined && !Buffer.isBuffer(chunk)) {
      chunk = Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength);
    }
    if (chunk !== undefined) res.setHeader("Content-Length", String(chunk.length));
    if (res.statusCode === 204 || res.statusCode === 304) {
      res.removeHeader("Content-Type");
      res.removeHeader("Content-Length");
      res.removeHeader("Transfer-Encoding");
      chunk = undefined;
    }
    if (res.statusCode === 205) {
      res.setHeader("Content-Length", "0");
      res.removeHeader("Transfer-Encoding");
      chunk = undefined;
    }
    if (req.method === "HEAD" || chunk === undefined) res.end();
    else res.end(chunk);
    return res;
  };
  res.redirect = (a, b) => {
    const status = typeof a === "number" ? a : 302;
    const loc = typeof a === "number" ? b : a;
    res.statusCode = status;
    res.setHeader("location", String(loc));
    res.end();
    return res;
  };
}

// Use the raw header. URL parsing would canonicalize alternate IP spellings and strip paths.
function loopbackOrigin(origin) {
  if (typeof origin !== "string") return false;
  const match = /^https?:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::([0-9]{1,5}))?$/i.exec(origin);
  return !!match && (match[1] === undefined || Number(match[1]) <= 65535);
}

const allowLocalhost = process.env.FIREEMU_FN_ALLOW_LOCALHOST_ORIGINS === "1";
let warnedLoopback = false;
let callableCors;

// Only wrap the SDK's middleware. Preserve the original options and response for every other request.
function wrapCors(cors) {
  return (options) => {
    const original = cors(options);
    const policy = options?.origin;
    if (!(typeof policy === "string" && policy && policy !== "*" ||
          Array.isArray(policy) && policy.length || policy instanceof RegExp)) return original;
    return (req, res, next) => {
      const origin = req.headers.origin;
      if (!loopbackOrigin(origin)) return original(req, res, next);
      if (allowLocalhost) return cors({ ...options, origin: true })(req, res, next);
      const name = invocationAls.getStore()?.functionName;
      res.once("finish", () => {
        const granted = res.getHeader("access-control-allow-origin");
        if (warnedLoopback || granted === "*" || granted === origin) return;
        warnedLoopback = true;
        process.stderr.write(`note: strict profile did not grant CORS to loopback origin '${origin}'${name ? ` on function '${name}'` : ""}. Set functions.allowLocalhostOrigins = true or FIREEMU_FN_ALLOW_LOCALHOST_ORIGINS=true for development.\n`);
      });
      return original(req, res, next);
    };
  };
}

// The headers `cors({ origin: true, methods: "POST" })` sets, which is what the SDK's callable
// wrapper runs under the emulator's `enableCors`: the request's Origin is reflected (and nothing
// is set when there is none), a preflight allows POST and reflects the requested headers, and
// `Vary` names every request field the answer depends on. No max-age is set.
//
// Node rejects a request whose header value holds CR, LF or NUL before this code runs, and
// `setHeader` throws on any that remains, so a reflected value cannot start a new header line.
function setCallableCors(req, res) {
  const origin = req.headers.origin;
  if (origin) res.setHeader("access-control-allow-origin", origin);
  if (req.method === "OPTIONS") {
    res.setHeader("vary", "Origin, Access-Control-Request-Headers");
    res.setHeader("access-control-allow-methods", "POST");
    const requested = req.headers["access-control-request-headers"];
    if (requested) res.setHeader("access-control-allow-headers", requested);
  } else {
    res.setHeader("vary", "Origin");
  }
}

// --- The callable protocol of `firebase-functions` (`lib/common/providers/https.js` `wrapOnCallHandler`) ---
//
// The runtime verifies the caller's credentials and hands them over in its own headers, so the SDK's wrapper (which
// would decode the tokens again) is not run; everything else it does is done here the same way: request validation,
// the `@type` decoding of `data`, the v2 request and response objects (`acceptsStreaming`, `sendChunk`, `signal`),
// server-sent events for a v2 call that sends exactly `Accept: text/event-stream`, the heartbeat comment, the
// encoding of the result, and the error envelope.

const LONG_TYPE = "type.googleapis.com/google.protobuf.Int64Value";
const UNSIGNED_LONG_TYPE = "type.googleapis.com/google.protobuf.UInt64Value";
const DEFAULT_HEARTBEAT_SECONDS = 30;

function encodeSSE(data) {
  return `data: ${JSON.stringify(data)}\n\n`;
}

// The SDK's `encode`: `undefined` becomes `null`, and a value JSON cannot carry (a non-finite number, a bigint, a
// symbol) throws, which answers `INTERNAL`.
function encodeCallableValue(data) {
  if (data === null || typeof data === "undefined") return null;
  if (data instanceof Number) data = data.valueOf();
  if (Number.isFinite(data)) return data;
  if (typeof data === "boolean" || typeof data === "string") return data;
  if (Array.isArray(data)) return data.map(encodeCallableValue);
  if (typeof data === "object" || typeof data === "function") {
    const obj = {};
    for (const [k, v] of Object.entries(data)) obj[k] = encodeCallableValue(v);
    return obj;
  }
  throw new Error("Data cannot be encoded in JSON.");
}

// The SDK's `decode`: the two protobuf integer wrappers become numbers; any other `@type` throws.
function decodeCallableValue(data) {
  if (data === null) return data;
  if (data["@type"]) {
    if (data["@type"] === LONG_TYPE || data["@type"] === UNSIGNED_LONG_TYPE) {
      const value = parseFloat(data.value);
      if (!Number.isNaN(value)) return value;
    }
    throw new Error("Data cannot be decoded from JSON.");
  }
  if (Array.isArray(data)) return data.map(decodeCallableValue);
  if (typeof data === "object") {
    const obj = {};
    for (const [k, v] of Object.entries(data)) obj[k] = decodeCallableValue(v);
    return obj;
  }
  return data;
}

// The SDK's `isValidRequest`.
function isValidCallableRequest(req) {
  if (!req.body) return false;
  if (req.method !== "POST") return false;
  let contentType = String(req.headers["content-type"] || "").toLowerCase();
  const semiColon = contentType.indexOf(";");
  if (semiColon >= 0) contentType = contentType.slice(0, semiColon).trim();
  if (contentType !== "application/json") return false;
  if (typeof req.body.data === "undefined") return false;
  return Object.keys(req.body).every((field) => field === "data");
}

// The wrapper options this runtime honours besides App Check, as `instrumentCallables` observed them: the heartbeat
// interval (`undefined` is the SDK default, `null` or `0` none) and the v2 `authPolicy`.
function callableWrapperOptions(fn) {
  const observed = callableAppCheckOptionsOf(fn);
  const heartbeatSeconds = observed?.heartbeatSeconds === undefined ? DEFAULT_HEARTBEAT_SECONDS : observed.heartbeatSeconds;
  return { heartbeatSeconds, authPolicy: typeof observed?.authPolicy === "function" ? observed.authPolicy : undefined };
}

class CallableRefusal extends Error {
  constructor(status, canonicalName, message) {
    super(message);
    this.refusal = { status, body: { error: { message, status: canonicalName } } };
  }
}

async function handleCallableDirect(spec, fn, req, res, verifiedAuth, verifiedAppCheck, httpsErrorCtors) {
  const v2 = spec.generation !== 1;
  const streamRequested = req.headers.accept === "text/event-stream";
  const { heartbeatSeconds, authPolicy } = callableWrapperOptions(fn);
  const abortController = new AbortController();
  let heartbeat = null;
  const clearHeartbeat = () => {
    if (heartbeat) {
      globalThis.clearTimeout(heartbeat);
      heartbeat = null;
    }
  };
  const scheduleHeartbeat = () => {
    clearHeartbeat();
    if (abortController.signal.aborted) return;
    heartbeat = globalThis.setTimeout(() => {
      if (!abortController.signal.aborted) {
        res.write(": ping\n\n");
        scheduleHeartbeat();
      }
    }, heartbeatSeconds * 1000);
  };
  res.on("close", () => {
    clearHeartbeat();
    abortController.abort();
  });
  try {
    const policy = callableAppCheckOptionsOf(fn)?.cors;
    if (callableCors && policy !== undefined) {
      await new Promise((resolve, reject) => {
        callableCors({ origin: policy, methods: "POST", preflightContinue: true })(req, res, (err) => {
          if (err) reject(err);
          else resolve();
        });
      });
    } else {
      setCallableCors(req, res);
    }
    if (req.method === "OPTIONS") {
      res.statusCode = 204;
      res.end();
      return;
    }
    if (!isValidCallableRequest(req)) throw new CallableRefusal(400, "INVALID_ARGUMENT", "Bad Request");
    if (streamRequested && !v2) {
      throw new CallableRefusal(400, "INVALID_ARGUMENT", "Unsupported Accept header 'text/event-stream'");
    }
    const context = { rawRequest: req };
    if (verifiedAuth) {
      const bearer = /^Bearer\s+(.+)$/i.exec(req.headers.authorization || "");
      context.auth = { ...verifiedAuth, token: { ...verifiedAuth.token, uid: verifiedAuth.uid },
        ...(bearer && { rawToken: bearer[1].trim() }) };
    }
    if (verifiedAppCheck) context.app = verifiedAppCheck;
    const instanceIdToken = req.headers["firebase-instance-id-token"];
    if (instanceIdToken) context.instanceIdToken = instanceIdToken;
    const data = decodeCallableValue(req.body.data);
    if (v2 && authPolicy && !(await authPolicy(context.auth ?? null, data))) {
      throw new CallableRefusal(403, "PERMISSION_DENIED", "Permission Denied");
    }
    const target = typeof fn.run === "function" ? fn.run : fn;
    let result;
    if (!v2) {
      result = await target(data, context);
    } else {
      const request = { ...context, data, acceptsStreaming: streamRequested };
      const response = {
        sendChunk(chunk) {
          if (!streamRequested || abortController.signal.aborted) return Promise.resolve(false);
          return new Promise((resolve, reject) => {
            const wrote = res.write(encodeSSE({ message: chunk }), (error) => (error ? reject(error) : resolve(wrote)));
            if (wrote && heartbeat !== null && heartbeatSeconds > 0) scheduleHeartbeat();
          });
        },
        signal: abortController.signal,
      };
      if (streamRequested) {
        res.statusCode = 200;
        if (heartbeatSeconds !== null && heartbeatSeconds > 0) scheduleHeartbeat();
      }
      result = await target(request, response);
      clearHeartbeat();
    }
    if (abortController.signal.aborted) {
      res.end();
      return;
    }
    const responseBody = { result: encodeCallableValue(result) };
    if (v2 && streamRequested) {
      res.write(encodeSSE(responseBody));
      res.end();
    } else {
      res.status(200).json(responseBody);
    }
  } catch (err) {
    if (abortController.signal.aborted) {
      res.end();
      return;
    }
    let classified;
    if (err instanceof CallableRefusal) {
      classified = err.refusal;
    } else {
      classified = classifyCallableError(err, httpsErrorCtors);
      if (classified.status === 500) emitLog("ERROR", formatDiagnostic(err), true, spec.name);
    }
    if (v2 && streamRequested) {
      res.write(encodeSSE(classified.body));
      res.end();
    } else {
      res.status(classified.status).json(classified.body);
    }
  } finally {
    clearHeartbeat();
  }
}

function buildHeadersDistinct(rawHeaders) {
  const distinct = Object.create(null);
  if (Array.isArray(rawHeaders)) {
    for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
      const key = String(rawHeaders[i]).toLowerCase();
      const val = String(rawHeaders[i + 1]);
      if (distinct[key] === undefined) distinct[key] = [val];
      else distinct[key].push(val);
    }
  }
  return distinct;
}

function stripInternalHeader(req, lowerName) {
  delete req.headers[lowerName];
  if (Array.isArray(req.rawHeaders)) {
    let writeIdx = 0;
    for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
      if (String(req.rawHeaders[i]).toLowerCase() !== lowerName) {
        req.rawHeaders[writeIdx] = req.rawHeaders[i];
        req.rawHeaders[writeIdx + 1] = req.rawHeaders[i + 1];
        writeIdx += 2;
      }
    }
    req.rawHeaders.length = writeIdx;
  }
  // Install a null-prototype lazy getter instead of eagerly reading Node's prototype
  // headersDistinct getter (which throws on headers like `constructor`/`__proto__` on
  // Node <= 24.14.0 and reads stale kHeadersCount after rawHeaders is shortened).
  if (Object.prototype.hasOwnProperty.call(req, "headersDistinct")) {
    const desc = Object.getOwnPropertyDescriptor(req, "headersDistinct");
    if (desc && "value" in desc && desc.value && typeof desc.value === "object") {
      delete desc.value[lowerName];
    }
  } else if (Array.isArray(req.rawHeaders)) {
    Object.defineProperty(req, "headersDistinct", {
      configurable: true,
      enumerable: true,
      get() {
        const distinct = buildHeadersDistinct(this.rawHeaders);
        Object.defineProperty(this, "headersDistinct", {
          value: distinct,
          configurable: true,
          enumerable: true,
          writable: true,
        });
        return distinct;
      },
      set(value) {
        Object.defineProperty(this, "headersDistinct", {
          value,
          configurable: true,
          enumerable: true,
          writable: true,
        });
      },
    });
  }
}

const TASK_IDENTITY_HEADER = "x-fireemu-task-identity";
const taskAuthScope = new AsyncLocalStorage();
let taskAuthEnvInstalled = false;

function runWithTaskAuth(run) {
  return taskAuthScope.run({ hideNext: true }, run);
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

function shouldHideTaskEmulatorFlag(sourceDir) {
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
    return false;
  }
  const caller = frames[1]; // Skip the proxy getter.
  const callerFile = (caller?.getFileName() ?? caller?.getScriptNameOrSourceURL() ?? "").replaceAll("\\", "/");
  if (TASK_PROVIDER_RE.test(callerFile)) return true;
  if (hasLoadedTaskProvider(sourceDir)) return false;
  for (let i = 1; i < frames.length; i++) {
    const f = (frames[i]?.getFileName() ?? frames[i]?.getScriptNameOrSourceURL() ?? "").replaceAll("\\", "/");
    if (FIREBASE_SDK_LIB_RE.test(f)) return false;
  }
  return true;
}

function installTaskAuthEnvironment(sourceDir) {
  if (taskAuthEnvInstalled) return;
  const real = process.env;
  process.env = new Proxy(real, {
    get: (env, prop) => {
      const store = taskAuthScope.getStore();
      if (prop === "FUNCTIONS_EMULATOR" && store?.hideNext) {
        if (!shouldHideTaskEmulatorFlag(sourceDir)) return env[prop];
        store.hideNext = false;
        return undefined;
      }
      return env[prop];
    },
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
  taskAuthEnvInstalled = true;
}

function startLoopbackHttpServer(functionsMap, manifest, httpsErrorCtors, runBlocking) {
  const secretBuf = Buffer.from(process.env.FIREEMU_RUNNER_SECRET || "", "utf8");
  const expectedProject = process.env.GCLOUD_PROJECT || "";

  // The daemon can retry after the HTTP deadline even while the old handler is still running.
  const taskSlots = new Map();
  async function runTask(spec, res, run) {
    const limit = spec.trigger.rateLimits?.maxConcurrentDispatches;
    if (!Number.isInteger(limit) || limit <= 0) return run();
    if (!taskSlots.has(spec)) taskSlots.set(spec, { active: 0, waiting: new Set() });
    const slots = taskSlots.get(spec);
    if (slots.active >= limit) {
      const admitted = await new Promise(resolve => {
        const cancel = () => {
          slots.waiting.delete(admit);
          resolve(false);
        };
        const admit = () => {
          slots.waiting.delete(admit);
          res.off("close", cancel);
          resolve(true);
        };
        slots.waiting.add(admit);
        res.once("close", cancel);
        if (res.destroyed) cancel();
      });
      if (!admitted) return;
    } else {
      slots.active++;
    }
    try {
      if (!res.destroyed) await run();
    } finally {
      const next = slots.waiting.values().next().value;
      if (next) next();
      else slots.active--;
    }
  }

  const handleRequest = async (req, res, isCheckContinue = false) => {
    if (shuttingDown) {
      res.statusCode = 503;
      res.end("runner is shutting down");
      return;
    }
    const providedSecret = req.headers["x-fireemu-runner-secret"];
    if (!constantTimeSecretMatch(providedSecret, secretBuf)) {
      res.statusCode = 403;
      res.setHeader("content-type", "text/plain; charset=utf-8");
      res.end("Forbidden");
      return;
    }
    if (isCheckContinue) {
      res.writeContinue();
    }
    stripInternalHeader(req, "x-fireemu-runner-secret");
    const taskDispatch = req.headers["x-fireemu-task-dispatch"] === "1";
    stripInternalHeader(req, "x-fireemu-task-dispatch");
    const taskIdentity = req.headers[TASK_IDENTITY_HEADER] === "1";
    stripInternalHeader(req, TASK_IDENTITY_HEADER);

    // Extract daemon-verified callable identity & App Check headers and strip them before user handler runs.
    let verifiedAuth = null;
    const rawVerifiedAuth = req.headers["x-fireemu-verified-auth"];
    stripInternalHeader(req, "x-fireemu-verified-auth");
    if (typeof rawVerifiedAuth === "string" && rawVerifiedAuth.length > 0) {
      try {
        verifiedAuth = JSON.parse(Buffer.from(rawVerifiedAuth, "base64").toString("utf8"));
      } catch {
        verifiedAuth = null;
      }
    }
    let verifiedAppCheck = null;
    const rawVerifiedAppCheck = req.headers["x-fireemu-verified-appcheck"];
    stripInternalHeader(req, "x-fireemu-verified-appcheck");
    if (typeof rawVerifiedAppCheck === "string" && rawVerifiedAppCheck.length > 0) {
      try {
        verifiedAppCheck = JSON.parse(Buffer.from(rawVerifiedAppCheck, "base64").toString("utf8"));
      } catch {
        verifiedAppCheck = null;
      }
    }
    stripInternalHeader(req, "x-fireemu-invocation-id");
    stripInternalHeader(req, "x-fireemu-credential-verified");
    stripInternalHeader(req, "x-fireemu-appcheck-verified");

    const origUrl = req.url || "/";
    const qAt = origUrl.indexOf("?");
    const pathPart = qAt >= 0 ? origUrl.slice(0, qAt) : origUrl;
    const queryPart = qAt >= 0 ? origUrl.slice(qAt) : "";
    const parts = pathPart.split("/");
    // Expected path: `/{project}/{region}/{name}[/{rest...}]`
    const projectSeg = parts[1] ? decodeURIComponent(parts[1]) : "";
    const regionSeg = parts[2] ? decodeURIComponent(parts[2]) : "";
    const nameSeg = parts[3] ? decodeURIComponent(parts[3]) : "";
    const restPath = parts.slice(4).join("/");

    const spec = manifest.functions.find(
      (f) =>
        f.name === nameSeg &&
        (f.region || "us-central1") === regionSeg &&
        (taskDispatch ? f.trigger?.type === "tasks" :
          f.trigger?.type === "http" || f.trigger?.type === "blockingAuth"),
    );
    const fnEntry = spec ? functionsMap.get(spec.name) : undefined;
    if (
      !spec ||
      !fnEntry ||
      (expectedProject && projectSeg !== expectedProject)
    ) {
      res.statusCode = 404;
      res.setHeader("content-type", "text/plain; charset=utf-8");
      res.end(`no HTTP function ${projectSeg}/${regionSeg}/${nameSeg}`);
      return;
    }

    const mime = req.headers["content-type"]?.split(";")[0].trim().toLowerCase();
    let rawBody;
    try {
      const parseBody = jsonTypes.includes(mime) ? parseJsonBody
        : mime === "application/x-www-form-urlencoded" ? parseFormBody : null;
      if (parseBody) {
        await new Promise((resolve, reject) => {
          parseBody(req, res, (error) => error ? reject(error) : resolve());
        });
        rawBody = req.rawBody ?? Buffer.alloc(0);
      } else {
        rawBody = await readHttpBody(req, MAX_HTTP_BODY_BYTES);
      }
    } catch (err) {
      if (err?.type === "entity.parse.failed") {
        sendBodyParseFailure(req, res, err);
        return;
      }
      if (!res.writableEnded && !res.destroyed) {
        res.statusCode = err?.statusCode === 413 ? 413 : 400;
        res.end(err?.statusCode === 413 ? "Payload Too Large" : "Bad Request");
      }
      return;
    }

    req.url = `/${restPath}${queryPart}`;
    req.originalUrl = req.url;
    try {
      decorateExpressLike(req, res, rawBody, mime);
    } catch (err) {
      sendBodyParseFailure(req, res, err);
      return;
    }

    const fn = fnEntry.fn;
    const isBlocking = spec.trigger.type === "blockingAuth";
    const isCallable = spec.trigger.type === "http" && spec.trigger.callable === true;

    // HTTP calls, including task deliveries, have no background invocation ID in runner logs.
    const execute = () => withScopedExecution(spec, undefined, async () => {
      // The request may have expired while waiting for another invocation's environment.
      if (taskDispatch && res.destroyed) return;
      if (isBlocking) {
        try {
          let user = req.body?.data?.user;
          let context = req.body?.data?.context || {};
          const hasToken = typeof req.body?.data?.jwt === "string";
          const plainSms = !hasToken && spec.trigger.eventType.endsWith("beforeSendSms");
          if (hasToken) {
            ({ user, context } = blockingEvent(req.body, identityParsers, process.env.GCLOUD_PROJECT || ""));
          } else if (plainSms) {
            context = plainSmsContext(context, process.env.GCLOUD_PROJECT || "");
          } else {
            context = { ...context, ...blockingEventDetails(spec.trigger.eventType, context) };
          }
          // First generation email and SMS handlers take one argument, including for MFA.
          const contextOnly = /beforeSend(Email|Sms)/.test(spec.trigger.eventType);
          if (contextOnly) user = undefined;
          const target = typeof fn.run === "function" ? fn.run : fn;
          const val = await (spec.generation === 1
            ? (contextOnly ? target(context) : target(user, context))
            : runBlocking(fn, target, plainSms ? context : { ...context, data: user }));
          const payload = buildBlockingResponse(val, spec.trigger.eventType);
          if (!res.writableEnded && !res.destroyed) {
            res.status(200).json(payload);
          }
        } catch (err) {
          const failure = classifyBlockingError(err, httpsErrorCtors);
          emitLog("ERROR", `${failure.canonicalName}: ${failure.message}`, true, spec.name);
          if (!res.writableEnded && !res.destroyed) {
            res.status(failure.status).json({
              error: { status: failure.canonicalName, message: failure.message },
            });
          }
        }
        return;
      }

      if (isCallable) {
        // Use our verified callable protocol handler so both SDK `fn.run` callables and standalone
        // callables receive exact daemon-verified `auth` & `app` without unverified JWT decoding.
        await handleCallableDirect(spec, fn, req, res, verifiedAuth, verifiedAppCheck, httpsErrorCtors);
        return;
      }

      // Standard `onRequest(req, res)` handler: wait until either `res` finishes or handler throws.
      const finishedPromise = new Promise((resolveDone) => {
        if (res.writableEnded || res.destroyed) {
          resolveDone();
          return;
        }
        res.once("finish", resolveDone);
        res.once("close", resolveDone);
      });

      try {
        const invoke = () => (taskDispatch && taskIdentity && spec.trigger?.type === "tasks"
          ? runWithTaskAuth(() => fn(req, res))
          : fn(req, res));
        // A task deadline closes the socket while user code can still be using its secret environment.
        const handler = Promise.resolve(invoke());
        if (taskDispatch) await Promise.all([handler, finishedPromise]);
        else await Promise.race([handler.then(() => finishedPromise), finishedPromise]);
      } catch (err) {
        emitLog("ERROR", formatDiagnostic(err), true, spec.name);
        if (!res.writableEnded && !res.destroyed) {
          if (res.headersSent) res.destroy();
          else res.status(500).send("internal error");
        }
      }
    });
    return taskDispatch ? runTask(spec, res, execute) : execute();
  };

  const dispatch = (req, res, checkContinue) => {
    handleRequest(req, res, checkContinue).catch((err) => {
      emitLog("ERROR", formatDiagnostic(err), true);
      if (res.headersSent) res.destroy();
      else {
        res.statusCode = 500;
        res.end("internal error");
      }
    });
  };
  const server = createServer((req, res) => dispatch(req, res, false));
  server.on("checkContinue", (req, res) => dispatch(req, res, true));

  return new Promise((resolveSrv, rejectSrv) => {
    server.once("error", rejectSrv);
    server.listen(0, "127.0.0.1", () => resolveSrv(server));
  });
}

// The supervisor names a declared queue over IPC. The only delivery address is this worker's
// own loopback server; user-supplied request headers cannot supply the internal admission token.
function productionTaskEta(schedule) {
  const separator = schedule.indexOf(".");
  const fraction = separator < 0 ? 0n : BigInt(schedule.slice(separator + 1, -1).slice(0, 6).padEnd(6, "0"));
  const seconds = BigInt(NativeDate.parse(schedule.slice(0, 19) + "Z") / 1000);
  const micros = seconds * 1_000_000n + fraction;
  const absolute = micros < 0n ? -micros : micros;
  return (micros < 0n ? "-" : "") + String(absolute / 1_000_000n) + "." +
    String(absolute % 1_000_000n).padStart(6, "0");
}

function invokeTask(spec, msg, server) {
  const project = process.env.GCLOUD_PROJECT || "";
  const region = msg.event.region ?? spec.region;
  const body = Buffer.from(msg.event.body, "base64");
  const headers = Object.assign(Object.create(null), {
    "content-type": "application/json",
    "x-cloudtasks-queuename": msg.taskStrict ? spec.name : `queue:${project}-${region}-${spec.name}`,
    "x-cloudtasks-taskname": msg.event.id,
    "x-cloudtasks-taskretrycount": String(Math.max(0, (msg.attempt ?? 1) - 1)),
    "x-cloudtasks-taskexecutioncount": String(msg.taskExecutionCount ?? 0),
    "x-cloudtasks-tasketa": msg.taskStrict ? productionTaskEta(msg.event.scheduleTime)
                                          : msg.event.scheduleTime ?? String(NativeDate.now()),
  });
  if (msg.taskPreviousResponse !== undefined) {
    headers["x-cloudtasks-taskpreviousresponse"] = String(msg.taskPreviousResponse);
  }
  if (msg.taskStrict) {
    headers["user-agent"] = "Google-Cloud-Tasks";
    if (msg.attempt > 1) headers["x-cloudtasks-taskretryreason"] = "";
  }
  const additionalTaskHeaders = new Map();
  const forbidden = new Set([
    "x-fireemu-runner-secret", "x-fireemu-task-identity", "x-fireemu-invocation-id",
    "x-fireemu-credential-verified", "x-fireemu-appcheck-verified", "x-fireemu-blocking-request-id",
    "x-fireemu-verified-auth", "x-fireemu-verified-appcheck", "x-fireemu-owner-token", "x-fireemu-task-dispatch",
    "host", "connection", "content-length", "expect", "transfer-encoding", "trailer",
    "te", "upgrade", "keep-alive", "proxy-authorization", "proxy-authenticate"]);
  for (const [name, value] of Object.entries(msg.event.headers || {})) {
    const lower = name.toLowerCase();
    if (msg.taskStrict && (lower === "user-agent" || lower.startsWith("x-google-") || lower.startsWith("x-appengine-"))) continue;
    if (msg.taskStrict && lower.startsWith("x-cloudtasks-")) {
      const previous = additionalTaskHeaders.get(lower) ?? [];
      previous.push(value);
      additionalTaskHeaders.set(lower, previous);
    } else if ((msg.taskStrict || !lower.startsWith("x-fireemu-")) && !forbidden.has(lower)) {
      headers[lower] = value;
    }
  }
  for (const [name, values] of additionalTaskHeaders) {
    if (Object.hasOwn(headers, name)) values.push(headers[name]);
    headers[name] = values;
  }
  if (msg.taskStrict && msg.event.oidc) {
    headers[TASK_IDENTITY_HEADER] = "1";
    headers.authorization = localTaskAuthorization(msg.event.oidc, msg.taskEpochSeconds);
  }
  headers["x-fireemu-runner-secret"] = process.env.FIREEMU_RUNNER_SECRET || "";
  headers["x-fireemu-task-dispatch"] = "1";
  headers["content-length"] = String(body.length);
  return new Promise((resolveDelivery, rejectDelivery) => {
    const target = "/" + [project, region, spec.name].map(encodeURIComponent).join("/");
    const fail = (error) => {
      cancelDeadline();
      rejectDelivery(error);
    };
    const req = localHttpRequest({ host: "127.0.0.1", port: server.address().port, method: "POST",
      path: target, headers, agent: false }, (response) => {
      response.resume();
      response.once("error", fail);
      response.once("end", () => {
        if (cancelDeadline()) return expireTask();
        if (response.statusCode >= 200 && response.statusCode < 300) resolveDelivery(response.statusCode);
        else rejectDelivery(Object.assign(new Error(`task dispatch returned HTTP ${response.statusCode}`),
          { taskStatus: response.statusCode }));
      });
    });
    const expireTask = () => {
      const error = new Error(msg.taskFunctionLimited ? "task function execution timed out" : "task dispatch deadline exceeded");
      if (msg.taskStrict) {
        error.taskStatus = 504;
        error.taskTimedOut = true;
      }
      rejectDelivery(error);
      req.destroy(error);
    };
    const cancelDeadline = scheduleTaskDeadline(msg.dispatchDeadlineSeconds, expireTask, undefined, msg.taskTimeoutMs);
    req.once("error", fail);
    req.end(body);
  });
}

// The Gen2 SDK reports schedule failures through its HTTP wrapper. In strict mode its request carries the job ID
// and the Los Angeles time at the scheduled instant, independent of the job's scheduling zone.
const schedulerTime = new Intl.DateTimeFormat("en-US", {
  timeZone: "America/Los_Angeles", timeZoneName: "longOffset", hourCycle: "h23",
  year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit",
});

async function deliverSchedule(fn, { jobName, scheduleTime }) {
  let schedulerJob = jobName;
  if (strictProfile()) {
    schedulerJob = jobName.split("/").at(-1);
    const parts = Object.fromEntries(schedulerTime.formatToParts(new NativeDate(scheduleTime)).map(({ type, value }) => [type, value]));
    const digits = scheduleTime.split(".")[1]?.slice(0, -1).replace(/0+$/, "");
    const fraction = digits ? "." + digits : "";
    const local = parts.year + "-" + parts.month + "-" + parts.day + "T" + parts.hour + ":" + parts.minute + ":" + parts.second;
    scheduleTime = local + fraction + parts.timeZoneName.slice(3);
  }
  const headers = {
    "x-cloudscheduler": "true",
    "x-cloudscheduler-jobname": schedulerJob,
    "x-cloudscheduler-scheduletime": scheduleTime,
    "user-agent": "Google-Cloud-Scheduler",
    "content-length": "0",
    "accept-encoding": "gzip, deflate, br",
    "x-forwarded-proto": "https",
  };
  const resource = /^projects\/([a-z0-9-]+)\/locations\/([a-z0-9-]+)\/jobs\//i.exec(jobName);
  if (resource) headers.host = resource[2] + "-" + resource[1] + ".cloudfunctions.net";
  const header = (name) => headers[String(name).toLowerCase()];
  const request = { method: "POST", url: "/", originalUrl: "/", headers, header, get: header };
  const response = {
    statusCode: 200, answered: false,
    status(code) { this.statusCode = code; return this; },
    sendStatus(code) { return this.status(code).send(); },
    send() { this.answered = true; return this; },
    json() { return this.send(); },
    end() { return this.send(); },
    setHeader() { return this; },
    set() { return this; },
    header() { return this; },
  };
  await fn(request, response);
  if (!response.answered) throw new Error("the scheduled function did not answer");
  if (response.statusCode >= 400) throw new Error("the scheduled function answered " + response.statusCode);
}

// --- Background Event Invocation (`invoke` -> `result`) ---
let firestoreRequire;
let expressApp, parseJsonBody, parseFormBody;
let firestoreCodec;

function eventTimestamp(text) {
  if (typeof text !== "string") return text;
  const parsed = Date.parse(text);
  if (!Number.isFinite(parsed)) throw new Error("Invalid Firestore timestamp");
  const fraction = /\.(\d{1,9})/.exec(text)?.[1] ?? "";
  return {seconds: Math.floor(parsed / 1000), nanos: Number(fraction.padEnd(9, "0"))};
}

function eventFields(fields) {
  return Object.fromEntries(Object.entries(fields ?? {}).map(([key, value]) => [key, eventValue(value)]));
}

function eventValue(value) {
  if (value.nullValue === null) return {nullValue: 0};
  if (value.timestampValue !== undefined) return {timestampValue: eventTimestamp(value.timestampValue)};
  if (value.mapValue) return {mapValue: {fields: eventFields(value.mapValue.fields)}};
  if (value.arrayValue) return {arrayValue: {values: (value.arrayValue.values ?? []).map(eventValue)}};
  return value;
}

// Written events enter the emulator queue as JSON. Convert at delivery so capacity is charged for the queued data.
function encodeWrittenEvent(data) {
  if (!firestoreCodec) {
    let dir = dirname(firestoreRequire.resolve("firebase-functions/v2/firestore"));
    while (!existsSync(join(dir, "package.json")) && dirname(dir) !== dir) dir = dirname(dir);
    const types = firestoreRequire(join(dir, "protos/compiledFirestore.js"));
    firestoreCodec = types.google.events.cloud.firestore.v1.DocumentEventData;
  }
  const payload = {...data};
  for (const key of ["oldValue", "value"]) {
    const doc = payload[key];
    if (!doc) continue;
    payload[key] = {...doc, fields: eventFields(doc.fields),
      createTime: eventTimestamp(doc.createTime), updateTime: eventTimestamp(doc.updateTime)};
  }
  const message = firestoreCodec.fromObject(payload);
  const error = firestoreCodec.verify(message);
  if (error) throw new Error(error);
  return Buffer.from(firestoreCodec.encode(message).finish());
}

async function invokeBackground(functionsMap, manifest, msg, httpServer) {
  const spec = manifest.functions.find((f) => f.name === msg.function);
  if (!spec) throw new Error(`unknown function ${msg.function}`);
  if (msg.trigger === "tasks" || spec.trigger?.type === "tasks") {
    if (msg.trigger !== "tasks" || spec.trigger?.type !== "tasks" || !httpServer) {
      throw new Error("task dispatch needs a registered queue");
    }
    return invokeTask(spec, msg, httpServer);
  }
  const fnEntry = functionsMap.get(spec.name);
  if (!fnEntry || typeof fnEntry.fn !== "function") {
    throw new Error(`missing function entry point for ${msg.function}`);
  }
  const fn = fnEntry.fn;

  await withScopedExecution(spec, msg.logInvocationId ?? msg.invocationId, async () => {
    if (spec.generation === 1) {
      const ctx = buildV1Context(msg);
      let data = msg.event?.data;
      if (msg.trigger === "schedule") data = {};
      else if (msg.trigger === "pubsub") data = msg.event?.data?.message;
      await fn(data, ctx);
      return;
    }

    // Generation 2 CloudEvent invocation:
    switch (msg.trigger) {
      case "database":
        await fn(msg.event);
        return;
      case "firestore": {
        const ev = { ...msg.event, params: msg.params || msg.event?.params || {} };
        if (ev.datacontenttype === "application/protobuf" && typeof ev.data === "string") {
          ev.data = Buffer.from(ev.data, "base64");
        } else if (callableSdkInstalled && !fn.__femuTrigger && ev.datacontenttype === "application/json" &&
                   (ev.type === "google.cloud.firestore.document.v1.written" ||
                    ev.type === "google.cloud.firestore.document.v1.written.withAuthContext")) {
          ev.data = encodeWrittenEvent(ev.data);
          ev.datacontenttype = "application/protobuf";
        }
        await fn(ev);
        return;
      }
      case "storage": {
        const ev = { ...msg.event, data: storageObjectInRecordedOrder(msg.event?.data) };
        await fn(ev);
        return;
      }
      case "eventarc":
        if (strictProfile() && (msg.event.data === null || typeof msg.event.data !== "object")) {
          throw new SyntaxError("Eventarc binary JSON body must be an object or array");
        }
        await fn(msg.event);
        return;
      case "auth":
      case "remoteConfig":
      case "pubsub": {
        await fn(msg.event);
        return;
      }
      case "schedule": {
        if (typeof fn.run === "function" && fn.run !== fn) {
          await deliverSchedule(fn, msg.event.data);
          return;
        }
        await fn(msg.event?.data);
        return;
      }
      default:
        throw new Error(`unsupported v2 trigger ${msg.trigger}`);
    }
  });
}

// --- Length-Prefixed Frame Decoder (`<decimal_len>\n<json>`) ---
class StdinFrameReader {
  constructor(onMessage, isStopped = () => shuttingDown) {
    this.onMessage = onMessage;
    this.isStopped = isStopped;
    this.length = 0;
    this.digits = 0;
    this.body = null;
    this.offset = 0;
    this.decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  }

  push(chunk) {
    let at = 0;
    while (at < chunk.length && !this.isStopped()) {
      if (this.body === null) {
        const b = chunk[at++];
        if (b !== 10) {
          if (b < 48 || b > 57 || (this.digits === 0 && b === 48)) {
            throw new Error("invalid runner frame (decimal length)");
          }
          this.digits += 1;
          this.length = this.length * 10 + (b - 48);
          if (this.digits > MAX_HEADER_DIGITS || this.length > MAX_FRAME_BYTES) {
            throw new Error("invalid runner frame (frame too large)");
          }
          continue;
        }
        if (this.digits === 0) {
          throw new Error("invalid runner frame (empty length)");
        }
        if (chunk.length - at >= this.length) {
          const slice = chunk.subarray(at, at + this.length);
          at += this.length;
          this.dispatch(slice);
        } else {
          this.body = Buffer.allocUnsafe(this.length);
          this.offset = 0;
        }
      } else {
        const n = Math.min(chunk.length - at, this.length - this.offset);
        chunk.copy(this.body, this.offset, at, at + n);
        at += n;
        this.offset += n;
        if (this.offset === this.length) {
          const full = this.body;
          this.dispatch(full);
        }
      }
    }
  }

  dispatch(buf) {
    this.body = null;
    this.offset = 0;
    this.length = 0;
    this.digits = 0;
    const raw = this.decoder.decode(buf);
    this.onMessage(JSON.parse(raw), raw, buf.length);
  }
}

// --- CLI Entrypoint & Main Supervisor Handshake ---
function parseCliArgs(argv) {
  const out = { source: process.cwd(), codebase: "default" };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--source" && argv[i + 1]) out.source = resolve(argv[++i]);
    else if (argv[i] === "--codebase" && argv[i + 1]) out.codebase = argv[++i];
  }
  return out;
}

async function resolveHttpsErrorCtors(sourceDir) {
  const ctors = [BuiltinHttpsError];
  const pkgPath = join(sourceDir, "package.json");
  if (!existsSync(pkgPath)) return ctors;
  try {
    const req = createRequire(pkgPath);
    try {
      const cjsErr = req("firebase-functions/https")?.HttpsError;
      if (typeof cjsErr === "function") ctors.push(cjsErr);
    } catch {
      // Optional
    }
    try {
      const v2Err = req("firebase-functions/v2/https")?.HttpsError;
      if (typeof v2Err === "function" && !ctors.includes(v2Err)) ctors.push(v2Err);
    } catch {
      // Optional
    }
  } catch {
    // Standalone codebase without node_modules
  }
  return ctors;
}

let discoveryEntry;
async function loadUserModule(sourceDir) {
  const pkgPath = join(sourceDir, "package.json");
  const pkg = existsSync(pkgPath) ? JSON.parse(readFileSync(pkgPath, "utf8")) : {};
  const isModulePkg = pkg.type === "module";
  const entryRel = [pkg.main, pkg.exports].find(value => typeof value === "string" && value.length) ??
    ["index.mjs", "index.js", "lib/index.js"].find(name => existsSync(join(sourceDir, name))) ?? "index.js";
  const base = resolve(sourceDir, entryRel);
  const extensions = [".js", ".cjs", ".mjs"];
  const info = statSync(base, { throwIfNoEntry: false });
  const stem = info?.isDirectory() ? join(base, "index") : base;
  const entryAbs = info?.isFile() ? base : extensions.map(ext => stem + ext)
    .find(path => statSync(path, { throwIfNoEntry: false })?.isFile());
  if (!entryAbs) {
    throw new Error(`Functions entrypoint not found at ${base}; run npm run build in ${sourceDir} or skip Functions with --only firestore,auth`);
  }
  discoveryEntry = entryAbs;
  if (isModulePkg || entryAbs.endsWith(".mjs")) {
    return await import(pathToFileURL(entryAbs).href);
  }
  const req = createRequire(existsSync(pkgPath) ? pkgPath : entryAbs);
  return req(entryAbs);
}

async function main() {
  const mode = process.argv.at(-1);
  if (["--isolate", "--sources", "--sources-isolated"].includes(mode)) {
    const secret = Buffer.from(process.env.FIREEMU_RUNNER_SECRET || "", "utf8");
    return supervise({ managed: mode !== "--isolate", isolated: mode !== "--sources", Reader: StdinFrameReader, send: sendFrame, localSecrets,
      admitted: req => constantTimeSecretMatch(req.headers["x-fireemu-runner-secret"], secret) });
  }
  process.env.FUNCTION_TARGET ??= "";
  process.env.K_SERVICE ??= "";
  process.env.FUNCTION_SIGNATURE_TYPE ??= "";
  const args = parseCliArgs(process.argv.slice(2));
  const vclock = createVirtualClock();
  vclock.install();

  // The official emulator starts its runtime with `enableCors`, which makes `firebase-functions`
  // wrap a default `onRequest` handler in `cors({ origin: true })` while respecting an explicit
  // `cors: false`. `firebase-functions` reads FIREBASE_DEBUG_MODE once, when it is first required,
  // so both are set before the user's code loads; a value from the user's dotenv files does not
  // survive. `skipTokenVerification` is deliberately NOT set: callables are invoked through
  // `handleCallableDirect` with the credentials the daemon verified, never through the SDK's
  // token decoding. The strict profile sets neither: production runs no debug features (reference
  // `functions.rs` `runner_debug_features`), so a default `onRequest` handler gets no CORS there.
  if (!strictProfile()) {
    process.env.FIREBASE_DEBUG_MODE = "true";
    process.env.FIREBASE_DEBUG_FEATURES = JSON.stringify({ enableCors: true });
  }

  // The Admin SDK App Check instrumentation (installed before any user code loads) asks the daemon
  // through this channel; the daemon's answers arrive on the stdin reader, which therefore reads from
  // before the startup self-test (reference `index.mjs`).
  const adminChannel = createAdminChannel(sendFrame);
  let functionsMap = null;
  let manifest = null;
  let httpServer = null;

  const cleanShutdown = () => {
    if (shuttingDown) return;
    shuttingDown = true;
    adminChannel.dispose();
    if (httpServer) {
      try {
        httpServer.close();
      } catch {
        // Ignore
      }
    }
    nativeSetTimeout(() => process.exit(0), 20).unref?.();
  };

  const activeInvocations = new InvocationBudget();
  const reader = new StdinFrameReader((msg, _raw, payloadBytes) => {
    if (!msg || typeof msg !== "object") return;
    if (msg.type === "appCheck:verdict") {
      adminChannel.deliver(msg);
      return;
    }
    if (msg.type === "shutdown") {
      cleanShutdown();
      return;
    }
    if (msg.type === "clock:set") {
      vclock.setClock(msg);
      sendFrame({ type: "result", invocationId: msg.invocationId, ok: true });
      return;
    }
    if (msg.type === "clock:runDue") {
      void vclock.runDue(msg.budget ?? 1000).then((timers) => {
        sendFrame({ type: "clock:ran", invocationId: msg.invocationId, timers });
      }, (error) => {
        const message = timerFailure(error);
        sendFrame({ type: "clock:ran", invocationId: msg.invocationId, error: message });
      });
      return;
    }
    if (msg.type === "invoke") {
      if (manifest === null) {
        writeSync(2, "[femu_runner] invocation received before runner hello\n");
        process.exit(2);
      }
      let release;
      try {
        release = activeInvocations.reserve(msg.invocationId, payloadBytes);
      } catch (error) {
        if (!(error instanceof InvocationCapacityError)) throw error;
        sendFrame({ type: "result", invocationId: msg.invocationId, ok: false, error: error.message });
        return;
      }
      void invokeBackground(functionsMap, manifest, msg, httpServer)
        .then((status) => {
          sendFrame({ type: "result", invocationId: msg.invocationId, ok: true, taskStatus: status });
        })
        .catch((err) => {
          const diag = formatDiagnostic(err);
          // A task's HTTP failure is already reported by its SDK handler.
          if (msg.trigger !== "tasks") {
            emitLog("ERROR", diag, false, msg.function, msg.logInvocationId ?? msg.invocationId, "error");
          }
          sendFrame({
            type: "result",
            invocationId: msg.invocationId,
            ok: false,
            error: diag,
            historyError: typeof err?.message === "string" ? boundUtf8(err.message, 255) : undefined,
            taskStatus: msg.trigger === "tasks" ? err?.taskStatus : undefined,
            taskTimedOut: msg.trigger === "tasks" && err?.taskTimedOut === true ? true : undefined,
          });
        }).finally(release);
    }
  });

  process.stdin.on("data", (chunk) => {
    try {
      reader.push(chunk);
    } catch (err) {
      writeSync(2, `[femu_runner] protocol error: ${formatDiagnostic(err)}\n`);
      process.exit(2);
    }
  });
  process.stdin.on("end", cleanShutdown);
  process.stdin.on("close", cleanShutdown);
  process.stdin.resume();

  // Before the user's code loads: callable App Check options live only in the SDK wrapper's closure.
  const callableInstrumentation = instrumentCallables(args.source, strictProfile() ? wrapCors : undefined);
  callableCors = callableInstrumentation.cors;
  callableAppCheckOptionsOf = callableInstrumentation.optionsOf;
  callableSdkInstalled = callableInstrumentation.sdkInstalled;
  const adminAppCheck = await instrumentAdminAppCheck(args.source, adminChannel);
  firestoreRequire = createRequire(join(args.source, "package.json"));
  const express = loadExpress(firestoreRequire);
  if (express) {
    expressApp = express();
    expressApp.set("etag", false);
    expressApp.enable("trust proxy");
    parseJsonBody = bodyMiddleware(express);
    parseFormBody = bodyMiddleware(express, true);
  }
  installTaskAuthEnvironment(args.source);
  let declared;
  try {
    declared = firestoreRequire("firebase-functions/params").declaredParams;
  } catch (error) {
    if (!["MODULE_NOT_FOUND", "ERR_PACKAGE_PATH_NOT_EXPORTED"].includes(error.code)) throw error;
  }
  resolveWhenDeclared(declared);
  const modNs = await loadUserModule(args.source);
  const params = validateCodebaseParams(declared, localSecrets, process.env.FIREEMU_RUNNER === "1", !!dedicatedTarget);
  identityParsers = loadIdentityParsers(firestoreRequire) || portedIdentityParsers;
  const httpsErrorCtors = await resolveHttpsErrorCtors(args.source);
  const collected = collectFunctions(modNs);
  const { broken } = collected;
  if (broken.size > 0) {
    const [[badName, reason]] = broken.entries();
    throw new Error(`broken export ${badName}: ${reason}`);
  }

  const specs = [];
  const ignored = [];
  for (const [name, item] of collected.functions.entries()) {
    if (dedicatedTarget && name !== dedicatedTarget) continue;
    let desc;
    try {
      desc = describeFunction(name, item.entryPoint, item.fn);
    } catch (err) {
      let message = "Function invocation failed";
      if (observeAsyncTaskOption(err)) {
        message = "asynchronous endpoint metadata failure";
      } else {
        try {
          const value = typeof err === "string" ? err : err?.message;
          if (typeof value === "string") message = value;
        } catch {
          // Keep a fixed message if the value has a throwing getter.
        }
      }
      ignored.push({ name, triggerType: "unknown", scope: "unsupported",
        reason: `the export could not be described: ${boundUtf8(message, 4096)}` });
      continue;
    }
    if (desc.omitted) continue;
    if (desc.ignored) {
      ignored.push({ name: desc.name, region: desc.region || "us-central1", ...desc.ignored });
      continue;
    }
    specs.push(...regionalSpecs(desc));
  }

  // A callable whose App Check options could not be read is served fail-closed; say which and why.
  const undetermined = specs.filter((s) => s.trigger?.callable === true && s.trigger.consumeAppCheckToken === "undetermined");
  if (undetermined.length > 0) {
    emitLog(
      "WARNING",
      `enforceAppCheck / consumeAppCheckToken of callable(s) ${[...new Set(undetermined.map((s) => s.name))].join(", ")} could not ` +
        `be read (${callableInstrumentation.reason ?? "the callable was not declared through onCallHandler"}); ` +
        "with App Check enabled Functions does not start, otherwise every call is refused (401 UNAUTHENTICATED)",
      false,
    );
  }

  const builtManifest = {
    specVersion: 1,
    codebase: args.codebase,
    functions: specs,
    ...(ignored.length > 0 ? { ignored } : {}),
  };

  let httpPort = 0;
  if (specs.some((s) => s.trigger?.type === "http" || s.trigger?.type === "blockingAuth" || s.trigger?.type === "tasks")) {
    const invoke = (_fn, target, event) => target(event);
    const runBlocking = await callableInstrumentation.withSdkInit?.(invoke) ?? invoke;
    httpServer = await startLoopbackHttpServer(collected.functions, builtManifest, httpsErrorCtors, runBlocking);
    const addr = httpServer.address();
    httpPort = typeof addr === "object" && addr ? addr.port : 0;
  }

  functionsMap = collected.functions;
  manifest = builtManifest;

  sendFrame({
    type: "hello",
    params,
    runner: "node",
    httpPort,
    manifest,
    // As the reference runner reports it: "ok", or why the callable App Check options cannot be read.
    appCheck: { instrumentation: callableInstrumentation.supported ? "ok" : callableInstrumentation.reason },
    // The Admin SDK App Check instrumentation: "ok", "disabled", or why it is not installed.
    adminAppCheck: adminAppCheck.report,
  });
}

main().catch((err) => {
  try {
    writeSync(2, `[femu_runner] startup failed: ${formatDiagnostic(err)}\n`);
  } catch {
    // Ignore
  }
  if (process.env.FIREEMU_NODE_REPORT_DISCOVERY === "1") {
    try {
      const diagnostic = formatDiagnostic(err);
      const location = /((?:file:\/\/)?\/[^\n()]+?\.[cm]?js:\d+(?::\d+)?)/;
      let source = diagnostic.match(location)?.[1];
      // V8 omits the source location from some ESM syntax errors.
      if (!source && err instanceof SyntaxError && discoveryEntry) {
        const check = spawnSync(process.execPath, ["--check", discoveryEntry], {
          encoding: "utf8", timeout: 2000, env: {}, maxBuffer: 65536,
        });
        source = check.stderr?.match(location)?.[1];
      }
      const message = [source ?? discoveryEntry, String(err)].filter(Boolean).join(": ").replace(/[\r\n]+/g, " ").slice(0, 1024).toWellFormed();
      const json = JSON.stringify({ type: "node:failure", message });
      writeSync(1, `${Buffer.byteLength(json)}\n${json}`);
    } catch {
      // Keep the original stderr diagnostic even if the supervisor has gone away.
    }
  }
  process.exit(1);
});
