import { request as localHttpRequest } from "node:http";
import { clearTimeout, setTimeout } from "node:timers";

const nowNanos = process.hrtime.bigint;
const maxDelayMs = 2_147_483_647n;
const nanosPerMillisecond = 1_000_000n;
const nativeClock = { now: nowNanos, set: setTimeout, clear: clearTimeout };

// Node clamps an oversized timeout to one millisecond. Keep the actual deadline
// separately and arm only one representable slice at a time.
function scheduleTaskDeadline(seconds, expire, clock = nativeClock, budgetMs) {
  const deadline = clock.now() + (budgetMs == null ? BigInt(seconds) * 1000n : BigInt(budgetMs)) * nanosPerMillisecond;
  let timer;
  function arm() {
    timer = undefined;
    const remaining = deadline - clock.now();
    if (remaining <= 0n) {
      expire();
      return;
    }
    const millis = (remaining + nanosPerMillisecond - 1n) / nanosPerMillisecond;
    timer = clock.set(arm, Number(millis < maxDelayMs ? millis : maxDelayMs));
  }
  arm();
  return () => {
    if (timer !== undefined) {
      clock.clear(timer);
      timer = undefined;
    }
    return clock.now() >= deadline;
  };
}

// Local Tasks emulate the shape and claims of an OIDC identity without a Google signing key.
function localTaskAuthorization(identity, issued) {
  const { serviceAccountEmail, audience } = identity;
  let hash = 1n;
  for (const byte of Buffer.from(serviceAccountEmail)) {
    hash = BigInt.asUintN(64, hash * 1_099_511_628_211n + BigInt(byte));
  }
  const claims = {
    aud: audience,
    email: serviceAccountEmail,
    email_verified: true,
    exp: issued + 3600,
    iat: issued,
    iss: "https://accounts.google.com",
    sub: String(hash % 10_000_000_000_000_000_000n).padStart(20, "0"),
  };
  const header = Buffer.from('{"alg":"none","typ":"JWT"}').toString("base64url");
  const body = Buffer.from(JSON.stringify(claims)).toString("base64url");
  return `Bearer ${header}.${body}.`;
}

const NativeDate = Date;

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

export function invokeTask(spec, msg, port) {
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
  const forbidden = new Set(["x-fireemu-runner-secret", "x-fireemu-task-identity",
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
    headers.authorization = localTaskAuthorization(msg.event.oidc, msg.taskEpochSeconds);
  }
  headers["x-fireemu-runner-secret"] = process.env.FIREEMU_RUNNER_SECRET || "";
  if (msg.taskStrict && msg.event.oidc) headers["x-fireemu-task-identity"] = "1";
  headers["content-length"] = String(body.length);
  return new Promise((resolveDelivery, rejectDelivery) => {
    const target = "/" + [project, region, spec.name].map(encodeURIComponent).join("/");
    const fail = (error) => {
      cancelDeadline();
      rejectDelivery(error);
    };
    const req = localHttpRequest({ host: "127.0.0.1", port, method: "POST",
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
