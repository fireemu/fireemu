import assert from "node:assert/strict";
import test from "node:test";
import { makePlan, validatePlan, categoryCaps } from "./pubsub-observation/plan.mjs";
import { createMeter } from "./pubsub-observation/meter.mjs";
import { createLedger } from "./pubsub-observation/ledger.mjs";
import { runCell } from "./pubsub-observation/scenarios.mjs";
import { SOURCE_FILES } from "./pubsub-observation/admission.mjs";
import {
  DEADLINE_VARIANTS,
  DROP_POLL_OFFSETS_MS,
  LEASE_PAIR,
  UPDATE,
  OPENER_SUBSCRIPTION_SECONDS,
} from "./pubsub-observation/deadline.mjs";

const RUN = "123456abcdef";
const EPOCH = Date.parse("2026-12-07T00:00:00Z");
const SELECTION = "stream-deadline";

// A virtual-time Pub/Sub: leases, StreamingPull flow control, Pull, ACK and seek. The policy says
// how production might answer; each test checks that the recorder reports what the world did.
function pubsubWorld({ clock, policy = {} }) {
  const {
    streamLease = (opener) => Math.min(600, Math.max(10, opener)),
    afterDrop = "keep",
    update = "later",
    seek = "ok",
    // Fault and noise options: a refused CREATE or Pull for a name suffix, a refused or unbound
    // Publish, data that is never delivered, an empty frame before a stream's first delivery.
    refuseCreate = null,
    refusePull = null,
    publishAnswer = null,
    neverDeliver = null,
    noiseFrame = false,
    publishTime = false,
    seekEmptyPulls = 0,
  } = policy;
  const topics = new Set(),
    subs = new Map(),
    tokens = new Map(),
    calls = [],
    callTimes = [],
    frames = [],
    events = [];
  let messageId = 0,
    token = 0,
    sought = false,
    emptyAfterSeek = 0;
  const lease = (message, holder, seconds) => {
    message.deliveredAt = clock.value;
    message.leaseUntil = clock.value + seconds * 1000;
    message.holder = holder;
    const ackId = `ack-${++token}`;
    tokens.set(ackId, message);
    return {
      ackId,
      message: {
        messageId: message.id,
        data: message.data,
        ...(publishTime === "number"
          ? { publishTime: message.publishedWall }
          : publishTime
            ? { publishTime: new Date(message.publishedWall + message.order * 1000).toISOString() }
            : {}),
      },
    };
  };
  const world = {
    calls,
    callTimes,
    frames,
    events,
    subs,
    now: () => EPOCH + clock.value,
    async call(call) {
      calls.push(call);
      callTimes.push(world.now());
      clock.value += call.method.startsWith("Create") ? 2000 : 700;
      const { method, request } = call;
      const missing = {
        ok: false,
        code: "NOT_FOUND",
        status: 404,
        body: { error: { status: "NOT_FOUND" } },
      };
      if (method === "CreateTopic") {
        topics.add(request.name);
        return { ok: true, code: "OK", status: 200, body: { name: request.name } };
      }
      const refused = {
        ok: false,
        code: "PERMISSION_DENIED",
        status: 403,
        body: { error: { code: 403, status: "PERMISSION_DENIED" } },
      };
      if (method === "CreateSubscription" && refuseCreate && request.name.endsWith(refuseCreate))
        return refused;
      if (method === "Pull" && refusePull && request.subscription.endsWith(refusePull))
        return refused;
      if (method === "Publish" && publishAnswer) return publishAnswer;
      if (method === "CreateSubscription") {
        subs.set(request.name, { ...request, messages: [] });
        return { ok: true, code: "OK", status: 200, body: { ...request } };
      }
      if (method === "GetTopic")
        return topics.has(request.name)
          ? { ok: true, code: "OK", status: 200, body: { name: request.name } }
          : missing;
      if (method === "GetSubscription") {
        const sub = subs.get(request.name);
        if (!sub) return missing;
        const { messages: _messages, ...body } = sub;
        return { ok: true, code: "OK", status: 200, body };
      }
      if (method === "DeleteTopic") {
        topics.delete(request.name);
        return { ok: true, code: "OK", status: 200, body: {} };
      }
      if (method === "DeleteSubscription") {
        subs.delete(request.name);
        return { ok: true, code: "OK", status: 200, body: {} };
      }
      if (method === "Publish") {
        const ids = request.messages.map((item, order) => {
          const id = String(++messageId);
          for (const sub of subs.values())
            if (sub.topic === request.topic)
              sub.messages.push({
                id,
                data: item.data,
                orderingKey: item.orderingKey ?? "",
                publishedWall: world.now(),
                order,
                acked: false,
                leaseUntil: -Infinity,
                holder: null,
              });
          return id;
        });
        return { ok: true, code: "OK", status: 200, body: { messageIds: ids } };
      }
      if (method === "Pull" && sought && emptyAfterSeek < seekEmptyPulls) {
        emptyAfterSeek++;
        return { ok: true, code: "OK", status: 200, body: {} };
      }
      if (method === "Pull") {
        const sub = subs.get(request.subscription);
        const ready = sub.messages.filter(
          (m) => !m.acked && m.leaseUntil <= clock.value && !neverDeliver?.test(atob(m.data)),
        );
        const received = ready
          .slice(0, request.maxMessages)
          .map((m) => lease(m, "pull", sub.ackDeadlineSeconds));
        return {
          ok: true,
          code: "OK",
          status: 200,
          body: received.length ? { receivedMessages: received } : {},
        };
      }
      if (method === "Acknowledge") {
        for (const id of request.ackIds) tokens.get(id).acked = true;
        return { ok: true, code: "OK", status: 200, body: {} };
      }
      if (method === "Seek") {
        if (seek === "refused")
          return {
            ok: false,
            code: "FAILED_PRECONDITION",
            status: 400,
            body: { error: { status: "FAILED_PRECONDITION" } },
          };
        if (seek === "unimplemented")
          return {
            ok: false,
            code: "UNIMPLEMENTED",
            status: 501,
            body: { error: { status: "UNIMPLEMENTED" } },
          };
        sought = true;
        const at = Date.parse(request.time);
        for (const m of subs.get(request.subscription).messages)
          if (m.publishedWall >= at) {
            m.acked = false;
            m.leaseUntil = -Infinity;
          }
        return { ok: true, code: "OK", status: 200, body: {} };
      }
      throw new Error(`unmodelled ${method}`);
    },
    async open({ opener, meter }) {
      meter.start("stream", "streams");
      meter.frame("out", 16);
      clock.value += 1000;
      events.push({ event: "open", at: clock.value, opener });
      const sub = subs.get(opener.subscription);
      const answer = streamLease(opener.streamAckDeadlineSeconds, sub.ackDeadlineSeconds);
      const started = clock.value;
      const self = {
        seconds: typeof answer === "number" ? answer : null,
        terminal: typeof answer === "number" ? null : { code: answer.refuse },
        cancelled: false,
      };
      const held = () =>
        sub.messages.filter((m) => m.holder === self && !m.acked && m.leaseUntil > clock.value);
      let noisy = noiseFrame;
      const drop = () => {
        if (self.cancelled) return;
        self.cancelled = true;
        for (const m of held())
          if (afterDrop === "subscription")
            m.leaseUntil = m.deliveredAt + sub.ackDeadlineSeconds * 1000;
          else if (afterDrop === "release") m.leaseUntil = clock.value;
      };
      const stream = {
        async next(timeoutMs = 90000) {
          for (;;) {
            if (self.cancelled || self.terminal) return null;
            const room = Number(opener.maxOutstandingMessages) - held().length;
            const ready = sub.messages
              .filter(
                (m) => !m.acked && m.leaseUntil <= clock.value && !neverDeliver?.test(atob(m.data)),
              )
              .slice(0, Math.max(0, room));
            if (ready.length && noisy) {
              noisy = false;
              meter.frame("in", 2);
              return { receivedMessages: [] };
            }
            if (ready.length) {
              meter.frame("in", 64);
              const items = ready.map((m) => lease(m, self, self.seconds));
              frames.push({
                at: clock.value,
                subscription: opener.subscription,
                ids: items.map((i) => i.message.messageId),
              });
              return { receivedMessages: items };
            }
            const due = sub.messages
              .filter(
                (m) => !m.acked && m.leaseUntil > clock.value && !neverDeliver?.test(atob(m.data)),
              )
              .map((m) => m.leaseUntil);
            const limit = Math.min(clock.value + timeoutMs, started + 90000);
            const next = Math.min(limit, ...due);
            if (next <= clock.value) return null;
            clock.value = next;
            if (next === limit) return null;
          }
        },
        write(body) {
          meter.frame("out", 16);
          clock.value += 5;
          events.push({ event: "write", at: clock.value, body });
          for (const id of body.ackIds ?? []) tokens.get(id).acked = true;
          if (body.streamAckDeadlineSeconds !== undefined && update !== "ignore") {
            self.seconds = body.streamAckDeadlineSeconds;
            if (update === "all")
              for (const m of held()) m.leaseUntil = m.deliveredAt + self.seconds * 1000;
          }
        },
        cancel() {
          events.push({ event: "cancel", at: clock.value, subscription: opener.subscription });
          drop();
        },
        dispose() {
          events.push({ event: "dispose", at: clock.value, subscription: opener.subscription });
          drop();
        },
        state: () => ({ terminal: self.terminal, incomplete: false, windowExpired: false }),
      };
      return stream;
    },
  };
  return world;
}

async function runDeadline(id, policy = {}) {
  const clock = { value: 0 },
    meter = createMeter({ now: () => clock.value, plan: makePlan(SELECTION) }),
    cell = makePlan(SELECTION).cells.find((item) => item.id === id),
    world = pubsubWorld({ clock, policy }),
    rows = [];
  meter.enter(cell);
  const wire = {
    now: world.now,
    call: (call) => world.call(call),
    open: (options) => world.open({ ...options, meter }),
  };
  const result = await runCell({
    cell,
    meter,
    wire,
    ledger: createLedger(),
    runId: RUN,
    journal: { write: (row) => rows.push(row) },
    sleep: async (ms) => {
      clock.value += ms;
    },
  });
  return { result, rows, world, clock, cell };
}
const row = (rows, event) => rows.find((item) => item.event === event);
const near = (actual, expected, slack, message) =>
  assert.ok(actual !== null && Math.abs(actual - expected) <= slack, `${message}: ${actual}`);

test("the stream-deadline selection declares its cells in order", () => {
  const plan = makePlan(SELECTION);
  assert.equal(plan.selection, SELECTION);
  assert.equal(plan.recordings, 2);
  assert.deepEqual(plan.groups, ["G4", "G7"]);
  assert.deepEqual(
    plan.cells.map((cell) => [cell.id, cell.variant, cell.cellMs ?? null]),
    [
      ["L1", "drop-lease-pair", 900000],
      ["L2", "update-lease", null],
      ...[1, 2, 3, 4, 5, 6, 7, 8, 9, 601].map((n) => [`O${n}`, `opener-lease-${n}`, null]),
      ["K1", "ordered-seek-time", null],
    ],
  );
  assert.ok(plan.cells.every((cell) => cell.group === "G4" && cell.transport === "rest"));
  assert.ok(plan.cells.every((cell) => cell.reserve === false));
  assert.deepEqual(
    DEADLINE_VARIANTS,
    plan.cells.map((cell) => cell.variant),
  );
  assert.equal(validatePlan(plan), plan);
});

test("the stream-deadline ceilings are the sums of the cells' category caps", () => {
  const plan = makePlan(SELECTION);
  const sums = (cells, keys) =>
    cells.reduce(
      (sum, cell) =>
        sum +
        Object.entries(categoryCaps(cell.group, cell.variant))
          .filter(([key]) => keys === null || keys.includes(key))
          .reduce((n, [, v]) => n + v, 0),
      0,
    );
  const streams = sums(plan.cells, ["stream"]);
  const requests = sums(plan.cells, null);
  assert.equal(streams, 13);
  assert.equal(requests, 232);
  assert.deepEqual(plan.caps.G4, {
    requests,
    rest: requests - streams,
    grpc: 0,
    streams,
    cellMs: 180000,
  });
  assert.deepEqual(plan.caps.G1, { requests: 0, rest: 0, grpc: 0, streams: 0, cellMs: 120000 });
  assert.equal(plan.caps.sourceRequests, 232);
  assert.equal(plan.caps.totalRequests, 246);
  const streamCells = plan.cells.filter((cell) => categoryCaps("G4", cell.variant).stream);
  assert.equal(plan.caps.framesOut, streamCells.length * 6);
  assert.equal(plan.caps.framesIn, streamCells.length * 6);
  assert.equal(plan.caps.smallPublishes, sums(plan.cells, ["publish"]));
  assert.equal(plan.caps.smallPublishes, 14);
  assert.equal(plan.caps.largePublishes, 0);
  assert.equal(
    plan.caps.sourceWallMs,
    plan.cells.reduce((sum, cell) => sum + (cell.cellMs ?? plan.caps.G4.cellMs), 0),
  );
  assert.equal(plan.caps.sourceWallMs, 3060000);
  assert.deepEqual(categoryCaps("G4", "drop-lease-pair"), {
    create: 3,
    get: 3,
    publish: 1,
    stream: 2,
    target: 72,
    cleanupDelete: 3,
    cleanupGet: 3,
  });
  assert.equal(DROP_POLL_OFFSETS_MS.length * 2, 72);
  assert.equal(DROP_POLL_OFFSETS_MS.at(-1), 660000);
  assert.deepEqual(categoryCaps("G4", "ordered-seek-time").target, 25);
  assert.equal(categoryCaps("G4", "opener-lease-601").stream, 1);
  // Existing selections keep their own caps.
  assert.equal(categoryCaps("G4", "opening-frame").target, 6);
});

test("the stream-deadline module is a pinned recorder source", () => {
  assert.ok(SOURCE_FILES.includes("conformance/src/pubsub-observation/deadline.mjs"));
  assert.ok(SOURCE_FILES.includes("conformance/src/pubsub-observation/loopback.mjs"));
});

test("L1 reports the stream lease kept after the client drops", async () => {
  const { result, rows, world } = await runDeadline("L1");
  assert.equal(result.complete, true, result.reason);
  assert.equal(result.cleanupClosed, true);
  assert.equal(world.subs.size, 0);
  const observation = row(rows, "lease-pair-observation");
  assert.deepEqual(
    observation.leases.map((lease) => [lease.subscriptionSeconds, lease.streamSeconds]),
    LEASE_PAIR.map((pair) => [pair.subscriptionSeconds, pair.streamSeconds]),
  );
  near(observation.leases[0].redeliveredSinceDeliveryMs, 10000, 4000, "10 s stream lease");
  near(observation.leases[1].redeliveredSinceDeliveryMs, 600000, 35000, "600 s stream lease");
  assert.equal(observation.boundSinceDropMs, 660000);
  assert.ok(world.calls.filter((call) => call.method === "Pull").length <= 72);
});

test("L1 reports the subscription deadline when the drop falls back to it", async () => {
  const { result, rows } = await runDeadline("L1", { afterDrop: "subscription" });
  assert.equal(result.complete, true, result.reason);
  const [first, second] = row(rows, "lease-pair-observation").leases;
  near(first.redeliveredSinceDeliveryMs, 600000, 35000, "600 s subscription deadline");
  near(second.redeliveredSinceDeliveryMs, 10000, 4000, "10 s subscription deadline");
});

test("L1 reports a release on drop as an immediate redelivery", async () => {
  const { rows } = await runDeadline("L1", { afterDrop: "release" });
  for (const lease of row(rows, "lease-pair-observation").leases)
    assert.ok(lease.redeliveredSinceDropMs <= 6000, String(lease.redeliveredSinceDropMs));
});

test("L1 reports a lease longer than the bound as not redelivered", async () => {
  const { result, rows, world } = await runDeadline("L1", {
    streamLease: (opener) => (opener === 600 ? 700 : opener),
  });
  assert.equal(result.complete, true, result.reason);
  const observation = row(rows, "lease-pair-observation");
  assert.equal(observation.leases[1].redeliveredSinceDeliveryMs, null);
  assert.equal(observation.lastPollOffsetMs, 660000);
  const pulls = world.calls.filter((call) => call.method === "Pull");
  assert.equal(
    pulls.filter((call) => call.request.subscription.endsWith("-sub-b")).length,
    DROP_POLL_OFFSETS_MS.length,
  );
});

test("L2 separates an update that reaches later leases only from one that reaches outstanding leases", async () => {
  const later = row(
    (await runDeadline("L2", { update: "later" })).rows,
    "update-lease-observation",
  );
  near(later.firstRedeliveryMs, UPDATE.openerSeconds * 1000, 1500, "outstanding keeps 10 s");
  near(later.secondRedeliveryMs, UPDATE.updateSeconds * 1000, 1500, "later lease takes 30 s");
  const all = row((await runDeadline("L2", { update: "all" })).rows, "update-lease-observation");
  near(all.firstRedeliveryMs, UPDATE.updateSeconds * 1000, 1500, "outstanding moves to 30 s");
  const ignored = await runDeadline("L2", { update: "ignore" });
  assert.equal(ignored.result.complete, true, ignored.result.reason);
  const none = row(ignored.rows, "update-lease-observation");
  near(none.secondRedeliveryMs, 10000, 1500, "ignored update keeps 10 s");
  assert.equal(later.subscriptionSeconds, UPDATE.subscriptionSeconds);
});

test("L2 stays within the stream frame cap", async () => {
  const { result, world } = await runDeadline("L2", { update: "later" });
  assert.equal(result.complete, true, result.reason);
  assert.ok(world.frames.length <= 6);
});

test("opener cells report clamp, raw value, refusal and the 601 answer", async () => {
  const clamp = row((await runDeadline("O5")).rows, "opener-lease-observation");
  assert.equal(clamp.openerSeconds, 5);
  assert.equal(clamp.subscriptionSeconds, OPENER_SUBSCRIPTION_SECONDS);
  near(clamp.redeliveryMs, 10000, 1500, "clamped to 10 s");
  const raw = row(
    (await runDeadline("O5", { streamLease: (v) => v })).rows,
    "opener-lease-observation",
  );
  near(raw.redeliveryMs, 5000, 1500, "raw 5 s");
  const ignored = row(
    (await runDeadline("O1", { streamLease: (_v, sub) => sub })).rows,
    "opener-lease-observation",
  );
  near(ignored.redeliveryMs, 30000, 1500, "subscription deadline");
  const refused = await runDeadline("O9", { streamLease: () => ({ refuse: 3 }) });
  assert.equal(refused.result.complete, true, refused.result.reason);
  const answer = row(refused.rows, "opener-lease-observation");
  assert.equal(answer.delivered, false);
  assert.deepEqual(answer.terminal, { code: 3 });
  const high = await runDeadline("O601");
  assert.equal(high.result.complete, true, high.result.reason);
  assert.equal(row(high.rows, "opener-lease-observation").redeliveryMs, null);
});

test("an opener answer that is neither a delivery nor a terminal leaves the cell incomplete", async () => {
  const clock = { value: 0 };
  const { result } = await (async () => {
    const meter = createMeter({ now: () => clock.value, plan: makePlan(SELECTION) }),
      cell = makePlan(SELECTION).cells.find((item) => item.id === "O3"),
      world = pubsubWorld({ clock });
    meter.enter(cell);
    const wire = {
      now: world.now,
      call: (call) => world.call(call),
      open: async (options) => {
        const stream = await world.open({ ...options, meter });
        return { ...stream, next: async () => null };
      },
    };
    return {
      result: await runCell({
        cell,
        meter,
        wire,
        ledger: createLedger(),
        runId: RUN,
        journal: { write() {} },
        sleep: async (ms) => {
          clock.value += ms;
        },
      }),
    };
  })();
  assert.equal(result.complete, false);
  assert.equal(result.cleanupClosed, true);
});

test("K1 records the delivery order before and after seek to a time", async () => {
  const { result, rows, world } = await runDeadline("K1");
  assert.equal(result.complete, true, result.reason);
  const observation = row(rows, "ordered-seek-observation");
  assert.deepEqual(observation.before, [0, 1, 2]);
  assert.deepEqual(observation.after, [0, 1, 2]);
  assert.equal(observation.seekOk, true);
  const create = world.calls.find((call) => call.method === "CreateSubscription").request;
  assert.equal(create.enableMessageOrdering, true);
  assert.equal(create.retainAckedMessages, true);
  const publish = world.calls.find((call) => call.method === "Publish").request;
  assert.deepEqual(
    publish.messages.map((m) => m.orderingKey),
    ["k", "k", "k"],
  );
  const seek = world.calls.find((call) => call.method === "Seek");
  const published = world.calls.indexOf(world.calls.find((call) => call.method === "Publish"));
  assert.ok(world.calls.indexOf(seek) > published);
  assert.ok(Date.parse(seek.request.time) < EPOCH + 1e9);
  assert.deepEqual(Object.keys(seek.request).toSorted(), ["subscription", "time"]);
});

test("K1 records a 5xx seek answer as unknown: the cell stops incomplete and cleans up", async () => {
  const { result, rows, world } = await runDeadline("K1", { seek: "unimplemented" });
  assert.equal(result.complete, false);
  assert.equal(result.cleanupClosed, true);
  assert.equal(row(rows, "ordered-seek-observation"), undefined);
  assert.equal(world.subs.size, 0);
});

test("K1 records a refused seek and does not pull after it", async () => {
  const { result, rows, world } = await runDeadline("K1", { seek: "refused" });
  assert.equal(result.complete, true, result.reason);
  const observation = row(rows, "ordered-seek-observation");
  assert.equal(observation.seekOk, false);
  assert.deepEqual(observation.after, []);
  const answer = row(rows, "seek-answer");
  assert.equal(answer.code, "FAILED_PRECONDITION");
  assert.equal(answer.status, 400);
  const seekIndex = world.calls.findIndex((call) => call.method === "Seek");
  assert.equal(world.calls.slice(seekIndex).filter((call) => call.method === "Pull").length, 0);
});

test("the seek time lies after the subscription read and before the publication", async () => {
  const { world } = await runDeadline("K1");
  const at = (method) => world.callTimes[world.calls.findIndex((call) => call.method === method)];
  const time = Date.parse(world.calls.find((call) => call.method === "Seek").request.time);
  assert.ok(time - at("GetSubscription") >= 3000, "settle after setup");
  assert.ok(at("Publish") - time >= 30000, "thirty seconds between the seek time and publication");
});

test("K1 waits five seconds between post-seek Pulls and journals publish times and empty Pulls", async () => {
  const { rows, world } = await runDeadline("K1", { publishTime: true, seekEmptyPulls: 2 });
  const seekIndex = world.calls.findIndex((call) => call.method === "Seek");
  const pulls = world.calls
    .map((call, index) => ({ call, at: world.callTimes[index], index }))
    .filter((item) => item.call.method === "Pull" && item.index > seekIndex);
  assert.equal(pulls.length, 3);
  for (let i = 1; i < pulls.length; i++) assert.ok(pulls[i].at - pulls[i - 1].at >= 5000);
  const phases = rows.filter((item) => item.event === "ordered-delivery");
  assert.deepEqual(
    phases.map((item) => [item.phase, item.emptyPulls]),
    [
      ["publish", 0],
      ["seek", 2],
    ],
  );
  const publishPhase = phases[0];
  assert.equal(publishPhase.deliveries.length, 3);
  for (const delivery of publishPhase.deliveries) {
    assert.equal(typeof delivery.publishTime, "string");
    assert.equal(typeof delivery.receivedAt, "string");
  }
  const observation = row(rows, "ordered-seek-observation");
  assert.ok(
    observation.publishMinusSeekTimeMs >= 30000,
    String(observation.publishMinusSeekTimeMs),
  );
  assert.deepEqual(observation.after, [0, 1, 2]);
});

test("K1 reports a null publish margin when the service gives no publish time", async () => {
  const { rows } = await runDeadline("K1");
  assert.equal(row(rows, "ordered-seek-observation").publishMinusSeekTimeMs, null);
  const numeric = await runDeadline("K1", { publishTime: "number" });
  const deliveries = numeric.rows.find((item) => item.event === "ordered-delivery").deliveries;
  assert.ok(deliveries.every((item) => item.publishTime === null));
  assert.equal(row(numeric.rows, "ordered-seek-observation").publishMinusSeekTimeMs, null);
});

test("K1's publish margin is measured from the earliest publish time", async () => {
  const { rows } = await runDeadline("K1", { publishTime: true });
  const observation = row(rows, "ordered-seek-observation");
  const times = rows
    .find((item) => item.event === "ordered-delivery")
    .deliveries.map((item) => Date.parse(item.publishTime));
  assert.notEqual(Math.min(...times), Math.max(...times));
  assert.equal(
    observation.publishMinusSeekTimeMs,
    Math.min(...times) - Date.parse(observation.time),
  );
});

test("the REST wire sends Seek as POST <subscription>:seek with the time only", async () => {
  const { createWire } = await import("./pubsub-observation/wire.mjs");
  const plan = makePlan(SELECTION),
    meter = createMeter({ now: () => 0, plan });
  meter.enter(plan.cells.find((cell) => cell.id === "K1"));
  const sent = [];
  const wire = createWire({
    meter,
    journal: { write() {} },
    getToken: async () => "fake",
    client: { close() {} },
    fetch: async (url, init) => {
      sent.push({ url, method: init.method, body: init.body?.toString() });
      return new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
    },
  });
  const subscription = `projects/fireemu-oracle-idp/subscriptions/fe${RUN}-k1-sub`;
  const reply = await wire.call({
    category: "target",
    transport: "rest",
    service: "Subscriber",
    method: "Seek",
    request: { subscription, time: "2026-12-07T00:00:03.000Z" },
    cellId: "K1",
  });
  assert.equal(reply.ok, true);
  assert.deepEqual(sent, [
    {
      url: `https://pubsub.googleapis.com/v1/${subscription}:seek`,
      method: "POST",
      body: JSON.stringify({ time: "2026-12-07T00:00:03.000Z" }),
    },
  ]);
});

test("the lease and seek constants are the ones the packet states", async () => {
  const { SEEK } = await import("./pubsub-observation/deadline.mjs");
  assert.deepEqual(
    LEASE_PAIR.map((pair) => ({ ...pair })),
    [
      { suffix: "", subscriptionSeconds: 600, streamSeconds: 10 },
      { suffix: "-b", subscriptionSeconds: 10, streamSeconds: 600 },
    ],
  );
  assert.deepEqual(
    { ...UPDATE },
    { subscriptionSeconds: 120, openerSeconds: 10, updateSeconds: 30, settleMs: 2000 },
  );
  assert.equal(OPENER_SUBSCRIPTION_SECONDS, 30);
  assert.deepEqual(
    { ...SEEK },
    {
      settleMs: 3000,
      publishAfterTimeMs: 30000,
      orderingKey: "k",
      messages: 3,
      pullsPerPhase: 6,
      pullGapMs: 2000,
      seekPullGapMs: 5000,
    },
  );
});

const opens = (world) => world.events.filter((item) => item.event === "open");
const writes = (world) => world.events.filter((item) => item.event === "write");

test("every stream opener carries the cell's deadline and flow-control fields", async () => {
  const pair = await runDeadline("L1");
  assert.deepEqual(
    opens(pair.world).map((item) => item.opener),
    LEASE_PAIR.map((lease) => ({
      subscription: `projects/fireemu-oracle-idp/subscriptions/fe${RUN}-l1-sub${lease.suffix}`,
      streamAckDeadlineSeconds: lease.streamSeconds,
      maxOutstandingMessages: "1",
      maxOutstandingBytes: "1024",
    })),
  );
  const update = await runDeadline("L2");
  assert.deepEqual(opens(update.world)[0].opener, {
    subscription: `projects/fireemu-oracle-idp/subscriptions/fe${RUN}-l2-sub`,
    streamAckDeadlineSeconds: 10,
    maxOutstandingMessages: "2",
    maxOutstandingBytes: "1024",
  });
  const opener = await runDeadline("O7");
  assert.equal(opens(opener.world)[0].opener.streamAckDeadlineSeconds, 7);
});

test("every opened stream is cancelled and then disposed by the cell", async () => {
  for (const id of ["L1", "L2", "O4"]) {
    const { world } = await runDeadline(id);
    const subscriptions = opens(world).map((item) => item.opener.subscription);
    for (const name of subscriptions) {
      const mine = world.events.filter((item) => item.subscription === name);
      assert.ok(
        mine.some((item) => item.event === "cancel"),
        `${id} ${name} cancel`,
      );
      assert.ok(
        mine.some((item) => item.event === "dispose"),
        `${id} ${name} dispose`,
      );
    }
  }
});

test("L1 drops both streams before the first poll and polls from the first drop", async () => {
  const { rows, world } = await runDeadline("L1", { afterDrop: "release" });
  const cancels = world.events.filter((item) => item.event === "cancel");
  const firstPull = world.callTimes[world.calls.findIndex((call) => call.method === "Pull")];
  assert.ok(cancels.length >= 2);
  assert.ok(cancels.every((item) => EPOCH + item.at <= firstPull));
  const drop = rows.find((item) => item.event === "lease-drop");
  assert.equal(firstPull - EPOCH - drop.droppedClock, DROP_POLL_OFFSETS_MS[0]);
  const observation = row(rows, "lease-pair-observation");
  assert.equal(observation.lastPollOffsetMs, DROP_POLL_OFFSETS_MS[0]);
  const redeliveries = rows.filter((item) => item.event === "lease-redelivery");
  for (const [index, lease] of observation.leases.entries()) {
    assert.equal(lease.redeliveredSinceDeliveryMs, redeliveries[index].sinceDeliveryMs[1]);
    assert.equal(lease.redeliveredSinceDropMs, redeliveries[index].sinceDropMs[1]);
  }
});

test("L1 stops incomplete on a refused second subscription or a refused poll", async () => {
  for (const [policy, reason] of [
    [{ refuseCreate: "-sub-b" }, "second subscription setup refused"],
    [{ refusePull: "-sub-b" }, "lease poll refused"],
  ]) {
    const { result, world } = await runDeadline("L1", policy);
    assert.equal(result.complete, false, JSON.stringify(policy));
    assert.equal(result.reason, reason);
    assert.equal(result.cleanupClosed, true);
    assert.equal(world.subs.size, 0);
  }
});

test("an unbound publication stops each stream-deadline cell before any stream opens", async () => {
  for (const id of ["L1", "L2", "O2"])
    for (const publishAnswer of [
      {
        ok: false,
        code: "PERMISSION_DENIED",
        status: 403,
        body: { error: { code: 403, status: "PERMISSION_DENIED" } },
      },
      { ok: true, code: "OK", status: 200, body: { messageIds: [] } },
    ]) {
      const { result, world } = await runDeadline(id, { publishAnswer });
      assert.equal(result.complete, false, id);
      assert.equal(result.cleanupClosed, true, id);
      if (id !== "L2") assert.equal(opens(world).length, 0, id);
    }
});

test("frames without own messages are skipped while waiting for a delivery", async () => {
  for (const id of ["L1", "L2", "O6"]) {
    const { result } = await runDeadline(id, { noiseFrame: true });
    assert.equal(result.complete, true, `${id}: ${result.reason}`);
  }
  const opener = row(
    (await runDeadline("O6", { noiseFrame: true })).rows,
    "opener-lease-observation",
  );
  near(opener.redeliveryMs, 10000, 1500, "redelivery after a noise frame");
});

test("L2 waits after the update before publishing, ACKs each redelivery, and times from delivery", async () => {
  const { rows, world, result } = await runDeadline("L2");
  assert.equal(result.complete, true, result.reason);
  const update = writes(world).find((item) => item.body.streamAckDeadlineSeconds !== undefined);
  assert.deepEqual(update.body, { streamAckDeadlineSeconds: UPDATE.updateSeconds });
  const publishes = world.calls
    .map((call, index) => ({ call, at: world.callTimes[index] }))
    .filter((item) => item.call.method === "Publish");
  assert.ok(publishes[1].at - (EPOCH + update.at) >= 2000, "settle after the update");
  const acks = writes(world).filter((item) => item.body.ackIds);
  assert.equal(acks.flatMap((item) => item.body.ackIds).length, 2);
  const observation = row(rows, "update-lease-observation");
  const firstFrames = world.frames.filter((frame) => frame.ids.includes("1"));
  assert.equal(observation.firstRedeliveryMs, firstFrames[1].at - firstFrames[0].at);
});

test("L2 without a post-update delivery is incomplete", async () => {
  const { result } = await runDeadline("L2", { neverDeliver: /after-update/ });
  assert.equal(result.complete, false);
  assert.equal(result.cleanupClosed, true);
});

test("K1 acknowledges every delivery before the seek and stops when the first phase is short", async () => {
  const { world } = await runDeadline("K1");
  const seekIndex = world.calls.findIndex((call) => call.method === "Seek");
  const acked = world.calls
    .slice(0, seekIndex)
    .filter((call) => call.method === "Acknowledge")
    .flatMap((call) => call.request.ackIds);
  assert.equal(acked.length, 3);
  const short = await runDeadline("K1", { neverDeliver: /ordered2/ });
  assert.equal(short.result.complete, false);
  assert.equal(short.world.calls.filter((call) => call.method === "Seek").length, 0);
});

test("deadline category caps apply to G4 only", () => {
  assert.deepEqual(categoryCaps("G1", "opener-lease-5"), {
    create: 2,
    get: 2,
    target: 4,
    cleanupDelete: 2,
    cleanupGet: 2,
  });
  assert.deepEqual(categoryCaps("G7", "update-lease"), { resourceRead: 6, unknownDeleteRead: 6 });
});

test("the L1 poll offsets are every 3 s to 45 s, then every 30 s from 60 s to 660 s", () => {
  assert.deepEqual(
    [...DROP_POLL_OFFSETS_MS],
    [
      3, 6, 9, 12, 15, 18, 21, 24, 27, 30, 33, 36, 39, 42, 45, 60, 90, 120, 150, 180, 210, 240, 270,
      300, 330, 360, 390, 420, 450, 480, 510, 540, 570, 600, 630, 660,
    ].map((seconds) => seconds * 1000),
  );
});

test("the stream-deadline plan states its schedule, wall time and requests per recording", () => {
  const plan = makePlan(SELECTION);
  assert.deepEqual(plan.schedule, {
    order: plan.cells.map((cell) => cell.id),
    concurrentCells: [],
    concurrentWithinCell: { L1: "both leases are dropped together and polled alternately" },
    sourceRequestsPerRecording: plan.caps.sourceRequests,
    recoveryRequestsPerRecording: plan.caps.G7.requests,
    sourceWallMsPerRecording: plan.caps.sourceWallMs,
    expectedWallMsPerRecording: 1800000,
  });
  assert.equal(plan.schedule.sourceRequestsPerRecording, 232);
  assert.equal(plan.schedule.sourceWallMsPerRecording, 3060000);
});

test("each recording creates fresh names and never reuses a name inside a recording", async () => {
  const created = async (runId) => {
    const names = [];
    for (const cell of makePlan(SELECTION).cells) {
      const clock = { value: 0 },
        meter = createMeter({ now: () => clock.value, plan: makePlan(SELECTION) }),
        world = pubsubWorld({ clock });
      meter.enter(cell);
      await runCell({
        cell,
        meter,
        wire: {
          now: world.now,
          call: (call) => world.call(call),
          open: (options) => world.open({ ...options, meter }),
        },
        ledger: createLedger(),
        runId,
        journal: { write: () => {} },
        sleep: async (ms) => {
          clock.value += ms;
        },
      });
      for (const call of world.calls)
        if (call.method.startsWith("Create")) names.push(call.request.name);
    }
    return names;
  };
  const first = await created("37d8d9944543"),
    second = await created("c998f7bee30a");
  assert.equal(first.length, 27);
  assert.equal(new Set(first).size, first.length);
  assert.equal(new Set(second).size, second.length);
  assert.ok(first.every((name) => !second.includes(name)));
  assert.ok(first.every((name) => name.includes("/fe37d8d9944543-")));
});

test("the loopback endpoint override refuses every non-loopback host", async () => {
  const { loopbackEndpoint } = await import("./pubsub-observation/loopback.mjs");
  for (const host of [
    "pubsub.googleapis.com:443",
    "10.0.0.1:8085",
    "127.0.0.1",
    "127.0.0.1:8085@evil.example",
    "localhost.evil.example:80",
    "127.0.0.2:8085",
    "evil127.0.0.1:8085",
    ["127.0.0.1:8085"],
    "",
    undefined,
  ])
    assert.throws(() => loopbackEndpoint(host), /loopback-only endpoint override/, String(host));
  const seen = [];
  const endpoint = loopbackEndpoint("127.0.0.1:8085", {
    fetch: async (url) => {
      seen.push(url);
      return "ok";
    },
  });
  assert.equal(
    await endpoint.fetch("https://pubsub.googleapis.com/v1/projects/p/topics/t?x=1", {}),
    "ok",
  );
  assert.deepEqual(seen, ["http://127.0.0.1:8085/v1/projects/p/topics/t?x=1"]);
  assert.throws(() => endpoint.fetch("https://oauth2.googleapis.com/token"), /non-Pub\/Sub origin/);
  for (const host of ["localhost:1", "[::1]:2"]) assert.equal(loopbackEndpoint(host).host, host);
});

test("record and A2 modes refuse an endpoint override before admission", async () => {
  const { main } = await import("./pubsub-observation/record.mjs");
  const args = (mode) => [
    mode,
    ...["authority", "descriptor", "packet", "E", "V", "lock", "out"].flatMap((key) => [
      `--${key}`,
      `/x/${key}`,
    ]),
    "--run-id",
    "37d8d9944543",
  ];
  for (const mode of ["--record", "--a2"])
    for (const env of [
      { PUBSUB_EMULATOR_HOST: "127.0.0.1:8085" },
      { PUBSUB_EMULATOR_HOST: "" },
      { FIREEMU_PUBSUB_OBSERVATION_ENDPOINT: "127.0.0.1:8085" },
    ])
      await assert.rejects(
        main(args(mode), {
          env,
          admit: () => {
            throw new Error("admission reached");
          },
        }),
        /endpoint override refused in record mode/,
        `${mode} ${JSON.stringify(env)}`,
      );
  await assert.rejects(
    main(args("--record"), {
      env: {},
      admit: () => {
        throw new Error("admission reached");
      },
    }),
    /admission reached/,
  );
});

async function recordStreamDeadline(policy = {}) {
  const { mkdtempSync, readFileSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { EventEmitter } = await import("node:events");
  const { main } = await import("./pubsub-observation/record.mjs");
  const dir = mkdtempSync(join(tmpdir(), "stream-deadline-main-"));
  const out = join(dir, `pubsub-observation-a-${RUN}`);
  const clock = { value: 0 },
    world = pubsubWorld({ clock, policy });
  let exitCode = 0;
  try {
    const summary = await main(
      [
        "--record",
        ...["authority", "descriptor", "packet", "E", "V", "lock"].flatMap((key) => [
          `--${key}`,
          join(dir, key),
        ]),
        "--run-id",
        RUN,
        "--out",
        out,
      ],
      {
        env: {},
        admit: () => ({
          plan: makePlan(SELECTION),
          check() {},
          descriptor: { head: "0".repeat(40) },
          descriptorSha256: "d".repeat(64),
          scope: { envelopeId: "PUBSUB-STREAM-DEADLINE-TEST", packetSha256: "p".repeat(64) },
          preflightUnusedRun: () => ({ unused: true }),
        }),
        createCredentials: () => async () => "fake",
        createWire: ({ meter }) => ({
          now: world.now,
          call: (call) => world.call(call),
          open: (options) => world.open({ ...options, meter }),
          close() {},
          abortSource() {},
        }),
        sleep: async (ms) => {
          clock.value += ms;
        },
        signals: new EventEmitter(),
        setExitCode: (code) => {
          exitCode = code;
        },
      },
    );
    const written = JSON.parse(readFileSync(join(out, `summary-${RUN}.json`), "utf8"));
    return { summary, written, exitCode, world };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("record mode runs the whole stream-deadline selection and writes a complete summary", async () => {
  const { summary, written, exitCode, world } = await recordStreamDeadline();
  assert.deepEqual(written, summary);
  assert.equal(written.recordingComplete, true);
  assert.equal(written.resourcesClosed, true);
  assert.equal(exitCode, 0);
  assert.deepEqual(written.recordingDomain, {
    selection: SELECTION,
    cellIds: makePlan(SELECTION).cells.map((cell) => cell.id),
  });
  assert.equal(written.results.length, 13);
  assert.equal(world.subs.size, 0);
  assert.ok(written.meter.requests <= makePlan(SELECTION).caps.sourceRequests);
});

test("record mode stops at an incomplete K1 and reports the recording incomplete", async () => {
  const { written, exitCode } = await recordStreamDeadline({ seek: "unimplemented" });
  assert.equal(written.recordingComplete, false);
  assert.equal(written.resourcesClosed, true);
  assert.equal(exitCode, 2);
  assert.equal(written.results.at(-1).cellId, "K1");
});
