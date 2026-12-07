import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { EventEmitter } from "node:events";
import test from "node:test";
import grpc from "@grpc/grpc-js";
import { protos } from "@google-cloud/pubsub";
import { makePlan, validatePlan, categoryCaps } from "./pubsub-observation/plan.mjs";
import { createMeter } from "./pubsub-observation/meter.mjs";
import { createLedger } from "./pubsub-observation/ledger.mjs";
import { runCell } from "./pubsub-observation/scenarios.mjs";
import { SOURCE_FILES } from "./pubsub-observation/admission.mjs";
import { openStream } from "./pubsub-observation/stream.mjs";
import { createWire } from "./pubsub-observation/wire.mjs";
import {
  OPEN_STREAM_GROUPS,
  OPEN_STREAM_LIMITS,
  OPEN_STREAM_VARIANT,
  openStreamCategoryCaps,
  streamLabels,
} from "./pubsub-observation/open-stream.mjs";

const RUN = "123456abcdef";
const EPOCH = Date.parse("2026-12-07T00:00:00Z");
const SELECTION = "open-stream-redelivery";

// Virtual time for concurrent tasks: every wait registers a timer; the pump lets all promise work
// settle, then moves the clock to the earliest timer.
function virtualClock() {
  const clock = { value: 0, timers: [] };
  let sequence = 0;
  clock.sleep = (ms) =>
    new Promise((resolve) =>
      clock.timers.push({ at: clock.value + Math.max(0, ms), resolve, sequence: sequence++ }),
    );
  clock.run = async (promise) => {
    const outcome = { done: false, value: undefined, failure: undefined };
    promise.then(
      (result) => {
        outcome.done = true;
        outcome.value = result;
      },
      (error) => {
        outcome.done = true;
        outcome.failure = error;
      },
    );
    for (let idle = 0; ;) {
      await new Promise((resolve) => setImmediate(resolve));
      if (outcome.done) break;
      if (!clock.timers.length) {
        if (++idle > 50) throw new Error("virtual clock deadlock");
        continue;
      }
      idle = 0;
      clock.timers.sort((a, b) => a.at - b.at || a.sequence - b.sequence);
      const timer = clock.timers.shift();
      clock.value = Math.max(clock.value, timer.at);
      timer.resolve();
    }
    if (outcome.failure) throw outcome.failure;
    return outcome.value;
  };
  return clock;
}

// One message per subscription. The policy says how the service answers; each test checks that the
// recorder reports what this world did.
//   redeliveryMs({ group, n, openerSeconds, subscriptionSeconds }): delay of the n-th redelivery
//     after the previous delivery on the open stream, or null for none (default: the stream
//     deadline clamped to 10..600, as fireemu does);
//   cutMs(label): when the service ends the stream with `cutCode` after the open, or null;
//   visibleAfterCutMs(label): when unary Pull sees the message after a cut, or null for never;
//   cutSinceDeliveryMs(label): the same, timed from the stream's first delivery;
//   ambiguousCreate: a subscription name suffix whose create succeeds but answers 503 (unknown);
//   localEndMs(label): when the stream stops answering without a status (a local end), or null;
//   selfCancelMs(label): when the stream cancels itself (its window timer, a frame or metadata cap)
//     and then reads the client's own code 1 status, or null;
//   foreignFrameMs(label): when the stream carries one frame of another message, or null;
//   noDelivery: labels whose stream never delivers; deliveryAttempt: send deliveryAttempt n+1;
//   refusePull: true, or a label predicate, for a refused unary Pull;
//   pullLatencyMs: extra time before every unary Pull's reply (the answer is read at the reply);
//   foreignEveryMs: a frame of another message every so often on every stream, or null.
function streamWorld({ clock, policy = {} }) {
  const {
    redeliveryMs = ({ openerSeconds }) => Math.min(600, Math.max(10, openerSeconds)) * 1000,
    cutMs = () => null,
    cutSinceDeliveryMs = () => null,
    localEndMs = () => null,
    ambiguousCreate = null,
    selfCancelMs = () => null,
    foreignFrameMs = () => null,
    cutCode = 14,
    visibleAfterCutMs = () => 5000,
    noDelivery = new Set(),
    deliveryAttempt = false,
    refuseCreate = null,
    refusePull = false,
    publishIds = ["m1"],
    pullLatencyMs = 0,
    foreignEveryMs = null,
  } = policy;
  const topics = new Set(),
    subs = new Map(),
    calls = [],
    events = [];
  let published = null;
  const groupOf = (name) => name.match(/-w1-([a-e])[1-3]-sub$/)?.[1];
  const labelOf = (name) => name.match(/-w1-([a-e][1-3])-sub$/)?.[1];
  const ok = (body = {}) => ({ ok: true, code: "OK", status: 200, body });
  const world = {
    calls,
    events,
    subs,
    now: () => EPOCH + clock.value,
    async call(call) {
      calls.push({ ...call, at: clock.value });
      await clock.sleep(call.method.startsWith("Create") ? 2000 : 700);
      if (call.method === "Pull") await clock.sleep(pullLatencyMs);
      const { method, request } = call;
      const missing = {
        ok: false,
        code: "NOT_FOUND",
        status: 404,
        body: { error: { status: "NOT_FOUND" } },
      };
      if (method === "CreateTopic") {
        topics.add(request.name);
        return ok({ name: request.name });
      }
      if (method === "CreateSubscription") {
        if (refuseCreate && request.name.endsWith(refuseCreate))
          return {
            ok: false,
            code: "PERMISSION_DENIED",
            status: 403,
            body: { error: { code: 403, status: "PERMISSION_DENIED" } },
          };
        subs.set(request.name, { ...request, visibleAt: null, pulled: false });
        if (ambiguousCreate && request.name.endsWith(ambiguousCreate))
          return { ok: false, unknown: true, code: "UNAVAILABLE", status: 503, body: {} };
        return ok({ ...request });
      }
      if (method === "GetTopic")
        return topics.has(request.name) ? ok({ name: request.name }) : missing;
      if (method === "GetSubscription") {
        const sub = subs.get(request.name);
        if (!sub) return missing;
        const { visibleAt: _v, pulled: _p, ...body } = sub;
        return ok(body);
      }
      if (method === "DeleteTopic") {
        topics.delete(request.name);
        return ok();
      }
      if (method === "DeleteSubscription") {
        subs.delete(request.name);
        return ok();
      }
      if (method === "Publish") {
        published = {
          id: "m1",
          data: request.messages[0].data,
          at: clock.value,
          publishTime: new Date(EPOCH + clock.value).toISOString(),
        };
        return ok({ messageIds: publishIds });
      }
      if (method === "Pull") {
        if (refusePull === true || (refusePull && refusePull(labelOf(request.subscription))))
          return {
            ok: false,
            code: "PERMISSION_DENIED",
            status: 403,
            body: { error: { code: 403, status: "PERMISSION_DENIED" } },
          };
        const sub = subs.get(request.subscription);
        if (sub.visibleAt !== null && sub.visibleAt <= clock.value && !sub.pulled) {
          sub.pulled = true;
          return ok({
            receivedMessages: [
              {
                ackId: "pull-ack",
                message: {
                  messageId: published.id,
                  data: published.data,
                  publishTime: published.publishTime,
                },
              },
            ],
          });
        }
        return ok();
      }
      throw new Error(`unmodelled ${method}`);
    },
    async open({ opener, meter, label, windowMs }) {
      meter.start("stream", "streams");
      meter.frame("out", 16);
      await clock.sleep(100);
      const openedAt = clock.value;
      const sub = subs.get(opener.subscription);
      const name = labelOf(opener.subscription);
      events.push({ event: "open", at: openedAt, opener, label, windowMs });
      const cut = cutMs(name),
        cutAfterDelivery = cutSinceDeliveryMs(name),
        localEnd = localEndMs(name),
        selfCancel = selfCancelMs(name),
        foreign = foreignFrameMs(name);
      const self = {
        terminal: null,
        cancelled: false,
        localEnded: false,
        foreignSent: false,
        deliveries: 0,
        first: null,
        last: null,
        lastForeign: null,
      };
      // As the real stream: a frame the meter refuses ends the stream locally, without a status.
      const frameIn = () => {
        try {
          meter.frame("in", 64);
          return true;
        } catch {
          self.localEnded = true;
          events.push({ event: "frame-refused", at: clock.value, label: name });
          return false;
        }
      };
      const nextDue = () => {
        if (!published || noDelivery.has(name)) return Infinity;
        if (self.deliveries === 0) return Math.max(openedAt, published.at) + 1000;
        const delay = redeliveryMs({
          group: groupOf(opener.subscription),
          n: self.deliveries,
          openerSeconds: opener.streamAckDeadlineSeconds,
          subscriptionSeconds: sub.ackDeadlineSeconds,
        });
        return delay === null ? Infinity : self.last + delay;
      };
      const stream = {
        startedClock: openedAt - 50,
        async next(timeoutMs = 90000) {
          if (self.cancelled || self.terminal || self.localEnded) return null;
          const limit = clock.value + timeoutMs,
            cutAt =
              cut !== null
                ? openedAt + cut
                : cutAfterDelivery !== null && self.first !== null
                  ? self.first + cutAfterDelivery
                  : Infinity,
            endAt = localEnd === null ? Infinity : openedAt + localEnd,
            selfCancelAt = selfCancel === null ? Infinity : openedAt + selfCancel,
            foreignAt =
              foreign !== null && !self.foreignSent
                ? openedAt + foreign
                : foreignEveryMs !== null
                  ? (self.lastForeign ?? openedAt) + foreignEveryMs
                  : Infinity,
            due = nextDue(),
            at = Math.min(limit, cutAt, endAt, selfCancelAt, foreignAt, due);
          await clock.sleep(at - clock.value);
          if (self.cancelled) return null;
          if (at === selfCancelAt) {
            self.cancelled = true;
            self.cancelReason = "window-end";
            self.terminal = { code: 1 };
            events.push({ event: "self-cancel", at: clock.value, label: name });
            return null;
          }
          if (at === endAt) {
            self.localEnded = true;
            events.push({ event: "local-end", at: clock.value, label: name });
            return null;
          }
          if (at === foreignAt) {
            self.foreignSent = true;
            self.lastForeign = clock.value;
            if (!frameIn()) return null;
            return {
              receivedMessages: [
                { ackId: `ack-${name}-other`, message: { messageId: "m-other", data: "eA==" } },
              ],
            };
          }
          if (at === cutAt) {
            self.terminal = { code: cutCode };
            events.push({ event: "cut", at: clock.value, label: name });
            const visible = visibleAfterCutMs(name);
            if (visible !== null) sub.visibleAt = clock.value + visible;
            return null;
          }
          if (at !== due) return null;
          if (!frameIn()) return null;
          self.deliveries++;
          self.first ??= clock.value;
          self.last = clock.value;
          events.push({ event: "deliver", at: clock.value, label: name, n: self.deliveries });
          return {
            receivedMessages: [
              {
                ackId: `ack-${name}-${self.deliveries}`,
                message: {
                  messageId: published.id,
                  data: published.data,
                  publishTime: published.publishTime,
                },
                ...(deliveryAttempt ? { deliveryAttempt: self.deliveries } : {}),
              },
            ],
          };
        },
        write(body) {
          events.push({ event: "write", at: clock.value, label: name, body });
          throw new Error("the open-stream cell never writes after the opener");
        },
        cancel(reason) {
          if (!self.cancelled) {
            events.push({ event: "cancel", at: clock.value, label: name, reason });
            self.cancelReason = reason;
          }
          self.cancelled = true;
        },
        localCancelReason: () => self.cancelReason ?? null,
        dispose() {
          events.push({ event: "dispose", at: clock.value, label: name });
          self.cancelled = true;
        },
        state: () => ({
          terminal: self.terminal,
          inboundEnded: Boolean(self.terminal),
          incomplete: Boolean(self.terminal),
          windowExpired: false,
        }),
      };
      return stream;
    },
  };
  return world;
}

// metered: every unary request is counted against the plan's category caps, as the real wire does.
async function runOpenStream(policy = {}, { metered = false } = {}) {
  const clock = virtualClock(),
    plan = makePlan(SELECTION),
    meter = createMeter({ now: () => clock.value, plan }),
    cell = plan.cells[0],
    world = streamWorld({ clock, policy }),
    rows = [];
  meter.enter(cell);
  const result = await clock.run(
    runCell({
      cell,
      meter,
      wire: {
        now: world.now,
        call: (call) => {
          if (metered) meter.start(call.category, call.transport);
          return world.call(call);
        },
        open: (options) => world.open({ ...options, meter }),
      },
      ledger: createLedger(),
      runId: RUN,
      journal: { write: (row) => rows.push(row) },
      sleep: (ms) => clock.sleep(ms),
    }),
  );
  return { result, rows, world, clock, meter };
}
const observations = (rows) => rows.filter((row) => row.event === "open-stream-observation");
const byStream = (rows) => Object.fromEntries(observations(rows).map((row) => [row.stream, row]));

test("existing selections keep their plans byte for byte", () => {
  const pinned = {
    full: "c6c1b553dd73928b19f9af08022334a2daa071ff548ad5dca74d826af70cf231",
    "s10-diagnostic": "c012a525d7ea591eabbb34a1dc20179e1c93d6ecaeda65431187895872ee8888",
    residual: "a5a503404ac1f2cf78e063491f30e790153878f91d550c53b383f2899711a0bb",
    "valid-stream-gap": "d8795f8a9cd428c0f08136f50c8c46e9253b1b7a6680282365a841a07ab50a64",
    "invalid-path-gap": "2a23a4fff81e53c90e16ccbcc2a66e25324492138352138f83b63c83667c199f",
    "s03-terminal-pair": "bd45e8f2012646712510cea9861f67a8704b9430e40e7f48ca71c599b90ec7fe",
    "closure-mandatory-gap": "8101066a324e88ecd63fe1d5f9be8fbf62cbcafe7af84a7e12335583f28d47a8",
    "closure-targeted-first-complement":
      "878d5df6f5202d557622f34cd2e408e8f51fc200cb486f138e39c847e9355f48",
    "closure-targeted-independent-second":
      "6af88b64b62bbfa2fe7583b38d42ace510b70eb4c4cba576c2d405d94bc4d110",
    "stream-deadline": "b43e4f6a7a5d8aec6681a0419a2fa142222208490a09c00306599f483f1798da",
  };
  for (const [selection, digest] of Object.entries(pinned))
    assert.equal(
      createHash("sha256")
        .update(JSON.stringify(makePlan(selection)))
        .digest("hex"),
      digest,
      selection,
    );
});

test("the open-stream selection is one G4 cell whose ceilings are its category caps", () => {
  const plan = validatePlan(makePlan(SELECTION));
  assert.equal(plan.selection, SELECTION);
  assert.deepEqual(plan.groups, ["G4", "G7"]);
  assert.deepEqual(plan.cells, [
    {
      id: "W1",
      group: "G4",
      transport: "rest",
      variant: OPEN_STREAM_VARIANT,
      reserve: false,
      cellMs: 600000,
    },
  ]);
  const caps = categoryCaps("G4", OPEN_STREAM_VARIANT);
  assert.deepEqual(caps, openStreamCategoryCaps(OPEN_STREAM_VARIANT));
  assert.deepEqual(caps, {
    create: 16,
    get: 16,
    publish: 1,
    stream: 15,
    target: 96,
    cleanupDelete: 16,
    cleanupGet: 17,
  });
  const sum = Object.values(caps).reduce((a, b) => a + b, 0);
  assert.equal(sum, 177);
  assert.deepEqual(plan.caps.G4, {
    requests: 177,
    rest: 162,
    grpc: 0,
    streams: 15,
    cellMs: 180000,
  });
  assert.equal(plan.caps.G1.requests, 0);
  assert.equal(plan.caps.sourceRequests, 177);
  assert.equal(plan.caps.totalRequests, 191);
  assert.ok(plan.caps.totalRequests < 250);
  assert.equal(plan.caps.framesPerCell, 150);
  assert.equal(plan.caps.framesIn, 150);
  assert.equal(plan.caps.framesOut, 15);
  assert.deepEqual(plan.frameBudget, {
    streams: 15,
    ownFramesPerStream: 8,
    spareFramesPerStream: 2,
    inbound: 150,
    outbound: 15,
    derivation:
      "inbound 15 streams x (1 delivery + 7 redeliveries + 2 frames without an own message) = 150; outbound 15 openers and nothing else",
  });
  assert.equal(plan.caps.smallPublishes, 1);
  assert.equal(plan.caps.largePublishes, 0);
  assert.equal(plan.caps.sourceWallMs, 600000);
  assert.equal(plan.streamWindowMs, OPEN_STREAM_LIMITS.streamWindowMs);
  assert.deepEqual(plan.schedule, {
    order: ["W1"],
    concurrentCells: [],
    concurrentWithinCell: {
      W1: "15 streams on 15 subscriptions of one topic, all opened (opener written) before the one publication and then observed together",
    },
    sourceRequestsPerRecording: 177,
    recoveryRequestsPerRecording: 14,
    sourceWallMsPerRecording: 600000,
    expectedWallMsPerRecording: 480000,
  });
  assert.equal(categoryCaps("G1", OPEN_STREAM_VARIANT).stream, undefined);
});

test("the conditions and limits are the ones the packet states", () => {
  assert.deepEqual(
    OPEN_STREAM_GROUPS.map((g) => [
      g.key,
      g.subscriptionSeconds,
      g.openerSeconds,
      g.maxOutstandingMessages,
    ]),
    [
      ["a", 10, 10, "1"],
      ["b", 60, 10, "1"],
      ["c", 10, 60, "1"],
      ["d", 10, 120, "1"],
      ["e", 30, 10, "10"],
    ],
  );
  assert.deepEqual(streamLabels(), [
    "a1",
    "a2",
    "a3",
    "b1",
    "b2",
    "b3",
    "c1",
    "c2",
    "c3",
    "d1",
    "d2",
    "d3",
    "e1",
    "e2",
    "e3",
  ]);
  assert.deepEqual(OPEN_STREAM_LIMITS, {
    deliveryWaitMs: 30000,
    windowAfterDeliveryMs: 240000,
    streamWindowMs: 275000,
    maxRedeliveries: 7,
    pollIntervalMs: 10000,
    pullCap: 96,
    spareFramesPerStream: 2,
  });
});

test("the open-stream module is a pinned recorder source", () => {
  assert.ok(SOURCE_FILES.includes("conformance/src/pubsub-observation/open-stream.mjs"));
});

test("the meter keeps six frames a cell unless the plan declares another cap", () => {
  const meterFor = (selection, cellId) => {
    const plan = makePlan(selection);
    const meter = createMeter({ now: () => 0, plan });
    meter.enter(plan.cells.find((cell) => cell.id === cellId));
    return meter;
  };
  const old = meterFor("stream-deadline", "O1");
  for (let i = 0; i < 6; i++) old.frame("in", 1);
  assert.throws(() => old.frame("in", 1), /frame cap exhausted/);
  const wide = meterFor(SELECTION, "W1");
  for (let i = 0; i < 150; i++) wide.frame("in", 1);
  assert.throws(() => wide.frame("in", 1), /frame cap exhausted/);
  // Outbound: the fifteen openers and nothing more.
  for (let i = 0; i < 15; i++) wide.frame("out", 1);
  assert.throws(() => wide.frame("out", 1), /frame cap exhausted/);
});

test("every stream has its own subscription of one topic, created and read before any stream opens", async () => {
  const { result, world } = await runOpenStream();
  assert.equal(result.complete, true, result.reason);
  assert.equal(result.cleanupClosed, true);
  const creates = world.calls.filter((c) => c.method.startsWith("Create"));
  assert.equal(creates.length, 16);
  assert.equal(creates[0].request.name, `projects/fireemu-oracle-idp/topics/fe${RUN}-w1-topic`);
  const subs = creates.slice(1).map((c) => c.request);
  assert.deepEqual(
    subs.map((s) => s.name),
    streamLabels().map(
      (label) => `projects/fireemu-oracle-idp/subscriptions/fe${RUN}-w1-${label}-sub`,
    ),
  );
  for (const s of subs) {
    const group = OPEN_STREAM_GROUPS.find((g) => g.key === s.name.match(/-w1-([a-e])\d-sub$/)[1]);
    assert.equal(s.ackDeadlineSeconds, group.subscriptionSeconds);
    assert.equal(s.topic, creates[0].request.name);
  }
  const firstOpen = world.events.find((e) => e.event === "open").at;
  const reads = world.calls.filter((c) => c.method.startsWith("Get") && c.category === "get");
  assert.equal(reads.length, 16);
  assert.ok(reads.every((c) => c.at < firstOpen));
  const publishes = world.calls.filter((c) => c.method === "Publish");
  assert.equal(publishes.length, 1);
  assert.ok(publishes.at(0).at >= world.events.findLast((e) => e.event === "open").at);
});

test("each opener carries its condition, the stream label and the long window, and nothing is written after it", async () => {
  const { world } = await runOpenStream();
  const opens = world.events.filter((e) => e.event === "open");
  assert.equal(opens.length, 15);
  for (const open of opens) {
    const group = OPEN_STREAM_GROUPS.find((g) => g.key === open.label[0]);
    assert.deepEqual(open.opener, {
      subscription: `projects/fireemu-oracle-idp/subscriptions/fe${RUN}-w1-${open.label}-sub`,
      streamAckDeadlineSeconds: group.openerSeconds,
      maxOutstandingMessages: group.maxOutstandingMessages,
      maxOutstandingBytes: "1024",
    });
    assert.equal(open.windowMs, OPEN_STREAM_LIMITS.streamWindowMs);
  }
  assert.equal(world.events.filter((e) => e.event === "write").length, 0);
});

test("a stream records every redelivery until 240 s after delivery, then the cell cancels it unacknowledged", async () => {
  // A fixed 65 s period, whatever the deadlines.
  const { result, rows, world } = await runOpenStream({ redeliveryMs: () => 65000 });
  assert.equal(result.complete, true, result.reason);
  const seen = byStream(rows);
  assert.equal(Object.keys(seen).length, 15);
  for (const label of streamLabels()) {
    const row = seen[label];
    assert.equal(row.delivered, true);
    assert.deepEqual(row.redeliveriesSinceDeliveryMs, [65000, 130000, 195000]);
    assert.equal(row.end.kind, "window");
    assert.equal(row.end.code, null);
    assert.equal(row.afterDrop, null);
    const cancel = world.events.find((e) => e.event === "cancel" && e.label === label);
    assert.equal(cancel.reason, "unacked-owned-delivery");
    assert.equal(cancel.at - (row.deliveredAt - EPOCH), 240000);
  }
  assert.equal(world.calls.filter((c) => c.method === "Pull").length, 0);
  assert.equal(world.calls.filter((c) => c.method === "Acknowledge").length, 0);
});

test("the streams are observed together: the cell takes one window, not fifteen", async () => {
  const { result, clock } = await runOpenStream({ redeliveryMs: () => null });
  assert.equal(result.complete, true, result.reason);
  // Setup: 16 creates and 16 reads, 15 opens and one publish; one 240 s window; cleanup.
  assert.ok(
    clock.value < 16 * 2000 + 16 * 700 + 15 * 100 + 700 + 1000 + 240000 + 32 * 700 + 5000,
    `${clock.value}`,
  );
});

test("a stream stops at the seventh redelivery and says so", async () => {
  const { rows, world } = await runOpenStream();
  const a1 = byStream(rows).a1;
  assert.deepEqual(
    a1.redeliveriesSinceDeliveryMs,
    [10000, 20000, 30000, 40000, 50000, 60000, 70000],
  );
  assert.equal(a1.end.kind, "redelivery-cap");
  const d1 = byStream(rows).d1;
  assert.deepEqual(d1.redeliveriesSinceDeliveryMs, [120000, 240000]);
  assert.equal(d1.end.kind, "window");
  assert.equal(world.events.filter((e) => e.event === "deliver" && e.label === "a1").length, 8);
});

test("deliveryAttempt is kept when the service sends it and null otherwise", async () => {
  const withAttempt = byStream(
    (await runOpenStream({ deliveryAttempt: true, redeliveryMs: () => 100000 })).rows,
  );
  assert.deepEqual(withAttempt.b2.deliveryAttempts, [1, 2, 3]);
  const without = byStream((await runOpenStream({ redeliveryMs: () => 100000 })).rows);
  assert.deepEqual(without.b2.deliveryAttempts, [null, null, null]);
});

test("a stream the service ends early is read with unary Pull every 10 s until the message is visible", async () => {
  const { result, rows, world } = await runOpenStream({
    redeliveryMs: () => null,
    cutMs: (label) => (label === "c2" ? 80000 : null),
    visibleAfterCutMs: () => 25000,
  });
  assert.equal(result.complete, true, result.reason);
  const c2 = byStream(rows).c2;
  assert.equal(c2.end.kind, "server");
  assert.equal(c2.end.code, 14);
  const cutSinceDelivery = c2.end.sinceDeliveryMs;
  assert.ok(cutSinceDelivery > 70000 && cutSinceDelivery < 80000, `${cutSinceDelivery}`);
  const pulls = world.calls.filter((c) => c.method === "Pull");
  assert.ok(pulls.every((c) => c.request.subscription.endsWith("-w1-c2-sub")));
  assert.deepEqual(pulls[0].request, {
    subscription: `projects/fireemu-oracle-idp/subscriptions/fe${RUN}-w1-c2-sub`,
    maxMessages: 1,
    returnImmediately: true,
  });
  assert.deepEqual(
    c2.afterDrop.pulls.map((pull) => pull.hit),
    [false, false, false, true],
  );
  for (const pull of c2.afterDrop.pulls) assert.equal(pull.replyMs - pull.dispatchMs, 700);
  for (let i = 1; i < pulls.length; i++) assert.equal(pulls[i].at - pulls[i - 1].at, 10000);
  assert.equal(pulls.length, 4);
  assert.equal(c2.afterDrop.polls, 4);
  assert.equal(c2.afterDrop.pullCapReached, false);
  // The bracket is the last empty dispatch (cut + 20 s) to the reply that held the message
  // (dispatched at cut + 30 s, answered 0.7 s later).
  assert.equal(c2.afterDrop.cutSinceDeliveryMs, cutSinceDelivery);
  assert.equal(c2.afterDrop.visibleAfterMs - cutSinceDelivery, 20000);
  assert.equal(c2.afterDrop.visibleByMs - c2.afterDrop.visibleAfterMs, 10700);
  // Only the cut stream polls; the others stay on their streams.
  assert.equal(byStream(rows).c1.afterDrop, null);
  assert.equal(world.events.filter((e) => e.event === "open" && e.label === "c2").length, 1);
});

test("polling after a cut stops at the window end when the message never shows", async () => {
  const { result, rows, world } = await runOpenStream({
    redeliveryMs: () => null,
    cutMs: (label) => (label === "e1" ? 200000 : null),
    visibleAfterCutMs: () => null,
  });
  assert.equal(result.complete, true, result.reason);
  const e1 = byStream(rows).e1;
  assert.equal(e1.afterDrop.visibleByMs, null);
  const pulls = world.calls.filter((c) => c.method === "Pull");
  const delivered = e1.deliveredAt - EPOCH;
  assert.ok(pulls.every((c) => c.at < delivered + 240000));
  assert.ok(pulls.length >= 3 && pulls.length <= 5, `${pulls.length}`);
  // No wait past the window end: cleanup starts when the last watch ends.
  const lastWindowEnd = Math.max(...observations(rows).map((row) => row.receivesMs[0] + 240000));
  assert.equal(world.calls.find((c) => c.category.startsWith("cleanup")).at, lastWindowEnd);
});

test("no Pull is sent after the window end, even when a slow Pull answers after it", async () => {
  const { result, rows, world } = await runOpenStream({
    redeliveryMs: () => null,
    cutMs: (label) => (label === "e1" ? 200000 : null),
    visibleAfterCutMs: () => null,
    pullLatencyMs: 25000,
  });
  assert.equal(result.complete, true, result.reason);
  const until = byStream(rows).e1.receivesMs[0] + 240000;
  const pulls = world.calls.filter((c) => c.method === "Pull");
  assert.ok(pulls.length >= 2);
  assert.ok(pulls.every((c) => c.at < until));
  // The last Pull's reply came after the window end; nothing followed it.
  const last = byStream(rows).e1.afterDrop.pulls.at(-1);
  assert.ok(last.replyMs > until, `${last.replyMs} ${until}`);
});

test("the cut streams share the 96-Pull cap and the cap is reported", async () => {
  const { result, rows, world } = await runOpenStream({
    redeliveryMs: () => null,
    cutMs: () => 20000,
    visibleAfterCutMs: () => null,
  });
  assert.equal(result.complete, true, result.reason);
  assert.equal(world.calls.filter((c) => c.method === "Pull").length, 96);
  const capped = observations(rows).filter((row) => row.afterDrop?.pullCapReached);
  assert.ok(capped.length > 0);
  assert.equal(
    observations(rows).reduce((n, row) => n + row.afterDrop.polls, 0),
    96,
  );
});

test("a refused after-drop Pull stops the cell incomplete and cleans up", async () => {
  const { result, world } = await runOpenStream({
    redeliveryMs: () => null,
    cutMs: (label) => (label === "a1" ? 30000 : null),
    refusePull: true,
  });
  assert.equal(result.complete, false);
  assert.equal(result.cleanupClosed, true);
  assert.equal(world.subs.size, 0);
});

test("a stream without a delivery makes the cell incomplete but still records every stream", async () => {
  const { result, rows } = await runOpenStream({
    noDelivery: new Set(["b3"]),
    redeliveryMs: () => null,
  });
  assert.equal(result.complete, false);
  assert.match(result.reason, /delivery not observed/);
  assert.equal(observations(rows).length, 15);
  assert.equal(byStream(rows).b3.delivered, false);
  assert.equal(byStream(rows).b3.redeliveriesSinceDeliveryMs, null);
});

test("a refused subscription stops the cell before any stream opens", async () => {
  const { result, world } = await runOpenStream({ refuseCreate: "-w1-c1-sub" });
  assert.equal(result.complete, false);
  assert.match(result.reason, /subscription setup refused/);
  assert.equal(
    world.calls.filter((c) => c.method === "GetSubscription" && c.category === "get").length,
    0,
  );
  assert.equal(world.events.filter((e) => e.event === "open").length, 0);
  assert.equal(result.cleanupClosed, true);
});

test("every opened stream is cancelled and disposed by the cell", async () => {
  const { world } = await runOpenStream({
    redeliveryMs: () => null,
    cutMs: (l) => (l === "a2" ? 1000 : null),
  });
  for (const label of streamLabels())
    assert.ok(
      world.events.some((e) => e.event === "dispose" && e.label === label),
      label,
    );
});

// The real stream adapter: window length, label and the unchanged default.
// The stream is disposed after the test even when an assertion fails, so no window timer is left.
async function realStream(t, { windowMs, label, remaining = 400000 } = {}) {
  const rpc = new EventEmitter(),
    rows = [],
    before = performance.now();
  let deadline = null;
  rpc.write = () => true;
  rpc.end = () => {};
  rpc.cancel = () => {};
  const stream = await openStream({
    meter: { start() {}, frame() {}, clock: () => performance.now(), remaining: () => remaining },
    client: {
      makeBidiStreamRequest: (_path, _s, _d, _m, options) => {
        deadline = options.deadline;
        return rpc;
      },
    },
    credential: async () => "offline-dummy",
    journal: { write: (row) => rows.push(row), frame: (_raw, row) => rows.push(row) },
    runId: "abcdef123456",
    cellId: "W1",
    opener: {
      subscription: "projects/fireemu-oracle-idp/subscriptions/feabcdef123456-w1-a1-sub",
      streamAckDeadlineSeconds: 10,
      maxOutstandingMessages: "1",
      maxOutstandingBytes: "1024",
    },
    ...(windowMs ? { windowMs } : {}),
    ...(label ? { label } : {}),
  });
  rpc.emit("data", Buffer.from(protos.google.pubsub.v1.StreamingPullResponse.encode({}).finish()));
  rpc.emit("metadata", new grpc.Metadata());
  t.after(() => stream.dispose());
  return { stream, rows, deadline, before, after: performance.now() };
}

test("openStream keeps the 90 s window and unlabelled rows by default", async (t) => {
  const { stream, rows } = await realStream(t);
  assert.equal(stream.state().windowMs, 90000);
  assert.equal(stream.state().incomplete, false);
  assert.equal(rows.find((r) => r.event === "stream-dispatch").requestedWindowMs, 90000);
  assert.ok(rows.every((r) => !("stream" in r)));
});

test("openStream names the client's own cancel reason and keeps it out of state()", async (t) => {
  const { stream } = await realStream(t, { label: "a1" });
  assert.equal(stream.localCancelReason(), null);
  stream.cancel("frame-overflow-or-decode");
  assert.equal(stream.localCancelReason(), "frame-overflow-or-decode");
  stream.cancel("window-end");
  assert.equal(stream.localCancelReason(), "frame-overflow-or-decode");
  assert.equal("localCancelReason" in stream.state(), false);
  assert.equal("cancelReason" in stream.state(), false);
});

test("openStream takes a longer window and labels every row of the stream", async (t) => {
  const { stream, rows, before, after } = await realStream(t, { windowMs: 275000, label: "c3" });
  // The dispatch on the meter clock, so rows' elapsedMs map onto the cell's one clock.
  assert.ok(
    stream.startedClock >= before && stream.startedClock <= after,
    `${stream.startedClock}`,
  );
  assert.equal(stream.state().windowMs, 275000);
  assert.equal(stream.state().incomplete, false);
  assert.equal(rows.find((r) => r.event === "stream-dispatch").requestedWindowMs, 275000);
  assert.equal(rows.find((r) => r.event === "stream-open-local").windowMs, 275000);
  for (const r of rows) assert.equal(r.stream, "c3", r.event);
});

test("a window clipped by the cell's remaining time is incomplete against the requested one", async (t) => {
  const { stream } = await realStream(t, { windowMs: 275000, remaining: 200000 });
  assert.equal(stream.state().windowMs, 199999);
  assert.equal(stream.state().incomplete, true);
});

async function recordOpenStream(policy = {}, onSignals) {
  const { mkdtempSync, readFileSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { main } = await import("./pubsub-observation/record.mjs");
  const dir = mkdtempSync(join(tmpdir(), "open-stream-main-"));
  const out = join(dir, `pubsub-observation-a-${RUN}`);
  const clock = virtualClock(),
    world = streamWorld({ clock, policy }),
    signals = new EventEmitter();
  let exitCode = 0;
  try {
    const run = main(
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
          scope: { envelopeId: "PUBSUB-OPEN-STREAM-TEST", packetSha256: "p".repeat(64) },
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
        sleep: (ms) => clock.sleep(ms),
        signals,
        setExitCode: (code) => {
          exitCode = code;
        },
      },
    );
    onSignals?.(signals, clock, world);
    const summary = await clock.run(run);
    const written = JSON.parse(readFileSync(join(out, `summary-${RUN}.json`), "utf8"));
    const capture = readFileSync(join(out, `capture-${RUN}.jsonl`), "utf8")
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line));
    return { summary, written, exitCode, world, capture };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("record mode runs the open-stream selection and writes a complete summary", async () => {
  const { written, exitCode, world, capture } = await recordOpenStream({
    redeliveryMs: () => 65000,
  });
  assert.equal(written.recordingComplete, true);
  assert.equal(written.resourcesClosed, true);
  assert.equal(exitCode, 0);
  assert.deepEqual(written.recordingDomain, { selection: SELECTION, cellIds: ["W1"] });
  assert.equal(world.subs.size, 0);
  assert.ok(written.meter.requests <= 176);
  assert.equal(capture.filter((r) => r.event === "open-stream-observation").length, 15);
});

test("a signal during the window cancels every open stream", async () => {
  const { written, world } = await recordOpenStream(
    { redeliveryMs: () => null },
    (signals, clock) => {
      const fire = async () => {
        while (clock.value < 120000) await clock.sleep(1000);
        signals.emit("SIGTERM");
      };
      fire();
    },
  );
  assert.equal(written.signalled, true);
  assert.equal(written.recordingComplete, false);
  const cancelled = new Set(world.events.filter((e) => e.event === "cancel").map((e) => e.label));
  assert.equal(cancelled.size, 15);
  assert.ok(
    world.events.filter((e) => e.event === "cancel").every((e) => e.at <= 120000 + 1000),
    "every stream is cancelled at the signal",
  );
  assert.equal(world.subs.size, 0);
});

test("record and A2 modes refuse an endpoint override for the open-stream selection before admission", async () => {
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
      { FIREEMU_PUBSUB_OBSERVATION_ENDPOINT: "127.0.0.1:8085" },
    ])
      await assert.rejects(
        main(args(mode), {
          env,
          admit: () => ({ plan: makePlan(SELECTION) }),
        }),
        /endpoint override refused in record mode/,
      );
});

// The pairwise table of the coverage ledger (condition of the watched stream, redeliveries before
// its end, how it ends, the after-drop answer, whether the service sends deliveryAttempt).
const PAIRWISE = `
a	none	window	na	absent
c	several	server14	visible	present
e	cap	window	na	present
d	one	serverOther	never	absent
b	several	serverOther	visible	absent
e	none	server14	never	present
e	several	serverOther	never	absent
c	one	window	na	absent
d	cap	window	na	present
d	several	server14	visible	absent
a	cap	window	na	present
b	cap	window	na	present
a	one	server14	visible	present
c	none	serverOther	never	present
d	none	server14	visible	present
b	none	server14	never	present
b	one	serverOther	never	absent
e	one	server14	visible	present
a	several	window	na	absent
c	cap	window	na	absent
a	several	serverOther	never	absent
`
  .trim()
  .split("\n")
  .map((line) => line.split("\t"));

test("the pairwise table of the coverage ledger is recorded as the world answered", async () => {
  const intervals = { none: null, one: 130000, several: 45000, cap: 20000 };
  const expectedCount = {
    none: () => 0,
    one: () => 1,
    several: (cut) => (cut ? 3 : 5),
    cap: () => 7,
  };
  for (const [group, redeliveries, end, afterDrop, attempt] of PAIRWISE) {
    const target = `${group}2`;
    const cut = end !== "window";
    const { result, rows } = await runOpenStream({
      redeliveryMs: () => intervals[redeliveries],
      cutMs: (label) => (cut && label === target ? 150000 : null),
      cutCode: end === "serverOther" ? 13 : 14,
      visibleAfterCutMs: () => (afterDrop === "visible" ? 25000 : null),
      deliveryAttempt: attempt === "present",
    });
    const name = `${group} ${redeliveries} ${end} ${afterDrop} ${attempt}`;
    assert.equal(result.complete, true, `${name}: ${result.reason}`);
    const row = byStream(rows)[target];
    assert.equal(row.redeliveriesSinceDeliveryMs.length, expectedCount[redeliveries](cut), name);
    assert.equal(
      row.end.kind,
      cut ? "server" : redeliveries === "cap" ? "redelivery-cap" : "window",
      name,
    );
    assert.equal(row.end.code, cut ? (end === "serverOther" ? 13 : 14) : null, name);
    if (!cut) assert.equal(row.afterDrop, null, name);
    else if (afterDrop === "visible")
      assert.equal(typeof row.afterDrop.visibleByMs, "number", name);
    else assert.equal(row.afterDrop.visibleByMs, null, name);
    assert.ok(
      row.deliveryAttempts.every((value) => (attempt === "present" ? value > 0 : value === null)),
      name,
    );
  }
});

test("a redelivery at the window end is the last one recorded", async () => {
  // The first redelivery lands exactly 240 s after delivery and the service would send more at once.
  const { result, rows } = await runOpenStream({
    redeliveryMs: ({ n }) => (n === 1 ? 240000 : 0),
  });
  assert.equal(result.complete, true, result.reason);
  for (const row of observations(rows)) {
    assert.deepEqual(row.redeliveriesSinceDeliveryMs, [240000], row.stream);
    assert.equal(row.end.kind, "window", row.stream);
  }
});

test("frames of another message neither end a watch nor count as a delivery", async () => {
  const { result, rows } = await runOpenStream({
    redeliveryMs: () => null,
    // a1 carries one before the publication, a2 one during its watch.
    foreignFrameMs: (label) => ({ a1: 0, a2: 20000 })[label] ?? null,
  });
  assert.equal(result.complete, true, result.reason);
  for (const label of ["a1", "a2"]) {
    const row = byStream(rows)[label];
    assert.equal(row.delivered, true, label);
    assert.deepEqual(row.redeliveriesSinceDeliveryMs, [], label);
    assert.equal(row.end.kind, "window", label);
  }
});

test("a server end exactly at the window end is a window end and starts no polling", async () => {
  const { result, rows, world } = await runOpenStream({
    redeliveryMs: () => null,
    cutSinceDeliveryMs: (label) => (label === "e2" ? 240000 : null),
  });
  assert.equal(result.complete, true, result.reason);
  const { kind, code, sinceDeliveryMs } = byStream(rows).e2.end;
  assert.deepEqual(
    { kind, code, sinceDeliveryMs },
    { kind: "window", code: null, sinceDeliveryMs: 240000 },
  );
  assert.equal(byStream(rows).e2.afterDrop, null);
  assert.equal(world.calls.filter((c) => c.method === "Pull").length, 0);
});

test("cleanup closes when the last create is ambiguous: one extra read settles it", async () => {
  const { result, world } = await runOpenStream(
    { ambiguousCreate: "-w1-e3-sub" },
    { metered: true },
  );
  assert.equal(result.complete, false);
  assert.match(result.reason, /unknown answer stops the cell/);
  // Fifteen settled resources read once after their delete; the ambiguous one is read before its
  // delete as well.
  const reads = world.calls.filter((c) => c.category === "cleanupGet");
  assert.equal(reads.length, 17);
  assert.equal(reads.filter((c) => c.request.name.endsWith("-w1-e3-sub")).length, 2);
  assert.equal(result.cleanupClosed, true);
  assert.equal(world.subs.size, 0);
  assert.equal(world.calls.filter((c) => c.method === "DeleteTopic").length, 1);
});

test("a full cell with polls on every stream stays inside the plan's category caps", async () => {
  // Every stream is cut early and its message shows only at the window end: the most Pulls.
  const { result, meter, world } = await runOpenStream(
    {
      redeliveryMs: () => null,
      cutSinceDeliveryMs: () => 1000,
      visibleAfterCutMs: () => null,
    },
    { metered: true },
  );
  assert.equal(result.complete, true, result.reason);
  assert.equal(result.cleanupClosed, true);
  assert.equal(world.calls.filter((c) => c.method === "Pull").length, 96);
  assert.doesNotThrow(() => meter.remaining(true));
});

test("a stream the client cancelled itself is not a server end even when a code 1 status follows", async () => {
  const { result, rows, world } = await runOpenStream({
    redeliveryMs: () => null,
    selfCancelMs: (label) => (label === "b2" ? 50000 : null),
    visibleAfterCutMs: () => 0,
  });
  assert.equal(result.complete, false);
  assert.match(result.reason, /open-stream end not observed: b2$/);
  const b2 = byStream(rows).b2;
  assert.equal(b2.end.kind, "unknown");
  assert.equal(b2.end.code, 1);
  assert.equal(b2.afterDrop, null);
  assert.equal(world.calls.filter((c) => c.method === "Pull").length, 0);
  for (const label of streamLabels().filter((l) => l !== "b2"))
    assert.equal(byStream(rows)[label].end.kind, "aborted", label);
  assert.equal(result.cleanupClosed, true);
});

test("a stream that stops without a status before the window end stops the whole cell", async () => {
  const { result, rows, world } = await runOpenStream({
    redeliveryMs: () => null,
    localEndMs: (label) => (label === "b1" ? 60000 : null),
  });
  assert.equal(result.complete, false);
  assert.match(result.reason, /open-stream end not observed: b1$/);
  const b1 = byStream(rows).b1;
  assert.equal(b1.end.kind, "unknown");
  assert.equal(b1.afterDrop, null);
  // Every other watch stops at that moment, unacknowledged, and cleanup deletes everything.
  const stoppedAt = world.events.find((e) => e.event === "local-end" && e.label === "b1").at;
  for (const label of streamLabels().filter((l) => l !== "b1")) {
    assert.equal(byStream(rows)[label].end.kind, "aborted", label);
    assert.equal(world.events.find((e) => e.event === "cancel" && e.label === label).at, stoppedAt);
  }
  assert.equal(result.cleanupClosed, true);
  assert.equal(world.subs.size, 0);
});

test("a refused after-drop Pull stops every other watch, which records the abort", async () => {
  const { result, rows, world } = await runOpenStream({
    redeliveryMs: () => null,
    cutMs: (label) => (label === "a1" ? 30000 : null),
    refusePull: (label) => label === "a1",
  });
  assert.equal(result.complete, false);
  assert.match(result.reason, /after-drop poll refused/);
  assert.equal(world.calls.filter((c) => c.method === "Pull").length, 1);
  const seen = byStream(rows);
  assert.equal(Object.keys(seen).length, 15);
  assert.equal(seen.a1.end.kind, "server");
  const refusedAt = world.calls.find((c) => c.method === "Pull").at + 700;
  for (const label of streamLabels().filter((l) => l !== "a1")) {
    assert.equal(seen[label].end.kind, "aborted", label);
    // Cancelled at the refusal, not at the end of its watch.
    const cancel = world.events.find((e) => e.event === "cancel" && e.label === label);
    assert.equal(cancel.at, refusedAt, label);
  }
});

test("a publication that is not bound to one message id stops the cell before any watch", async () => {
  for (const publishIds of [["m1", "m2"], [], [""]]) {
    const { result, rows } = await runOpenStream({ publishIds });
    assert.equal(result.complete, false, JSON.stringify(publishIds));
    assert.match(result.reason, /publication is not bound/);
    assert.equal(observations(rows).length, 0);
    assert.equal(result.cleanupClosed, true);
  }
});

test("stopping the source through the wire cancels every stream it opened", async (t) => {
  const plan = makePlan(SELECTION);
  const meter = createMeter({ now: () => 0, plan });
  meter.enter(plan.cells[0]);
  const cancelled = [];
  const wire = createWire({
    meter,
    journal: { write() {}, frame() {} },
    getToken: async () => "fake",
    client: {
      close() {},
      makeBidiStreamRequest: () => {
        const rpc = new EventEmitter();
        rpc.write = () => true;
        rpc.end = () => {};
        rpc.cancel = () => cancelled.push(rpc);
        return rpc;
      },
    },
  });
  // Each stream is disposed after the test even when a later step fails.
  for (const label of ["a1", "a2", "a3"]) {
    const stream = await wire.open({
      cellId: "W1",
      runId: RUN,
      label,
      windowMs: OPEN_STREAM_LIMITS.streamWindowMs,
      opener: {
        subscription: `projects/fireemu-oracle-idp/subscriptions/fe${RUN}-w1-${label}-sub`,
        streamAckDeadlineSeconds: 10,
        maxOutstandingMessages: "1",
        maxOutstandingBytes: "1024",
      },
    });
    t.after(() => stream.dispose());
  }
  wire.abortSource();
  assert.equal(cancelled.length, 3);
  wire.close();
});

test("the stream-deadline plan and its scope digest are the v1.2 values byte for byte", async () => {
  const { scopeDigest } = await import("./pubsub-observation/admission.mjs");
  const plan = makePlan("stream-deadline");
  // sha256 of the plan in the v1.2 packet.json and authority-DRAFT.json (PUBSUB-STREAM-DEADLINE).
  assert.equal(
    createHash("sha256").update(JSON.stringify(plan)).digest("hex"),
    "b43e4f6a7a5d8aec6681a0419a2fa142222208490a09c00306599f483f1798da",
  );
  // The v1.2 scope binds local run paths, so its E/V digests are recomputed offline by the packet's
  // v12-scope-check; here the same projection and digest over a neutral scope carrying this plan
  // equal the values computed with the base recorder (ab987c8d3).
  const scope = {
    taskId: "PUBSUB-OBSERVATION-A",
    suite: "pubsub-observation-a-v1",
    envelopeId: "PUBSUB-STREAM-DEADLINE-20261207",
    sourceHead: "0".repeat(40),
    descriptorSha256: "d".repeat(64),
    packetSha256: "p".repeat(64),
    project: "fireemu-oracle-idp",
    runIds: ["aaaaaaaaaaaa", "bbbbbbbbbbbb"],
    runOutputs: {
      aaaaaaaaaaaa: "/runs/pubsub-observation-a-aaaaaaaaaaaa",
      bbbbbbbbbbbb: "/runs/pubsub-observation-a-bbbbbbbbbbbb",
    },
    recoveryOutputs: {
      aaaaaaaaaaaa: "/runs/pubsub-observation-a-aaaaaaaaaaaa-a2",
      bbbbbbbbbbbb: "/runs/pubsub-observation-a-bbbbbbbbbbbb-a2",
    },
    expiresAt: "2026-12-21T00:00:00Z",
    plan,
    recoveryBindings: {},
    previousAttempt: null,
  };
  const digest = (kind) => scopeDigest({ ...scope, kind, state: "APPROVED", decision: "APPROVE" });
  assert.equal(digest("E"), "1fae03548e2ec32c6fbd05881d5b80818e87f88779ffe8bb2e83f35f656b6c1f");
  assert.equal(digest("V"), "d73731f6faff768e31129d175a04d671838bf6629462b1a3f9f09ae355abc998");
});

test("every stream's times are on the cell's one clock, with the publishTime, and every opener precedes the publication", async () => {
  const { result, rows, world } = await runOpenStream({ redeliveryMs: () => 65000 });
  assert.equal(result.complete, true, result.reason);
  const binding = rows.find((row) => row.event === "publication-binding");
  assert.equal(binding.replyMs - binding.dispatchMs, 700);
  for (const row of observations(rows)) {
    assert.equal(row.openedBeforePublish, true, row.stream);
    assert.ok(row.openedMs < row.openerWrittenByMs, row.stream);
    assert.ok(row.openerWrittenByMs <= binding.dispatchMs, row.stream);
    assert.equal(row.publishDispatchMs, binding.dispatchMs);
    assert.equal(row.publishReplyMs, binding.replyMs);
    assert.equal(row.publishTime, new Date(EPOCH + binding.dispatchMs + 700).toISOString());
    assert.equal(row.receivesMs.length, 1 + row.redeliveriesSinceDeliveryMs.length);
    assert.deepEqual(
      row.receivesMs.slice(1).map((at) => at - row.receivesMs[0]),
      row.redeliveriesSinceDeliveryMs,
    );
    assert.equal(row.end.atMs - row.receivesMs[0], row.end.sinceDeliveryMs);
    // The fake stream dispatches 50 ms before its open completes.
    const open = world.events.find((e) => e.event === "open" && e.label === row.stream);
    assert.equal(row.openedMs, open.at - 50);
  }
});

test("an after-drop Pull is the v1 request and is bracketed from its dispatch to its reply", async () => {
  // Each Pull takes 5.7 s; the message becomes visible 25 s after the cut, so the third Pull
  // (dispatched at cut + 20 s, answered at cut + 25.7 s) is the first hit.
  const { result, rows, world } = await runOpenStream({
    redeliveryMs: () => null,
    cutMs: (label) => (label === "d3" ? 50000 : null),
    visibleAfterCutMs: () => 25000,
    pullLatencyMs: 5000,
  });
  assert.equal(result.complete, true, result.reason);
  const d3 = byStream(rows).d3;
  const pulls = world.calls.filter((c) => c.method === "Pull");
  // As the v1 recorder (dfd1c92b3) sent it on production.
  for (const pull of pulls)
    assert.deepEqual(pull.request, {
      subscription: `projects/fireemu-oracle-idp/subscriptions/fe${RUN}-w1-d3-sub`,
      maxMessages: 1,
      returnImmediately: true,
    });
  assert.deepEqual(
    d3.afterDrop.pulls.map((pull) => pull.hit),
    [false, false, true],
  );
  for (const pull of d3.afterDrop.pulls) assert.equal(pull.replyMs - pull.dispatchMs, 5700);
  assert.equal(d3.afterDrop.visibleAfterMs - d3.afterDrop.cutSinceDeliveryMs, 10000);
  assert.equal(d3.afterDrop.visibleByMs - d3.afterDrop.cutSinceDeliveryMs, 25700);
});

test("reaching the cell's frame cap stops the whole cell and cleans up", async () => {
  // Every stream carries a frame of another message every second: 150 inbound frames in 10 s.
  const { result, rows, world } = await runOpenStream({
    redeliveryMs: () => null,
    foreignEveryMs: 1000,
  });
  assert.equal(result.complete, false);
  assert.match(result.reason, /open-stream end not observed/);
  const refused = world.events.find((e) => e.event === "frame-refused");
  assert.ok(refused);
  for (const label of streamLabels())
    assert.ok(
      world.events.find((e) => e.event === "cancel" && e.label === label).at <= refused.at,
      label,
    );
  assert.equal(observations(rows).length, 15);
  assert.equal(result.cleanupClosed, true);
  assert.equal(world.subs.size, 0);
});
