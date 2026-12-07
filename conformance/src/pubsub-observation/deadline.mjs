// Selection "stream-deadline": how long a StreamingPull lease lasts (the stream's
// streamAckDeadlineSeconds against the subscription's ackDeadlineSeconds after the client drops, a
// later stream update, opener values outside 10..600) and the delivery order after a seek to a time
// on an ordered subscription. Every request goes through the cell's own send/open, so the ownership
// checks, category caps, frame caps and cleanup are those of runCell.

const OPENER_VALUES = Object.freeze([1, 2, 3, 4, 5, 6, 7, 8, 9, 601]);
export const DEADLINE_VARIANTS = Object.freeze([
  "drop-lease-pair",
  "update-lease",
  ...OPENER_VALUES.map((value) => `opener-lease-${value}`),
  "ordered-seek-time",
]);
export const isDeadlineVariant = (variant) => DEADLINE_VARIANTS.includes(variant);
export const DEADLINE_CELLS = Object.freeze([
  { id: "L1", variant: "drop-lease-pair", cellMs: 900000 },
  { id: "L2", variant: "update-lease" },
  ...OPENER_VALUES.map((value) => ({ id: `O${value}`, variant: `opener-lease-${value}` })),
  { id: "K1", variant: "ordered-seek-time" },
]);
// One topic, two subscriptions: the first lease is the stream's 10 s against a 600 s subscription,
// the second the reverse. Both streams are dropped with the delivery unacknowledged.
export const LEASE_PAIR = Object.freeze([
  Object.freeze({ suffix: "", subscriptionSeconds: 600, streamSeconds: 10 }),
  Object.freeze({ suffix: "-b", subscriptionSeconds: 10, streamSeconds: 600 }),
]);
// Pull offsets after the first drop: every 3 s up to 45 s, then every 30 s up to 660 s.
export const DROP_POLL_OFFSETS_MS = Object.freeze([
  ...Array.from({ length: 15 }, (_, index) => (index + 1) * 3000),
  ...Array.from({ length: 21 }, (_, index) => 60000 + index * 30000),
]);
export const UPDATE = Object.freeze({
  subscriptionSeconds: 120,
  openerSeconds: 10,
  updateSeconds: 30,
  // The update frame and the next Publish travel on different connections; the wait keeps the
  // second delivery after the service has read the update.
  settleMs: 2000,
});
export const OPENER_SUBSCRIPTION_SECONDS = 30;
// The seek time is the local clock; 30 s between it and the publication keeps it before the
// publish times under clock skew or a coarse seek granularity on the service side. Post-seek Pulls
// are 5 s apart so the replay window is about 25 s without more requests.
export const SEEK = Object.freeze({
  settleMs: 3000,
  publishAfterTimeMs: 30000,
  orderingKey: "k",
  messages: 3,
  pullsPerPhase: 6,
  pullGapMs: 2000,
  seekPullGapMs: 5000,
});
const DELIVERY_WAIT_MS = 30000;
const STREAM_WINDOW_MS = 90000;

export function deadlineCategoryCaps(variant) {
  if (variant === "drop-lease-pair")
    return {
      create: 3,
      get: 3,
      publish: 1,
      stream: 2,
      target: DROP_POLL_OFFSETS_MS.length * 2,
      cleanupDelete: 3,
      cleanupGet: 3,
    };
  if (variant === "update-lease")
    return { create: 2, get: 2, publish: 2, stream: 1, cleanupDelete: 2, cleanupGet: 2 };
  if (variant === "ordered-seek-time")
    return {
      create: 2,
      get: 2,
      publish: 1,
      target: SEEK.pullsPerPhase * 4 + 1,
      cleanupDelete: 2,
      cleanupGet: 2,
    };
  if (isDeadlineVariant(variant))
    return { create: 2, get: 2, publish: 1, stream: 1, cleanupDelete: 2, cleanupGet: 2 };
  return null;
}

const encode = (text) => Buffer.from(text).toString("base64");

/** Own items of the next frame that holds any, or [] once the timeout or the stream ends. */
async function nextOwn(ctx, stream, published, timeoutMs) {
  const until = ctx.meter.clock() + timeoutMs;
  for (;;) {
    const left = until - ctx.meter.clock();
    if (left <= 0) return [];
    const frame = await stream.next(left);
    if (!frame) return [];
    const items = ctx.selectOwn(frame, published);
    if (items.length) return items;
  }
}

async function publishOne(ctx, published, label) {
  const data = encode(`${ctx.runId}:${ctx.cell.id}:${label}`);
  const reply = await ctx.send("publish", "Publish", { topic: ctx.topic, messages: [{ data }] });
  const ids = reply.body?.messageIds;
  if (!reply.ok || !Array.isArray(ids) || ids.length !== 1 || typeof ids[0] !== "string" || !ids[0])
    throw new Error("publication is not bound");
  published.set(ids[0], data);
  ctx.journal.write({ event: "publication-binding", cellId: ctx.cell.id, messageId: ids[0], data });
  return ids[0];
}

async function openStream(ctx, subscription, seconds, maxOutstandingMessages = "1") {
  const stream = await ctx.open({
    opener: {
      subscription,
      streamAckDeadlineSeconds: seconds,
      maxOutstandingMessages,
      maxOutstandingBytes: "1024",
    },
    cellId: ctx.cell.id,
  });
  ctx.track(stream);
  return stream;
}

async function dropLeasePair(ctx) {
  const { cell, journal, meter, send, subscription, topic } = ctx;
  const [first, second] = LEASE_PAIR;
  await ctx.setup(false, {}, { ackDeadlineSeconds: first.subscriptionSeconds });
  const other = `${subscription}${second.suffix}`;
  const created = await send("create", "CreateSubscription", {
    name: other,
    topic,
    ackDeadlineSeconds: second.subscriptionSeconds,
    labels: { env: "test", ttl: "7" },
  });
  if (!created.ok) throw new Error("second subscription setup refused");
  if (!(await send("get", "GetSubscription", { name: other })).ok)
    throw new Error("setup read missing");
  const published = new Map();
  const messageId = await publishOne(ctx, published, "lease");
  const leases = [];
  for (const [index, pair] of LEASE_PAIR.entries()) {
    const name = index === 0 ? subscription : other;
    const stream = await openStream(ctx, name, pair.streamSeconds);
    const [item] = await nextOwn(ctx, stream, published, DELIVERY_WAIT_MS);
    if (!item) throw new Error("lease delivery not observed");
    const deliveredClock = meter.clock();
    stream.cancel("unacked-owned-delivery");
    const droppedClock = meter.clock();
    const state = stream.state();
    stream.dispose();
    const lease = {
      subscription: name,
      subscriptionSeconds: pair.subscriptionSeconds,
      streamSeconds: pair.streamSeconds,
      deliveredClock,
      droppedClock,
      redelivered: null,
    };
    leases.push(lease);
    journal.write({ event: "lease-drop", cellId: cell.id, ...lease, state });
  }
  const origin = leases[0].droppedClock;
  let lastOffsetMs = 0;
  for (const offset of DROP_POLL_OFFSETS_MS) {
    const pending = leases.filter((lease) => lease.redelivered === null);
    if (!pending.length) break;
    const delay = origin + offset - meter.clock();
    if (delay > 0) await ctx.wait(delay);
    lastOffsetMs = offset;
    for (const lease of pending) {
      const dispatch = meter.clock();
      const reply = await send("target", "Pull", {
        subscription: lease.subscription,
        maxMessages: 1,
        returnImmediately: true,
      });
      if (!reply.ok) throw new Error("lease poll refused");
      const replied = meter.clock();
      if (ctx.selectOwn(reply.body, published).some((it) => it.message.messageId === messageId)) {
        lease.redelivered = { dispatch, replied };
        journal.write({
          event: "lease-redelivery",
          cellId: cell.id,
          subscription: lease.subscription,
          sinceDeliveryMs: [dispatch - lease.deliveredClock, replied - lease.deliveredClock],
          sinceDropMs: [dispatch - lease.droppedClock, replied - lease.droppedClock],
        });
      }
    }
  }
  journal.write({
    event: "lease-pair-observation",
    cellId: cell.id,
    boundSinceDropMs: DROP_POLL_OFFSETS_MS.at(-1),
    lastPollOffsetMs: lastOffsetMs,
    leases: leases.map((lease) => ({
      subscription: lease.subscription,
      subscriptionSeconds: lease.subscriptionSeconds,
      streamSeconds: lease.streamSeconds,
      // The redelivery lies between the last empty Pull and this one; the reply bound is reported.
      redeliveredSinceDeliveryMs: lease.redelivered
        ? lease.redelivered.replied - lease.deliveredClock
        : null,
      redeliveredSinceDropMs: lease.redelivered
        ? lease.redelivered.replied - lease.droppedClock
        : null,
    })),
  });
}

async function updateLease(ctx) {
  const { cell, journal, meter } = ctx;
  await ctx.setup(false, {}, { ackDeadlineSeconds: UPDATE.subscriptionSeconds });
  const published = new Map();
  const stream = await openStream(ctx, ctx.subscription, UPDATE.openerSeconds, "2");
  const first = await publishOne(ctx, published, "before-update");
  const delivered = (await nextOwn(ctx, stream, published, DELIVERY_WAIT_MS)).some(
    (item) => item.message.messageId === first,
  );
  if (!delivered) throw new Error("first lease delivery not observed");
  const firstDelivered = meter.clock();
  stream.write({ streamAckDeadlineSeconds: UPDATE.updateSeconds });
  const updated = meter.clock();
  await ctx.wait(UPDATE.settleMs);
  const second = await publishOne(ctx, published, "after-update");
  let firstRedelivered = null,
    secondDelivered = null,
    secondRedelivered = null;
  while (firstRedelivered === null || secondRedelivered === null) {
    const items = await nextOwn(ctx, stream, published, STREAM_WINDOW_MS);
    if (!items.length) break;
    const at = meter.clock(),
      acks = [];
    for (const item of items)
      if (item.message.messageId === first && firstRedelivered === null) {
        firstRedelivered = at;
        acks.push(item.ackId);
      } else if (item.message.messageId === second) {
        if (secondDelivered === null) secondDelivered = at;
        else if (secondRedelivered === null) {
          secondRedelivered = at;
          acks.push(item.ackId);
        }
      }
    if (acks.length) stream.write({ ackIds: acks });
  }
  stream.cancel("unacked-owned-delivery");
  journal.write({
    event: "update-lease-observation",
    cellId: cell.id,
    subscriptionSeconds: UPDATE.subscriptionSeconds,
    openerSeconds: UPDATE.openerSeconds,
    updateSeconds: UPDATE.updateSeconds,
    updateAfterFirstDeliveryMs: updated - firstDelivered,
    firstRedeliveryMs: firstRedelivered === null ? null : firstRedelivered - firstDelivered,
    secondDeliveryAfterUpdateMs: secondDelivered === null ? null : secondDelivered - updated,
    secondRedeliveryMs:
      secondRedelivered === null || secondDelivered === null
        ? null
        : secondRedelivered - secondDelivered,
    state: stream.state(),
  });
  if (secondDelivered === null) throw new Error("post-update delivery not observed");
}

async function openerLease(ctx) {
  const { cell, journal, meter } = ctx;
  const openerSeconds = Number(cell.variant.slice("opener-lease-".length));
  await ctx.setup(false, {}, { ackDeadlineSeconds: OPENER_SUBSCRIPTION_SECONDS });
  const published = new Map();
  await publishOne(ctx, published, "opener");
  const stream = await openStream(ctx, ctx.subscription, openerSeconds);
  const [item] = await nextOwn(ctx, stream, published, DELIVERY_WAIT_MS);
  let delivered = null,
    redelivered = null;
  if (item) {
    delivered = meter.clock();
    const [again] = await nextOwn(ctx, stream, published, STREAM_WINDOW_MS);
    if (again) {
      redelivered = meter.clock();
      stream.write({ ackIds: [again.ackId] });
    }
  }
  const state = stream.state();
  stream.cancel("unacked-owned-delivery");
  journal.write({
    event: "opener-lease-observation",
    cellId: cell.id,
    openerSeconds,
    subscriptionSeconds: OPENER_SUBSCRIPTION_SECONDS,
    delivered: delivered !== null,
    redeliveryMs: redelivered === null ? null : redelivered - delivered,
    terminal: state.terminal ?? null,
    windowExpired: state.windowExpired ?? null,
  });
  if (delivered === null && !state.terminal) throw new Error("opener answer not observed");
}

async function orderedSeekTime(ctx) {
  const { cell, journal, send, subscription, topic } = ctx;
  await ctx.setup(
    false,
    {},
    { ackDeadlineSeconds: 10, enableMessageOrdering: true, retainAckedMessages: true },
  );
  await ctx.wait(SEEK.settleMs);
  const time = new Date(ctx.now()).toISOString();
  await ctx.wait(SEEK.publishAfterTimeMs);
  const messages = Array.from({ length: SEEK.messages }, (_, index) => ({
    data: encode(`${ctx.runId}:${cell.id}:ordered${index}`),
    orderingKey: SEEK.orderingKey,
  }));
  const reply = await send("publish", "Publish", { topic, messages });
  const ids = reply.body?.messageIds;
  if (
    !reply.ok ||
    !Array.isArray(ids) ||
    ids.length !== SEEK.messages ||
    new Set(ids).size !== SEEK.messages ||
    ids.some((id) => typeof id !== "string" || !id)
  )
    throw new Error("ordered publication is not bound");
  const published = new Map(ids.map((id, index) => [id, messages[index].data]));
  ids.forEach((messageId, batchIndex) =>
    journal.write({
      event: "publication-binding",
      cellId: cell.id,
      messageId,
      ...messages[batchIndex],
      batchIndex,
      batchCount: SEEK.messages,
    }),
  );
  const collect = async (phase) => {
    const order = [],
      deliveries = [],
      seen = new Set();
    let emptyPulls = 0;
    for (let attempt = 0; attempt < SEEK.pullsPerPhase && seen.size < SEEK.messages; attempt++) {
      if (attempt > 0) await ctx.wait(phase === "seek" ? SEEK.seekPullGapMs : SEEK.pullGapMs);
      const pulled = await send("target", "Pull", {
        subscription,
        maxMessages: 10,
        returnImmediately: true,
      });
      if (!pulled.ok) throw new Error("ordered Pull refused");
      const items = ctx.selectOwn(pulled.body, published);
      if (!items.length) emptyPulls++;
      const receivedAt = new Date(ctx.now()).toISOString();
      for (const item of items) {
        order.push(ids.indexOf(item.message.messageId));
        seen.add(item.message.messageId);
        const publishTime = item.message.publishTime;
        deliveries.push({
          index: ids.indexOf(item.message.messageId),
          publishTime: typeof publishTime === "string" ? publishTime : null,
          receivedAt,
        });
      }
      if (items.length) {
        const acked = await send("target", "Acknowledge", {
          subscription,
          ackIds: items.map((item) => item.ackId),
        });
        if (!acked.ok) throw new Error("ordered ACK refused");
      }
    }
    journal.write({
      event: "ordered-delivery",
      cellId: cell.id,
      phase,
      order,
      deliveries,
      emptyPulls,
    });
    return { order, deliveries };
  };
  const first = await collect("publish");
  const before = first.order;
  if (new Set(before).size < SEEK.messages) throw new Error("ordered delivery incomplete");
  const seek = await send("target", "Seek", { subscription, time });
  journal.write({
    event: "seek-answer",
    cellId: cell.id,
    time,
    ok: seek.ok,
    status: seek.status ?? null,
    code: seek.code ?? null,
  });
  const after = seek.ok ? (await collect("seek")).order : [];
  // The reading rule: below 1 s (or null) the after order is unreadable, not an answer.
  const publishTimes = first.deliveries
    .map((item) => Date.parse(item.publishTime ?? ""))
    .filter(Number.isFinite);
  const publishMinusSeekTimeMs = publishTimes.length
    ? Math.min(...publishTimes) - Date.parse(time)
    : null;
  journal.write({
    event: "ordered-seek-observation",
    cellId: cell.id,
    time,
    before,
    after,
    seekOk: seek.ok,
    publishMinusSeekTimeMs,
  });
}

/** Runs one stream-deadline cell inside runCell's protection; throws when its witness is missing. */
export async function runDeadlineCell(ctx) {
  const { variant } = ctx.cell;
  if (variant === "drop-lease-pair") return dropLeasePair(ctx);
  if (variant === "update-lease") return updateLease(ctx);
  if (variant === "ordered-seek-time") return orderedSeekTime(ctx);
  if (isDeadlineVariant(variant)) return openerLease(ctx);
  throw new Error("undeclared stream-deadline variant");
}
