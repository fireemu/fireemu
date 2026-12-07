// Selection "open-stream-redelivery": when production redelivers an unacknowledged message to a
// StreamingPull stream that stays open (issue: open-stream redelivery timing). One cell, W1: one
// topic, fifteen subscriptions (five conditions, three streams each), one publication, fifteen
// streams opened one after another and then observed together. No stream ever writes after its
// opener (no ACK, modack or keepalive). Each stream is watched for 240 s after its delivery and
// cancelled unacknowledged; a stream the service ends earlier is read with unary Pull every 10 s
// until the message is visible or its window ends. Every request goes through runCell's send/open,
// so ownership checks, category caps, frame caps and cleanup are runCell's.

export const OPEN_STREAM_VARIANT = "open-stream-redelivery";
export const isOpenStreamVariant = (variant) => variant === OPEN_STREAM_VARIANT;
export const OPEN_STREAM_CELLS = Object.freeze([
  Object.freeze({ id: "W1", variant: OPEN_STREAM_VARIANT, cellMs: 600000 }),
]);
// e is the flow-control control: ten credits instead of one.
export const OPEN_STREAM_GROUPS = Object.freeze(
  [
    ["a", 10, 10, "1"],
    ["b", 60, 10, "1"],
    ["c", 10, 60, "1"],
    ["d", 10, 120, "1"],
    ["e", 30, 10, "10"],
  ].map(([key, subscriptionSeconds, openerSeconds, maxOutstandingMessages]) =>
    Object.freeze({ key, subscriptionSeconds, openerSeconds, maxOutstandingMessages }),
  ),
);
export const STREAMS_PER_GROUP = 3;
export const OPEN_STREAM_LIMITS = Object.freeze({
  deliveryWaitMs: 30000,
  windowAfterDeliveryMs: 240000,
  // Delivery wait plus the watch plus 5 s, so the stream's own window never ends a watch.
  streamWindowMs: 275000,
  maxRedeliveries: 7,
  pollIntervalMs: 10000,
  pullCap: 96,
});
export const streamLabels = () =>
  OPEN_STREAM_GROUPS.flatMap((group) =>
    Array.from({ length: STREAMS_PER_GROUP }, (_, index) => `${group.key}${index + 1}`),
  );
const STREAM_COUNT = OPEN_STREAM_GROUPS.length * STREAMS_PER_GROUP;

export function openStreamCategoryCaps(variant) {
  if (!isOpenStreamVariant(variant)) return null;
  const resources = STREAM_COUNT + 1;
  return {
    create: resources,
    get: resources,
    publish: 1,
    stream: STREAM_COUNT,
    target: OPEN_STREAM_LIMITS.pullCap,
    cleanupDelete: resources,
    cleanupGet: resources,
  };
}

const encode = (text) => Buffer.from(text).toString("base64");

/** Own items of the next frame that holds any, or [] once the timeout passes or the stream ends. */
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

async function observeStream(ctx, entry, published, shared) {
  const { journal, meter, send } = ctx;
  const { label, group, subscription, stream } = entry;
  const limits = OPEN_STREAM_LIMITS;
  const row = {
    event: "open-stream-observation",
    cellId: ctx.cell.id,
    stream: label,
    group: group.key,
    subscriptionSeconds: group.subscriptionSeconds,
    openerSeconds: group.openerSeconds,
    maxOutstandingMessages: group.maxOutstandingMessages,
    delivered: false,
    deliveredAt: null,
    deliveryAttempts: null,
    redeliveriesSinceDeliveryMs: null,
    end: null,
    afterDrop: null,
  };
  const ended = () => {
    const state = stream.state();
    return {
      code: state.terminal?.code ?? null,
      serverEnded: Boolean(state.terminal || state.inboundEnded),
    };
  };
  try {
    const [first] = await nextOwn(ctx, stream, published, limits.deliveryWaitMs);
    if (!first) {
      const { code } = ended();
      row.end = { kind: shared.aborted ? "aborted" : "no-delivery", code, sinceDeliveryMs: null };
      return row;
    }
    const delivered = meter.clock();
    const until = delivered + limits.windowAfterDeliveryMs;
    Object.assign(row, {
      delivered: true,
      deliveredAt: ctx.now(),
      deliveryAttempts: [first.deliveryAttempt ?? null],
      redeliveriesSinceDeliveryMs: [],
    });
    for (;;) {
      const items = await nextOwn(ctx, stream, published, until - meter.clock());
      const at = meter.clock();
      if (items.length) {
        for (const item of items) {
          row.redeliveriesSinceDeliveryMs.push(at - delivered);
          row.deliveryAttempts.push(item.deliveryAttempt ?? null);
        }
        if (row.redeliveriesSinceDeliveryMs.length >= limits.maxRedeliveries) {
          row.end = { kind: "redelivery-cap", code: null, sinceDeliveryMs: at - delivered };
          break;
        }
        continue;
      }
      const { code, serverEnded } = ended();
      if (shared.aborted) row.end = { kind: "aborted", code, sinceDeliveryMs: at - delivered };
      else if (serverEnded && at < until)
        row.end = { kind: "server", code, sinceDeliveryMs: at - delivered };
      else if (at >= until)
        row.end = { kind: "window", code: null, sinceDeliveryMs: at - delivered };
      else row.end = { kind: "unknown", code, sinceDeliveryMs: at - delivered };
      break;
    }
    if (row.end.kind !== "server") return row;
    // After the service ended the stream (the finally below cancels it unacknowledged): unary Pull
    // from the cut, every pollIntervalMs, until the message is visible or the watch ends. The stream
    // is never reopened.
    const cut = meter.clock();
    const afterDrop = {
      cutSinceDeliveryMs: cut - delivered,
      polls: 0,
      visibleAfterMs: cut - delivered,
      visibleByMs: null,
      pullCapReached: false,
    };
    row.afterDrop = afterDrop;
    for (let poll = 0; !shared.aborted; poll++) {
      const due = cut + poll * limits.pollIntervalMs;
      if (due >= until) break;
      const delay = due - meter.clock();
      if (delay > 0) await ctx.wait(delay);
      if (shared.aborted) break;
      if (shared.pulls >= limits.pullCap) {
        afterDrop.pullCapReached = true;
        break;
      }
      shared.pulls++;
      afterDrop.polls++;
      const dispatch = meter.clock();
      const reply = await send("target", "Pull", {
        subscription,
        maxMessages: 1,
        returnImmediately: true,
      });
      if (!reply.ok) throw new Error("after-drop poll refused");
      if (ctx.selectOwn(reply.body, published).length) {
        afterDrop.visibleByMs = meter.clock() - delivered;
        break;
      }
      afterDrop.visibleAfterMs = dispatch - delivered;
    }
    return row;
  } finally {
    stream.cancel("unacked-owned-delivery");
    journal.write(row);
  }
}

/** Runs the open-stream cell inside runCell's protection; throws when a witness is missing. */
export async function runOpenStreamCell(ctx) {
  const { cell, runId, send, topic, journal } = ctx;
  if (!isOpenStreamVariant(cell.variant)) throw new Error("undeclared open-stream variant");
  const prefix = topic.slice(0, topic.indexOf("/topics/"));
  const base = `${prefix}/subscriptions/fe${runId}-${cell.id.toLowerCase()}`;
  const entries = OPEN_STREAM_GROUPS.flatMap((group) =>
    Array.from({ length: STREAMS_PER_GROUP }, (_, index) => ({
      label: `${group.key}${index + 1}`,
      group,
      subscription: `${base}-${group.key}${index + 1}-sub`,
    })),
  );
  if (!(await send("create", "CreateTopic", { name: topic })).ok)
    throw new Error("topic setup refused");
  for (const entry of entries)
    if (
      !(
        await send("create", "CreateSubscription", {
          name: entry.subscription,
          topic,
          ackDeadlineSeconds: entry.group.subscriptionSeconds,
          labels: { env: "test", ttl: "7" },
        })
      ).ok
    )
      throw new Error("subscription setup refused");
  if (!(await send("get", "GetTopic", { name: topic })).ok) throw new Error("setup read missing");
  for (const entry of entries)
    if (!(await send("get", "GetSubscription", { name: entry.subscription })).ok)
      throw new Error("setup read missing");
  for (const entry of entries) {
    entry.stream = await ctx.open({
      opener: {
        subscription: entry.subscription,
        streamAckDeadlineSeconds: entry.group.openerSeconds,
        maxOutstandingMessages: entry.group.maxOutstandingMessages,
        maxOutstandingBytes: "1024",
      },
      cellId: cell.id,
      label: entry.label,
      windowMs: OPEN_STREAM_LIMITS.streamWindowMs,
    });
    ctx.track(entry.stream);
  }
  const data = encode(`${runId}:${cell.id}:open-stream`);
  const reply = await send("publish", "Publish", { topic, messages: [{ data }] });
  const ids = reply.body?.messageIds;
  if (!reply.ok || !Array.isArray(ids) || ids.length !== 1 || typeof ids[0] !== "string" || !ids[0])
    throw new Error("publication is not bound");
  journal.write({ event: "publication-binding", cellId: cell.id, messageId: ids[0], data });
  const published = new Map([[ids[0], data]]);
  const shared = { pulls: 0, aborted: false };
  const results = await Promise.allSettled(
    entries.map((entry) =>
      observeStream(ctx, entry, published, shared).catch((error) => {
        // One failure stops every watch: the streams are cancelled and no stream polls again.
        shared.aborted = true;
        for (const other of entries) other.stream.cancel("unacked-owned-delivery");
        throw error;
      }),
    ),
  );
  const failed = results.find((result) => result.status === "rejected");
  if (failed) throw failed.reason;
  const rows = results.map((result) => result.value);
  const missing = rows.filter((row) => !row.delivered).map((row) => row.stream);
  if (missing.length) throw new Error(`open-stream delivery not observed: ${missing.join(",")}`);
  const unknown = rows.filter((row) => ["unknown", "aborted"].includes(row.end.kind));
  if (unknown.length)
    throw new Error(`open-stream end not observed: ${unknown.map((row) => row.stream).join(",")}`);
}
