// Selection "open-stream-redelivery": when production redelivers an unacknowledged message to a
// StreamingPull stream that stays open (issue: open-stream redelivery timing). One cell, W1: one
// topic, fifteen subscriptions (five conditions, three streams each), one publication, fifteen
// streams opened one after another and then observed together. No stream ever writes after its
// opener (no ACK, modack or keepalive), and every opener is written before the one publication.
// Each stream is watched for 240 s after its delivery and cancelled unacknowledged; a stream the
// service ends earlier is read with unary Pull (maxMessages 1, returnImmediately, never acked)
// every 10 s until the message is received once or its window ends. A Pull that receives the message
// starts a new lease of the subscription's ackDeadlineSeconds, so that subscription is not pulled
// again. Every time is also kept on the meter's one monotonic clock (opener, each receive, the end,
// each Pull's dispatch and reply, the publication), with the server's publishTime, so cut and
// surviving streams of the cell compare on one axis. Every request goes through runCell's send/open,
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
  // Frames without an own message a stream may carry (the v1.2 production streams sent none).
  spareFramesPerStream: 2,
});
export const streamLabels = () =>
  OPEN_STREAM_GROUPS.flatMap((group) =>
    Array.from({ length: STREAMS_PER_GROUP }, (_, index) => `${group.key}${index + 1}`),
  );
const STREAM_COUNT = OPEN_STREAM_GROUPS.length * STREAMS_PER_GROUP;

/** The worst case the frame caps bound; reaching a cap stops the whole cell. */
export function openStreamFrameBudget() {
  const own = 1 + OPEN_STREAM_LIMITS.maxRedeliveries;
  const inbound = STREAM_COUNT * (own + OPEN_STREAM_LIMITS.spareFramesPerStream);
  return {
    streams: STREAM_COUNT,
    ownFramesPerStream: own,
    spareFramesPerStream: OPEN_STREAM_LIMITS.spareFramesPerStream,
    inbound,
    outbound: STREAM_COUNT,
    derivation: `inbound ${STREAM_COUNT} streams x (1 delivery + ${OPEN_STREAM_LIMITS.maxRedeliveries} redeliveries + ${OPEN_STREAM_LIMITS.spareFramesPerStream} frames without an own message) = ${inbound}; outbound ${STREAM_COUNT} openers and nothing else`,
  };
}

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
    // One read after each delete, and one more for the single create whose answer was unknown (it is
    // read before its delete); the cell stops at the first unknown answer, so there is at most one.
    cleanupGet: resources + 1,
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

async function observeStream(ctx, entry, publication, shared) {
  const { journal, meter, send } = ctx;
  const { label, group, subscription, stream } = entry;
  const { published } = publication;
  const limits = OPEN_STREAM_LIMITS;
  // Monotonic meter clock throughout: openedMs is the stream's dispatch (its frame and status rows
  // carry elapsedMs from there), openerWrittenByMs is when open() returned with the opener written.
  const row = {
    event: "open-stream-observation",
    cellId: ctx.cell.id,
    stream: label,
    group: group.key,
    subscriptionSeconds: group.subscriptionSeconds,
    openerSeconds: group.openerSeconds,
    maxOutstandingMessages: group.maxOutstandingMessages,
    openedMs: entry.openedMs,
    openerWrittenByMs: entry.openerWrittenByMs,
    publishDispatchMs: publication.dispatchMs,
    publishReplyMs: publication.replyMs,
    openedBeforePublish: entry.openerWrittenByMs <= publication.dispatchMs,
    delivered: false,
    deliveredAt: null,
    publishTime: null,
    receivesMs: [],
    deliveryAttempts: null,
    redeliveriesSinceDeliveryMs: null,
    end: null,
    afterDrop: null,
  };
  // A status after the client's own cancel (window end, frame or metadata cap) is not the service
  // ending the stream: such an end is unknown and stops the cell (presend review Should 1).
  const ended = () => {
    const state = stream.state();
    return {
      code: state.terminal?.code ?? null,
      serverEnded:
        Boolean(state.terminal || state.inboundEnded) && stream.localCancelReason() === null,
    };
  };
  try {
    const [first] = await nextOwn(ctx, stream, published, limits.deliveryWaitMs);
    if (!first) {
      const { code } = ended();
      row.end = {
        kind: shared.aborted ? "aborted" : "no-delivery",
        code,
        sinceDeliveryMs: null,
        atMs: meter.clock(),
      };
      return row;
    }
    const delivered = meter.clock();
    const until = delivered + limits.windowAfterDeliveryMs;
    Object.assign(row, {
      delivered: true,
      deliveredAt: ctx.now(),
      publishTime: first.message?.publishTime ?? null,
      receivesMs: [delivered],
      deliveryAttempts: [first.deliveryAttempt ?? null],
      redeliveriesSinceDeliveryMs: [],
    });
    for (;;) {
      const items = await nextOwn(ctx, stream, published, until - meter.clock());
      const at = meter.clock();
      if (items.length) {
        for (const item of items) {
          row.receivesMs.push(at);
          row.redeliveriesSinceDeliveryMs.push(at - delivered);
          row.deliveryAttempts.push(item.deliveryAttempt ?? null);
        }
        if (row.redeliveriesSinceDeliveryMs.length >= limits.maxRedeliveries) {
          row.end = {
            kind: "redelivery-cap",
            code: null,
            sinceDeliveryMs: at - delivered,
            atMs: at,
          };
          break;
        }
        continue;
      }
      const { code, serverEnded } = ended();
      const end = { code, sinceDeliveryMs: at - delivered, atMs: at };
      if (shared.aborted) row.end = { kind: "aborted", ...end };
      else if (serverEnded && at < until) row.end = { kind: "server", ...end };
      else if (at >= until) row.end = { kind: "window", ...end, code: null };
      else {
        // A local end before the window (the cell's frame cap, a decode fault, the stream's own
        // window): the whole cell stops; the caller cancels every stream and runCell cleans up.
        row.end = { kind: "unknown", ...end };
        throw new Error(`open-stream end not observed: ${label}`);
      }
      break;
    }
    if (row.end.kind !== "server") return row;
    // After the service ended the stream (the finally below cancels it unacknowledged): unary Pull
    // from the cut, every pollIntervalMs, until the message is received once or the watch ends. The
    // stream is never reopened and nothing is acknowledged.
    const cut = row.end.atMs;
    const afterDrop = {
      cutSinceDeliveryMs: cut - delivered,
      polls: 0,
      pulls: [],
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
      if (shared.aborted || meter.clock() >= until) break;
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
      const hit = ctx.selectOwn(reply.body, published).length > 0;
      afterDrop.pulls.push({ dispatchMs: dispatch, replyMs: meter.clock(), hit });
      if (hit) {
        // The received message is leased again for the subscription's deadline: stop here.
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
  const { cell, runId, send, topic, journal, meter } = ctx;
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
  // All fifteen openers are written before the publication; nothing is staggered after it.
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
    entry.openerWrittenByMs = meter.clock();
    entry.openedMs = entry.stream.startedClock ?? null;
  }
  const data = encode(`${runId}:${cell.id}:open-stream`);
  const dispatchMs = meter.clock();
  const reply = await send("publish", "Publish", { topic, messages: [{ data }] });
  const replyMs = meter.clock();
  const ids = reply.body?.messageIds;
  if (!reply.ok || !Array.isArray(ids) || ids.length !== 1 || typeof ids[0] !== "string" || !ids[0])
    throw new Error("publication is not bound");
  journal.write({
    event: "publication-binding",
    cellId: cell.id,
    messageId: ids[0],
    data,
    dispatchMs,
    replyMs,
  });
  if (entries.some((entry) => !(entry.openerWrittenByMs <= dispatchMs)))
    throw new Error("an opener was not written before the publication");
  const publication = { published: new Map([[ids[0], data]]), dispatchMs, replyMs };
  const shared = { pulls: 0, aborted: false };
  const results = await Promise.allSettled(
    entries.map((entry) =>
      observeStream(ctx, entry, publication, shared).catch((error) => {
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
}
