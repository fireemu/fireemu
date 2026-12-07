// The reduction and report of the open-stream selection (open-stream-redelivery). Pure functions;
// open-stream-fixture.mjs reads the captures. The report gives each condition's ranges and asserts
// no production rule: it has no verdicts.
//
// Per stream the reduction keeps, in ms from the delivery and rounded to whole ms:
//   redeliveriesSinceDeliveryMs and intervalsMs from the arrival (elapsedMs) of the stream's inbound
//     frames that carry a message, so a frame read late by the cell is still timed at arrival;
//   deliveryAttempts of every delivery (null where the service sent none);
//   end: the kind the cell recorded (window, redelivery-cap, server, no-delivery), and for a server
//     end the code, details and time of the stream's status row;
//   afterDrop: the unary Pull bracket after a server end, as the cell recorded it, with each Pull's
//     dispatch and reply;
//   clock: the stream on the cell's one monotonic clock, in ms from the publication's dispatch: when
//     its opener was written (at the latest), each receive (frame arrival), and its end (the status
//     row for a server end), with the server's publishTime of the message.
// Names, ack ids and message ids are not kept.
import { OPEN_STREAM_CELLS, OPEN_STREAM_GROUPS } from "./open-stream.mjs";

const round = (value) => (value === null || value === undefined ? null : Math.round(value));

function streamOf(rows, observation) {
  const own = rows.filter((row) => row.stream === observation.stream);
  const arrivals = own
    .filter(
      (row) =>
        row.event === "stream-frame" &&
        row.direction === "in" &&
        row.body?.receivedMessages?.length,
    )
    .map((row) => ({
      elapsedMs: row.elapsedMs,
      attempts: row.body.receivedMessages.map((item) => item.deliveryAttempt ?? null),
    }));
  const delivered = observation.delivered === true && arrivals.length > 0;
  const first = delivered ? arrivals[0].elapsedMs : null;
  const times = delivered
    ? arrivals.slice(1).map((arrival) => round(arrival.elapsedMs - first))
    : null;
  const status = own.findLast((row) => row.event === "stream-status");
  const server = observation.end?.kind === "server";
  const afterDrop = observation.afterDrop;
  const origin = observation.publishDispatchMs;
  const onClock = (value) =>
    typeof value === "number" && typeof origin === "number" ? round(value - origin) : null;
  const opened = observation.openedMs;
  const arrival = (elapsedMs) => (typeof opened === "number" ? opened + elapsedMs : null);
  const clock = {
    openerWrittenByMs: onClock(observation.openerWrittenByMs),
    openedBeforePublish: observation.openedBeforePublish === true,
    publishReplyMs: onClock(observation.publishReplyMs),
    publishTime: observation.publishTime ?? null,
    receivesMs: delivered ? arrivals.map((item) => onClock(arrival(item.elapsedMs))) : null,
    endMs: server && status ? onClock(arrival(status.elapsedMs)) : onClock(observation.end?.atMs),
  };
  return {
    stream: observation.stream,
    group: observation.group,
    subscriptionSeconds: observation.subscriptionSeconds,
    openerSeconds: observation.openerSeconds,
    maxOutstandingMessages: observation.maxOutstandingMessages,
    delivered,
    redeliveriesSinceDeliveryMs: times,
    intervalsMs: times ? times.map((time, index) => time - (index ? times[index - 1] : 0)) : null,
    deliveryAttempts: delivered ? arrivals.flatMap((arrival) => arrival.attempts) : null,
    end: {
      kind: observation.end?.kind ?? null,
      code: server
        ? (status?.code ?? observation.end.code ?? null)
        : (observation.end?.code ?? null),
      details: server ? (status?.details ?? null) : null,
      sinceDeliveryMs:
        server && status && first !== null
          ? round(status.elapsedMs - first)
          : round(observation.end?.sinceDeliveryMs),
    },
    afterDrop: afterDrop
      ? {
          cutSinceDeliveryMs: round(afterDrop.cutSinceDeliveryMs),
          polls: afterDrop.polls,
          visibleAfterMs: round(afterDrop.visibleAfterMs),
          visibleByMs: round(afterDrop.visibleByMs),
          pullCapReached: afterDrop.pullCapReached === true,
          pulls: (afterDrop.pulls ?? []).map((pull) => ({
            dispatchMs: onClock(pull.dispatchMs),
            replyMs: onClock(pull.replyMs),
            hit: pull.hit === true,
          })),
        }
      : null,
    clock,
  };
}

/** The reduction of one capture: `{ cells: { W1: { complete, streams } } }`. */
export function reduceOpenStreamCapture(rows) {
  const cells = {};
  for (const { id } of OPEN_STREAM_CELLS) {
    const cellRows = rows.filter((row) => row.cellId === id);
    if (!cellRows.length) continue;
    const result = cellRows.find((row) => row.event === "case-result");
    cells[id] = {
      complete: result?.complete === true,
      streams: cellRows
        .filter((row) => row.event === "open-stream-observation")
        .map((observation) => streamOf(cellRows, observation)),
    };
  }
  return { cells };
}

const range = (values) => (values.length ? [Math.min(...values), Math.max(...values)] : null);

/** Ranges per condition over the given reductions (each `{ source, cells }`); no verdicts. */
export function reportOpenStream(recordings) {
  const problems = [];
  const all = [];
  for (const recording of recordings) {
    const runId = recording.source?.runId ?? null;
    for (const { id } of OPEN_STREAM_CELLS) {
      const cell = recording.cells?.[id];
      if (!cell) problems.push(`recording ${runId} cell ${id} is missing`);
      else {
        if (!cell.complete) problems.push(`recording ${runId} cell ${id} is not complete`);
        for (const stream of cell.streams) all.push({ runId, ...stream });
      }
    }
  }
  const groups = OPEN_STREAM_GROUPS.map((group) => {
    const streams = all.filter((stream) => stream.group === group.key);
    const delivered = streams.filter((stream) => stream.delivered);
    const redelivered = delivered.filter((stream) => stream.redeliveriesSinceDeliveryMs.length);
    return {
      group: group.key,
      subscriptionSeconds: group.subscriptionSeconds,
      openerSeconds: group.openerSeconds,
      maxOutstandingMessages: group.maxOutstandingMessages,
      streams: streams.length,
      delivered: delivered.length,
      redeliveredStreams: redelivered.length,
      firstRedeliveryMs: range(redelivered.map((stream) => stream.redeliveriesSinceDeliveryMs[0])),
      intervalsMs: range(redelivered.flatMap((stream) => stream.intervalsMs.slice(1))),
      watchedWithoutRedeliveryMs: range(
        delivered
          .filter((stream) => !stream.redeliveriesSinceDeliveryMs.length)
          .map((stream) => stream.end.sinceDeliveryMs)
          .filter((value) => value !== null),
      ),
      serverEnds: delivered
        .filter((stream) => stream.end.kind === "server")
        .map((stream) => ({
          runId: stream.runId,
          stream: stream.stream,
          code: stream.end.code,
          sinceDeliveryMs: stream.end.sinceDeliveryMs,
        })),
      afterDropVisible: delivered
        .filter((stream) => stream.afterDrop)
        .map((stream) => ({
          runId: stream.runId,
          stream: stream.stream,
          afterMs: stream.afterDrop.visibleAfterMs,
          byMs: stream.afterDrop.visibleByMs,
        })),
    };
  });
  return { problems, groups };
}
