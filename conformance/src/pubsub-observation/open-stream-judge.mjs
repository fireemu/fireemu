// The reduction, report and judge of the open-stream selection (open-stream-redelivery). Pure
// functions; open-stream-fixture.mjs reads the captures. The report gives each condition's ranges
// without verdicts. The judge asserts only what both production recordings of 2026-12-07 show:
//   no-early-redelivery: no stream redelivered on the open stream before the earliest production
//     redelivery, cut to the whole second below (64 s); production redelivered on some streams only,
//     once each, so neither the time nor whether it comes at all is a rule;
//   lease-at-stream-deadline: after the service ended a stream, the message became visible to unary
//     Pull when the lease granted at its last receive reached the stream deadline (the opener's
//     streamAckDeadlineSeconds). Only a bracket with an empty Pull before the hit bounds the expiry
//     from below; a hit at the first Pull says only that the lease had ended by then.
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
//     row for a server end), with the server's publishTime of the message; null for a capture of a
//     recorder that kept no cell clock (the v1 recorder, dfd1c92b3, that made the production
//     recordings).
// Names, ack ids and message ids are not kept.
import { OPEN_STREAM_CELLS, OPEN_STREAM_GROUPS } from "./open-stream.mjs";
import { selectOwn } from "./scenarios.mjs";

const round = (value) => (value === null || value === undefined ? null : Math.round(value));

function streamOf(rows, observation, published) {
  const own = rows.filter((row) => row.stream === observation.stream);
  // Only items of the cell's bound publication count, as the cell selected them (selectOwn): a
  // frame of another message is neither a delivery nor a redelivery.
  const arrivals = own
    .filter((row) => row.event === "stream-frame" && row.direction === "in")
    .map((row) => ({ row, items: selectOwn(row.body, published) }))
    .filter(({ items }) => items.length)
    .map(({ row, items }) => ({
      elapsedMs: row.elapsedMs,
      attempts: items.map((item) => item.deliveryAttempt ?? null),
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
  const onStream = (elapsedMs) => (typeof opened === "number" ? opened + elapsedMs : null);
  const clock =
    typeof origin !== "number"
      ? null
      : {
          openerWrittenByMs: onClock(observation.openerWrittenByMs),
          openedBeforePublish: observation.openedBeforePublish === true,
          publishReplyMs: onClock(observation.publishReplyMs),
          publishTime: observation.publishTime ?? null,
          receivesMs: delivered ? arrivals.map((item) => onClock(onStream(item.elapsedMs))) : null,
          endMs:
            server && status ? onClock(onStream(status.elapsedMs)) : onClock(observation.end?.atMs),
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
    const binding = cellRows.find((row) => row.event === "publication-binding");
    const published = new Map(binding ? [[binding.messageId, binding.data]] : []);
    cells[id] = {
      complete: result?.complete === true,
      streams: cellRows
        .filter((row) => row.event === "open-stream-observation")
        .map((observation) => streamOf(cellRows, observation, published)),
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

const isNumber = (value) => typeof value === "number" && Number.isFinite(value);

/**
 * The lease bracket of a stream after a server end, in ms from the lease's start (its last receive):
 * `(lowerMs, upperMs]`; lowerMs is null when the first Pull already received the message.
 */
export function leaseBracket(stream) {
  const drop = stream.afterDrop;
  if (!stream.delivered || !drop || !isNumber(drop.visibleByMs)) return null;
  const start = stream.redeliveriesSinceDeliveryMs?.at(-1) ?? 0;
  const lower =
    drop.polls > 1 && isNumber(drop.visibleAfterMs) ? drop.visibleAfterMs - start : null;
  const upper = drop.visibleByMs - start;
  // within: an empty Pull bounds the expiry below and the deadline lies in (lower, upper];
  // unbounded: no empty Pull, so only "expired by the hit" is read and the deadline is not after it;
  // contradicted: the deadline lies outside what the bracket allows.
  const reading = (deadlineMs) =>
    deadlineMs > upper || (lower !== null && deadlineMs <= lower)
      ? "contradicted"
      : lower === null
        ? "unbounded"
        : "within";
  return {
    leaseStartMs: start,
    lowerMs: lower,
    upperMs: upper,
    streamDeadlineMs: stream.openerSeconds * 1000,
    streamDeadline: reading(stream.openerSeconds * 1000),
    subscriptionDeadline: reading(stream.subscriptionSeconds * 1000),
  };
}

function streamsOf(recording) {
  const runId = recording.source?.runId ?? null;
  return OPEN_STREAM_CELLS.flatMap(({ id }) =>
    (recording.cells?.[id]?.streams ?? []).map((stream) => ({ runId, ...stream })),
  );
}

/** What the production recordings show, with the rules' bounds; problems when they cannot. */
export function readProductionOpenStream(recordings) {
  const problems = [];
  for (const recording of recordings)
    for (const { id } of OPEN_STREAM_CELLS)
      if (recording.cells?.[id]?.complete !== true)
        problems.push(`production ${recording.source?.runId ?? null} cell ${id} is not complete`);
  const streams = recordings.flatMap(streamsOf).filter((stream) => stream.delivered);
  const redeliveries = streams.flatMap((stream) => stream.redeliveriesSinceDeliveryMs);
  const earliest = redeliveries.length ? Math.min(...redeliveries) : null;
  const leases = streams
    .map((stream) => ({
      runId: stream.runId,
      stream: stream.stream,
      bracket: leaseBracket(stream),
    }))
    .filter((lease) => lease.bracket);
  const bounded = leases.filter((lease) => lease.bracket.lowerMs !== null);
  if (!bounded.length) problems.push("no production lease bracket has an empty Pull");
  for (const lease of leases)
    if (lease.bracket.streamDeadline === "contradicted")
      problems.push(`production ${lease.runId} ${lease.stream} does not hold its stream deadline`);
  return {
    problems,
    streams: streams.length,
    redeliveredStreams: streams.filter((stream) => stream.redeliveriesSinceDeliveryMs.length)
      .length,
    earliestRedeliveryMs: earliest,
    noRedeliveryBeforeMs: earliest === null ? null : Math.floor(earliest / 1000) * 1000,
    leases,
    boundedLeases: bounded.length,
  };
}

/**
 * Judges a local reduction against both production recordings on the two rules only:
 * `matches`, `diverges` or `not-exercised` (the local run has no witness for the rule).
 */
export function judgeOpenStream(recordings, local) {
  const production = readProductionOpenStream(recordings);
  const streams = streamsOf(local).filter((stream) => stream.delivered);
  const bound = production.noRedeliveryBeforeMs;
  const early = streams
    .filter((stream) => stream.redeliveriesSinceDeliveryMs.some((time) => time < bound))
    .map((stream) => ({
      stream: stream.stream,
      firstRedeliveryMs: stream.redeliveriesSinceDeliveryMs[0],
    }));
  const leases = streams
    .map((stream) => ({ stream: stream.stream, bracket: leaseBracket(stream) }))
    .filter((lease) => lease.bracket);
  const verdict = (exercised, diverging) =>
    !exercised ? "not-exercised" : diverging ? "diverges" : "matches";
  return {
    problems: production.problems,
    rules: [
      {
        rule: "no-early-redelivery",
        noRedeliveryBeforeMs: bound,
        verdict: verdict(bound !== null && streams.length > 0, early.length > 0),
        early,
      },
      {
        rule: "lease-at-stream-deadline",
        // Only a bracket with an empty Pull before the hit reads the expiry; any contradiction
        // diverges, even one from a first-Pull hit before the deadline.
        verdict: verdict(
          leases.some((lease) => lease.bracket.streamDeadline !== "unbounded"),
          leases.some((lease) => lease.bracket.streamDeadline === "contradicted"),
        ),
        leases,
      },
    ],
  };
}
