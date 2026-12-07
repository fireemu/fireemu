// The comparison of the stream-deadline selection (PUBSUB-STREAM-DEADLINE-20261207): a local run's
// reduction against the two production recordings. Pure functions; deadline-fixture.mjs reads the
// captures and writes the reductions.
//
// A reduction keeps per cell only what the reading uses, in ms from the delivery: no names, ack ids
// or message ids.
//   L1    per lease, the interval in which the dropped delivery became visible to unary Pull: after
//         the last empty Pull's dispatch, by the hit Pull's reply.
//   L2    per message (before and after the stream update), the redelivery on the open stream, or
//         how long the stream was watched without one (to the stream's end status).
//   O<n>  whether the opener was accepted (a delivery) or refused (the status code), and the
//         redelivery on the open stream as for L2.
//   K1    the seek answer, the orders before and after, and publishTime minus the seek time.
//
// Verdicts per row and recording, then combined: the row takes the recordings' verdict when they
// agree and is NOT_COMPARABLE when they do not.
//   L1    the deadline the visible interval holds (stream or subscription) must be the same.
//   open-stream redelivery  see openStreamVerdict.
//   accepted  equal acceptance.
//   K1    seek answer and both orders equal; NOT_COMPARABLE when production's margin is under
//         1000 ms or missing (the after order is not readable then).
// A cell that is missing or not complete is a problem and its rows are NOT_COMPARABLE.
import { DEADLINE_CELLS } from "./deadline.mjs";

export const DEFAULT_TOLERANCE_MS = 2000;
export const K1_MIN_MARGIN_MS = 1000;

const wall = (row) => Date.parse(row.at);
const round = (value) => (value === null || value === undefined ? null : Math.round(value));

function pullsOf(rows, cellId, subscription) {
  const requests = new Map();
  for (const row of rows)
    if (row.cellId === cellId && row.event === "request-dispatch" && row.method === "Pull")
      if (row.request?.subscription === subscription)
        requests.set(row.requestId, { dispatch: row });
  for (const row of rows)
    if (row.cellId === cellId && row.event === "response" && requests.has(row.requestId))
      requests.get(row.requestId).response = row;
  return [...requests.values()].toSorted((a, b) => a.dispatch.n - b.dispatch.n);
}

function leaseOf(rows, drop) {
  const delivered = wall(drop) - (drop.droppedClock - drop.deliveredClock);
  let visibleAfterMs = wall(drop) - delivered,
    visibleByMs = null;
  for (const { dispatch, response } of pullsOf(rows, "L1", drop.subscription)) {
    if (response?.reply?.body?.receivedMessages?.length) {
      visibleByMs = wall(response) - delivered;
      break;
    }
    visibleAfterMs = wall(dispatch) - delivered;
  }
  return {
    subscriptionSeconds: drop.subscriptionSeconds,
    streamSeconds: drop.streamSeconds,
    visibleAfterMs: round(visibleAfterMs),
    visibleByMs: round(visibleByMs),
  };
}

// The elapsed stream time of the first inbound frame carrying `messageId`.
function deliveryElapsed(cellRows, messageId) {
  const frame = cellRows.find(
    (row) =>
      row.event === "stream-frame" &&
      row.direction === "in" &&
      row.body?.receivedMessages?.some((item) => item.message?.messageId === messageId),
  );
  return frame ? frame.elapsedMs : null;
}

function streamEnd(cellRows) {
  const status = cellRows.findLast((row) => row.event === "stream-status");
  return status ? { elapsedMs: status.elapsedMs, code: status.code } : null;
}

const watched = (end, deliveredAt) =>
  end === null || deliveredAt === null ? null : round(end.elapsedMs - deliveredAt);

function openerOf(cellRows, observation) {
  const end = streamEnd(cellRows);
  const binding = cellRows.find((row) => row.event === "publication-binding");
  const accepted = observation.delivered === true;
  return {
    openerSeconds: observation.openerSeconds,
    subscriptionSeconds: observation.subscriptionSeconds,
    accepted,
    refusalCode: accepted ? null : (observation.terminal?.code ?? null),
    redeliveryMs: round(observation.redeliveryMs),
    observedUntilMs:
      accepted && binding ? watched(end, deliveryElapsed(cellRows, binding.messageId)) : null,
    endCode: end ? end.code : null,
  };
}

function updateOf(cellRows, observation) {
  const end = streamEnd(cellRows);
  const [before, after] = cellRows.filter((row) => row.event === "publication-binding");
  const message = (name, binding, streamSeconds, redeliveryMs) => ({
    message: name,
    streamSeconds,
    redeliveryMs: round(redeliveryMs),
    observedUntilMs: binding ? watched(end, deliveryElapsed(cellRows, binding.messageId)) : null,
  });
  return {
    subscriptionSeconds: observation.subscriptionSeconds,
    messages: [
      message("before-update", before, observation.openerSeconds, observation.firstRedeliveryMs),
      message("after-update", after, observation.updateSeconds, observation.secondRedeliveryMs),
    ],
    endCode: end ? end.code : null,
  };
}

function seekOf(observation) {
  return {
    seekOk: observation ? observation.seekOk : null,
    before: observation ? observation.before : null,
    after: observation ? observation.after : null,
    marginMs: observation ? observation.publishMinusSeekTimeMs : null,
  };
}

/** The reduction of one capture: `{ cells }`, one entry per deadline cell the capture has rows for. */
export function reduceDeadlineCapture(rows) {
  const cells = {};
  for (const { id } of DEADLINE_CELLS) {
    const cellRows = rows.filter((row) => row.cellId === id);
    if (!cellRows.length) continue;
    const result = cellRows.find((row) => row.event === "case-result");
    const complete = result?.complete === true;
    const observation = (event) => cellRows.find((row) => row.event === event);
    if (id === "L1")
      cells[id] = {
        complete,
        leases: cellRows
          .filter((row) => row.event === "lease-drop")
          .map((drop) => leaseOf(rows, drop)),
      };
    else if (id === "L2") {
      const found = observation("update-lease-observation");
      cells[id] = found ? { complete, ...updateOf(cellRows, found) } : { complete };
    } else if (id === "K1")
      cells[id] = { complete, ...seekOf(observation("ordered-seek-observation")) };
    else {
      const found = observation("opener-lease-observation");
      cells[id] = found ? { complete, ...openerOf(cellRows, found) } : { complete };
    }
  }
  return { cells };
}

/** Which deadline the visible interval of an L1 lease holds: stream, subscription, neither or unreadable. */
export function leaseReading(lease) {
  if (lease.visibleByMs === null || lease.visibleAfterMs === null) return "unreadable";
  const holds = (seconds) =>
    lease.visibleAfterMs < seconds * 1000 && seconds * 1000 <= lease.visibleByMs;
  const stream = holds(lease.streamSeconds),
    subscription = holds(lease.subscriptionSeconds);
  if (stream && subscription) return "unreadable";
  if (stream) return "stream";
  if (subscription) return "subscription";
  return "neither";
}

/**
 * Two observations of one message on an open stream, each `{ redeliveryMs, observedUntilMs }`
 * (redeliveryMs null: none while the stream was watched for observedUntilMs).
 * Both redelivered: MATCH within `toleranceMs`, else DIVERGES. One redelivered at r while the other
 * watched past r + tolerance without one: DIVERGES. Neither redelivered: MATCH (none within the
 * shorter watch). Anything else (an unknown watch, a redelivery after the other side stopped
 * watching) is NOT_COMPARABLE.
 */
export function openStreamVerdict(a, b, toleranceMs) {
  const seenA = a.redeliveryMs !== null,
    seenB = b.redeliveryMs !== null;
  if (seenA && seenB)
    return Math.abs(a.redeliveryMs - b.redeliveryMs) <= toleranceMs ? "MATCH" : "DIVERGES";
  if (!seenA && !seenB)
    return a.observedUntilMs === null || b.observedUntilMs === null ? "NOT_COMPARABLE" : "MATCH";
  const [seen, none] = seenA ? [a, b] : [b, a];
  if (none.observedUntilMs === null) return "NOT_COMPARABLE";
  return seen.redeliveryMs + toleranceMs < none.observedUntilMs ? "DIVERGES" : "NOT_COMPARABLE";
}

function leaseVerdict(production, local) {
  const p = leaseReading(production),
    l = leaseReading(local);
  if (["unreadable", "neither"].includes(p) || ["unreadable", "neither"].includes(l))
    return "NOT_COMPARABLE";
  return p === l ? "MATCH" : "DIVERGES";
}

function seekVerdict(production, local) {
  if (production.marginMs === null || production.marginMs < K1_MIN_MARGIN_MS)
    return "NOT_COMPARABLE";
  const same = (x, y) => JSON.stringify(x) === JSON.stringify(y);
  return production.seekOk === local.seekOk &&
    same(production.before, local.before) &&
    same(production.after, local.after)
    ? "MATCH"
    : "DIVERGES";
}

const combine = (verdicts) =>
  verdicts.every((v) => v === verdicts[0]) ? verdicts[0] : "NOT_COMPARABLE";

/**
 * The rows of one local reduction against the production recordings (each `{ source, cells }`).
 * Returns `{ problems, rows }`; each row has `id`, `verdict` and `perRecording`.
 */
export function judgeDeadline(recordings, local, toleranceMs = DEFAULT_TOLERANCE_MS) {
  const problems = [];
  const usable = (cells, id, who) => {
    const cell = cells[id];
    if (!cell) problems.push(`${who} cell ${id} is missing`);
    else if (!cell.complete) problems.push(`${who} cell ${id} is not complete`);
    return Boolean(cell?.complete);
  };
  const rows = [];
  const row = (id, cellId, compare) => {
    const localOk = usable(local.cells, cellId, "local");
    const perRecording = recordings.map((recording) =>
      usable(recording.cells, cellId, `recording ${recording.source?.runId}`) && localOk
        ? compare(recording.cells[cellId], local.cells[cellId])
        : "NOT_COMPARABLE",
    );
    rows.push({ id, verdict: combine(perRecording), perRecording });
  };
  const seenOnce = new Set();
  const once = (id, cellId, compare) => {
    // A cell's problems are listed once even when it has several rows.
    const before = problems.length;
    row(id, cellId, compare);
    if (seenOnce.has(cellId)) problems.splice(before);
    seenOnce.add(cellId);
  };
  const leases = recordings[0]?.cells.L1?.leases ?? [];
  leases.forEach((lease, index) =>
    once(`L1/sub${lease.subscriptionSeconds}-stream${lease.streamSeconds}`, "L1", (p, l) =>
      p.leases[index] && l.leases[index]
        ? leaseVerdict(p.leases[index], l.leases[index])
        : "NOT_COMPARABLE",
    ),
  );
  ["before-update", "after-update"].forEach((name, index) =>
    once(`L2/${name}`, "L2", (p, l) =>
      p.messages && l.messages
        ? openStreamVerdict(p.messages[index], l.messages[index], toleranceMs)
        : "NOT_COMPARABLE",
    ),
  );
  for (const { id } of DEADLINE_CELLS.filter((cell) => cell.variant.startsWith("opener-lease-"))) {
    once(`${id}/accepted`, id, (p, l) => (p.accepted === l.accepted ? "MATCH" : "DIVERGES"));
    once(`${id}/open-stream-redelivery`, id, (p, l) =>
      p.accepted && l.accepted ? openStreamVerdict(p, l, toleranceMs) : "NOT_COMPARABLE",
    );
  }
  once("K1/seek-order", "K1", seekVerdict);
  return { problems, rows };
}
