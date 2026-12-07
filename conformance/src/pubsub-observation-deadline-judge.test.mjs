import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  DEFAULT_TOLERANCE_MS,
  judgeDeadline,
  leaseReading,
  openStreamVerdict,
  reduceDeadlineCapture,
} from "./pubsub-observation/deadline-judge.mjs";
import { main as fixtureMain, reduceCaptureFile } from "./pubsub-observation/deadline-fixture.mjs";
import { between, forAll, pick } from "./fs-ent-pipeline/test-support.mjs";

const fixture = (name) =>
  JSON.parse(
    readFileSync(new URL(`./pubsub-observation/fixtures/${name}`, import.meta.url), "utf8"),
  );

// A capture builder for the reduction: wall times in ms from 0, one row per event.
function capture() {
  const rows = [];
  let n = 0;
  const at = (ms) => new Date(Date.UTC(2026, 11, 7) + ms).toISOString();
  const api = {
    rows,
    add(ms, row) {
      rows.push({ n: ++n, at: at(ms), ...row });
      return api;
    },
    result(cellId, complete = true) {
      return api.add(0, { event: "case-result", cellId, complete, reason: complete ? null : "x" });
    },
    pull(cellId, subscription, dispatchMs, replyMs, hit, requestId) {
      api.add(dispatchMs, {
        event: "request-dispatch",
        cellId,
        requestId,
        transport: "rest",
        method: "Pull",
        request: { subscription, maxMessages: 1, returnImmediately: true },
      });
      return api.add(replyMs, {
        event: "response",
        cellId,
        requestId,
        method: "Pull",
        reply: {
          ok: true,
          status: 200,
          body: hit ? { receivedMessages: [{ ackId: "a", message: { messageId: "m" } }] } : {},
        },
      });
    },
    inbound(cellId, elapsedMs, ids) {
      return api.add(0, {
        event: "stream-frame",
        cellId,
        direction: "in",
        elapsedMs,
        body: {
          receivedMessages: ids.map((messageId) => ({
            ackId: `ack-${messageId}`,
            message: { messageId },
          })),
        },
      });
    },
    status(cellId, elapsedMs, code) {
      return api.add(0, { event: "stream-status", cellId, elapsedMs, code, details: "d" });
    },
    bind(cellId, messageId) {
      return api.add(0, { event: "publication-binding", cellId, messageId, data: "x" });
    },
  };
  return api;
}

// One L1 lease: delivered at wall 1000 (clock 5000), dropped 4 ms later; Pulls every 3 s from 4000 to the hit.
function l1Lease(c, subscription, subscriptionSeconds, streamSeconds, hitIndex, firstId) {
  c.add(1004, {
    event: "lease-drop",
    cellId: "L1",
    subscription,
    subscriptionSeconds,
    streamSeconds,
    deliveredClock: 5000,
    droppedClock: 5004,
  });
  for (let index = 0; index <= hitIndex; index += 1)
    c.pull(
      "L1",
      subscription,
      4000 + index * 3000,
      4000 + index * 3000 + 200,
      index === hitIndex,
      firstId + index,
    );
}

test("an L1 lease reads the interval between the last empty Pull dispatch and the hit Pull reply", () => {
  const c = capture();
  l1Lease(c, "s/a", 600, 10, 2, 1);
  l1Lease(c, "s/b", 10, 600, 0, 10);
  c.result("L1");
  const { cells } = reduceDeadlineCapture(c.rows);
  assert.deepEqual(cells.L1, {
    complete: true,
    leases: [
      { subscriptionSeconds: 600, streamSeconds: 10, visibleAfterMs: 6000, visibleByMs: 9200 },
      { subscriptionSeconds: 10, streamSeconds: 600, visibleAfterMs: 4, visibleByMs: 3200 },
    ],
  });
});

test("an L1 lease without a hit keeps its lower bound and no upper bound", () => {
  const c = capture();
  c.add(1004, {
    event: "lease-drop",
    cellId: "L1",
    subscription: "s/a",
    subscriptionSeconds: 600,
    streamSeconds: 10,
    deliveredClock: 5000,
    droppedClock: 5004,
  });
  c.pull("L1", "s/a", 4000, 4200, false, 1);
  c.pull("L1", "s/other", 7000, 7200, true, 2);
  assert.deepEqual(reduceDeadlineCapture(c.rows).cells.L1.leases[0], {
    subscriptionSeconds: 600,
    streamSeconds: 10,
    visibleAfterMs: 3000,
    visibleByMs: null,
  });
});

test("leaseReading names the deadline that the visible interval holds", () => {
  const lease = (visibleAfterMs, visibleByMs) => ({
    subscriptionSeconds: 600,
    streamSeconds: 10,
    visibleAfterMs,
    visibleByMs,
  });
  assert.equal(leaseReading(lease(7900, 11300)), "stream");
  assert.equal(leaseReading(lease(10000, 11300)), "neither");
  assert.equal(leaseReading(lease(9000, 10000)), "stream");
  assert.equal(leaseReading(lease(598000, 630000)), "subscription");
  assert.equal(leaseReading(lease(5000, 700000)), "unreadable");
  assert.equal(leaseReading(lease(5000, null)), "unreadable");
});

test("opener and update cells read deliveries, redeliveries and how long the stream was watched", () => {
  const c = capture();
  c.bind("O3", "m1").inbound("O3", 2000, ["m1"]).inbound("O3", 67000, ["m1"]);
  c.add(0, {
    event: "opener-lease-observation",
    cellId: "O3",
    openerSeconds: 3,
    subscriptionSeconds: 30,
    delivered: true,
    redeliveryMs: 64990,
    terminal: null,
    windowExpired: false,
  });
  c.status("O3", 67100, 1).result("O3");
  c.bind("O5", "m2").inbound("O5", 1500, ["m2"]).status("O5", 76500, 14);
  c.add(0, {
    event: "opener-lease-observation",
    cellId: "O5",
    openerSeconds: 5,
    subscriptionSeconds: 30,
    delivered: true,
    redeliveryMs: null,
    terminal: { code: 14 },
    windowExpired: false,
  });
  c.result("O5");
  c.add(0, {
    event: "opener-lease-observation",
    cellId: "O7",
    openerSeconds: 7,
    subscriptionSeconds: 30,
    delivered: false,
    redeliveryMs: null,
    terminal: { code: 3 },
    windowExpired: false,
  });
  c.status("O7", 40, 3).result("O7");
  c.bind("L2", "a")
    .bind("L2", "b")
    .inbound("L2", 2000, ["a"])
    .inbound("L2", 4500, ["b"])
    .inbound("L2", 12000, ["a"]);
  c.add(0, {
    event: "update-lease-observation",
    cellId: "L2",
    subscriptionSeconds: 120,
    openerSeconds: 10,
    updateSeconds: 30,
    firstRedeliveryMs: 9990,
    secondRedeliveryMs: null,
    state: { terminal: { code: 1 }, windowExpired: true },
  });
  c.status("L2", 90000, 1).result("L2", false);
  const { cells } = reduceDeadlineCapture(c.rows);
  assert.deepEqual(cells.O3, {
    complete: true,
    openerSeconds: 3,
    subscriptionSeconds: 30,
    accepted: true,
    refusalCode: null,
    redeliveryMs: 64990,
    observedUntilMs: 65100,
    endCode: 1,
  });
  assert.deepEqual(cells.O5, {
    complete: true,
    openerSeconds: 5,
    subscriptionSeconds: 30,
    accepted: true,
    refusalCode: null,
    redeliveryMs: null,
    observedUntilMs: 75000,
    endCode: 14,
  });
  assert.deepEqual(cells.O7, {
    complete: true,
    openerSeconds: 7,
    subscriptionSeconds: 30,
    accepted: false,
    refusalCode: 3,
    redeliveryMs: null,
    observedUntilMs: null,
    endCode: 3,
  });
  assert.deepEqual(cells.L2, {
    complete: false,
    subscriptionSeconds: 120,
    messages: [
      { message: "before-update", streamSeconds: 10, redeliveryMs: 9990, observedUntilMs: 88000 },
      { message: "after-update", streamSeconds: 30, redeliveryMs: null, observedUntilMs: 85500 },
    ],
    endCode: 1,
  });
});

test("K1 keeps the seek answer, both orders and the margin", () => {
  const c = capture();
  c.add(0, {
    event: "ordered-seek-observation",
    cellId: "K1",
    time: "t",
    before: [0, 1, 2],
    after: [0, 2, 1],
    seekOk: true,
    publishMinusSeekTimeMs: 30561,
  });
  c.result("K1");
  assert.deepEqual(reduceDeadlineCapture(c.rows).cells.K1, {
    complete: true,
    seekOk: true,
    before: [0, 1, 2],
    after: [0, 2, 1],
    marginMs: 30561,
  });
  const missing = capture().result("K1", false);
  assert.deepEqual(reduceDeadlineCapture(missing.rows).cells.K1, {
    complete: false,
    seekOk: null,
    before: null,
    after: null,
    marginMs: null,
  });
});

test("the reduction keeps no names, ack ids or message ids", () => {
  const text = JSON.stringify(fixture("stream-deadline-production.json"));
  for (const word of ["projects/", "ackId", "messageId", "fireemu-oracle", "subscriptions/"])
    assert.equal(text.includes(word), false, word);
});

test("openStreamVerdict: a redelivery before what the other side watched without one diverges", () => {
  const tol = DEFAULT_TOLERANCE_MS;
  const seen = (redeliveryMs, observedUntilMs = redeliveryMs) => ({
    redeliveryMs,
    observedUntilMs,
  });
  const none = (observedUntilMs) => ({ redeliveryMs: null, observedUntilMs });
  assert.equal(openStreamVerdict(seen(10000), none(88000), tol), "DIVERGES");
  assert.equal(openStreamVerdict(none(88000), seen(65000), tol), "DIVERGES");
  assert.equal(openStreamVerdict(seen(10000), seen(65000), tol), "DIVERGES");
  assert.equal(openStreamVerdict(seen(64000), seen(65000), tol), "MATCH");
  assert.equal(openStreamVerdict(none(88000), none(79000), tol), "MATCH");
  assert.equal(openStreamVerdict(seen(80000), none(79000), tol), "NOT_COMPARABLE");
  assert.equal(openStreamVerdict(none(70000), seen(80000), tol), "NOT_COMPARABLE");
  assert.equal(openStreamVerdict(none(null), seen(80000), tol), "NOT_COMPARABLE");
});

test("openStreamVerdict is symmetric and a side always matches itself", () => {
  const side = (random) => {
    const ms = between(random, 1, 200000);
    return pick(random, [true, false])
      ? { redeliveryMs: ms, observedUntilMs: ms }
      : { redeliveryMs: null, observedUntilMs: ms };
  };
  forAll(
    500,
    (random) => [side(random), side(random), between(random, 0, 5000)],
    ([a, b, tol]) => {
      assert.equal(openStreamVerdict(a, b, tol), openStreamVerdict(b, a, tol));
      assert.equal(openStreamVerdict(a, a, tol), "MATCH");
    },
  );
});

test("the committed local runs judge as the reading says", () => {
  const production = fixture("stream-deadline-production.json");
  const expected = {
    "L1/sub600-stream10": "MATCH",
    "L1/sub10-stream600": "MATCH",
    "L2/before-update": "DIVERGES",
    "L2/after-update": "DIVERGES",
    ...Object.fromEntries([1, 2, 3, 4, 5, 6, 7, 8, 9, 601].map((n) => [`O${n}/accepted`, "MATCH"])),
    ...Object.fromEntries(
      [1, 2, 3, 4, 5, 6, 7, 8, 9].map((n) => [`O${n}/open-stream-redelivery`, "DIVERGES"]),
    ),
    "O601/open-stream-redelivery": "MATCH",
    "K1/seek-order": "MATCH",
  };
  for (const profile of ["strict", "emulator"]) {
    const report = judgeDeadline(
      production.recordings,
      fixture(`stream-deadline-local-${profile}.json`),
    );
    assert.deepEqual(report.problems, [], profile);
    assert.deepEqual(
      Object.fromEntries(report.rows.map((row) => [row.id, row.verdict])),
      expected,
      profile,
    );
  }
});

test("the official emulator run refuses the openers and leaves K1 not comparable", () => {
  const production = fixture("stream-deadline-production.json");
  const report = judgeDeadline(
    production.recordings,
    fixture("stream-deadline-local-official.json"),
  );
  const verdict = Object.fromEntries(report.rows.map((row) => [row.id, row.verdict]));
  for (const n of [1, 2, 3, 4, 5, 6, 7, 8, 9, 601]) {
    assert.equal(verdict[`O${n}/accepted`], "DIVERGES");
    assert.equal(verdict[`O${n}/open-stream-redelivery`], "NOT_COMPARABLE");
  }
  assert.equal(verdict["L1/sub600-stream10"], "MATCH");
  assert.equal(verdict["K1/seek-order"], "NOT_COMPARABLE");
});

test("the production recordings are the closed runs of the v1.2 packet", () => {
  const production = fixture("stream-deadline-production.json");
  assert.deepEqual(
    production.recordings.map((r) => [r.source.runId, r.source.evidenceKind, r.source.sourceHead]),
    [
      ["5ec7d9d4a52a", "production", "6a3d08d1e761394190c31695ea1bc78e19734f7c"],
      ["b69833f192a1", "production", "6a3d08d1e761394190c31695ea1bc78e19734f7c"],
    ],
  );
  for (const recording of production.recordings)
    assert.ok(Object.values(recording.cells).every((cell) => cell.complete));
});

test("recordings that disagree with each other make the row not comparable, and an incomplete cell is a problem", () => {
  const production = fixture("stream-deadline-production.json");
  const local = structuredClone(fixture("stream-deadline-local-strict.json"));
  local.cells.O1.redeliveryMs = 65000;
  local.cells.O1.observedUntilMs = 65000;
  const row = judgeDeadline(production.recordings, local).rows.find(
    (r) => r.id === "O1/open-stream-redelivery",
  );
  assert.equal(row.verdict, "NOT_COMPARABLE");
  assert.deepEqual(row.perRecording, ["DIVERGES", "MATCH"]);
  local.cells.K1.complete = false;
  const report = judgeDeadline(production.recordings, local);
  assert.deepEqual(report.problems, ["local cell K1 is not complete"]);
  assert.equal(report.rows.find((r) => r.id === "K1/seek-order").verdict, "NOT_COMPARABLE");
});

test("K1 is not comparable when the production margin is under 1000 ms", () => {
  const production = structuredClone(fixture("stream-deadline-production.json"));
  production.recordings[0].cells.K1.marginMs = 900;
  const report = judgeDeadline(production.recordings, fixture("stream-deadline-local-strict.json"));
  assert.equal(report.rows.find((r) => r.id === "K1/seek-order").verdict, "NOT_COMPARABLE");
  const flipped = structuredClone(fixture("stream-deadline-local-strict.json"));
  flipped.cells.K1.after = [1, 0, 2];
  assert.equal(
    judgeDeadline(fixture("stream-deadline-production.json").recordings, flipped).rows.find(
      (r) => r.id === "K1/seek-order",
    ).verdict,
    "DIVERGES",
  );
});

// The pairwise table of the coverage ledger (row, production answer, local answer, whether the two
// recordings agree), with the verdict each row must get from the reading rules.
const PAIRWISE = [
  ["Opener-redelivery", "none-watched", "redelivered-early", "agree"],
  ["Opener-redelivery", "redelivered", "redelivered-early", "disagree"],
  ["L2", "none-watched", "redelivered-early", "agree"],
  ["Opener-accepted", "refused", "redelivered-near", "agree"],
  ["K1", "redelivered", "incomplete", "agree"],
  ["L2", "refused", "incomplete", "disagree"],
  ["L1", "incomplete", "none-watched", "disagree"],
  ["Opener-accepted", "redelivered", "refused", "disagree"],
  ["L2", "redelivered", "none-watched", "agree"],
  ["L1", "incomplete", "refused", "agree"],
  ["Opener-redelivery", "none-unknown", "redelivered-near", "disagree"],
  ["L2", "none-unknown", "redelivered-late", "agree"],
  ["Opener-accepted", "none-watched", "none-watched", "disagree"],
  ["L2", "none-unknown", "refused", "disagree"],
  ["L1", "none-watched", "incomplete", "disagree"],
  ["Opener-accepted", "none-unknown", "redelivered-early", "disagree"],
  ["K1", "none-watched", "redelivered-near", "disagree"],
  ["Opener-accepted", "none-unknown", "incomplete", "disagree"],
  ["L2", "incomplete", "redelivered-near", "disagree"],
  ["Opener-redelivery", "none-unknown", "none-watched", "disagree"],
  ["K1", "incomplete", "redelivered-early", "disagree"],
  ["Opener-redelivery", "incomplete", "incomplete", "agree"],
  ["L1", "redelivered", "redelivered-near", "agree"],
  ["Opener-accepted", "incomplete", "redelivered-late", "disagree"],
  ["L1", "redelivered", "redelivered-late", "disagree"],
  ["Opener-redelivery", "refused", "none-watched", "disagree"],
  ["Opener-redelivery", "none-watched", "refused", "disagree"],
  ["Opener-redelivery", "none-watched", "redelivered-late", "disagree"],
  ["L2", "refused", "redelivered-late", "agree"],
  ["L2", "refused", "refused", "disagree"],
  ["L2", "refused", "redelivered-early", "agree"],
  ["L1", "none-watched", "redelivered-early", "agree"],
];

const STREAM_BRACKET = { visibleAfterMs: 7900, visibleByMs: 11300 };
const SUBSCRIPTION_BRACKET = { visibleAfterMs: 598000, visibleByMs: 630000 };
const lease = (bracket) => ({ subscriptionSeconds: 600, streamSeconds: 10, ...bracket });
const opener = (accepted, redeliveryMs, observedUntilMs) => ({
  openerSeconds: 3,
  subscriptionSeconds: 30,
  accepted,
  refusalCode: accepted ? null : 3,
  redeliveryMs,
  observedUntilMs,
  endCode: 1,
});
const openStream = {
  redelivered: () => opener(true, 65000, null),
  "redelivered-near": () => opener(true, 65500, null),
  "redelivered-early": () => opener(true, 10000, null),
  "redelivered-late": () => opener(true, 95000, null),
  "none-watched": () => opener(true, null, 88000),
  "none-unknown": () => opener(true, null, null),
  refused: () => opener(false, null, null),
};
const CELL = { L1: "L1", L2: "L2", "Opener-accepted": "O3", "Opener-redelivery": "O3", K1: "K1" };
const ROW_ID = {
  L1: "L1/sub600-stream10",
  L2: "L2/before-update",
  "Opener-accepted": "O3/accepted",
  "Opener-redelivery": "O3/open-stream-redelivery",
  K1: "K1/seek-order",
};

function cellFor(row, answer) {
  const complete = answer !== "incomplete";
  if (row === "L1") {
    const bracket = {
      redelivered: STREAM_BRACKET,
      "redelivered-near": STREAM_BRACKET,
      "redelivered-late": SUBSCRIPTION_BRACKET,
      subscription: SUBSCRIPTION_BRACKET,
      "redelivered-early": { visibleAfterMs: 1000, visibleByMs: 4000 },
    }[answer] ?? { visibleAfterMs: 7900, visibleByMs: null };
    return { complete, leases: [lease(bracket)] };
  }
  if (row === "K1") {
    const order = { "redelivered-early": [1, 0, 2], reversed: [2, 1, 0] }[answer] ?? [0, 1, 2];
    return {
      complete,
      seekOk: true,
      before: [0, 1, 2],
      after: order,
      marginMs: answer === "none-watched" ? 500 : 30000,
    };
  }
  const side = (openStream[answer] ?? openStream.redelivered)();
  if (row === "L2") {
    if (answer === "refused") return { complete };
    const { redeliveryMs, observedUntilMs } = side;
    return {
      complete,
      subscriptionSeconds: 120,
      messages: [
        { message: "before-update", streamSeconds: 10, redeliveryMs, observedUntilMs },
        { message: "after-update", streamSeconds: 30, redeliveryMs, observedUntilMs },
      ],
      endCode: 1,
    };
  }
  return { complete, ...side };
}

// The second recording's answer when the two recordings disagree.
const ALTERNATIVE = {
  L1: (p) => (p === "redelivered" ? "subscription" : "redelivered"),
  K1: (p) => (p === "redelivered" ? "reversed" : "redelivered"),
  "Opener-accepted": (p) => (p === "refused" ? "none-watched" : "refused"),
  open: (p) => (p === "redelivered" ? "none-watched" : "redelivered"),
};

// The reading rules, written per answer rather than from the judge's code.
function expectedVerdict(row, production, local) {
  if (production === "incomplete" || local === "incomplete") return "NOT_COMPARABLE";
  if (row === "L1") {
    const reading = { redelivered: "stream", subscription: "subscription" }[production];
    const localReading = { "redelivered-near": "stream", "redelivered-late": "subscription" }[
      local
    ];
    if (!reading || !localReading) return "NOT_COMPARABLE";
    return reading === localReading ? "MATCH" : "DIVERGES";
  }
  if (row === "K1") {
    if (production === "none-watched") return "NOT_COMPARABLE";
    const after = (a) => ({ "redelivered-early": "102", reversed: "210" })[a] ?? "012";
    return after(production) === after(local) ? "MATCH" : "DIVERGES";
  }
  if (row === "Opener-accepted")
    return (production === "refused") === (local === "refused") ? "MATCH" : "DIVERGES";
  if (production === "refused" || local === "refused") return "NOT_COMPARABLE";
  if (production === "none-unknown") return "NOT_COMPARABLE";
  if (production === "redelivered")
    return {
      "redelivered-near": "MATCH",
      "redelivered-early": "DIVERGES",
      "redelivered-late": "DIVERGES",
      "none-watched": "DIVERGES",
    }[local];
  return {
    "redelivered-near": "DIVERGES",
    "redelivered-early": "DIVERGES",
    "redelivered-late": "NOT_COMPARABLE",
    "none-watched": "MATCH",
  }[local];
}

test("the pairwise table of the coverage ledger judges as the reading rules say", () => {
  for (const [row, production, local, recordings] of PAIRWISE) {
    const cellId = CELL[row];
    const second =
      recordings === "agree" ? production : (ALTERNATIVE[row] ?? ALTERNATIVE.open)(production);
    const recording = (runId, answer) => ({
      source: { runId },
      cells: { [cellId]: cellFor(row, answer) },
    });
    const report = judgeDeadline([recording("r1", production), recording("r2", second)], {
      cells: { [cellId]: cellFor(row, local) },
    });
    const found = report.rows.find((r) => r.id === ROW_ID[row]);
    const perRecording = [
      expectedVerdict(row, production, local),
      expectedVerdict(row, second, local),
    ];
    const label = `${row} ${production} ${local} ${recordings}`;
    assert.deepEqual(found.perRecording, perRecording, label);
    assert.equal(
      found.verdict,
      perRecording[0] === perRecording[1] ? perRecording[0] : "NOT_COMPARABLE",
      label,
    );
  }
});

test("the reduction rounds to whole ms, reads only Pull rows and reads a missing case result as not complete", () => {
  const c = capture();
  c.add(1004, {
    event: "lease-drop",
    cellId: "L1",
    subscription: "s/a",
    subscriptionSeconds: 600,
    streamSeconds: 10,
    deliveredClock: 5000.4,
    droppedClock: 5004.7,
  });
  c.pull("L1", "s/a", 4000, 4200, false, 1);
  c.add(5000, {
    event: "request-dispatch",
    cellId: "L1",
    requestId: 2,
    method: "Acknowledge",
    request: { subscription: "s/a" },
  });
  c.add(5100, {
    event: "response",
    cellId: "L1",
    requestId: 2,
    method: "Acknowledge",
    reply: { ok: true, status: 200, body: {} },
  });
  c.pull("L1", "s/a", 7000, 7200, true, 3);
  assert.deepEqual(reduceDeadlineCapture(c.rows).cells.L1, {
    complete: false,
    leases: [
      { subscriptionSeconds: 600, streamSeconds: 10, visibleAfterMs: 3000, visibleByMs: 6200 },
    ],
  });
});

test("the stream's last status ends the watch", () => {
  const c = capture();
  c.bind("O5", "m").inbound("O5", 2000, ["m"]).status("O5", 30000, 14).status("O5", 76000, 14);
  c.add(0, {
    event: "opener-lease-observation",
    cellId: "O5",
    openerSeconds: 5,
    subscriptionSeconds: 30,
    delivered: true,
    redeliveryMs: null,
    terminal: { code: 14 },
    windowExpired: false,
  });
  assert.equal(reduceDeadlineCapture(c.rows).cells.O5.observedUntilMs, 74000);
});

test("openStreamVerdict: a redelivery within the tolerance of the other side's watch is not comparable", () => {
  const none = { redeliveryMs: null, observedUntilMs: 81000 };
  assert.equal(
    openStreamVerdict({ redeliveryMs: 80000, observedUntilMs: 80000 }, none, DEFAULT_TOLERANCE_MS),
    "NOT_COMPARABLE",
  );
  assert.equal(
    openStreamVerdict({ redeliveryMs: 78000, observedUntilMs: 78000 }, none, DEFAULT_TOLERANCE_MS),
    "DIVERGES",
  );
});

test("an L1 interval that holds neither deadline is not comparable", () => {
  const production = fixture("stream-deadline-production.json");
  const local = structuredClone(fixture("stream-deadline-local-strict.json"));
  local.cells.L1.leases[0] = {
    ...local.cells.L1.leases[0],
    visibleAfterMs: 1000,
    visibleByMs: 4000,
  };
  const row = judgeDeadline(production.recordings, local).rows.find(
    (r) => r.id === "L1/sub600-stream10",
  );
  assert.equal(row.verdict, "NOT_COMPARABLE");
});

test("an incomplete cell is listed once although it has two rows", () => {
  const local = structuredClone(fixture("stream-deadline-local-strict.json"));
  local.cells.O1.complete = false;
  local.cells.L2.complete = false;
  const report = judgeDeadline(fixture("stream-deadline-production.json").recordings, local);
  assert.deepEqual(report.problems, [
    "local cell L2 is not complete",
    "local cell O1 is not complete",
  ]);
});

test("the two L2 messages are judged separately", () => {
  const local = structuredClone(fixture("stream-deadline-local-strict.json"));
  local.cells.L2.messages[1] = {
    ...local.cells.L2.messages[1],
    redeliveryMs: null,
    observedUntilMs: 85000,
  };
  const verdict = Object.fromEntries(
    judgeDeadline(fixture("stream-deadline-production.json").recordings, local).rows.map((r) => [
      r.id,
      r.verdict,
    ]),
  );
  assert.equal(verdict["L2/before-update"], "DIVERGES");
  assert.equal(verdict["L2/after-update"], "MATCH");
});

test("K1 diverges on the seek answer alone", () => {
  const local = structuredClone(fixture("stream-deadline-local-strict.json"));
  local.cells.K1.seekOk = false;
  const row = judgeDeadline(fixture("stream-deadline-production.json").recordings, local).rows.find(
    (r) => r.id === "K1/seek-order",
  );
  assert.equal(row.verdict, "DIVERGES");
});

test("the fixture tool reduces a capture file with its provenance and writes a new file only", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "deadline-fixture-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const c = capture();
  c.add(0, { event: "run-start", runId: "r1", envelopeId: "E", sourceHead: "h" });
  c.add(0, {
    event: "ordered-seek-observation",
    cellId: "K1",
    before: [0],
    after: [0],
    seekOk: true,
    publishMinusSeekTimeMs: 5000,
  });
  c.result("K1");
  const path = join(dir, "capture.jsonl");
  writeFileSync(path, `${c.rows.map((row) => JSON.stringify(row)).join("\n")}\n`);
  const reduced = reduceCaptureFile(path, { evidenceKind: "local" });
  assert.equal(reduced.source.runId, "r1");
  assert.equal(reduced.source.envelopeId, "E");
  assert.equal(reduced.source.sourceHead, "h");
  assert.match(reduced.source.captureSha256, /^[0-9a-f]{64}$/);
  assert.equal(reduced.source.evidenceKind, "local");
  assert.deepEqual(reduced.cells.K1, {
    complete: true,
    seekOk: true,
    before: [0],
    after: [0],
    marginMs: 5000,
  });
  const out = join(dir, "local.json");
  assert.equal(
    fixtureMain([
      "local",
      "--capture",
      path,
      "--profile",
      "strict",
      "--version",
      "0",
      "--out",
      out,
    ]),
    0,
  );
  assert.equal(JSON.parse(readFileSync(out, "utf8")).source.profile, "strict");
  assert.throws(
    () =>
      fixtureMain([
        "local",
        "--capture",
        path,
        "--profile",
        "strict",
        "--version",
        "0",
        "--out",
        out,
      ]),
    /EEXIST/,
  );
  assert.throws(
    () => fixtureMain(["production", "--capture", path, "--out", join(dir, "p.json")]),
    /two --capture/,
  );
  assert.throws(() => fixtureMain(["other"]), /production, local or judge/);
  const noStart = join(dir, "bare.jsonl");
  writeFileSync(noStart, `${JSON.stringify(c.rows[1])}\n`);
  assert.throws(() => reduceCaptureFile(noStart, {}), /no run-start row/);
});
