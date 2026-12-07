import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync as readFixtureFile } from "node:fs";
import {
  judgeOpenStream,
  leaseBracket,
  readProductionOpenStream,
  reduceOpenStreamCapture,
  reportOpenStream,
} from "./pubsub-observation/open-stream-judge.mjs";
import { between, forAll, pick } from "./fs-ent-pipeline/test-support.mjs";

// A capture builder: rows of one W1 cell, the stream label on every stream row, elapsed times from
// each stream's open.
function capture({ bound = true } = {}) {
  const rows = [];
  let n = 0;
  const api = {
    rows,
    add(row) {
      rows.push({ n: ++n, at: "2026-12-07T00:00:00.000Z", cellId: "W1", ...row });
      return api;
    },
    // The cell's one publication, as the recorder binds it before any stream delivers.
    binding(messageId = "m1", data = "x") {
      return api.add({ event: "publication-binding", messageId, data });
    },
    frame(stream, elapsedMs, attempt, message = { messageId: "m1", data: "x" }) {
      return api.add({
        event: "stream-frame",
        stream,
        direction: "in",
        elapsedMs,
        body: {
          receivedMessages: [
            {
              ackId: `ack-${stream}-${elapsedMs}`,
              message,
              ...(attempt === undefined ? {} : { deliveryAttempt: attempt }),
            },
          ],
        },
      });
    },
    status(stream, elapsedMs, code, details = "d") {
      return api.add({ event: "stream-status", stream, elapsedMs, code, details });
    },
    observation(stream, fields) {
      const group = stream[0];
      const conditions = {
        a: [10, 10, "1"],
        b: [60, 10, "1"],
        c: [10, 60, "1"],
        d: [10, 120, "1"],
        e: [30, 10, "10"],
      }[group];
      return api.add({
        event: "open-stream-observation",
        stream,
        group,
        subscriptionSeconds: conditions[0],
        openerSeconds: conditions[1],
        maxOutstandingMessages: conditions[2],
        delivered: true,
        afterDrop: null,
        ...fields,
      });
    },
    result(complete = true) {
      return api.add({ event: "case-result", complete });
    },
  };
  if (bound) api.binding();
  return api;
}

// A stream opened at 1000 on the cell clock, its opener written by 1100, the publication dispatched
// at 2500 and answered at 2600.
const ON_CLOCK = {
  openedMs: 1000,
  openerWrittenByMs: 1100,
  openedBeforePublish: true,
  publishDispatchMs: 2500,
  publishReplyMs: 2600,
  publishTime: "2026-12-07T00:00:02.600Z",
};

test("a stream reduces to its delivery, redeliveries from frame arrival, intervals and end", () => {
  const c = capture();
  c.frame("a1", 2000.4, 1).frame("a1", 67100.2, 2).frame("a1", 131900.9, 3);
  c.add({ event: "stream-frame", stream: "a1", direction: "in", elapsedMs: 90000, body: {} });
  c.add({
    event: "stream-frame",
    stream: "a1",
    direction: "out",
    elapsedMs: 0,
    body: { subscription: "s" },
  });
  c.observation("a1", {
    end: { kind: "window", code: null, sinceDeliveryMs: 240000, atMs: 242500.2 },
    ...ON_CLOCK,
  });
  c.status("a1", 242010, 1, "Cancelled on client");
  c.result();
  const { cells } = reduceOpenStreamCapture(c.rows);
  assert.equal(cells.W1.complete, true);
  assert.deepEqual(cells.W1.streams, [
    {
      stream: "a1",
      group: "a",
      subscriptionSeconds: 10,
      openerSeconds: 10,
      maxOutstandingMessages: "1",
      delivered: true,
      redeliveriesSinceDeliveryMs: [65100, 129901],
      intervalsMs: [65100, 64801],
      deliveryAttempts: [1, 2, 3],
      end: { kind: "window", code: null, details: null, sinceDeliveryMs: 240000 },
      afterDrop: null,
      // From the publication's dispatch at 2500: frames arrive at 1000 + elapsedMs.
      clock: {
        openerWrittenByMs: -1400,
        openedBeforePublish: true,
        publishReplyMs: 100,
        publishTime: "2026-12-07T00:00:02.600Z",
        receivesMs: [500, 65600, 130401],
        endMs: 240000,
      },
    },
  ]);
});

test("a server end keeps its code, details and time from the stream's status, and the after-drop bracket", () => {
  const c = capture();
  c.frame("c2", 1500);
  c.status(
    "c2",
    76500.6,
    14,
    "The service was unable to fulfill your request. Please try again. [code=8a75]",
  );
  c.observation("c2", {
    end: { kind: "server", code: 14, sinceDeliveryMs: 75010 },
    afterDrop: {
      cutSinceDeliveryMs: 75010.2,
      polls: 3,
      visibleAfterMs: 95020.7,
      visibleByMs: 107300.1,
      pullCapReached: true,
      pulls: [
        { dispatchMs: 80000.4, replyMs: 80700, hit: false },
        { dispatchMs: 90000, replyMs: 90700, hit: false },
        { dispatchMs: 100000, replyMs: 110500.5, hit: true },
      ],
    },
    ...ON_CLOCK,
  });
  c.result();
  const [stream] = reduceOpenStreamCapture(c.rows).cells.W1.streams;
  assert.deepEqual(stream.end, {
    kind: "server",
    code: 14,
    details: "The service was unable to fulfill your request. Please try again. [code=8a75]",
    sinceDeliveryMs: 75001,
  });
  assert.deepEqual(stream.deliveryAttempts, [null]);
  assert.deepEqual(stream.redeliveriesSinceDeliveryMs, []);
  assert.deepEqual(stream.intervalsMs, []);
  assert.deepEqual(stream.afterDrop, {
    cutSinceDeliveryMs: 75010,
    polls: 3,
    visibleAfterMs: 95021,
    visibleByMs: 107300,
    pullCapReached: true,
    pulls: [
      { dispatchMs: 77500, replyMs: 78200, hit: false },
      { dispatchMs: 87500, replyMs: 88200, hit: false },
      { dispatchMs: 97500, replyMs: 108001, hit: true },
    ],
  });
  // The end is the status row's arrival on the cell clock: 1000 + 76500.6 - 2500.
  assert.equal(stream.clock.endMs, 75001);
  assert.deepEqual(stream.clock.receivesMs, [0]);
});

test("a stream without a delivery has no times, and a missing case result is not complete", () => {
  const c = capture();
  c.observation("b3", {
    delivered: false,
    end: { kind: "no-delivery", code: null, sinceDeliveryMs: null },
  });
  const { cells } = reduceOpenStreamCapture(c.rows);
  assert.equal(cells.W1.complete, false);
  assert.deepEqual(cells.W1.streams[0], {
    stream: "b3",
    group: "b",
    subscriptionSeconds: 60,
    openerSeconds: 10,
    maxOutstandingMessages: "1",
    delivered: false,
    redeliveriesSinceDeliveryMs: null,
    intervalsMs: null,
    deliveryAttempts: null,
    end: { kind: "no-delivery", code: null, details: null, sinceDeliveryMs: null },
    afterDrop: null,
    // No publication was recorded for this stream, so it has no place on the cell clock.
    clock: null,
  });
});

test("frames of other streams and other cells are not counted", () => {
  const c = capture();
  c.frame("a1", 2000).frame("a2", 3000).frame("a2", 13000);
  c.add({
    event: "stream-frame",
    cellId: "L1",
    stream: "a1",
    direction: "in",
    elapsedMs: 5000,
    body: { receivedMessages: [{ ackId: "x", message: {} }] },
  });
  c.observation("a1", { end: { kind: "window", code: null, sinceDeliveryMs: 240000 } });
  c.observation("a2", { end: { kind: "window", code: null, sinceDeliveryMs: 240000 } });
  const streams = reduceOpenStreamCapture(c.rows).cells.W1.streams;
  assert.deepEqual(
    streams.map((s) => [s.stream, s.redeliveriesSinceDeliveryMs]),
    [
      ["a1", []],
      ["a2", [10000]],
    ],
  );
});

test("the reduction keeps no names, ack ids or message ids", () => {
  const c = capture();
  c.frame("a1", 2000).frame("a1", 12000);
  c.observation("a1", { end: { kind: "window", code: null, sinceDeliveryMs: 240000 } });
  c.add({ event: "publication-binding", messageId: "m1", data: "x" });
  const text = JSON.stringify(reduceOpenStreamCapture(c.rows));
  for (const word of ["ackId", "ack-", "messageId", "projects/"])
    assert.equal(text.includes(word), false, word);
});

test("the report gives each condition's ranges and never a verdict", () => {
  const c = capture();
  c.frame("a1", 2000).frame("a1", 67000).frame("a1", 132000);
  c.observation("a1", { end: { kind: "window", code: null, sinceDeliveryMs: 240000 } });
  c.frame("a2", 2000).frame("a2", 68000);
  c.observation("a2", { end: { kind: "window", code: null, sinceDeliveryMs: 240000 } });
  c.frame("a3", 2000);
  c.status("a3", 80000, 14);
  c.observation("a3", {
    end: { kind: "server", code: 14, sinceDeliveryMs: 78000 },
    afterDrop: {
      cutSinceDeliveryMs: 78000,
      polls: 2,
      visibleAfterMs: 88000,
      visibleByMs: 99000,
      pullCapReached: false,
    },
  });
  c.frame("b1", 2000);
  c.observation("b1", { end: { kind: "window", code: null, sinceDeliveryMs: 240000 } });
  c.result();
  const report = reportOpenStream([
    { source: { runId: "r1" }, ...reduceOpenStreamCapture(c.rows) },
  ]);
  assert.equal(JSON.stringify(report).match(/MATCH|DIVERGES|verdict/), null);
  const a = report.groups.find((g) => g.group === "a");
  assert.deepEqual(a, {
    group: "a",
    subscriptionSeconds: 10,
    openerSeconds: 10,
    maxOutstandingMessages: "1",
    streams: 3,
    delivered: 3,
    redeliveredStreams: 2,
    firstRedeliveryMs: [65000, 66000],
    intervalsMs: [65000, 65000],
    watchedWithoutRedeliveryMs: [78000, 78000],
    serverEnds: [{ runId: "r1", stream: "a3", code: 14, sinceDeliveryMs: 78000 }],
    afterDropVisible: [{ runId: "r1", stream: "a3", afterMs: 88000, byMs: 99000 }],
  });
  const b = report.groups.find((g) => g.group === "b");
  assert.equal(b.redeliveredStreams, 0);
  assert.equal(b.firstRedeliveryMs, null);
  assert.deepEqual(b.watchedWithoutRedeliveryMs, [240000, 240000]);
  assert.deepEqual(report.problems, []);
  assert.deepEqual(
    report.groups.map((g) => g.group),
    ["a", "b", "c", "d", "e"],
  );
  assert.equal(report.groups.find((g) => g.group === "e").streams, 0);
});

test("the report lists an incomplete recording as a problem", () => {
  const c = capture();
  c.observation("a1", {
    delivered: false,
    end: { kind: "no-delivery", code: null, sinceDeliveryMs: null },
  });
  c.result(false);
  const report = reportOpenStream([
    { source: { runId: "r2" }, ...reduceOpenStreamCapture(c.rows) },
  ]);
  assert.deepEqual(report.problems, ["recording r2 cell W1 is not complete"]);
});

test("a property: the first redelivery range holds every stream's first redelivery, whatever the order", () => {
  forAll(
    300,
    (random) =>
      Array.from({ length: between(random, 1, 6) }, (_, index) => ({
        stream: `${pick(random, ["a", "b", "c", "d", "e"])}${index + 1}`,
        times: Array.from({ length: between(random, 0, 4) }, () =>
          between(random, 1000, 240000),
        ).toSorted((x, y) => x - y),
      })),
    (streams) => {
      const c = capture();
      for (const { stream, times } of streams) {
        c.frame(stream, 2000);
        for (const t of times) c.frame(stream, 2000 + t);
        c.observation(stream, { end: { kind: "window", code: null, sinceDeliveryMs: 240000 } });
      }
      c.result();
      const report = reportOpenStream([
        { source: { runId: "p" }, ...reduceOpenStreamCapture(c.rows) },
      ]);
      for (const group of report.groups) {
        const firsts = streams
          .filter((s) => s.stream[0] === group.group && s.times.length)
          .map((s) => s.times[0]);
        assert.deepEqual(
          group.firstRedeliveryMs,
          firsts.length ? [Math.min(...firsts), Math.max(...firsts)] : null,
        );
      }
    },
  );
});

async function withCaptures(t, captures) {
  const { mkdtempSync, rmSync, writeFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const dir = mkdtempSync(join(tmpdir(), "open-stream-fixture-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const paths = captures.map((rows, index) => {
    const path = join(dir, `capture-${index}.jsonl`);
    writeFileSync(path, `${rows.map((row) => JSON.stringify(row)).join("\n")}\n`);
    return path;
  });
  return { dir, paths, join };
}
function recordedCapture(runId) {
  const c = capture();
  c.add({
    event: "run-start",
    cellId: undefined,
    runId,
    envelopeId: "E1",
    sourceHead: "h".repeat(40),
  });
  c.frame("d1", 2000).frame("d1", 122000);
  c.observation("d1", { end: { kind: "window", code: null, sinceDeliveryMs: 240000 } });
  c.result();
  return c.rows;
}

test("the fixture tool writes a production fixture of two reductions with their provenance", async (t) => {
  const { main } = await import("./pubsub-observation/open-stream-fixture.mjs");
  const { readFileSync } = await import("node:fs");
  const { paths, dir, join } = await withCaptures(t, [
    recordedCapture("aaaaaaaaaaaa"),
    recordedCapture("bbbbbbbbbbbb"),
  ]);
  const out = join(dir, "production.json");
  assert.equal(main(["production", "--capture", paths[0], "--capture", paths[1], "--out", out]), 0);
  const fixture = JSON.parse(readFileSync(out, "utf8"));
  assert.equal(fixture.schema, 1);
  assert.deepEqual(
    fixture.recordings.map((r) => r.source.runId),
    ["aaaaaaaaaaaa", "bbbbbbbbbbbb"],
  );
  assert.equal(fixture.recordings[0].source.evidenceKind, "production");
  assert.match(fixture.recordings[0].source.captureSha256, /^[0-9a-f]{64}$/);
  assert.deepEqual(fixture.recordings[0].cells.W1.streams[0].redeliveriesSinceDeliveryMs, [120000]);
  // Never overwrites.
  assert.throws(
    () => main(["production", "--capture", paths[0], "--capture", paths[1], "--out", out]),
    /EEXIST/,
  );
  assert.throws(
    () => main(["production", "--capture", paths[0], "--out", join(dir, "x.json")]),
    /two --capture/,
  );
});

test("the fixture tool reports a local capture beside the production fixture and makes no verdict", async (t) => {
  const { main } = await import("./pubsub-observation/open-stream-fixture.mjs");
  const { readFileSync } = await import("node:fs");
  const { paths, dir, join } = await withCaptures(t, [
    recordedCapture("aaaaaaaaaaaa"),
    recordedCapture("cccccccccccc"),
  ]);
  const fixture = join(dir, "production.json");
  main(["production", "--capture", paths[0], "--capture", paths[0], "--out", fixture]);
  const out = join(dir, "local.json");
  assert.equal(
    main([
      "local",
      "--capture",
      paths[1],
      "--profile",
      "strict",
      "--version",
      "0.79.1",
      "--out",
      out,
    ]),
    0,
  );
  const local = JSON.parse(readFileSync(out, "utf8"));
  assert.deepEqual(local.source.profile, "strict");
  let printed = "";
  const code = main(["report", "--fixture", fixture, "--capture", paths[1]], (text) => {
    printed += text;
  });
  assert.equal(code, 0);
  const report = JSON.parse(printed);
  assert.deepEqual(Object.keys(report), ["production", "local"]);
  assert.equal(report.production.groups.find((g) => g.group === "d").streams, 2);
  assert.equal(report.local.groups.find((g) => g.group === "d").streams, 1);
  assert.equal(printed.match(/MATCH|DIVERGES|verdict/), null);
  assert.throws(() => main(["judge"]), /command is production, local or report/);
});

test("the fixture tool exits 1 when a reported recording is incomplete", async (t) => {
  const { main } = await import("./pubsub-observation/open-stream-fixture.mjs");
  const rows = recordedCapture("dddddddddddd").filter((row) => row.event !== "case-result");
  const { paths, dir, join } = await withCaptures(t, [recordedCapture("aaaaaaaaaaaa"), rows]);
  const fixture = join(dir, "production.json");
  main(["production", "--capture", paths[0], "--capture", paths[0], "--out", fixture]);
  assert.equal(
    main(["report", "--fixture", fixture, "--capture", paths[1]], () => {}),
    1,
  );
});

test("a frame that arrives after the delivery wait does not make the stream delivered", () => {
  const c = capture();
  c.frame("b3", 31500);
  c.observation("b3", {
    delivered: false,
    end: { kind: "no-delivery", code: null, sinceDeliveryMs: null },
  });
  const [stream] = reduceOpenStreamCapture(c.rows).cells.W1.streams;
  assert.equal(stream.delivered, false);
  assert.equal(stream.redeliveriesSinceDeliveryMs, null);
  assert.equal(stream.deliveryAttempts, null);
});

const fixture = (name) =>
  JSON.parse(
    readFixtureFile(
      new URL(`./pubsub-observation/fixtures/open-stream-${name}.json`, import.meta.url),
      "utf8",
    ),
  );
const V1_HEAD = "dfd1c92b390d89eda06a619fd2d631150be31505";

test("a capture of the v1 recorder (no cell clock) reduces with this tool, its clock null", () => {
  // The observation row exactly as the v1 recorder (dfd1c92b3) wrote it on production.
  const c = capture();
  c.frame("d1", 1500);
  c.status("d1", 79500, 14, "The service was unable to fulfill your request. Please try again.");
  c.add({
    event: "open-stream-observation",
    stream: "d1",
    group: "d",
    subscriptionSeconds: 10,
    openerSeconds: 120,
    maxOutstandingMessages: "1",
    delivered: true,
    deliveredAt: 1796655038877,
    deliveryAttempts: [null],
    redeliveriesSinceDeliveryMs: [],
    end: { kind: "server", code: 14, sinceDeliveryMs: 77999.4 },
    afterDrop: {
      cutSinceDeliveryMs: 78000.2,
      polls: 5,
      visibleAfterMs: 118000.6,
      visibleByMs: 121500.4,
      pullCapReached: false,
    },
  });
  c.result();
  const [stream] = reduceOpenStreamCapture(c.rows).cells.W1.streams;
  assert.equal(stream.clock, null);
  assert.deepEqual(stream.end, {
    kind: "server",
    code: 14,
    details: "The service was unable to fulfill your request. Please try again.",
    sinceDeliveryMs: 78000,
  });
  assert.deepEqual(stream.afterDrop, {
    cutSinceDeliveryMs: 78000,
    polls: 5,
    visibleAfterMs: 118001,
    visibleByMs: 121500,
    pullCapReached: false,
    pulls: [],
  });
  assert.deepEqual(leaseBracket(stream), {
    leaseStartMs: 0,
    lowerMs: 118001,
    upperMs: 121500,
    streamDeadlineMs: 120000,
    streamDeadline: "within",
    subscriptionDeadline: "contradicted",
  });
});

test("the production fixture is the two closed recordings of the v1 recorder", () => {
  const { recordings } = fixture("production");
  assert.deepEqual(
    recordings.map((recording) => recording.source),
    [
      {
        evidenceKind: "production",
        runId: "4fecb1138e60",
        envelopeId: "PUBSUB-OPEN-STREAM-20261207",
        sourceHead: V1_HEAD,
        captureSha256: "d8542a1b4909ab36" + recordings[0].source.captureSha256.slice(16),
      },
      {
        evidenceKind: "production",
        runId: "3f45978665df",
        envelopeId: "PUBSUB-OPEN-STREAM-20261207",
        sourceHead: V1_HEAD,
        captureSha256: "36fe095810c91351" + recordings[1].source.captureSha256.slice(16),
      },
    ],
  );
  for (const recording of recordings) {
    assert.equal(recording.cells.W1.complete, true);
    assert.equal(recording.cells.W1.streams.length, 15);
    for (const stream of recording.cells.W1.streams) {
      assert.equal(stream.clock, null, stream.stream);
      assert.equal(stream.delivered, true, stream.stream);
      // Every stream was ended by the service with code 14, 64.9 to 179.7 s after its delivery.
      assert.equal(stream.end.kind, "server", stream.stream);
      assert.equal(stream.end.code, 14, stream.stream);
      assert.ok(stream.end.sinceDeliveryMs > 64000 && stream.end.sinceDeliveryMs < 180000);
      assert.ok(stream.redeliveriesSinceDeliveryMs.length <= 1, stream.stream);
    }
  }
});

test("the production reading: no redelivery before 64 s, and leases expire at the stream deadline", () => {
  const reading = readProductionOpenStream(fixture("production").recordings);
  assert.deepEqual(reading.problems, []);
  assert.equal(reading.streams, 30);
  assert.equal(reading.redeliveredStreams, 7);
  assert.equal(reading.earliestRedeliveryMs, 64761);
  assert.equal(reading.noRedeliveryBeforeMs, 64000);
  // Only the opener 120 s streams polled before the message was visible; each bracket holds the
  // stream deadline and not the subscription's 10 s.
  const bounded = reading.leases.filter((lease) => lease.bracket.lowerMs !== null);
  assert.equal(reading.boundedLeases, 6);
  assert.deepEqual(bounded.map((lease) => lease.stream).toSorted(), [
    "d1",
    "d1",
    "d2",
    "d2",
    "d3",
    "d3",
  ]);
  for (const { bracket } of bounded) {
    assert.ok(bracket.lowerMs > 107000 && bracket.upperMs < 130000, JSON.stringify(bracket));
    assert.equal(bracket.streamDeadline, "within");
    assert.equal(bracket.subscriptionDeadline, "contradicted");
  }
  assert.equal(reading.leases.length, 30);
});

test("the committed local runs of the v1 recorder judge as the reading says", () => {
  const { recordings } = fixture("production");
  for (const [name, profile, version] of [
    ["local-strict", "strict", "0.79.1"],
    ["local-emulator", "emulator", "0.79.1"],
    ["local-official", "official", "15.28.2"],
  ]) {
    const local = fixture(name);
    assert.equal(local.source.profile, profile);
    assert.equal(local.source.version, version);
    assert.equal(local.source.sourceHead, V1_HEAD);
    const judged = judgeOpenStream(recordings, local);
    assert.deepEqual(judged.problems, []);
    const [early, lease] = judged.rules;
    // Every target redelivers at the opener deadline: groups a, b, e at 10 s and c at 60 s come
    // before 64 s; d's 120 s does not.
    assert.equal(early.verdict, "diverges", name);
    assert.deepEqual(early.early.map((stream) => stream.stream[0]).toSorted(), [
      "a",
      "a",
      "a",
      "b",
      "b",
      "b",
      "c",
      "c",
      "c",
      "e",
      "e",
      "e",
    ]);
    // No target ended a stream, so no after-drop bracket exists locally.
    assert.equal(lease.verdict, "not-exercised", name);
  }
});

// A reduced stream for the judge: delivered, with the given redeliveries and after-drop bracket.
const reduced = (stream, redeliveries, afterDrop = null) => ({
  stream,
  group: stream[0],
  subscriptionSeconds: 10,
  openerSeconds: { a: 10, b: 10, c: 60, d: 120, e: 10 }[stream[0]],
  delivered: true,
  redeliveriesSinceDeliveryMs: redeliveries,
  afterDrop,
});
const recording = (runId, streams, complete = true) => ({
  source: { runId },
  cells: { W1: { complete, streams } },
});
const drop = (polls, visibleAfterMs, visibleByMs) => ({ polls, visibleAfterMs, visibleByMs });

test("leaseBracket starts the lease at the last receive and bounds it below only after an empty Pull", () => {
  // A hit at the first Pull: the lease had ended by the reply.
  assert.deepEqual(leaseBracket(reduced("a1", [65000], drop(1, 150000, 151500))), {
    leaseStartMs: 65000,
    lowerMs: null,
    upperMs: 86500,
    streamDeadlineMs: 10000,
    // No empty Pull: the expiry is only bounded above, so the deadline is not read.
    streamDeadline: "unbounded",
    subscriptionDeadline: "unbounded",
  });
  // A first-Pull hit before the deadline contradicts it although nothing bounds it below.
  assert.equal(
    leaseBracket(reduced("d1", [], drop(1, 49000, 50000))).streamDeadline,
    "contradicted",
  );
  // Opener 120 s, subscription 10 s, server end at 130 s, first hit at 131 s.
  assert.deepEqual(
    (({ streamDeadline, subscriptionDeadline }) => ({ streamDeadline, subscriptionDeadline }))(
      leaseBracket(reduced("d1", [], drop(1, 130000, 131000))),
    ),
    { streamDeadline: "unbounded", subscriptionDeadline: "unbounded" },
  );
  // An empty Pull first: the deadline must lie in (lower, upper].
  const at = (lower, upper) => leaseBracket(reduced("d1", [], drop(2, lower, upper)));
  assert.equal(at(119999, 120000).streamDeadline, "within");
  assert.equal(at(120000, 125000).streamDeadline, "contradicted");
  assert.equal(at(110000, 119999).streamDeadline, "contradicted");
  assert.equal(leaseBracket(reduced("d1", [], null)), null);
  assert.equal(leaseBracket({ ...reduced("d1", [], drop(2, 1, 2)), delivered: false }), null);
  assert.equal(leaseBracket(reduced("d1", [], drop(2, 1, null))), null);
});

test("judgeOpenStream: the early bound is the earliest production redelivery cut to the second", () => {
  const production = [
    recording("p1", [reduced("a1", [65900]), reduced("b1", [])]),
    recording("p2", [reduced("a1", [64100]), reduced("d1", [], drop(3, 118000, 121000))]),
  ];
  const judge = (streams) => judgeOpenStream(production, recording("l", streams));
  const [early] = judge([reduced("a1", [64000]), reduced("c1", [70000])]).rules;
  assert.equal(early.noRedeliveryBeforeMs, 64000);
  assert.equal(early.verdict, "matches");
  const [diverging] = judge([reduced("a1", [63999]), reduced("c1", [70000, 10])]).rules;
  assert.equal(diverging.verdict, "diverges");
  assert.deepEqual(diverging.early, [
    { stream: "a1", firstRedeliveryMs: 63999 },
    { stream: "c1", firstRedeliveryMs: 70000 },
  ]);
  assert.equal(judge([]).rules[0].verdict, "not-exercised");
  assert.equal(
    judge([{ ...reduced("a1", [1]), delivered: false }]).rules[0].verdict,
    "not-exercised",
  );
});

test("judgeOpenStream: a local after-drop bracket matches only when it holds the stream deadline", () => {
  const production = [
    recording("p1", [reduced("a1", [65000]), reduced("d1", [], drop(3, 118000, 121000))]),
  ];
  const judge = (streams) => judgeOpenStream(production, recording("l", streams)).rules[1];
  assert.equal(judge([reduced("d1", [], drop(2, 119000, 120500))]).verdict, "matches");
  const diverging = judge([
    reduced("d1", [], drop(2, 119000, 120500)),
    reduced("c1", [], drop(3, 20000, 30000)),
  ]);
  assert.equal(diverging.verdict, "diverges");
  assert.equal(diverging.leases.length, 2);
  assert.equal(judge([reduced("a1", [])]).verdict, "not-exercised");
  // A first-Pull hit after the deadline bounds nothing below: not exercised, not matched.
  const unbounded = judge([reduced("d1", [], drop(1, 130000, 131000))]);
  assert.equal(unbounded.verdict, "not-exercised");
  assert.equal(
    judge([reduced("d1", [], drop(1, 130000, 131000)), reduced("d2", [], drop(2, 119000, 120500))])
      .verdict,
    "matches",
  );
  // A first-Pull hit before the deadline still diverges.
  assert.equal(judge([reduced("d1", [], drop(1, 49000, 50000))]).verdict, "diverges");
});

test("the production reading lists an incomplete cell, a lease off its deadline and no bounded lease", () => {
  const off = readProductionOpenStream([
    recording("p1", [reduced("d1", [], drop(1, 80000, 90000))], false),
  ]);
  assert.deepEqual(off.problems, [
    "production p1 cell W1 is not complete",
    "no production lease bracket has an empty Pull",
    "production p1 d1 does not hold its stream deadline",
  ]);
  assert.equal(off.earliestRedeliveryMs, null);
  assert.equal(off.noRedeliveryBeforeMs, null);
  assert.deepEqual(readProductionOpenStream([{ source: {}, cells: {} }]).problems, [
    "production null cell W1 is not complete",
    "no production lease bracket has an empty Pull",
  ]);
  const judged = judgeOpenStream(
    [recording("p1", [], false)],
    recording("l", [reduced("a1", [5])]),
  );
  assert.equal(judged.problems[0], "production p1 cell W1 is not complete");
  assert.equal(judged.rules[0].verdict, "not-exercised");
});

test("the cell clock keeps an opener written after the publication as not before it", () => {
  const c = capture();
  c.frame("a1", 1500);
  c.observation("a1", {
    end: { kind: "window", code: null, sinceDeliveryMs: 240000, atMs: 243000 },
    ...ON_CLOCK,
    openerWrittenByMs: 2700,
    openedBeforePublish: false,
  });
  c.frame("a2", 1500);
  const { openedBeforePublish: _dropped, ...withoutFlag } = ON_CLOCK;
  c.observation("a2", {
    end: { kind: "window", code: null, sinceDeliveryMs: 240000, atMs: 243000 },
    ...withoutFlag,
  });
  c.result();
  const [a1, a2] = reduceOpenStreamCapture(c.rows).cells.W1.streams;
  assert.equal(a1.clock.openedBeforePublish, false);
  assert.equal(a1.clock.openerWrittenByMs, 200);
  assert.equal(a2.clock.openedBeforePublish, false);
});

test("only frames of the bound publication count: a foreign message is not a delivery or redelivery", () => {
  const c = capture();
  // Another message (a foreign id, then the own id with other data) before the own delivery.
  c.frame("a1", 1000, 3, { messageId: "m-other", data: "x" });
  c.frame("a1", 1500, 4, { messageId: "m1", data: "other" });
  c.frame("a1", 2000);
  c.frame("a1", 12000);
  c.observation("a1", { end: { kind: "window", code: null, sinceDeliveryMs: 240000 } });
  c.result();
  const [stream] = reduceOpenStreamCapture(c.rows).cells.W1.streams;
  assert.deepEqual(stream.redeliveriesSinceDeliveryMs, [10000]);
  assert.deepEqual(stream.deliveryAttempts, [null, null]);
  // Without the binding row nothing is own.
  const unbound = capture({ bound: false });
  unbound.frame("a1", 2000);
  unbound.observation("a1", { end: { kind: "window", code: null, sinceDeliveryMs: 240000 } });
  unbound.result();
  assert.equal(reduceOpenStreamCapture(unbound.rows).cells.W1.streams[0].delivered, false);
});

test("each cell counts only its own bound publication, by its id and data", () => {
  const c = capture({ bound: false });
  // Another cell's binding comes first in the capture; this cell's publication has its own data.
  c.add({ event: "publication-binding", cellId: "L1", messageId: "m2", data: "y" });
  c.binding("m1", "d1");
  const own = { messageId: "m1", data: "d1" };
  c.frame("a1", 2000, undefined, own).frame("a1", 12000, undefined, own);
  // The same message in another cell's rows is not this cell's redelivery.
  c.add({
    event: "stream-frame",
    cellId: "L1",
    stream: "a1",
    direction: "in",
    elapsedMs: 5000,
    body: { receivedMessages: [{ ackId: "ack-l1", message: own }] },
  });
  c.observation("a1", { end: { kind: "window", code: null, sinceDeliveryMs: 240000 } });
  c.result();
  const [stream] = reduceOpenStreamCapture(c.rows).cells.W1.streams;
  assert.equal(stream.delivered, true);
  assert.deepEqual(stream.redeliveriesSinceDeliveryMs, [10000]);
});
