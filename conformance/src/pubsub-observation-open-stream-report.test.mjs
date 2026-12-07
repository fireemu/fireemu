import assert from "node:assert/strict";
import test from "node:test";
import {
  reduceOpenStreamCapture,
  reportOpenStream,
} from "./pubsub-observation/open-stream-judge.mjs";
import { between, forAll, pick } from "./fs-ent-pipeline/test-support.mjs";

// A capture builder: rows of one W1 cell, the stream label on every stream row, elapsed times from
// each stream's open.
function capture() {
  const rows = [];
  let n = 0;
  const api = {
    rows,
    add(row) {
      rows.push({ n: ++n, at: "2026-12-07T00:00:00.000Z", cellId: "W1", ...row });
      return api;
    },
    frame(stream, elapsedMs, attempt) {
      return api.add({
        event: "stream-frame",
        stream,
        direction: "in",
        elapsedMs,
        body: {
          receivedMessages: [
            {
              ackId: `ack-${stream}-${elapsedMs}`,
              message: { messageId: "m1", data: "x" },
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
    clock: {
      openerWrittenByMs: null,
      openedBeforePublish: false,
      publishReplyMs: null,
      publishTime: null,
      receivesMs: null,
      endMs: null,
    },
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
