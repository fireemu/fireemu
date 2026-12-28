import assert from "node:assert/strict";
import test from "node:test";
import { runPrograms } from "./session.mjs";

const root = "/v1/projects/demo-conformance/databases/(default)/documents/";
const doc = (id) => ({ path: root + id, fields: {} });
const instant = "2027-03-04T01:02:03.000000123Z";

test("production deletes only confirmed exclusive fixtures, even after partial seed failure", async (t) => {
  const docs = new Map(
    ["other/root", "other/root/sub/child", "c/collision", "c/own/sub/foreign"].map((id) => [
      root + id,
      "foreign",
    ]),
  );
  const deleted = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const { pathname, searchParams } = new URL(url);
    const reply = () =>
      Response.json({
        name: pathname.slice(4),
        createTime: docs.get(pathname),
        updateTime: "version",
        fields: { ts: { timestampValue: instant } },
      });
    if (init.method === "PATCH") {
      assert.equal(searchParams.get("currentDocument.exists"), "false");
      if (docs.has(pathname)) return new Response("", { status: 409 });
      docs.set(pathname, "ours");
      if (pathname.endsWith("unknown")) throw new Error("lost response");
      return reply();
    }
    if (init.method === "DELETE") {
      assert.equal(searchParams.get("currentDocument.updateTime"), "version");
      deleted.push(pathname);
      docs.delete(pathname);
      return Response.json({});
    }
    assert.equal(init.method, "GET");
    if (pathname.endsWith("replaced")) docs.set(pathname, "replacement");
    return reply();
  });
  const results = await runPrograms(
    [
      { id: "partial", seed: [doc("c/first"), doc("c/collision")], steps: [] },
      { id: "lost", seed: [doc("c/unknown")], steps: [] },
      {
        id: "precision",
        precision: true,
        seed: [doc("c/own"), doc("c/own/sub/mine"), doc("c/replaced")],
        steps: [{ id: "get", method: "GET", path: root + "c/own" }],
      },
      { id: "normal", steps: [{ id: "get", method: "GET", path: root + "other/root" }] },
    ],
    true,
  );
  assert.match(results.partial.seedError, /409/);
  assert.match(results.lost.seedError, /lost response/);
  assert.deepEqual(
    deleted.toSorted(),
    ["c/first", "c/own", "c/own/sub/mine"].map((id) => root + id),
  );
  assert.equal(docs.size, 6);
  assert.equal(results.precision.steps.get.body.fields.ts.timestampValue, instant);
  assert.equal(results.normal.steps.get.body.fields.ts.timestampValue, "<now>");
});

test("cleanup refuses unconfirmed names and malformed versions, tolerates missing documents", async (t) => {
  let stage;
  const deleted = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const { pathname } = new URL(url);
    if (init.method === "DELETE") deleted.push(stage);
    if (stage === init.method + "404") return new Response("", { status: 404 });
    if (stage === init.method + "403") return new Response("", { status: 403 });
    return Response.json({
      name: stage === "wrong" ? "other" : pathname.slice(4),
      createTime: stage === "noCreate" ? undefined : "ours",
      updateTime: stage === "noUpdate" ? undefined : "now",
    });
  });
  const run = () => runPrograms([{ id: "p", seed: [doc("c/d")], steps: [] }], true);
  for (stage of ["wrong", "noCreate"]) assert.equal((await run()).p.seedError, "unconfirmed seed");
  for (stage of ["GET403", "DELETE403", "noUpdate"]) await assert.rejects(run(), /403|version/);
  for (stage of ["GET404", "DELETE404"]) await run();
  assert.deepEqual(deleted, ["DELETE403", "DELETE404"]);
});

test("created children are tracked but reads, failures and unexpected response names are not", async (t) => {
  const deleted = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const { pathname, searchParams } = new URL(url);
    if (init.method === "DELETE") deleted.push(pathname);
    const id = searchParams.get("documentId");
    assert.ok(!pathname.endsWith("/noTime"));
    if (id === "fail")
      return Response.json(
        { name: pathname.slice(4) + "/fail", createTime: "now" },
        { status: 409 },
      );
    if (id === "noTime") return Response.json({ name: pathname.slice(4) + "/" + id });
    if (id === "noName") return Response.json({ createTime: "now" });
    if (id === "lost") throw "lost";
    if (id === "empty") throw new Error("");
    const parent = id === "wrong" ? "other" : pathname.slice(4);
    return Response.json({
      name:
        init.method === "POST"
          ? parent + "/" + (id === "different" ? "oops" : (id ?? "auto"))
          : parent,
      createTime: "now",
      updateTime: "now",
      values: ["2025-01-01T00:00:00Z", "2026-01-01T00:00:00Z", "2027 text"],
    });
  });
  const steps = [
    "new",
    "auto",
    "wrong",
    "different",
    "fail",
    "lost",
    "empty",
    "noTime",
    "noName",
    ".",
    "..",
    "",
  ].map((id) => ({
    id,
    method: "POST",
    credential: "owner",
    path: root + "c" + (id === "auto" ? "" : "?documentId=" + id),
  }));
  const { p } = await runPrograms([{ id: "p", steps }], true);
  assert.deepEqual(deleted, [root + "c/new", root + "c/auto"]);
  assert.deepEqual(p.steps.new.body.values, ["2025-01-01T00:00:00Z", "<now>", "2027 text"]);
  assert.equal(p.steps.new.credential.kind, "owner");
  assert.equal(p.steps.wrong.code, "probe-error");
  assert.equal(p.steps.different.code, "probe-error");
  for (const id of [".", "..", ""]) assert.equal(p.steps[id].code, "probe-error");
  for (const id of ["noTime", "noName"]) assert.equal(p.steps[id].code, "OK");
  assert.equal(p.steps.lost.message, "lost");
  assert.equal(p.steps.empty.message, "");
});

test("emulator clears only configured databases before seeding", async (t) => {
  const cleared = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    if (init.method === "DELETE") {
      await new Promise((resolve) => setImmediate(resolve));
      cleared.push(url.split("/").at(-2));
      return;
    }
    if (init.method === "POST") return Response.json({ name: "unspecified", createTime: "now" });
    if (new URL(url).pathname.endsWith("lost")) {
      assert.deepEqual(cleared, ["(default)", "other"]);
      throw "unavailable";
    }
    throw new Error("");
  });
  const result = await runPrograms(
    [
      { id: "one", databases: ["other"], seed: [doc("c/lost")] },
      { id: "two", seed: [doc("c/d")] },
      { id: "three", steps: [{ id: "create", path: root + "c", method: "POST" }] },
    ],
    false,
  );
  assert.deepEqual(cleared, ["(default)", "other", "(default)", "(default)"]);
  assert.equal(result.three.steps.create.code, "OK");
  assert.equal(result.one.seedError, "unavailable");
  assert.equal(result.two.seedError, "");
});
