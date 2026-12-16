"""Check independent clock settings and bounded timer drains through real Functions workers."""

import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from functions_retry_idle import ROOT, SESSION, call, sample

FIXTURE = r"""
const {onRequest} = require("firebase-functions/v2/https");
const seen = [];
let handle;
exports.probe = onRequest(async (req, res) => {
  if (req.query.immediate) {
    const original = globalThis.setImmediate;
    setTimeout(() => {
      globalThis.setImmediate = (...args) => {
        seen.push("application immediate");
        return original(...args);
      };
    }, 1);
    setTimeout(() => { globalThis.setImmediate = original; }, 1);
  }
  if (req.query.cross) {
    const tag = req.query.cross;
    const delay = tag === "auto" ? 20 : 60000;
    const interval = setInterval(() => {
      clearInterval(interval);
      seen.push(tag + " interval");
    }, delay);
    setTimeout(() => seen.push(tag + " timeout"), delay);
  }
  if (req.query.date) {
    class DerivedDate extends Date {}
    const current = new DerivedDate();
    return res.json([current instanceof DerivedDate, current instanceof Date,
      Date.prototype.constructor === Date, Date.name, Date.length, Date.now(),
      current.getTime(), new DerivedDate(42).getTime(), Date.parse("1970-01-01T00:00:00Z")]);
  }
  if (req.query.invalid) {
    const timers = require("node:timers/promises");
    const outcomes = [];
    for (const option of [null, 1, {signal: null}, {signal: 1}, {ref: null}]) {
      for (const interval of [false, true]) {
        try {
          const result = interval ? timers.setInterval(1, 0, option).next() : timers.setTimeout(1, 0, option);
          const state = await Promise.race([result.catch(error => [error.name, error.message]),
            new Promise(resolve => setImmediate(() => resolve("pending")))]);
          outcomes.push(state);
        } catch (error) { outcomes.push(["sync", error.message]); }
      }
    }
    try { setTimeout(null, 1); } catch (error) { outcomes.push(error.message); }
    return res.json(outcomes);
  }
  if (req.query.real) {
    setTimeout(() => res.json({clockPinned: Date.now() === 1769932800000}), 10);
    return;
  }
  if (req.query.method) {
    const timers = require("node:timers");
    const promises = require("node:timers/promises");
    const {promisify} = require("node:util");
    const abort = new AbortController();
    const options = {signal: abort.signal};
    if (req.query.ref !== "default") options.ref = {on: true, off: false, invalid: 1}[req.query.ref];
    if (req.query.cancel === "before") abort.abort("early");
    const work = async () => {
      if (req.query.method === "interval") {
        let count = 0;
        for await (const tick of promises.setInterval(500, "tick", options)) {
          seen.push(tick);
          if (++count === 2) break;
        }
      } else {
        const wait = req.query.method === "timeout" ? promises.setTimeout : promisify(timers.setTimeout);
        seen.push(await wait(500, "resolved", options));
      }
    };
    work().catch(error => seen.push(error.name, error.message, error.cause ?? null))
      .finally(() => seen.push(require("node:events").getEventListeners(abort.signal, "abort").length));
    if (req.query.cancel === "waiting") abort.abort("waiting");
    timers.setTimeout(() => seen.push("module"), 750);
    const interval = timers.setInterval(() => {
      seen.push("module interval");
      timers.clearInterval(interval);
    }, 250);
  }
  if (req.query.kind) {
    const interval = req.query.kind === "interval";
    const delay = {one: 1, fractional: 1.9, max: 2147483647, overflow: 2147483648}[req.query.delay];
    const schedule = interval ? setInterval : setTimeout;
    handle = schedule(function (tag) {
      seen.push(tag, this === handle, this.hasRef());
      if (interval) this.close();
    }, delay, "handle");
    setTimeout(() => seen.push("peer"), 1);
    switch (req.query.action) {
      case "refresh": handle.refresh(); break;
      case "close": handle.close().refresh(); break;
      case "dispose": handle[Symbol.dispose](); break;
      case "numeric": clearTimeout(String(+handle)); break;
      case "unref": seen.push(handle.unref().hasRef(), handle.ref().hasRef()); break;
    }
  }
  if (req.query.again) handle.refresh();
  if (req.query.cleanup) clearInterval(handle);
  if (req.query.arm) {
    setTimeout(() => seen.push("first"), 1000);
    const cancelled = setTimeout(() => seen.push("cancelled"), 500);
    clearTimeout(cancelled);
    setTimeout(() => seen.push("second"), 1000);
    setTimeout(() => seen.push("last"), 2000);
  }
  if (req.query.repeat) {
    let calls = 0;
    const interval = setInterval(() => {
      seen.push("interval");
      if (++calls === 4) clearInterval(interval);
    }, 1);
    setTimeout(() => seen.push("single"), 2);
  }
  if (req.query.fail) {
    const failure = req.query.fail;
    setTimeout(() => {
      switch (failure) {
        case "null": throw null;
        case "getter": throw {get message() {throw 1;}};
        case "once": {
          let reads = 0;
          throw {get message() {return ++reads === 1 ? "once" : "twice";}};
        }
        case "short": throw "x".repeat(4096);
        case "long": throw "x".repeat(4080) + "青".repeat(6);
        case "escaped": throw "a\0\x01\b\t\r\n\f\u007f\u200b\ud800'\u0301";
        default: throw new Error('fixture failed');
      }
    }, 1);
    setTimeout(() => seen.push("after"), 1);
  }
  res.json(seen);
});
"""


def observe(info, root, virtual):
    control = info["controlUrl"].split("/v1", 1)[0].rstrip("/")
    results = []

    def post(action, payload, session=SESSION):
        status, _, body = call(control, session + "/clock:" + action, info["controlToken"], method="POST", payload=payload)
        if action == "runDue":
            results.append((status, body))
        else:
            assert status == 200, body

    def invoke(query=""):
        with urlopen("http://" + info["environment"]["FIREEMU_FUNCTIONS_HOST"] + "/demo-app/us-central1/probe" + query, timeout=5) as response:
            results.append(json.load(response))

    # The first request must reach the worker without a preceding session read or registration.
    post("runDue", {})
    assert results[0][0] == (200 if virtual else 503), results[0]
    if virtual:
        timers = results[0][1]["codebases"][0]["timers"]
        assert timers["due"] == timers["executed"] == timers["pending"] == 0, timers
    post("runDue", {})
    assert results[0] == results[1], results[:2]
    for budget in (0, 10001, -1, 1.5, 1.0, "1", None, False, 10000):
        post("runDue", {"budget": budget})
    if virtual:
        status, _, created = call(control, "/v1/sessions", info["controlToken"], method="POST",
                                  payload={"name": "named", "project": "demo-named"})
        assert status == 200, created
        malformed = Request(control + "/v1/sessions/named/clock:runDue", b"{",
                            {"Content-Type": "application/json", "Authorization": "Bearer " + info["controlToken"]})
        try:
            with urlopen(malformed, timeout=5) as response:
                raise AssertionError(response.status)
        except HTTPError as response:
            with response:
                assert response.code == 400 and json.load(response) == {"error": {"code": 400, "message": "INVALID_JSON_PAYLOAD"}}
        post("runDue", {"budget": 0}, "/v1/sessions/named")
        assert results[-1][0] == 400, results[-1]
        invoke("?arm=1")
        post("runDue", {})
        post("advance", {"seconds": 1})
        # A missing session cannot consume a timer. A registered session drains the shared queue.
        post("runDue", {"budget": 1}, "/v1/sessions/missing")
        assert results[-1][0] == 404, results[-1]
        post("runDue", {"budget": 1}, "/v1/sessions/named")
        assert results[-1][0] == 200, results[-1]
        assert results[-1][1]["codebases"][0]["timers"]["executed"] == 1
        invoke()
        post("runDue", {"budget": 1})
        invoke()
        post("runDue", {"budget": 10000})
        invoke()
        post("advance", {"seconds": 1})
        post("runDue", {})
        invoke()
        invoke("?repeat=1")
        post("advance", {"millis": 100})
        post("runDue", {"budget": 3})
        invoke()
        post("runDue", {})
        invoke()
        for failure in ("error", "null", "once", "short", "long", "escaped", "getter"):
            invoke("?fail=" + failure)
            post("advance", {"seconds": 1})
            post("runDue", {})
            invoke()
            post("runDue", {})
            invoke()
        with (ROOT / "verification/pict/functions-handles.tsv").open() as stream:
            for row in csv.DictReader(stream, delimiter="\t"):
                invoke("?kind={Kind}&delay={Delay}&action={Action}".format(**row))
                post("advance", {"millis": 3})
                post("runDue", {})
                invoke("?again=1")
                post("advance", {"millis": 3})
                post("runDue", {})
                invoke("?cleanup=1")
        with (ROOT / "verification/pict/functions-promise.tsv").open() as stream:
            for row in csv.DictReader(stream, delimiter="\t"):
                invoke("?method={Method}&cancel={Cancel}&ref={Ref}".format(**row))
                post("runDue", {})
                post("advance", {"seconds": 1})
                post("runDue", {})
                invoke()
        invoke("?invalid=1")
        for instant in ("1969-12-31T23:59:59.999999999Z", "1970-01-01T00:00:00.000000001Z",
                        "1969-12-31T23:59:59.999000000Z"):
            post("set", {"instant": instant, "allowBackwards": True})
            invoke("?date=1")
        invoke("?immediate=1")
        post("advance", {"millis": 1})
        post("runDue", {})
        invoke()
        assert "application immediate" not in results[-1]
        invoke("?cross=auto")
        post("resume", {"syncToRealTime": False})
        deadline = time.monotonic() + 3
        while True:
            invoke()
            if results[-1][-2:] == ["auto interval", "auto timeout"]:
                break
            results.pop()
            if time.monotonic() >= deadline:
                raise AssertionError('timers queued before resume did not run')
            time.sleep(0.02)
        invoke("?cross=manual")
        post("freeze", {})
        post("advance", {"seconds": 61})
        post("runDue", {})
        status, response = results.pop()
        assert status == 200, response
        timers = response["codebases"][0]["timers"]
        results.append([timers[key] for key in ("executed", "pending", "due")])
        invoke()
        assert results[-1][-2:] == ["manual interval", "manual timeout"]
    else:
        invoke("?real=1")
    return results


def main(native, rust, sdk):
    table = ROOT / "verification/pict/functions-clock-mode.tsv"
    with tempfile.TemporaryDirectory() as tmp, table.open() as stream:
        path = Path(tmp) / "settings.json"
        cases = list(csv.DictReader(stream, delimiter="\t"))
        clocks = [{k.lower(): v for k, v in row.items() if v != "omitted"} for row in cases]
        for clock in clocks + [{"unknown": "real"}, {"date": False}, {"timers": None}, []]:
            path.write_text(json.dumps({"schemaVersion": 1, "functions": {"clock": clock}}))
            output = [subprocess.run([cli, "config", "show", "--config", path, "--json"], capture_output=True)
                      for cli in (rust, native)]
            assert bool(output[0].returncode) == bool(output[1].returncode), clock
            if output[0].returncode:
                assert output[0].stderr == output[1].stderr, (clock, [r.stderr for r in output])
            else:
                assert json.loads(output[0].stdout) == json.loads(output[1].stdout), clock
        for index, clock in enumerate(({}, {"date": "virtual"}, {"date": "virtual", "timers": "virtual"})):
            expected, actual = [sample(cli, ref, sdk, Path(tmp) / f"{name}-{index}", "strict", "timers" in clock,
                                       FIXTURE, observe, clock=clock)
                                for cli, ref, name in ((rust, True, "rust"), (native, False, "native"))]
            assert len(expected) == len(actual)
            for i, (left, right) in enumerate(zip(expected, actual)):
                assert left == right, (clock, i, left, right)
    print(f"{len(clocks) + 4} clock configurations and three application timer traces match")


if __name__ == "__main__":
    main(*(Path(arg).resolve() for arg in sys.argv[1:]))
