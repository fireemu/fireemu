"""Compare the Functions console routes with fireemu 0.79.3."""

import csv
import json
import os
import re
from pathlib import Path
import sys
import tempfile
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from functions_admin_list import inventory

TABLE = Path(__file__).resolve().parents[2] / "verification/pict/ui-functions-console.tsv"


def request(endpoint, auth, method, route, data):
    req = Request(endpoint + "/" + route, data, {**auth, "Content-Type": "application/json"}, method=method)
    try:
        response = urlopen(req, timeout=5)
    except HTTPError as error:
        response = error
    with response:
        headers = [response.headers.get(k) for k in ("Content-Type", "Cache-Control", "X-Accel-Buffering", "X-Content-Type-Options")]
        if headers[0] == "text/event-stream":
            body = [response.readline(), json.loads(response.readline().split(b":", 1)[1])]
        else:
            body = json.load(response)
            task = body.get("task", body)
            if "httpRequest" in task:
                http = task["httpRequest"]
                http["url"], count = re.subn(r"^http://127\.0\.0\.1:[1-9][0-9]*/", "http://127.0.0.1/", http["url"])
                assert count == 1
            if "durationMs" in body:
                assert body.pop("durationMs") >= 0
                # Express 5 in the reference runner emits x-powered-by/etag on res.send; femu_runner.mjs intentionally omits them.
                body["headers"] = [(k, v if k.lower() != "date" else "date") for k, v in body["headers"]
                                   if k.lower() not in ("x-powered-by", "etag")]
        return response.status, headers, body


def stream_invocation(endpoint, auth):
    with urlopen(Request(endpoint + "/logs", headers=auth), timeout=5) as response:
        assert response.readline() == b"event: snapshot\n"
        snapshot = json.loads(response.readline().split(b":", 1)[1])
        assert snapshot["invocations"] == [] and response.readline() == b"\n"
        data = b'{"headers":{"x-custom":"kept","X-Fireemu-Owner-Token":"forged"},"path":"/probe"}'
        invoked = request(endpoint, auth, "POST", "echo:invoke", data)
        assert invoked[0] == 200 and invoked[2]["body"] == "kept", invoked
        while True:
            event = response.readline()
            assert event.startswith(b"event: "), event
            payload = json.loads(response.readline().split(b":", 1)[1])
            assert response.readline() == b"\n"
            if event == b"event: invocation\n":
                assert payload["function"] == "echo" and payload["sequence"] == 1
                return invoked, payload


def sample(binary, reference, configured, profile):
    def console(endpoint, auth):
        with TABLE.open() as stream:
            cases = [(r["Method"], r["Route"], None if r["Method"] == "GET" else b"{}")
                     for r in csv.DictReader(stream, delimiter="\t") if (r["Runtime"] == "on") == configured]
        cases.sort(key=lambda case: case[1] != "logs")
        if configured:
            cases.extend(("POST", route, data) for route, data in [
                ("alerts", b'{"alertType":"crashlytics.newFatalIssue"}'), ("alerts", b"{"),
                ("alerts", b'{"alertType":"billing","appId":"other"}'),
                ("alerts", b'{"alertType":"billing","appId":"app-one","payload":{"x":1}}'),
                ("alerts", b'{"alertType":"\\u007f"}'), ("job:invoke", b"{}"), ("echo:enqueue", b"{}"),
                ("job:enqueue", b'{"id":"job-1","data":{"n":7},"scheduleTime":"2026-02-01T08:01:00Z"}'),
                ("job:enqueue", b'{"scheduleTime":"soon"}'),
                ("job:enqueue", b'{"id":"bad!"}'), ("job:enqueue", b'{"headers":{"a":1}}'),
                ("echo:invoke", b'{"bodyBase64":"e30=","query":"?x=1","path":"/ok"}'),
                ("echo:invoke", b'{"headers":{"bad name":"x"}}'),
                ("echo:invoke", b'{"headers":{"Connection":"x-hop-secret","x-hop-secret":"dropped","x-custom":"kept"}}'),
                ("echo:invoke", b'{"headers":{"Connection":"bad token"}}'),
                ("secret:invoke", b'{}'),
                ("echo:invoke", b'{"path":"bad"}'), ("echo:invoke", b'{"method":1}'),
                ("echo:invoke", b'{"body":"a","bodyBase64":"YQ=="}'),
            ])
        results = []
        for method, route, body in cases:
            if configured and route == "logs" and method == "GET":
                results.append(("stream", method, stream_invocation(endpoint, auth)))
            results.append((route, method, request(endpoint, auth, method, route, body)))
        return results

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "node_modules").symlink_to(Path(os.environ.get("FEMU_FUNCTIONS_SDK", reference.parents[2] / "conformance/node_modules")).resolve())
        (root / "settings.json").write_text(json.dumps({
            "schemaVersion": 1, "profile": profile, "appCheck": {"enabled": False},
            "daemon": {"clockStart": "2026-02-01T08:00:00Z"},
            "functions": {"source": ".", "clock": {"tasks": "virtual"}},
        }))
        (root / "package.json").write_text('{"name":"console","main":"index.cjs"}')
        (root / "index.cjs").write_text("""
const {onRequest} = require("firebase-functions/v2/https");
const {onTaskDispatched} = require("firebase-functions/v2/tasks");
const {onAlertPublished} = require("firebase-functions/v2/alerts");
exports.billing = onAlertPublished({alertType: "billing", appId: "app-one"}, async () => {});
exports.echo = onRequest((req, res) => {
  if (req.headers["x-fireemu-owner-token"]) return res.status(400).send("unexpected owner header");
  if (req.headers["x-hop-secret"]) return res.status(400).send("unexpected hop header");
  res.setHeader("x-echo-reply", "yes");
  res.send(req.headers["x-custom"] || "ok");
});
exports.secret = onRequest({invoker: "private"}, (req, res) => {
  if (req.headers["x-fireemu-owner-token"]) return res.status(400).send("unexpected owner header");
  res.send("private-ok");
});
exports.job = onTaskDispatched(async () => {});
""")
        return inventory(binary, root, root, binary == reference, configured=configured, console=console)


if __name__ == "__main__":
    native, rust = map(Path.resolve, map(Path, sys.argv[1:]))
    for enabled, profile in ((False, "emulator"), (True, "emulator"), (True, "strict")):
        expected = sample(rust, rust, enabled, profile)
        actual = sample(native, rust, enabled, profile)
        assert len(expected) == len(actual), (enabled, profile, len(expected), len(actual))
        errors = [(a, b) for a, b in zip(expected, actual) if a != b]
        assert not errors, (enabled, profile, errors)
