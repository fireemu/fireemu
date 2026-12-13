#!/usr/bin/env python3
"""Compare guarded UI routes and live product responses with fireemu 0.79.3."""

import csv
import json
import subprocess
import sys
import tempfile
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path

from ui_service_selection import wait_ready

TABLE = Path(__file__).resolve().parents[2] / "verification/pict/ui-pubsub-database.tsv"
PS = "pubsub/v1/projects/demo-ui/"
DB = "?session=default&project=demo-ui"
NS = DB + "&namespace=demo-ui-default-rtdb"


def cases(enabled):
    with TABLE.open() as table:
        for row in csv.DictReader(table, delimiter="\t"):
            if (row["Enabled"] == "on") != enabled:
                continue
            kind = row["Input"]
            if row["Service"] == "pubsub":
                path = PS + "topics/alpha" + {"valid": "", "malformed": "?pageSize=%", "unknown": "?x"}[kind]
            else:
                path = "database/data" + NS + {"valid": "", "malformed": "&path=%", "unknown": "&x"}[kind]
            yield row["Method"], path, ""
    if not enabled:
        return
    for path in ("pubsub/x", "pubsub/v1/projects/../topics", "pubsub/v1/projects/other/topics",
                 PS + "topics?pageSize=%FF", PS + "topics?pageSize=%00", PS + "topics?pageSize=2",
                 PS + "subscriptions", PS + "snapshots", PS + "topics/alpha/subscriptions",
                 PS + "topics/alpha/snapshots", "database/instances" + DB, "database/data",
                 "database/data?session=default", "database/data" + NS + "&path=a//b",
                 "database/data" + NS + "&query=foo%3D1", "database/data" + NS + "&project=x",
                 "database/data" + DB + "&namespace=other-default-rtdb", "database/data" + DB + "&namespace=other",
                 "database/request" + NS, "database/rules" + NS, "database/rules" + NS + "&path=x"):
        yield "GET", path, ""
    for path in ("database/nope" + DB, "database/instances" + NS, "database/data" + DB,
                 "database/data" + NS + "&unknown=1&other&unknown", "database/data" + NS + "&path=%C2%80",
                 "database/data" + NS + "&path=%FF", "database/data" + NS + "&path=%00",
                 "database/data" + NS + "&query=orderBy%3D%2522%2524key%2522%26limitToFirst%3D1",
                 "database/data" + NS + "&query=limitToLast%3D1%26limitToLast%3D2",
                 "database/data" + NS + "&query=shallow%3D%25", "database/instances?session=gone&project=demo-ui",
                 PS + "topics/..", PS + "topics/" + "a" * 255, PS + "topics/" + "a" * 256,
                 PS + "snapshots/missing", PS + "topics?%70ageSize=1", PS + "topics?pageToken=foo+bar"):
        yield "GET", path, ""
    for method, path in (("POST", "database/data" + NS), ("PATCH", "database/rules" + NS),
                         ("PATCH", PS + "snapshots/one"), ("POST", PS + "topics/one:pull"),
                         ("DELETE", PS + "snapshots/one"), ("PUT", PS + "snapshots/one")):
        yield method, path, "{}"
    yield "PUT", PS + "topics/bravo", "{}"
    yield "PUT", PS + "subscriptions/charlie", '{"topic":"projects/demo-ui/topics/bravo"}'
    yield "GET", PS + "subscriptions/charlie", ""
    yield "DELETE", PS + "subscriptions/charlie", ""
    yield "PATCH", PS + "topics/bravo?updateMask=labels", "{"
    yield "POST", PS + "topics/bravo:publish", '{"messages":[{"data":"YQ=="}]}'
    yield "DELETE", PS + "topics/bravo", ""
    for action in ("pull", "acknowledge", "modifyAckDeadline", "seek"):
        yield "POST", PS + "subscriptions/missing:" + action, "{}"
    data = "database/data" + NS + "&path=%2Fhello+world%2F"
    yield "PUT", data, '{"a":1}'
    yield "PATCH", data, '{"b":2}'
    yield "GET", data + "&query=shallow%3Dtrue", ""
    yield "GET", data, "1"
    yield "DELETE", data, ""
    yield "PUT", "database/rules" + NS, '{"rules":{".read":false}}'
    yield "GET", "database/request" + NS, ""
    yield "GET", "database/data" + NS, ""
    yield "PUT", data, "{"
    for path in (data, PS + "topics/bravo"):
        yield "PUT", path, "x" * 262145


def sample(binary, reference, enabled, requests, strict=False):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        ready, log = root / "ready.json", root / "daemon.log"
        args = [binary, "up", "--project", "demo-ui", "--owner-stdin", "--ready-file", ready,
                "--ui-port", "auto", "--http-port", "0", "--only", "database,pubsub" if enabled else "auth"]
        if enabled:
            args += ["--database-port", "0", "--pubsub-port", "0"]
        if strict:
            config = root / "config.json"
            config.write_text(json.dumps({"schemaVersion": 1, "profile": "strict",
                                          "pubsub": {"authentication": {"localBearerToken": "ui-test-only"}}}))
            args += ["--config", config]
        if reference:
            args += ["--auth-port", "0", "--hub-port", "auto"]
        with log.open("wb") as output:
            child = subprocess.Popen(args, stdin=subprocess.PIPE, cwd=root, stdout=output, stderr=subprocess.STDOUT)
            try:
                state, port = wait_ready(child, ready, log)
                headers = {"Authorization": "Bearer " + state["controlToken"], "Content-Type": "application/json"}
                results = []
                for method, path, body in requests:
                    with closing(HTTPConnection("127.0.0.1", port, timeout=30)) as client:
                        client.request(method, "/ui/api/" + path, body, headers)
                        response = client.getresponse()
                        fields = tuple(response.getheader(k) for k in
                                       ("Content-Type", "Cache-Control", "X-Content-Type-Options", "ETag"))
                        payload = response.read()
                        try:
                            payload = json.loads(payload)
                        except ValueError:
                            pass
                        results.append((response.status, fields, payload))
                return results
            finally:
                child.stdin.close()
                try:
                    child.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
                    raise


if __name__ == "__main__":
    native, rust = (Path(arg).resolve() for arg in sys.argv[1:])
    for enabled, strict in ((False, False), (True, False), (True, True)):
        requests = list(cases(enabled))
        expected = sample(rust, True, enabled, requests, strict)
        actual = sample(native, False, enabled, requests, strict)
        assert len(actual) == len(expected) == len(requests)
        errors = [(case[:2], a, b) for case, a, b in zip(requests, actual, expected) if a != b]
        assert not errors, errors
        print("UI Pub/Sub and Database", enabled, strict, len(requests), "passed")
