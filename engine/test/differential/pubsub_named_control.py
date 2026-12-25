"""Compare public named session snapshots with the Rust daemon."""

import csv
import http.client
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

from storage_large_objects import wait_ready

DEFAULT = "demo-pubsub-named"
OWNED = DEFAULT + "-owned"
FOREIGN = DEFAULT + "-foreign"
CLOCK = "2026-02-01T08:00:00Z"
TABLE = Path(__file__).resolve().parents[2] / "verification/pict/pubsub-named-control.tsv"


def run(binary, reference, directory, case):
    directory.mkdir()
    config, ready, log = (directory / name for name in ("config.json", "ready.json", "daemon.log"))
    config.write_text(json.dumps({"schemaVersion": 1, "profile": "emulator", "daemon": {"clockStart": CLOCK}}))
    open_port = case["Listener"] == "Open"
    args = [str(binary), "up", "--project", DEFAULT, "--config", str(config), "--ready-file", str(ready),
            "--only", "firestore,pubsub" if open_port else "firestore", "--owner-stdin",
            "--http-port", "0", "--firestore-port", "0", "--pubsub-port", "0"]
    if reference:
        args += ["--ui-port", "0", "--hub-port", "0", "--logging-port", "0"]
    with log.open("wb") as logs:
        with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=logs, stderr=logs, cwd=directory) as daemon:
            try:
                desc = wait_ready(daemon, ready, log)
                return scenario(desc, case)
            finally:
                daemon.stdin.close()
                try:
                    daemon.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    daemon.terminate()
                    daemon.wait(timeout=5)


def scenario(desc, case):
    control = urlsplit(desc["controlUrl"]).netloc
    token = desc["controlToken"]
    pubsub = desc["environment"].get("PUBSUB_EMULATOR_HOST")
    assert (pubsub is not None) == (case["Listener"] == "Open"), desc["environment"]
    firestore = desc["environment"]["FIRESTORE_EMULATOR_HOST"]

    def call(host, method, path, body=None, status=200):
        conn = http.client.HTTPConnection(host, timeout=5)
        try:
            headers = {"Content-Type": "application/json"}
            if host == control:
                headers["Authorization"] = f"Bearer {token}"
            conn.request(method, path, json.dumps(body) if body is not None else None, headers)
            response = conn.getresponse()
            raw = response.read()
            assert response.status == status, (method, path, status, response.status, raw)
            return json.loads(raw) if raw else None
        finally:
            conn.close()

    def session(method, path="", body=None, status=200):
        return call(control, method, "/v1/sessions" + path, body, status)

    def ps(method, name, body=None, status=200):
        return call(pubsub, method, "/v1/" + name, body, status)

    def doc(method, value=None):
        name = f"/v1/projects/{OWNED}/databases/(default)/documents/items/doc"
        body = {"fields": {"value": {"stringValue": value}}} if value is not None else None
        return call(firestore, method, name, body)["fields"]["value"]["stringValue"]

    session("POST", body={"name": "owned", "project": OWNED})
    session("POST", body={"name": "foreign", "project": FOREIGN})
    doc("PATCH", "captured")
    collection = "/owned/snapshots"
    checkpoint = collection + "/scope"
    replaced = case["Capture"] == "Replace"

    def capture(name):
        return session("POST", collection, {"name": name})

    baseline = capture("scope" if replaced else "baseline")
    topic = f"projects/{OWNED}/topics/local-topic"
    foreign_topic = f"projects/{FOREIGN}/topics/foreign-topic"
    sub = f"projects/{OWNED}/subscriptions/local-sub"
    topology = case["Topology"]
    if pubsub:
        ps("PUT", topic, {})
        ps("PUT", foreign_topic, {})
        ps("PUT", sub, {"topic": foreign_topic if topology == "CapturedExternal" else topic})
        ps("POST", (foreign_topic if topology == "CapturedExternal" else topic) + ":publish",
           {"messages": [{"data": "Y2FwdHVyZWQ="}]})
    saved = capture("scope")
    added = saved["bytes"] - baseline["bytes"]
    assert added > 0 if pubsub else added == 0, (case, baseline, saved)
    assert saved["byteLimit"] == 1 << 30
    assert saved["replaced"] == replaced
    if not replaced:
        assert session("DELETE", collection + "/baseline")["retainedBytes"] == saved["bytes"]
    listed = session("GET", collection)
    assert listed["retainedBytes"] == listed["snapshots"][0]["bytes"] == saved["bytes"]
    assert listed["snapshots"][0]["clock"] == saved["clock"] == CLOCK

    current_clock = session("POST", "/owned/clock:advance", {"seconds": 2})["clock"]
    assert current_clock == "2026-02-01T08:00:02Z"
    doc("PATCH", "live")
    scratch = f"projects/{OWNED}/topics/post-capture"
    if pubsub:
        ps("PUT", scratch, {})
    if topology == "CapturedExternal":
        ps("DELETE", foreign_topic)
        ps("PUT", foreign_topic, {})
    if topology == "RetainedExternal":
        ps("DELETE", topic)
        ps("PUT", topic, {})
        ps("PUT", f"projects/{FOREIGN}/subscriptions/kept-sub", {"topic": topic})

    rejects = topology != "Local"
    for _ in range(2):
        result = session("POST", checkpoint + ":restore", {}, 500 if rejects else 200)
        assert session("POST", "/foreign/clock:advance", {"millis": 0})["clock"] == current_clock
        if rejects:
            message = result["error"]["message"]
            assert "Pub/Sub" in message and "nothing was restored" in message, result
            assert doc("GET") == "live"
            ps("GET", scratch)
        else:
            assert result["clock"] == CLOCK and result["restored"]
            assert doc("GET") == "captured"
            if pubsub:
                ps("GET", foreign_topic)
                ps("GET", scratch, status=404)
                pull = ps("POST", sub + ":pull", {"maxMessages": 1, "returnImmediately": True})
                assert pull["receivedMessages"][0]["message"]["data"] == "Y2FwdHVyZWQ=", pull
                ps("PUT", scratch, {})
            doc("PATCH", "live")
    assert session("DELETE", checkpoint)["retainedBytes"] == 0
    return added


def main():
    native, reference = (Path(arg).resolve() for arg in sys.argv[1:])
    with TABLE.open(newline="") as rows:
        for case in csv.DictReader(rows, delimiter="\t"):
            with tempfile.TemporaryDirectory(prefix="femu-pubsub-named-") as scratch:
                root = Path(scratch)
                expected = run(reference, True, root / "rust", case)
                actual = run(native, False, root / "native", case)
                assert actual == expected, (case, expected, actual)
                print(case, actual, flush=True)


if __name__ == "__main__":
    main()
