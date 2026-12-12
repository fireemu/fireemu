"""Compare Pub/Sub expiry across shared virtual clock changes without an intervening broker read."""

import csv
import http.client
import json
from datetime import datetime, timedelta
from pathlib import Path
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

from pubsub_named_control import CLOCK, DEFAULT, OWNED
from storage_large_objects import wait_ready


TABLE = Path(__file__).resolve().parents[2] / "verification/pict/pubsub-snapshot-clock.tsv"
WEEK = 7 * 24 * 3600


def stamp(seconds):
    return (datetime.fromisoformat(CLOCK.replace("Z", "+00:00")) +
            timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


def scenario(desc, case):
    control = urlsplit(desc["controlUrl"]).netloc
    pubsub = desc["environment"]["PUBSUB_EMULATOR_HOST"]
    clients = {addr: http.client.HTTPConnection(addr, timeout=5) for addr in (pubsub, control)}

    def call(host, method, resource, body=None):
        headers = {"Content-Type": "application/json"}
        if host == control:
            headers["Authorization"] = "Bearer " + desc["controlToken"]
        client = clients[host]
        client.request(method, "/v1/" + resource, json.dumps(body) if body is not None else None, headers)
        response = client.getresponse()
        raw = response.read()
        return response.status, json.loads(raw) if raw else {}

    def require(host, method, resource, body):
        status, result = call(host, method, resource, body)
        assert status == 200, (case, method, resource, status, result)
        return result

    try:
        project = DEFAULT
        base = "projects/" + project
        topic, sub = base + "/topics/source", base + "/subscriptions/queue"
        saved = base + "/snapshots/saved"
        require(pubsub, "PUT", topic, {})
        require(pubsub, "PUT", sub, {"topic": topic, "messageRetentionDuration": "600s"})
        require(pubsub, "PUT", saved, {"subscription": sub})
        route = "sessions/default/clock:"
        require(control, "POST", route + "advance", {"seconds": WEEK})
        require(control, "POST", route + "set", {"instant": CLOCK, "allowBackwards": True})
        return call(pubsub, "GET", saved)
    finally:
        for client in clients.values():
            client.close()


def run(binary, reference, case):
    with tempfile.TemporaryDirectory(prefix="femu-ps-clock-") as tmp:
        root = Path(tmp)
        config, ready, log = (root / name for name in ("config.json", "ready.json", "daemon.log"))
        config.write_text(json.dumps({"schemaVersion": 1, "profile": case["Profile"], "daemon": {"clockStart": CLOCK}}))
        args = [binary, "up", "--only", "firestore,pubsub", "--project", DEFAULT, "--config", config,
                "--http-port", "0", "--firestore-port", "0", "--pubsub-port", "0", "--owner-stdin", "--ready-file", ready]
        if reference:
            args += ["--ui-port", "0", "--hub-port", "0", "--logging-port", "0"]
        with log.open("wb") as output:
            with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=output, stderr=output, cwd=tmp) as child:
                try:
                    return scenario(wait_ready(child, ready, log), case)
                finally:
                    child.stdin.close()
                    try:
                        child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        child.terminate()
                        child.wait(timeout=5)


def main():
    native, reference = (Path(name).resolve() for name in sys.argv[1:])
    row = {"Profile": "emulator"}
    expected = run(reference, True, row)
    actual = run(native, False, row)
    assert expected[0] == 404
    assert actual == expected, (row, expected, actual)


if __name__ == "__main__":
    main()
