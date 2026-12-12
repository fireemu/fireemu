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
    pubsub = desc["environment"].get("PUBSUB_EMULATOR_HOST", control)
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
        route = "sessions/default/clock:"
        if case["State"] == "NoPort":
            return require(control, "POST", route + "advance", {"seconds": 1})["clock"]
        if case["Source"] == "Other" or case["Move"] == "Named":
            require(control, "POST", "sessions", {"project": OWNED, "name": "other"})
        project = DEFAULT if case["Source"] == "Default" else OWNED
        base = "projects/" + project
        topic, sub = base + "/topics/source", base + "/subscriptions/queue"
        saved = base + "/snapshots/saved"
        require(pubsub, "PUT", topic, {})
        state = case["State"]
        config = {"topic": topic, "messageRetentionDuration": "600s", "enableMessageOrdering": state == "Ordered"}
        require(pubsub, "PUT", sub, config)
        if state == "Snapshot":
            first = require(pubsub, "PUT", saved, {"subscription": sub})
            assert first["expireTime"] == stamp(WEEK)
        else:
            require(pubsub, "POST", topic + ":publish", {"messages": [{"data": "YQ=="}]})
            if state == "Lease":
                pull = require(pubsub, "POST", sub + ":pull", {"maxMessages": 1, "returnImmediately": True})
                assert pull["receivedMessages"][0]["message"]["data"] == "YQ=="

        # A rejected clock move must leave all broker resources untouched.
        status, _ = call(control, "POST", route + "set", {"instant": "invalid"})
        assert status == 400, (case, status)
        deadline = WEEK if state == "Snapshot" else 600
        age = {"Before": deadline - 1, "Exact": deadline, "After": deadline + 1, "Late": WEEK + 1}[case["Age"]]
        move = case["Move"]
        if move in {"Advance", "Named"}:
            path = route if move == "Advance" else "sessions/other/clock:"
            moved = require(control, "POST", path + "advance", {"seconds": age})
        else:
            operation = "set" if move == "Set" else "advanceTo"
            moved = require(control, "POST", route + operation, {"instant": stamp(age)})
        assert moved["clock"] == stamp(age), (case, moved)

        # Do not touch Pub/Sub until after the rewind. A read at the high water mark would hide a missed sweep.
        if state == "Snapshot":
            require(control, "POST", route + "set", {"instant": CLOCK, "allowBackwards": True})
            result = call(pubsub, "GET", saved)
        else:
            result = call(pubsub, "PUT", saved, {"subscription": sub})
        return result, call(pubsub, "GET", base + "/snapshots")
    finally:
        for client in clients.values():
            client.close()


def run(binary, reference, case):
    with tempfile.TemporaryDirectory(prefix="femu-ps-clock-") as tmp:
        root = Path(tmp)
        config, ready, log = (root / name for name in ("config.json", "ready.json", "daemon.log"))
        config.write_text(json.dumps({"schemaVersion": 1, "profile": case["Profile"], "daemon": {"clockStart": CLOCK}}))
        services = "firestore" if case["State"] == "NoPort" else "firestore,pubsub"
        args = [binary, "up", "--only", services, "--project", DEFAULT, "--config", config,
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
    with TABLE.open(newline="") as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    cases.extend({"Profile": profile, "State": "NoPort"} for profile in ("strict", "emulator"))
    differences = []
    for row in cases:
        expected = run(reference, True, row)
        actual = run(native, False, row)
        if expected != actual:
            differences.append((row, expected, actual))
    print(f"Pub/Sub clock changes: {len(cases)} cases, {len(differences)} differences")
    assert not differences, differences[:1]


if __name__ == "__main__":
    main()
