"""Compare Pub/Sub ownership across local project creation, reset and deletion."""

import csv
import http.client
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

from pubsub_named_control import CLOCK, DEFAULT, OWNED
from storage_large_objects import wait_ready

TABLE = Path(__file__).resolve().parents[2] / "verification/pict/pubsub-project-reset.tsv"
PEER = OWNED + "2"
UNCLAIMED = DEFAULT + "-extra"


def scenario(desc, case, suffix):
    host = desc["environment"]["PUBSUB_EMULATOR_HOST"]
    control = urlsplit(desc["controlUrl"]).netloc
    clients = {addr: http.client.HTTPConnection(addr, timeout=5) for addr in (control, host)}

    def call(address, method, name, body=None, statuses=(200,)):
        conn = clients[address]
        headers = {"Content-Type": "application/json"}
        if address == control:
            headers["Authorization"] = "Bearer " + desc["controlToken"]
        conn.request(method, "/v1/" + name, json.dumps(body) if body is not None else None, headers)
        response = conn.getresponse()
        raw = response.read()
        assert response.status in statuses, (case, method, name, response.status, raw)
        return response.status, json.loads(raw) if raw else {}

    def create(project, session, statuses=(200,)):
        return call(control, "POST", "sessions", {"project": project, "name": session}, statuses)[0]

    def observe():
        state = []
        for name in topics + subscriptions + snapshots:
            code, data = call(host, "GET", name, statuses=(200, 404))
            state.append((code, data.get("name"), data.get("topic")))
        return state

    try:
        action = case["Action"]
        create(PEER, "peer")
        if action != "Create":
            create(OWNED, "owned")
        projects = [DEFAULT, UNCLAIMED, OWNED, PEER]
        if action in ("Default", "Repeat"):
            removed, kept = DEFAULT, PEER
        else:
            removed, kept = OWNED, PEER
        topics = [f"projects/{project}/topics/source-{suffix}" for project in projects]
        for topic in topics:
            call(host, "PUT", topic, {})
        links = [(p, p) for p in projects]
        if case["Source"] in ("External", "Both"):
            links.append((kept, removed))
        if case["Source"] == "Both":
            links.append((removed, kept))
        subscriptions, snapshots = [], []
        for i, (owner, source) in enumerate(links):
            sub = f"projects/{owner}/subscriptions/queue-{i}"
            subscriptions.append(sub)
            call(host, "PUT", sub, {"topic": topics[projects.index(source)]})
        if case["Pending"] == "Yes":
            for topic in topics:
                call(host, "POST", topic + ":publish", {"messages": [{"data": "YQ=="}]})
        for i, (owner, _) in enumerate(links):
            snap = f"projects/{owner}/snapshots/saved-{i}"
            snapshots.append(snap)
            call(host, "PUT", snap, {"subscription": subscriptions[i]})

        before = observe()
        assert all(code == 200 for code, _, _ in before), (case, before)
        call(control, "DELETE", "sessions/default", statuses=(400,))
        assert observe() == before, (case, "default deletion changed resources")
        if action == "Create":
            status = create(OWNED, "owned")
        elif action == "Duplicate":
            status = create(OWNED, "owned", (409,))
        elif action == "Delete":
            status = call(control, "DELETE", "sessions/owned")[0]
        elif action == "Unknown":
            status = call(control, "POST", "sessions/missing/reset", {}, (404,))[0]
        elif action == "Named":
            status = call(control, "POST", "sessions/owned/reset", {})[0]
        else:
            status = call(control, "POST", "sessions/default/reset", {})[0]
        resources = observe()
        repeats = []
        if action == "Repeat":
            repeats.append(call(control, "POST", "sessions/default/reset", {})[0])
            repeats.append(observe())
        # A retained subscription must stay detached after a topic with the same name is recreated.
        topic = topics[projects.index(removed)]
        recreated = call(host, "PUT", topic, {}, (200, 409))[0]
        after = observe()
        # A fresh subscriber witnesses the new payload. A second pull detects any delivery behind the old backlog.
        fresh = f"projects/{removed}/subscriptions/fresh-{suffix}"
        call(host, "PUT", fresh, {"topic": topic})
        call(host, "POST", topic + ":publish", {"messages": [{"data": "Yg=="}]})

        def pull_twice(sub):
            payloads = []
            for _ in range(2):
                _, pull = call(host, "POST", sub + ":pull", {"maxMessages": 1, "returnImmediately": True})
                payloads.extend(m["message"]["data"] for m in pull.get("receivedMessages", []))
            return payloads

        published = pull_twice(fresh)
        assert published == ["Yg=="], (case, fresh, published)
        messages = [(sub, pull_twice(sub)) for i, sub in enumerate(subscriptions)
                    if resources[len(topics) + i][0] == 200]
        return {"before": before, "status": status, "resources": resources, "repeats": repeats,
                "recreated": recreated, "after": after, "messages": messages}
    finally:
        for conn in clients.values():
            conn.close()


def run(binary, reference, case, suffix, check=scenario):
    with tempfile.TemporaryDirectory(prefix="femu-ps-reset-") as tmp:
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
                    return check(wait_ready(child, ready, log), case, suffix)
                finally:
                    child.stdin.close()
                    try:
                        child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()


def main():
    native, reference = (Path(name).resolve() for name in sys.argv[1:])
    rng = random.Random(793)
    failures = []
    with TABLE.open(newline="") as table:
        rows = list(csv.DictReader(table, delimiter="\t"))
    for row in rows:
        suffix = str(rng.randrange(10**6))
        expected = run(reference, True, row, suffix)
        actual = run(native, False, row, suffix)
        if actual != expected:
            field = next(name for name in expected if expected[name] != actual[name])
            failures.append((row, field, expected[field], actual[field]))
    print(f"Pub/Sub project transitions: {len(rows)} cases and {len(failures)} differences")
    assert not failures, failures[:1]


if __name__ == "__main__":
    main()
