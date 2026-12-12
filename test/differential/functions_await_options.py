"""Compare awaitIdle validation, complete success bodies and resumed keep-alive requests."""

import base64
from contextlib import closing
import csv
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import random
import select
import socket
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

from functions_outbox_records import PROJECT, ROOT, SESSION, wait_for
from resources_session_scope import call


TABLE = ROOT / "verification/pict/functions-await-options.tsv"
ROUTE = SESSION + ":awaitIdle"
FIXTURE = """
const {onTaskDispatched} = require("firebase-functions/v2/tasks");
const {existsSync, writeFileSync} = require("node:fs");
const options = {retryConfig: {maxAttempts: 2, minBackoffSeconds: 10, maxBackoffSeconds: 10},
                 rateLimits: {maxConcurrentDispatches: 10, maxDispatchesPerSecond: 500}};
exports.alpha = onTaskDispatched(options, async () => {});
exports.queue = onTaskDispatched(options, async ({data}) => {
    if (data.retry && !existsSync("failed")) {
        writeFileSync("failed", "");
        throw new Error("retry once");
    }
});
"""


def cases(rows):
    values = {"yes": True, "no": False, "null": None, "text": "false", "number": 0, "badCase": "ALL"}
    for row in rows:
        fields = (("scope", row["Scope"]), ("includeBroker", row["Broker"]), ("compact", row["Compact"]))
        yield json.dumps({key: values.get(value, value) for key, value in fields if value != "omitted"})
    yield from ("", "null", "[]", "false", "123", '"all"', "{", '{"scope":',
                '{"scope":"bad","scope":"all"}', '{"includeBroker":null,"includeBroker":true}',
                '{"compact":true,"compact":"false"}', '{"scope":"runnable","other":{"scope":false}}')
    rng = random.Random(793)
    for _ in range(20):
        yield json.dumps({key: rng.choice([0, 1, -1, True, False, None, "all", "runnable", "all\0", [], {}])
                          for key in ("scope", "compact", "includeBroker") if rng.randrange(3)})


def exercise(info, rows, broker):
    origin = "http://" + urlsplit(info["controlUrl"]).netloc
    token = info["controlToken"]
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
    observations = {}

    def connection():
        return HTTPConnection(urlsplit(origin).netloc, timeout=10)

    def receive(client):
        response = client.getresponse()
        return response.status, json.loads(response.read())

    def idle(payload):
        with closing(connection()) as client:
            client.request("POST", ROUTE, payload if isinstance(payload, str) else json.dumps(payload), headers)
            return receive(client)

    def advance(seconds):
        status, _, body = call(origin, SESSION + "/clock:advance", token, method="POST", payload={"seconds": seconds})
        assert status == 200, body

    def submit(task_id, due=None, queue="queue", retry=False):
        path = f"projects/{PROJECT}/locations/us-central1/queues/{queue}/tasks"
        data = base64.b64encode(json.dumps({"data": {"retry": retry}}).encode()).decode()
        task = {"name": path + "/" + task_id, "httpRequest": {"body": data}}
        if due is not None:
            task["scheduleTime"] = "2026-02-01T08:" + due + "Z"
        status, _, body = call("http://" + info["environment"]["CLOUD_TASKS_EMULATOR_HOST"], "/" + path, None,
                               method="POST", payload={"task": task})
        assert status == 200, body

    for payload in cases(rows):
        observations["input " + payload] = idle(payload)

    advance(1)
    with closing(connection()) as first, closing(connection()) as peer:
        for round_no in range(2):
            submit(f"hold-{round_no}", f"00:0{round_no + 2}")
            if round_no == 0:
                for delay in (-1, 0.01, -0.01):
                    with closing(connection()) as probe:
                        probe.request("POST", ROUTE, json.dumps({"timeoutSeconds": delay}), headers)
                        assert select.select([probe.sock], [], [], 3)[0], ("timeoutSeconds was ignored", delay)
                        observations[f"deadline {delay}"] = receive(probe)[0]
            for client, short in ((first, not round_no), (peer, bool(round_no))):
                opts = {"compact": True, "includeBroker": True} if short else {}
                if round_no == 1:
                    opts.update(timeoutMillis=0, timeoutSeconds="0" if short else 2**63)
                client.request("POST", ROUTE, json.dumps(opts), headers)
            sockets = [first.sock, peer.sock]
            assert not select.select(sockets, [], [], 0.06)[0], "a future task must hold all-work requests"
            advance(1)
            for label, client in (("first", first), ("peer", peer)):
                observations[f"resumed {round_no} {label}"] = receive(client)
                assert client.sock in sockets
                client.request("POST", ROUTE, "{}", headers)
                observations[f"reused {round_no} {label}"] = receive(client)

    if broker:
        exercise_broker(info, idle, advance, observations)

    runnable = {"scope": "runnable", "includeBroker": True, "compact": True, "timeoutSeconds": 5}
    submit("retry", retry=True)
    observations["retry"] = idle(runnable)
    submit("late", "01:30.250")
    submit("early", "01:01.001")
    observations["mixed"] = idle({**runnable, "compact": False})
    for index in range(30):
        submit(f"row-{index}", f"02:{index:02}")
    observations["truncated"] = idle(runnable)
    submit("priority", "00:05.000001", "alpha")
    observations["ordered"] = idle(runnable)
    return observations


def exercise_broker(info, idle, advance, observations):
    pubsub = "http://" + info["environment"]["PUBSUB_EMULATOR_HOST"]
    topic = f"projects/{PROJECT}/topics/messages"
    sub = f"projects/{PROJECT}/subscriptions/push"

    def request(method, path, payload):
        code, _, body = call(pubsub, "/v1/" + path, None, method=method, payload=payload)
        assert code == 200, body

    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(5)
        endpoint = f"http://127.0.0.1:{listener.getsockname()[1]}/push"
        request("PUT", topic, {})
        request("PUT", sub, {"topic": topic, "pushConfig": {"pushEndpoint": endpoint}})
        request("POST", topic + ":publish", {"messages": [{"data": "YQ=="}]})
        opts = {"includeBroker": True, "compact": True, "timeoutSeconds": 0}
        for status in ("503 Unavailable", "204 No Content"):
            with listener.accept()[0] as push:
                push.settimeout(5)
                with push.makefile("rb") as stream:
                    assert stream.readline().startswith(b"POST /push ")
                    fields = dict(line.lower().strip().split(b": ", 1) for line in iter(stream.readline, b"\r\n"))
                    assert json.loads(stream.read(int(fields[b"content-length"])))["subscription"] == sub
                if status.startswith("503"):
                    observations["ignore push"] = idle({"compact": True, "timeoutSeconds": 0})
                    observations["pending push"] = idle(opts)[0]
                push.sendall(f"HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
            if status.startswith("503"):
                observations["deferred push"] = idle({**opts, "scope": "runnable", "timeoutSeconds": 5})
                observations["all push"] = idle(opts)[0]
                advance(2)
        observations["completed push"] = idle({**opts, "timeoutSeconds": 5})


def sample(binary, reference, sdk, root, profile, rows):
    root.mkdir()
    (root / "node_modules").symlink_to(sdk, target_is_directory=True)
    (root / "package.json").write_text('{"name":"await-fixture","main":"index.cjs"}')
    (root / "index.cjs").write_text(FIXTURE)
    config, ready = root / "settings.json", root / "ready"
    config.write_text(json.dumps({
        "schemaVersion": 1, "profile": profile, "appCheck": {"enabled": False},
        "daemon": {"clock": "frozen", "clockStart": "2026-02-01T08:00:00Z"},
        "functions": {"source": ".", "clock": {"tasks": "virtual"}},
    }))
    broker = profile == "strict"
    args = [binary, "up", "--only", "functions,pubsub" if broker else "functions", "--project", PROJECT,
            "--config", config, "--owner-stdin", "--ready-file", ready, "--http-port", "0",
            "--firestore-port", "0", "--functions-port", "0", "--tasks-port", "0",
            "--storage-port", "0", "--pubsub-port", "0", "--ui-port", "auto"]
    if reference:
        args += ["--eventarc-port", "0", "--hub-port", "auto", "--logging-port", "0"]
    else:
        args += ["--runner-script", ROOT / "tools/runner-node/femu_runner.mjs"]
    env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(root / "home"), "TMPDIR": str(root)}
    if not reference:
        env.update({key: os.environ[key] for key in ("TMT_C_TRACE_DIR", "TMT_C_MUTANT") if key in os.environ})
    with (root / "daemon.log").open("w") as stream:
        child = subprocess.Popen(args, cwd=root, env=env, stdin=subprocess.PIPE, stdout=stream, stderr=stream)
        try:
            wait_for(lambda: ready.is_file() or child.poll() is not None, binary.name)
            assert ready.is_file(), (root / "daemon.log").read_text()
            return exercise(json.loads(ready.read_text()), rows, broker)
        finally:
            child.stdin.close()
            try:
                child.wait(8)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


def main():
    native, reference, sdk = (Path(arg).resolve() for arg in sys.argv[1:])
    with TABLE.open(newline="") as stream:
        table = list(csv.DictReader(stream, delimiter="\t"))
    failures = []
    for profile in ("strict", "emulator"):
        rows = [row for row in table if row["Profile"] == profile]
        with tempfile.TemporaryDirectory(prefix="femu-await-options-") as folder:
            root = Path(folder)
            rust = sample(reference, True, sdk, root / "rust", profile, rows)
            c = sample(native, False, sdk, root / "native", profile, rows)
        assert all(rust[f"deadline {delay}"] == 504 for delay in (-1, 0.01, -0.01))
        assert rust["retry"][1]["tasks"]["reasons"] == {"retryBackoff": 1}, rust["retry"]
        assert rust["truncated"][1]["tasks"]["omitted"] == 1
        assert rust["ordered"][1]["tasks"]["waiting"][0]["function"] == "alpha"
        assert rust["ordered"][1]["tasks"]["nextEligibleMillis"] == ("1" if profile == "strict" else "2001")
        if profile == "strict":
            assert rust["pending push"] == rust["all push"] == 504
            assert rust["deferred push"][1]["broker"]["deferred"] == 1
        for label, expected in rust.items():
            if json.dumps(c[label], sort_keys=True) != json.dumps(expected, sort_keys=True):
                failures.append((profile, label))
                print(json.dumps({"profile": profile, "case": label, "rust": expected, "native": c[label]}))
        print(f"{profile}: compared {len(rust)} awaitIdle observations across {len(rows)} PICT rows", flush=True)
    assert not failures, failures


if __name__ == "__main__":
    main()
