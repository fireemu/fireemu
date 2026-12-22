"""Match the session selected by awaitIdle, including a missing or deleted name."""

from contextlib import closing, contextmanager
import base64
import csv
from http.client import HTTPConnection
import json
from pathlib import Path
import select
import socket
import sys
import tempfile
from urllib.parse import urlsplit

from functions_await_options import PROJECT, ROOT, sample, unique_keys, wait_for
from resources_session_scope import call

TABLE = ROOT / "verification/pict/functions-named-wait.tsv"
SESSIONS = "/v1/sessions/"
OWNED = "demo-" + "a" * 58
PEER = "demo-peer"
NAMES = {"Owned": "a", "Peer": "peer", "Default": "default", "Gone": "gone", "Absent": "missing",
         "Encoded": "%61", "Empty": "", "Nested": "a/extra"}


def wait_body(row):
    values = {"All": "all", "Runnable": "runnable", "Invalid": 1, "Yes": True, "No": False}
    options = {"scope": row["Scope"], "includeBroker": row["Broker"], "compact": row["Compact"]}
    return {"timeoutSeconds": 0, **{k: values[v] for k, v in options.items() if v != "Omitted"}}


def pushes(info, host, headers, request, seen, project):
    pubsub = "http://" + info["environment"]["PUBSUB_EMULATOR_HOST"]
    topic = f"projects/{project}/topics/events"
    subscription = f"projects/{project}/subscriptions/outgoing"
    owner = "a" if project == OWNED else "default"
    options = {"compact": True, "includeBroker": True, "timeoutSeconds": 0}

    def send(method, path, payload):
        code, _, body = call(pubsub, "/v1/" + path, None, method=method, payload=payload)
        assert code == 200, body

    def wait(name, **overrides):
        return request("POST", "/" + name + ":awaitIdle", options | overrides)

    def receive(client):
        response = client.getresponse()
        return response.status, json.loads(response.read(), object_pairs_hook=unique_keys)

    @contextmanager
    def accepted(listener, expected):
        with listener.accept()[0] as push:
            push.settimeout(5)
            with push.makefile("rb") as stream:
                assert stream.readline().startswith(b"POST /push ")
                fields = dict(line.lower().strip().split(b": ", 1) for line in iter(stream.readline, b"\r\n"))
                assert json.loads(stream.read(int(fields[b"content-length"])))["subscription"] == expected
            yield push

    with socket.create_server(("127.0.0.1", 0)) as listener, closing(HTTPConnection(host, timeout=10)) as waiting:
        listener.settimeout(5)
        endpoint = f"http://127.0.0.1:{listener.getsockname()[1]}/push"
        send("PUT", topic, {})
        send("PUT", subscription, {"topic": topic, "pushConfig": {"pushEndpoint": endpoint}})
        send("POST", topic + ":publish", {"messages": [{"data": "YQ=="}]})
        for status in ("503 Unavailable", "204 No Content"):
            with accepted(listener, subscription) as push:
                if status.startswith("503"):
                    for name in ("default", "a", "peer"):
                        seen[project, "in flight", name] = wait(name)
                    seen[project, "ignored"] = wait(owner, includeBroker=False)
                    seen[project, "deadline"] = wait(owner, timeoutSeconds=0.025)
                    with closing(HTTPConnection(host, timeout=10)) as abandoned:
                        abandoned.request("POST", SESSIONS + owner + ":awaitIdle", json.dumps(options | {"timeoutSeconds": 5}), headers)
                        seen[project, "abandoned"] = not select.select([abandoned.sock], [], [], 0.04)[0]
                else:
                    waiting.request("POST", SESSIONS + owner + ":awaitIdle", json.dumps(options | {"timeoutSeconds": 5}), headers)
                    seen[project, "paused"] = not select.select([waiting.sock], [], [], 0.08)[0]
                    if project != OWNED:
                        # The old default wait includes the new project. A later default wait excludes it.
                        assert request("POST", "", {"name": "late", "project": "demo-registered"})[0] == 200
                        new_topic = "projects/demo-registered/topics/events"
                        new_sub = "projects/demo-registered/subscriptions/outgoing"
                        send("PUT", new_topic, {})
                        send("PUT", new_sub, {"topic": new_topic, "pushConfig": {"pushEndpoint": endpoint}})
                        send("POST", new_topic + ":publish", {"messages": [{"data": "YQ=="}]})
                push.sendall(f"HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
            if status.startswith("503"):
                seen[project, "deferred"] = wait(owner, scope="runnable", timeoutSeconds=3)
                seen[project, "all"] = wait(owner)
                assert request("POST", "/default/clock:advance", {"seconds": 2})[0] == 200
        if project != OWNED:
            with accepted(listener, new_sub) as push:
                seen[project, "new default"] = wait("default", timeoutSeconds=2)
                seen[project, "late"] = wait("late")
                seen[project, "still paused"] = not select.select([waiting.sock], [], [], 0.08)[0]
                push.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        seen[project, "resumed"] = receive(waiting)
        waiting.request("POST", SESSIONS + "peer:awaitIdle", "{}", headers)
        seen[project, "peer after resume"] = receive(waiting)


def exercise(info, rows, broker, enabled, root):
    host = urlsplit(info["controlUrl"]).netloc
    headers = {"Content-Type": "application/json", "Authorization": "Bearer " + info["controlToken"]}
    seen = {}

    def request(method, path, body=None):
        with closing(HTTPConnection(host, timeout=10)) as client:
            payload = body if isinstance(body, str) else json.dumps(body)
            client.request(method, "/v1/sessions" + path, payload, headers)
            response = client.getresponse()
            return response.status, json.loads(response.read(), object_pairs_hook=unique_keys)

    for name, project in (("a", OWNED), ("peer", PEER), ("gone", "demo-gone")):
        assert request("POST", "", {"name": name, "project": project})[0] == 200
    assert request("DELETE", "/gone", {})[0] == 200
    for i, row in enumerate(rows):
        seen[f"{i} {row}"] = request("POST", "/" + NAMES[row["Target"]] + ":awaitIdle", wait_body(row))
    for name in ("a", "gone", "a/foo", "a:b", 'bad"name'):
        for data in ("{", "{}"):
            seen[name, data] = request("POST", "/" + name + ":awaitIdle?x=y", data)
    for suffix in ("/functions", "/pubsub/topics/events:publish", "/pubsub/topics/"):
        seen[suffix] = request("POST", "/a" + suffix, {"messages": [{"data": "YQ=="}]})
    if enabled:
        # With a frozen clock the emulator queue needs its first dispatch credit.
        assert request("POST", "/default/clock:advance", {"seconds": 1})[0] == 200
        queue = f"projects/{PROJECT}/locations/us-central1/queues/queue/tasks"
        data = base64.b64encode(json.dumps({"data": {"hold": True}}).encode()).decode()
        task = {"name": queue + "/busy", "httpRequest": {"body": data}}
        status, _, body = call("http://" + info["environment"]["CLOUD_TASKS_EMULATOR_HOST"], "/" + queue, None,
                               method="POST", payload={"task": task})
        assert status == 200, body
        wait_for((root / "holding").exists, "running task")
        try:
            seen["busy"] = request("POST", "/default:awaitIdle", {"timeoutSeconds": 0, "compact": True})
            seen["named"] = request("POST", "/a:awaitIdle", {"timeoutSeconds": 0, "includeBroker": True})
            with closing(HTTPConnection(host, timeout=10)) as client:
                for name in ("peer", "default", "a"):
                    client.request("POST", SESSIONS + name + ":awaitIdle", '{"timeoutSeconds":0}', headers)
                    response = client.getresponse()
                    seen["keep-alive", name] = response.status, json.loads(response.read(), object_pairs_hook=unique_keys)
        finally:
            (root / "release").touch()
        assert request("POST", "/default:awaitIdle", {"timeoutSeconds": 5})[0] == 200
    if broker and not enabled:
        for project in (OWNED, "demo-late"):
            pushes(info, host, headers, request, seen, project)
    return seen


def main():
    native, reference, sdk = (Path(arg).resolve() for arg in sys.argv[1:])
    with TABLE.open(newline="") as stream:
        table = list(csv.DictReader(stream, delimiter="\t"))
    failures = 0
    for profile in ("strict", "emulator"):
        for enabled in (False, True):
            rows = [row for row in table if row["Profile"] == profile and (row["Runtime"] == "Enabled") == enabled]
            with tempfile.TemporaryDirectory(prefix="femu-named-wait-") as tmp:
                root = Path(tmp)
                rust = sample(reference, True, sdk, root / "rust", profile, rows, enabled, exercise)
                actual = sample(native, False, sdk, root / "native", profile, rows, enabled, exercise)
            if enabled:
                assert rust["busy"][0] == rust["keep-alive", "default"][0] == 504
                assert rust["named"][0] == 200 and "tasks" not in rust["named"][1]
                assert rust["keep-alive", "peer"][0] == rust["keep-alive", "a"][0] == 200
            elif profile == "strict":
                assert rust[OWNED, "in flight", "a"][0] == rust[OWNED, "all"][0] == 504
                assert rust[OWNED, "deferred"][1]["broker"]["deferred"] == 1
                assert rust["demo-late", "new default"][0] == 200 and rust["demo-late", "late"][0] == 504
                assert rust["demo-late", "still paused"]
                for project in (OWNED, "demo-late"):
                    assert rust[project, "paused"] and rust[project, "abandoned"] and rust[project, "resumed"][0] == 200
            for label, expected in rust.items():
                if json.dumps(actual[label], sort_keys=True) != json.dumps(expected, sort_keys=True):
                    failures += 1
                    print(profile, enabled, label, expected, actual[label], flush=True)
            print(f"{profile} functions={enabled}: {len(rust)} responses with {len(rows)} PICT rows", flush=True)
    assert not failures, failures


if __name__ == "__main__":
    main()
