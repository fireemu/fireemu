"""Compare the Pub/Sub REST inventory at Functions startup against Rust."""
import csv
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import time
from urllib.request import Request, urlopen

from config_show_functions import RUNNER, http_function

PROJECT = "demo-provision"
TABLE = Path(__file__).resolve().parents[2] / "verification/pict/functions-provision.tsv"


def check_ownership(host, inventory):
    def call(path, body, method="POST"):
        request = Request(f"http://{host}/v1/{path}", method=method, data=json.dumps(body).encode(),
                          headers={"Content-Type": "application/json"})
        with urlopen(request, timeout=5) as response:
            return json.load(response)

    def pull(subscription):
        result = call(subscription + ":pull", {"maxMessages": 2, "returnImmediately": True})
        return [entry["message"]["data"] for entry in result.get("receivedMessages", [])]

    for index, topic in enumerate(inventory["topics"].get("topics", [])):
        control = f"projects/{PROJECT}/subscriptions/control-{index}"
        call(control, {"topic": topic["name"]}, "PUT")
        reply = call(topic["name"] + ":publish", {"messages": [{"data": "YQ=="}]})
        assert len(reply["messageIds"]) == 1 and pull(control) == ["YQ=="], reply
    for sub in inventory["subscriptions"].get("subscriptions", []):
        assert pull(sub["name"]) == [], sub


def run(binary, rust, row, topics):
    functions = [http_function("unrelated")] if topics else []
    for index, topic in enumerate(topics):
        functions.append({"name": f"readMessages{index}", "generation": int(row["Generation"]),
                          "region": "europe-west1", "trigger": {"type": "pubsub", "topic": topic}})
    return run_manifest(binary, rust, row, functions)


def run_manifest(binary, rust, row, functions):
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        source = root / "codebase"
        source.mkdir()
        (source / "runner.py").write_text(RUNNER)
        (source / "package.json").write_text('{"name":"fixture"}')
        (source / "discovery.json").write_text(json.dumps({"functions": functions}))
        settings = {"schemaVersion": 1, "profile": row["Profile"], "appCheck": {"enabled": False},
                    "functions": {"source": "codebase", "runner": [sys.executable, "runner.py"]}}
        (root / "settings.json").write_text(json.dumps(settings))
        ready, log = root / "ready.json", root / "startup.log"
        opened = row["Listener"] == "open"
        args = [binary, "up", "--config", "settings.json", "--project", PROJECT,
                "--only", "functions,pubsub" if opened else "functions", "--ready-file", ready,
                "--owner-stdin", "--http-port", "0", "--functions-port", "0", "--tasks-port", "0", "--pubsub-port", "0"]
        if rust:
            args.extend(["--eventarc-port", "0", "--ui-port", "0", "--hub-port", "0", "--logging-port", "0"])
        with log.open("wb") as output, subprocess.Popen(args, cwd=root, stdin=subprocess.PIPE,
                                                        stdout=output, stderr=subprocess.STDOUT) as daemon:
            try:
                deadline = time.monotonic() + 12
                while not ready.exists() and daemon.poll() is None and time.monotonic() < deadline:
                    time.sleep(.03)
                if opened and row["Shape"] == "invalid":
                    if daemon.poll() in (0, None) or ready.exists() or 'googBad' not in log.read_text():
                        raise AssertionError(log.read_text())
                    return None
                if not ready.exists():
                    raise AssertionError(log.read_text())
                host = json.loads(ready.read_text())["environment"].get("PUBSUB_EMULATOR_HOST")
                assert bool(host) == opened
                if not opened:
                    return None
                result = {}
                for collection in ("topics", "subscriptions"):
                    with urlopen(f"http://{host}/v1/projects/{PROJECT}/{collection}", timeout=5) as response:
                        result[collection] = json.load(response)
                check_ownership(host, result)
                return result
            finally:
                daemon.stdin.close()
                try:
                    daemon.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    daemon.terminate()
                    daemon.wait(timeout=5)


def main(native, rust):
    rng = random.Random(42)
    with TABLE.open() as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    for row in rows:
        topic = f"sample-{rng.randrange(1000000)}"
        topics = {"empty": [], "single": [topic], "shared": [topic, topic], "distinct": [topic, "abc"],
                  "boundary": ["T" * 127], "invalid": ["abc", "googBad"]}[row["Shape"]]
        expected = run(rust, True, row, topics)
        if expected is not None:
            names = [f"projects/{PROJECT}/topics/{name}" for name in sorted(set(topics))]
            assert [item["name"] for item in expected["topics"].get("topics", [])] == names, expected
            subs = expected["subscriptions"].get("subscriptions", [])
            separate = row["Profile"] == "strict" and row["Generation"] == "2"
            assert len(subs) == (len(topics) if separate else len(names)), expected
            assert {item["topic"] for item in subs} == set(names), expected
            assert all(item["ackDeadlineSeconds"] == 10 for item in subs), expected
        actual = run(native, False, row, topics)
        assert actual == expected, (row, expected, actual)
    print(f"{len(rows)} Functions Pub/Sub startup cases match")


if __name__ == "__main__":
    main(*(Path(arg).resolve() for arg in sys.argv[1:]))
