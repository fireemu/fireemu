#!/usr/bin/env python3
"""Exercise scheduled callback delivery through the public control and Functions APIs."""

import base64
import csv
from datetime import datetime, timedelta
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from urllib.request import Request, urlopen


FIXTURE = """
const { onSchedule } = require("firebase-functions/v2/scheduler");
const { onRequest } = require("firebase-functions/v2/https");
const { onTaskDispatched } = require("firebase-functions/v2/tasks");
const receipts = [];
let release;
const hold = new Promise(resolve => { release = resolve; });
exports.probe = onSchedule({schedule: "*/5 * * * *", timeZone: "UTC"}, async event => {
  const time = Date.parse(event.scheduleTime);
  receipts.push(["probe", time]);
  if (HOLD_PROBE && time === Date.parse("2026-08-29T12:05:00Z")) await hold;
});
exports.other = onSchedule({schedule: "1 0 * * *", timeZone: "UTC"}, async event => {
  receipts.push(["other", Date.parse(event.scheduleTime)]);
  await hold;
});
exports.taskProbe = onTaskDispatched(request => { receipts.push(["task", request.data.value]); });
exports.receipt = onRequest((req, res) => {
  if (req.method === "POST") release();
  res.json(receipts);
});
"""


def request(url, payload=None, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = None if payload is None else json.dumps(payload).encode()
    with urlopen(Request(url, data=data, headers=headers), timeout=30) as response:
        return response.status, json.load(response)


def child(profile, running, due):
    control = os.environ["FIREEMU_CONTROL_URL"].rstrip("/") + "/sessions/default"
    token = os.environ["FIREEMU_CONTROL_TOKEN"]
    url = f'http://{os.environ["FIREEMU_FUNCTIONS_HOST"]}/demo-overlap/us-central1/receipt'

    def command(suffix, body):
        return request(control + suffix, body, token)

    def advance(minute):
        return command("/clock:advanceTo", {"instant": f"2026-08-29T12:{minute:02d}:00Z"})

    def millis(minute):
        return int(datetime.fromisoformat(f"2026-08-29T12:{minute:02d}:00+00:00").timestamp() * 1000)

    def wait_for_callback(function):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if any(record[0] == function for record in request(url)[1]):
                return
            time.sleep(0.02)
        raise AssertionError(f"callback {function!r} did not start")

    if running == "Same":
        advance(5)
        wait_for_callback("probe")
        advance(6)
        status, manual = command("/functions/probe:run", {})
        assert status == 200 and manual["enqueued"], manual
    elif running == "Other":
        command("/functions/other:run", {})
        wait_for_callback("other")

    tasks = os.environ["CLOUD_TASKS_EMULATOR_HOST"]
    task_url = f"http://{tasks}/projects/demo-overlap/locations/us-central1/queues/taskProbe/tasks"
    encoded = base64.b64encode(b'{"data":{"value":"delivered"}}').decode()
    status, _ = request(task_url, {"task": {"httpRequest": {"body": encoded}}})
    assert status == 200
    advance((10 if running == "Same" else 5) + (5 if due == "Two" else 0))
    if running != "None":
        request(url, {})
    status, result = command(":awaitIdle", {"timeoutSeconds": 8})
    assert status == 200 and result["idle"], result
    advance(20)
    # Prove that the manual entrance still works in the same fixture, at an off-grid timestamp.
    command("/clock:advanceTo", {"instant": "2026-08-29T12:21:00Z"})
    status, manual = command("/functions/probe:run", {})
    assert status == 200 and manual["enqueued"], manual
    status, result = command(":awaitIdle", {"timeoutSeconds": 8})
    assert status == 200 and result["idle"], result
    records = request(url)[1]
    assert [value for function, value in records if function == "task"] == ["delivered"]
    actual = sorted(value for function, value in records if function == "probe")
    expected = [5, 10, 15, 20, 21]
    if running == "Same" and profile == "strict":
        expected = [5, 15, 20, 21] if due == "One" else [5, 20, 21]
    if running == "Same":
        expected.insert(1, 6)
    print(json.dumps({"case": [profile, running, due], "actual": actual, "expected": [millis(m) for m in expected]}))
    assert actual == [millis(minute) for minute in expected]


def catch_up_child(profile, running, count):
    control = os.environ["FIREEMU_CONTROL_URL"].rstrip("/") + "/sessions/default"
    token = os.environ["FIREEMU_CONTROL_TOKEN"]
    url = f'http://{os.environ["FIREEMU_FUNCTIONS_HOST"]}/demo-overlap/us-central1/receipt'
    start = datetime.fromisoformat("2026-08-29T12:00:00+00:00")
    count = int(count)

    def advance(index):
        instant = start + timedelta(minutes=5 * index)
        request(control + "/clock:advanceTo", {"instant": instant.isoformat()}, token)

    if running == "Same":
        advance(1)
        deadline = time.monotonic() + 8
        while not request(url)[1] and time.monotonic() < deadline:
            time.sleep(0.02)
        assert request(url)[1]
    advance(count)
    if running == "Same":
        request(url, {})
    _, status = request(control + ":awaitIdle", {"timeoutSeconds": 25}, token)
    assert status["idle"], status
    values = sorted(value for kind, value in request(url)[1] if kind == "probe")
    advance(count + 1)
    _, status = request(control + ":awaitIdle", {"timeoutSeconds": 25}, token)
    assert status["idle"], status
    again = sorted(value for kind, value in request(url)[1] if kind == "probe")
    skip_overlap = profile == "strict" and os.environ.get("SCHEDULER_REFERENCE_OVERLAP") != "allow"
    cap = int(os.environ.get("SCHEDULER_REFERENCE_CAP", "1000"))
    expected_count = (1 if running == "Same" else min(cap, count)) if skip_overlap else count
    expected = [int((start + timedelta(minutes=5 * index)).timestamp()) * 1000
                for index in range(1, expected_count + 1)]
    next_value = int((start + timedelta(minutes=5 * (count + 1))).timestamp()) * 1000
    print(json.dumps({"profile": profile, "running": running, "jumpTarget": count,
                      "callbacks": len(values), "expected": expected_count,
                      "last": values[-1] if values else None,
                      "afterNextAdvance": len(again), "lastAfterNextAdvance": again[-1] if again else None}),
          flush=True)
    assert values == expected and again == expected + [next_value], "unexpected scheduled callback range"


def parent(launcher, sdk, output, mode=None):
    root = Path(__file__).resolve().parent.parent
    output = output.resolve()
    output.mkdir(exist_ok=True)
    table_name = "scheduler-catch-up.tsv" if mode else "scheduler-overlap.tsv"
    with (root / "verification/pict" / table_name).open() as table:
        rows = list(csv.DictReader(table, delimiter="\t"))
    if mode and mode != Path("catch-up"):
        rows = [row for row in rows if "-".join(row.values()) == str(mode)]
    assert rows
    for row in rows:
        profile, running, due = (row[key] for key in ("Profile", "Running", "Due"))
        with tempfile.TemporaryDirectory(prefix="femu-scheduler-overlap-") as scratch:
            fixture = Path(scratch)
            (fixture / "package.json").write_text(json.dumps({"private": True, "main": "index.cjs"}))
            fixture_code = FIXTURE.replace("HOLD_PROBE", json.dumps(running == "Same"))
            if mode:
                fixture_code = fixture_code.replace("1 0 * * *", "0 0 1 1 *").replace('timeZone: "UTC"', 'timeZone: "UTC", concurrency: 1, maxInstances: 1')
            (fixture / "index.cjs").write_text(fixture_code)
            (fixture / "node_modules").symlink_to(sdk.resolve())
            config = fixture / "fireemu.json"
            settings = {"schemaVersion": 1, "profile": profile, "daemon": {
                "clock": "frozen", "clockStart": "2026-08-29T12:00:00Z",
            }}
            overlap = os.environ.get("SCHEDULER_REFERENCE_OVERLAP")
            if overlap:
                settings.setdefault("scheduler", {})["overlap"] = overlap
            cap = os.environ.get("SCHEDULER_REFERENCE_CAP")
            if cap:
                settings.setdefault("scheduler", {})["maxCatchUpRuns"] = int(cap)
            config.write_text(json.dumps(settings))
            options = ["exec", "--project", "demo-overlap", "--only", "functions", "--functions", str(fixture),
                       "--config", str(config)]
            for service in ("functions", "http", "firestore", "tasks", "ui", "hub", "logging"):
                options.extend((f"--{service}-port", "0"))
            if launcher.name != "femu-exec":
                options += ["--eventarc-port", "0"]
            args = [str(launcher.resolve()), *options, "--", sys.executable, str(Path(__file__).resolve()),
                    "catch-up-child" if mode else "child", profile, running, due]
            with (output / f"{profile}-{running}-{due}.log").open("wb") as log:
                subprocess.run(args, cwd=fixture, stdout=log, stderr=subprocess.STDOUT, timeout=65, check=True)


if __name__ == "__main__":
    if sys.argv[1] == "catch-up-child":
        catch_up_child(*sys.argv[2:])
    elif sys.argv[1] == "child":
        child(*sys.argv[2:])
    else:
        parent(*map(Path, sys.argv[1:]))
