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
from urllib.error import HTTPError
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


def policy_child(profile, running, due, overlap, catch_up):
    control = os.environ["FIREEMU_CONTROL_URL"].rstrip("/") + "/sessions/default"
    token = os.environ["FIREEMU_CONTROL_TOKEN"]
    url = f'http://{os.environ["FIREEMU_FUNCTIONS_HOST"]}/demo-overlap/us-central1/receipt'
    start = datetime.fromisoformat("2026-08-29T12:00:00+00:00")

    def command(suffix, body):
        try:
            return request(control + suffix, body, token)
        except HTTPError as exc:
            return exc.code, json.load(exc)

    def advance(index):
        at = (start + timedelta(minutes=5 * index)).isoformat()
        assert command("/clock:advanceTo", {"instant": at})[0] == 200

    def idle():
        deadline = time.monotonic() + 0.2
        while True:
            status, body = command(":awaitIdle", {"timeoutSeconds": 0, "scope": "runnable", "compact": True})
            if status != 504 or time.monotonic() >= deadline:
                diagnostic = body.get("error", {}).get("status", {})
                if not isinstance(diagnostic, dict):
                    diagnostic = {}
                return [status, body.get("idle"), body.get("scope", diagnostic.get("scope")),
                        diagnostic.get("catchUpPending")]
            time.sleep(0.005)

    manual = None
    if running == "Same":
        # The held fixture invocation is at 12:05, including when catchUp is none.
        advance(1)
        if catch_up == "none":
            assert command("/functions/probe:run", {})[0] == 200
        deadline = time.monotonic() + 3
        while not request(url)[1]:
            assert time.monotonic() < deadline
            time.sleep(0.01)
        advance(2)
        manual = command("/functions/probe:run", {})[0]
    advance((2 if running == "Same" else 0) + int(due))
    before = command(":awaitIdle", {"timeoutSeconds": 0, "scope": "runnable", "compact": True}) if running == "Same" else None
    if running == "Same":
        request(url, {})
    result = idle()
    to_index = lambda millis: (millis - int(start.timestamp()) * 1000) // 300000
    times = sorted(to_index(value) for kind, value in request(url)[1] if kind == "probe")
    print(json.dumps({"profile": profile, "running": running, "due": due, "overlap": overlap, "catchUp": catch_up,
                      "manual": manual, "heldStatus": before[0] if before else None,
                      "idle": result, "runs": times}), flush=True)


def parallel_child(profile, running, due, overlap, catch_up):
    control = os.environ["FIREEMU_CONTROL_URL"].rstrip("/") + "/sessions/default"
    token = os.environ["FIREEMU_CONTROL_TOKEN"]
    url = f'http://{os.environ["FIREEMU_FUNCTIONS_HOST"]}/demo-overlap/us-central1/receipt'

    def advance(minute):
        request(control + "/clock:advanceTo", {"instant": f"2026-08-29T12:{minute:02d}:00Z"}, token)

    def observed(target):
        deadline = time.monotonic() + 0.2
        while True:
            count = len(request(url)[1])
            if count >= target or time.monotonic() >= deadline:
                return count
            time.sleep(0.005)

    advance(5)
    assert observed(1) == 1
    advance(10)
    before = observed(2)
    request(url, {})
    assert request(control + ":awaitIdle", {"timeoutSeconds": 2}, token)[1]["idle"]
    print(json.dumps({"overlap": overlap, "beforeRelease": before, "afterRelease": observed(2)}), flush=True)


def review_child(scenario):
    control = os.environ["FIREEMU_CONTROL_URL"].rstrip("/") + "/sessions/default"
    token = os.environ["FIREEMU_CONTROL_TOKEN"]
    url = f'http://{os.environ["FIREEMU_FUNCTIONS_HOST"]}/demo-overlap/us-central1/receipt'

    def command(suffix, body=None):
        try:
            return request(control + suffix, body, token)
        except HTTPError as exc:
            return exc.code, json.load(exc)

    def advance(minute):
        assert command("/clock:advanceTo", {"instant": f"2026-08-29T12:{minute:02d}:00Z"})[0] == 200

    def await_result():
        status, body = command(":awaitIdle", {"timeoutSeconds": 0, "scope": "runnable", "compact": True})
        diagnostics = body.get("error", {}).get("status", {})
        return status, diagnostics

    def wait_until(predicate, seconds=3):
        end = time.monotonic() + seconds
        while not predicate():
            assert time.monotonic() < end, scenario
            time.sleep(0.02)

    def dead_lettered():
        _, body = command("/functions")
        return body.get("deadLettered", body.get("diagnostics", {}).get("deadLetters", 0)) >= 1

    advance(15 if scenario in ("watchdog-sweep", "backlog-room") else 5)
    wait_until(lambda: any(kind == "probe" for kind, _ in request(url)[1]))
    snapshot = {}
    if scenario == "shared-room":
        until = time.monotonic() + 0.3
        while time.monotonic() < until and len(request(url)[1]) < 2:
            time.sleep(0.01)
        snapshot["before"] = sorted(kind for kind, _ in request(url)[1])
    elif scenario == "backlog-room":
        snapshot["priorBacklog"] = await_result()[1]["catchUpPending"]
        advance(20)
        snapshot["heldBacklog"] = await_result()[1]["catchUpPending"]
        snapshot["before"] = sorted(kind for kind, _ in request(url)[1])
    elif scenario in ("watchdog-sweep", "late-manual"):
        wait_until(dead_lettered)
        if scenario == "watchdog-sweep":
            status, diagnostics = await_result()
            snapshot.update(status=status, backlog=diagnostics["catchUpPending"])
        else:
            snapshot["manual"] = command("/functions/probe:run", {})[0]
    else:
        advance(10)
        status, diagnostics = await_result()
        snapshot.update(status=status, rejected=diagnostics["overlapRejected"])
    request(url, {})
    status, _ = command(":awaitIdle", {"timeoutSeconds": 2, "scope": "runnable"})
    snapshot["after"] = sorted(kind for kind, _ in request(url)[1])
    snapshot["finalStatus"] = status
    print(json.dumps({"review": scenario, **snapshot}), flush=True)


WORKER_EXIT_FIXTURE = r"""
const fs = require("node:fs");
const { spawn } = require("node:child_process");
const { onSchedule } = require("firebase-functions/v2/scheduler");
exports.probe = onSchedule({schedule: "*/5 * * * *", timeZone: "UTC", concurrency: 1}, async event => {
  fs.appendFileSync("worker-events", event.scheduleTime + "\n");
  if (Date.parse(event.scheduleTime) !== Date.parse("2026-08-29T12:05:00Z")) return;
  await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ["-e", ""], {stdio: "ignore"});
    child.once("error", reject);
    child.once("exit", status => status === 0 ? process.exit(0) : reject(new Error("fixture child failed")));
  });
});
"""


def worker_exit_child():
    control = os.environ["FIREEMU_CONTROL_URL"].rstrip("/") + "/sessions/default"
    token = os.environ["FIREEMU_CONTROL_TOKEN"]
    response, _ = request(control + "/clock:advanceTo", {"instant": "2026-08-29T12:10:00Z"}, token)
    assert response == 200
    deadline = time.monotonic() + 3
    while True:
        status, history = request(control + "/functions/history", token=token)
        assert status == 200
        if history["deadLetters"]:
            break
        assert time.monotonic() < deadline, history
        time.sleep(0.02)
    # C restarts its ordinary worker asynchronously. Read a settled answer rather
    # than letting an absent worker make the first idle poll look complete.
    deadline = time.monotonic() + 3
    while request(control + "/functions", token=token)[1].get("workerReady") is False:
        assert time.monotonic() < deadline
        time.sleep(0.02)
    try:
        status, report = request(control + ":awaitIdle", {"scope": "runnable", "timeoutSeconds": 0.3}, token)
    except HTTPError as exc:
        status, report = exc.code, json.load(exc)
    terminal_reason = history["deadLetters"][0]
    description = terminal_reason.get("outcome", terminal_reason.get("lastError", ""))
    marker = Path("worker-events")
    result = {"workerExit": True, "terminal": len(history["deadLetters"]),
              "gone": "runner gone" in description or "worker exited" in description,
              "callbacks": len(marker.read_text().splitlines()), "status": status, "idle": report.get("idle")}
    print(json.dumps(result), flush=True)
    assert result == {"workerExit": True, "terminal": 1, "gone": True, "callbacks": 1, "status": 200, "idle": True}


def parent(launcher, sdk, output, mode=None):
    root = Path(__file__).resolve().parent.parent
    output = output.resolve()
    output.mkdir(exist_ok=True)
    table_name = "scheduler-explicit.tsv" if mode in (Path("policy-probe"), Path("backlog-probe"), Path("parallel-probe")) else ("scheduler-catch-up.tsv" if mode else "scheduler-overlap.tsv")
    with (root / "verification/pict" / table_name).open() as table:
        rows = list(csv.DictReader(table, delimiter="\t"))
    if mode == Path("worker-probe"):
        rows = [{"Profile": "strict", "Running": "None", "Due": "2"}]
    elif mode == Path("review-probe"):
        with (root / "verification/pict/scheduler-room-review.tsv").open() as table:
            rows = [{"Profile": "strict", "Running": "Same", "Due": "1", "Review": row["Scenario"],
                     "Overlap": row["Overlap"], "Cap": row["Cap"]}
                    for row in csv.DictReader(table, delimiter="\t")]
    elif mode == Path("backlog-probe"):
        rows = [{"Profile":"strict", "Running":"None", "Due":"6", "Overlap":"skip-in-flight", "CatchUp":"all"}]
    elif mode == Path("parallel-probe"):
        rows = [{"Profile": "strict", "Running": "Same", "Due": "1", "Overlap": policy, "CatchUp": "all"}
                for policy in ("allow", "queue")]
    elif mode and mode not in (Path("catch-up"), Path("policy-probe")):
        rows = [row for row in rows if "-".join(row.values()) == str(mode)]
    assert rows
    golden_name = None
    if mode in (Path("policy-probe"), Path("backlog-probe"), Path("parallel-probe")):
        golden_name = "scheduler-explicit.expected.jsonl"
    elif mode == Path("review-probe"):
        golden_name = "scheduler-room-review.expected.jsonl"
    expected = []
    if golden_name:
        golden = root / "verification/pict" / golden_name
        expected = [json.loads(line) for line in golden.read_text().splitlines()]
    for row in rows:
        profile, running, due = (row[key] for key in ("Profile", "Running", "Due"))
        with tempfile.TemporaryDirectory(prefix="femu-scheduler-overlap-") as scratch:
            fixture = Path(scratch)
            (fixture / "package.json").write_text(json.dumps({"private": True, "main": "index.cjs"}))
            fixture_code = FIXTURE.replace("HOLD_PROBE", json.dumps(running == "Same"))
            if mode:
                fixture_code = fixture_code.replace("1 0 * * *", "0 0 1 1 *").replace('timeZone: "UTC"', 'timeZone: "UTC", concurrency: 1, maxInstances: 1')
            if mode == Path("parallel-probe"):
                fixture_code = fixture_code.replace("concurrency: 1", "concurrency: 2")
            scenario = row.get("Review")
            if scenario in ("watchdog-sweep", "late-manual"):
                fixture_code = fixture_code.replace("concurrency: 1", "concurrency: 1, timeoutSeconds: 1")
            if scenario == "shared-room":
                fixture_code = fixture_code.replace("0 0 1 1 *", "*/5 * * * *")
            if mode == Path("worker-probe"):
                fixture_code = WORKER_EXIT_FIXTURE
            (fixture / "index.cjs").write_text(fixture_code)
            (fixture / "node_modules").symlink_to(sdk.resolve())
            config = fixture / "fireemu.json"
            settings = {"schemaVersion": 1, "profile": profile, "daemon": {
                "clock": "frozen", "clockStart": "2026-08-29T12:00:00Z",
            }}
            if mode in (Path("policy-probe"), Path("backlog-probe"), Path("parallel-probe")):
                settings["scheduler"] = {"overlap": row["Overlap"], "catchUp": row["CatchUp"], "maxCatchUpRuns": 2}
            if mode == Path("worker-probe"):
                settings["scheduler"] = {"overlap": "skip-in-flight", "catchUp": "all", "maxCatchUpRuns": 1}
            if scenario is not None:
                settings["scheduler"] = {
                    "overlap": row["Overlap"],
                    "catchUp": "latest" if scenario == "latest-reject" else "all",
                    "maxCatchUpRuns": int(row["Cap"]),
                }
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
                    "parallel-child" if mode == Path("parallel-probe") else
                    ("policy-child" if mode in (Path("policy-probe"), Path("backlog-probe")) else
                     ("catch-up-child" if mode else "child")),
                    profile, running, due]
            if mode in (Path("policy-probe"), Path("backlog-probe"), Path("parallel-probe")):
                args.extend((row["Overlap"], row["CatchUp"]))
            if scenario is not None:
                args[-4:] = ["review-child", scenario]
            elif mode == Path("worker-probe"):
                args[-4:] = ["worker-exit-child"]
            case_name = "-".join(row.values())
            log_path = output / f"{case_name}.log"
            with log_path.open("wb") as log:
                with subprocess.Popen(args, cwd=fixture, stdout=log, stderr=subprocess.STDOUT) as process:
                    try:
                        status = process.wait(timeout=65)
                    except subprocess.TimeoutExpired:
                        process.terminate()
                        try:
                            process.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait()
                        raise
                if status:
                    raise AssertionError(f"{case_name} failed with status {status}; see {log_path}")
            if golden_name:
                rows_of_json = [json.loads(line) for line in log_path.read_text().splitlines()
                                if line.startswith(('{"profile"', '{"overlap"', '{"review"'))]
                assert len(rows_of_json) == 1 and rows_of_json[0] in expected, rows_of_json


if __name__ == "__main__":
    if sys.argv[1] == "worker-exit-child":
        worker_exit_child()
    elif sys.argv[1] == "review-child":
        review_child(*sys.argv[2:])
    elif sys.argv[1] == "parallel-child":
        parallel_child(*sys.argv[2:])
    elif sys.argv[1] == "policy-child":
        policy_child(*sys.argv[2:])
    elif sys.argv[1] == "catch-up-child":
        catch_up_child(*sys.argv[2:])
    elif sys.argv[1] == "child":
        child(*sys.argv[2:])
    else:
        parent(*map(Path, sys.argv[1:]))
