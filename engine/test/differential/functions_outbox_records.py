#!/usr/bin/env python3
"""Compare the Functions outbox gauge through the public Resources route."""

import base64
import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from resources_session_scope import call


ROOT = Path(__file__).resolve().parents[2]
PROJECT = "demo-app"
SESSION = "/v1/sessions/default"
RECORDS = {"empty": 0, "running": 1, "pending": 2, "retry": 1, "running_again": 1, "complete": 0}


def wait_for(condition, description):
    deadline = time.monotonic() + 10
    while not condition():
        if time.monotonic() >= deadline:
            raise AssertionError(description)
        time.sleep(0.02)


def sample(binary, reference, root, sdk, profile, has_task):
    source = root / "functions"
    state = root / "state"
    source.mkdir(parents=True)
    state.mkdir()
    (source / "node_modules").symlink_to(sdk, target_is_directory=True)
    (source / "package.json").write_text('{"name":"outbox-resources-fixture","main":"index.cjs"}')
    (source / "index.cjs").write_text("const state = " + json.dumps(str(state)) + ";\n" + """
const {existsSync, writeFileSync} = require("node:fs");
const {join} = require("node:path");
const {onSchedule} = require("firebase-functions/v2/scheduler");
const {onTaskDispatched} = require("firebase-functions/v2/tasks");
const wake = new Int32Array(new SharedArrayBuffer(4));

async function hold(name) {
    writeFileSync(join(state, name + "-started"), "");
    while (!existsSync(join(state, name + "-release"))) {
        await Atomics.waitAsync(wake, 0, 0, 10).value;
    }
}
exports.first = onSchedule({schedule: "1 8 * * *", timeZone: "UTC"}, () => hold("first"));
exports.second = onSchedule({
    schedule: "2 8 * * *", timeZone: "UTC", retryCount: 1, minBackoffSeconds: 10, maxBackoffSeconds: 10,
}, async () => {
    const attempted = join(state, "failed-once");
    if (existsSync(attempted)) {
        await hold("retry");
    } else {
        writeFileSync(attempted, "");
        throw new Error("retry fixture");
    }
});
exports.queue = onTaskDispatched(() => {});
""")
    config = root / "settings.json"
    config.write_text(json.dumps({
        "schemaVersion": 1, "profile": profile, "appCheck": {"enabled": False},
        "daemon": {"clockStart": "2026-02-01T08:00:00Z", "clock": "frozen"},
        "functions": {"source": "functions", "maxGlobalConcurrency": 1, **({} if reference else {"maxOutboxRecords": 4096}), "clock": {"tasks": "virtual"}},
    }))
    ready = root / "ready.json"
    args = [binary, "up", "--only", "functions", "--project", PROJECT,
            "--http-port", "0", "--firestore-port", "0", "--functions-port", "0", "--tasks-port", "0",
            "--ui-port", "auto", "--owner-stdin", "--ready-file", ready, "--config", config]
    if reference:
        args += ["--eventarc-port", "0", "--hub-port", "auto", "--logging-port", "0"]
    else:
        args += ["--runner-script", ROOT / "tools/runner-node/femu_runner.mjs"]

    log = root / "daemon.log"
    with log.open("w") as stream:
        child = subprocess.Popen(args, cwd=root, stdin=subprocess.PIPE, stdout=stream, stderr=subprocess.STDOUT)
        try:
            wait_for(lambda: ready.is_file() or child.poll() is not None, str(binary))
            if not ready.is_file():
                raise AssertionError(log.read_text())
            descriptor = json.loads(ready.read_text())
            control = descriptor["controlUrl"].split("/v1", 1)[0].rstrip("/")
            token = descriptor["controlToken"]

            def post(route, payload):
                code, _, body = call(control, SESSION + route, token, method="POST", payload=payload)
                assert code == 200, (route, code, body)
                return body

            if has_task:
                tasks = "http://" + descriptor["environment"]["CLOUD_TASKS_EMULATOR_HOST"]
                queue = f"/projects/{PROJECT}/locations/us-central1/queues/queue/tasks"
                code, _, body = call(tasks, queue, None, method="POST", payload={"task": {
                    "name": queue[1:] + "/held",
                    "scheduleTime": "2026-02-01T10:00:00Z",
                    "httpRequest": {"body": base64.b64encode(b'{"data":{}}').decode()},
                }})
                assert code == 200, body

            results = {}

            def get_gauges():
                code, cache, body = call(control, SESSION + "/resources", token)
                assert (code, cache) == (200, "no-store"), body
                service = next(row for row in body["services"] if row["service"] == "functions")
                return service["gauges"]

            def capture(phase):
                gauges = get_gauges()
                tasks = next(gauge for gauge in gauges if gauge["id"] == "tasks.in_flight")
                assert tasks["current"] == int(has_task), (phase, tasks)
                results[phase] = [gauge for gauge in gauges if gauge["id"] == "outbox.records"]

            def settled():
                return next(gauge["current"] for gauge in get_gauges()
                            if gauge["id"] == "invocations.running") == 0

            capture("empty")
            post("/clock:advance", {"seconds": 60})
            wait_for((state / "first-started").exists, "first event did not start")
            capture("running")
            post("/clock:advance", {"seconds": 60})
            capture("pending")
            (state / "first-release").touch()
            wait_for(lambda: (state / "failed-once").exists() and settled(), "first attempt did not settle")
            capture("retry")

            post("/clock:advance", {"seconds": 10})
            wait_for((state / "retry-started").exists, "retry did not start")
            capture("running_again")
            (state / "retry-release").touch()
            wait_for(settled, "retry did not settle")
            capture("complete")
            return results
        except Exception:
            print(log.read_text(), file=sys.stderr)
            raise
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=8)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)


def main():
    native, reference, sdk = (Path(arg).resolve() for arg in sys.argv[1:])
    table = ROOT / "verification/pict/functions-outbox-records.tsv"
    with table.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    failures = []
    for profile, task in sorted({(row["Profile"], row["Tasks"]) for row in rows}):
        with tempfile.TemporaryDirectory(prefix="femu-outbox-resources-") as scratch:
            root = Path(scratch)
            rust = sample(reference, True, root / "rust", sdk, profile, task == "present")
            c = sample(native, False, root / "native", sdk, profile, task == "present")
        for row in rows:
            if (row["Profile"], row["Tasks"]) != (profile, task):
                continue
            phase = row["Phase"]
            expected = [{"id": "outbox.records", "measure": "logical", "unit": "count",
                         "current": RECORDS[phase], "limit": 4096, "reclaimable": 0}]
            assert rust[phase] == expected, (row, rust[phase], expected)
            print(json.dumps({**row, "rust": rust[phase], "native": c[phase]}), flush=True)
            if c[phase] != expected:
                failures.append(row)
    assert not failures, failures


if __name__ == "__main__":
    main()
