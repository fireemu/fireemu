"""Check admission across scheduled jobs before and after a catch-up boundary."""

import csv
from datetime import datetime
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from functions_outbox_records import ROOT, SESSION, wait_for
from resources_session_scope import call


FIXTURE = """
const fs = require("node:fs");
const wake = new Int32Array(new SharedArrayBuffer(4));
const { onSchedule } = require("firebase-functions/v2/scheduler");
for (const [name, schedule] of jobs) {
  exports[name] = onSchedule({schedule, timeZone: "UTC"}, async event => {
    fs.appendFileSync(state + "/runs", JSON.stringify([name, Date.parse(event.scheduleTime)]) + "\\n");
    while (!fs.existsSync(state + "/release")) await Atomics.waitAsync(wake, 0, 0, 10).value;
  });
}
"""


def sample(binary, reference, sdk, root, jobs, cap):
    source = root / "functions"
    source.mkdir(parents=True)
    (source / "node_modules").symlink_to(sdk, target_is_directory=True)
    (source / "package.json").write_text('{"name":"schedule-order","main":"index.cjs"}')
    (source / "index.cjs").write_text(
        f"const state = {json.dumps(str(root))}, jobs = {json.dumps(jobs)};\n" + FIXTURE)
    config = root / "settings.json"
    config.write_text(json.dumps({
        "schemaVersion": 1, "profile": "strict", "appCheck": {"enabled": False},
        "daemon": {"clock": "frozen", "clockStart": "2026-08-29T12:00:00Z"},
        "functions": {"source": "functions", "maxGlobalConcurrency": 1},
        "scheduler": {"overlap": "allow", "catchUp": "all", "maxCatchUpRuns": cap},
    }))
    ready, runs, release = (root / name for name in ("ready", "runs", "release"))
    args = [binary, "up", "--only", "functions", "--project", "demo-app", "--config", config,
            "--owner-stdin", "--ready-file", ready, "--http-port", "0", "--firestore-port", "0",
            "--functions-port", "0", "--tasks-port", "0", "--ui-port", "auto"]
    if reference:
        args.extend(["--eventarc-port", "0", "--hub-port", "auto", "--logging-port", "0"])
    else:
        args.extend(["--runner-script", ROOT / "tools/runner-node/femu_runner.mjs"])
    with (root / "daemon.log").open("w+") as log:
        child = subprocess.Popen(args, cwd=root, stdin=subprocess.PIPE, stdout=log, stderr=log)
        try:
            wait_for(lambda: ready.is_file() or child.poll() is not None, str(binary))
            if not ready.is_file():
                raise AssertionError((root / 'daemon.log').read_text())
            info = json.loads(ready.read_text())
            control = info["controlUrl"].split("/v1", 1)[0]

            def command(path, payload=None, expected=200):
                status, _, body = call(control, SESSION + path, info["controlToken"],
                                       method="GET" if payload is None else "POST", payload=payload)
                assert status == expected, (path, status, body)
                return body

            command("/clock:advanceTo", {"instant": "2026-08-29T12:20:00Z"})
            wait_for(runs.exists, "first callback")
            held = command(":awaitIdle", {"scope": "runnable", "compact": True, "timeoutSeconds": 0}, 504)
            service = next(s for s in command("/resources")["services"] if s["service"] == "functions")
            active = next(g["current"] for g in service["gauges"] if g["id"] == "outbox.records")
            release.touch()

            def drained():
                assert command(":awaitIdle", {"scope": "runnable", "timeoutSeconds": 5})["idle"]
                return [json.loads(line) for line in runs.read_text().splitlines()]

            initial = drained()
            command("/clock:advanceTo", {"instant": "2026-08-29T12:25:00Z"})
            return active, held["error"]["status"]["catchUpPending"], initial, drained()
        finally:
            release.touch(exist_ok=True)
            child.stdin.close()
            try:
                child.wait(8)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(5)


def expected(jobs, cap):
    # Enumerate straight through the calendar, preserving export order at each minute.
    start = int(datetime.fromisoformat("2026-08-29T12:00:00+00:00").timestamp()) * 1000
    hits = {name: 0 for name, _ in jobs}
    prefix = None
    runs = []
    for minute in range(1, 26):
        for name, expression in jobs:
            field = expression.split()[0]
            if (minute % int(field[2:]) == 0 if field.startswith("*/") else minute == int(field)):
                if hits[name] == cap and prefix is None:
                    prefix = len(runs)
                hits[name] += 1
                runs.append([name, start + minute * 60000])
        if minute == 20:
            initial = runs.copy()
            active = len(initial) if prefix is None else prefix
    return active, active < len(initial), initial, runs


def main():
    native, reference, sdk = (Path(arg).resolve() for arg in sys.argv[1:])
    with (ROOT / "verification/pict/scheduler-order.tsv").open(newline="") as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            other = "*/10" if row["Other"] == "every10" else row["Other"]
            jobs = [("probe", "*/5 * * * *"), ("other", other + " * * * *")]
            if row["First"] == "other":
                jobs.reverse()
            cap = int(row["Cap"])
            with tempfile.TemporaryDirectory(prefix="femu-schedule-order-") as folder:
                root = Path(folder)
                rust = sample(reference, True, sdk, root / "rust", jobs, cap)
                c = sample(native, False, sdk, root / "native", jobs, cap)
            want = expected(jobs, cap)
            print(json.dumps({**row, "rust": rust, "native": c}), flush=True)
            assert rust == c == want, (row, rust, c, want)


if __name__ == "__main__":
    main()
