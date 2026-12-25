#!/usr/bin/env python3
"""Compare public Functions history after real HTTP, Tasks and Scheduler invocations."""

import csv
import json
from pathlib import Path
import sys
import tempfile
import time
from urllib.request import Request, urlopen

from functions_admin_list import inventory

KEYS = ("history", "deadLetters")
PHASES = ("startup", "waiting", "http", "task_success", "task_failure",
          "schedule_success", "schedule_failure", "reset")
OUTCOMES = {"empty": None, "http_200": "http 200", "http_204": "http 204",
            "http_500": "http 500", "ok": "ok", "failed": "failed: "}
TABLE = Path(__file__).resolve().parents[2] / "verification/pict/functions-ui-history.tsv"


def check_table(profile, snapshots):
    with TABLE.open() as stream:
        rows = [row for row in csv.DictReader(stream, delimiter="\t") if row["Profile"] == profile]
    assert {row["Phase"] for row in rows} == set(PHASES), rows
    for row in rows:
        snapshot = snapshots[PHASES.index(row["Phase"])]
        history, dead = (snapshot[key] for key in KEYS)
        expected = OUTCOMES[row["Latest"]]
        assert bool(history) == (expected is not None), (row, snapshot)
        if expected is not None:
            assert history[-1]["outcome"].startswith(expected), (row, snapshot)
        assert dead == (history[-1:] if row["DeadLetter"] == "retained" else []), (row, snapshot)



def complete_calls(descriptor, read):
    control = descriptor["controlUrl"].split("/v1", 1)[0].rstrip("/")
    auth = {"Authorization": "Bearer " + descriptor["controlToken"], "Content-Type": "application/json"}

    def post(route, data):
        request = Request(control + "/v1/sessions/default" + route, headers=auth, data=json.dumps(data).encode())
        with urlopen(request, timeout=10) as response:
            return json.load(response)

    def read_with_gauges():
        snapshot = read()
        request = Request(control + "/v1/sessions/default/resources", headers=auth)
        with urlopen(request, timeout=5) as response:
            service = next(s for s in json.load(response)["services"] if s["service"] == "functions")
        for gauge_id, key, limit in (("history.records", "history", 1000),
                                     ("dead_letters.records", "deadLetters", 500)):
            actual = [g for g in service["gauges"] if g["id"] == gauge_id]
            expected = {"id": gauge_id, "measure": "logical", "unit": "count",
                        "current": len(snapshot[1][key]), "limit": limit, "reclaimable": 0}
            assert actual == [expected], (actual, expected)
        return snapshot

    address = read_with_gauges()[1]["functionsAddr"]
    with urlopen(f"http://{address}/demo-app/us-central1/probe", timeout=5) as response:
        assert response.status == 200
    results = [read_with_gauges()]
    for seconds in (31, 30, 60, 60):
        post("/clock:advance", {"seconds": seconds})
        assert post(":awaitIdle", {"scope": "runnable"})["idle"]
        results.append(read_with_gauges())
    post("/reset", {"waitForFunctions": True})
    deadline = time.monotonic() + 10
    snapshot = read_with_gauges()
    while not snapshot[1]["status"]["runnerAlive"]:
        if time.monotonic() >= deadline:
            raise AssertionError('Functions worker did not recover after reset')
        time.sleep(0.02)
        snapshot = read_with_gauges()
    # Each day completes one successful and one terminally failed scheduled invocation.
    boundary_counts = {497: (999, 498), 498: (1000, 499), 499: (1000, 500), 500: (1000, 500)}
    for day in range(1, 501):
        post("/clock:advance", {"seconds": 86400})
        assert post(":awaitIdle", {"scope": "runnable"})["idle"]
        if day in boundary_counts:
            _, observed = read_with_gauges()
            assert (len(observed["history"]), len(observed["deadLetters"])) == boundary_counts[day]
    return results + [snapshot]


def sample(binary, reference, root, profile, sdk):
    source, output = root / "codebase", root / "output"
    source.mkdir(parents=True)
    output.mkdir()
    (source / "node_modules").symlink_to(sdk, target_is_directory=True)
    (source / "settings.json").write_text(json.dumps({
        "schemaVersion": 1, "profile": profile, "appCheck": {"enabled": False},
        "daemon": {"clockStart": "2026-02-01T08:00:00Z"},
        "functions": {"source": ".", "clock": {"tasks": "virtual"}},
    }))
    (source / "package.json").write_text('{"name":"history-fixture","main":"index.cjs"}')
    (source / "index.cjs").write_text("""
const {onRequest} = require("firebase-functions/v2/https");
const {onTaskDispatched} = require("firebase-functions/v2/tasks");
const {onSchedule} = require("firebase-functions/v2/scheduler");
exports.probe = onRequest((req, res) => res.send("ok"));
exports.mQueue = onTaskDispatched({retryConfig: {maxAttempts: 1}}, (request) => {
    if (request.data.id === "z-job") throw new Error("fixture-task-failure");
});
exports.scheduled = onSchedule({schedule: "2 8 * * *", timeZone: "UTC"}, () => {});
exports.dead = onSchedule({schedule: "3 8 * * *", timeZone: "UTC"}, () => {
    throw new Error("fixture-scheduler-failure");
});
""")
    result = inventory(binary, source, output, reference, after_enqueue=complete_calls)
    assert all(status == 200 for status, _ in result)
    return [{key: body.get(key) for key in KEYS} for _, body in result]


def main():
    native, reference, sdk = (Path(arg).resolve() for arg in sys.argv[1:])
    mismatches = []
    for profile in ("strict", "emulator"):
        with tempfile.TemporaryDirectory(prefix="femu-ui-history-") as scratch:
            folder = Path(scratch)
            rust = sample(reference, True, folder / "rust", profile, sdk)
            c = sample(native, False, folder / "c", profile, sdk)
            print(json.dumps({"profile": profile, "rust": rust, "c": c}), flush=True)
            assert len(rust) == len(c) == 8
            if rust != c:
                mismatches.append(profile)
            else:
                check_table(profile, c)
    assert not mismatches, mismatches


if __name__ == "__main__":
    main()
