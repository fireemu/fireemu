#!/usr/bin/env python3
"""Compare live Functions console status across a virtual-time task lifecycle."""

import json
from pathlib import Path
import sys
import tempfile
import time
from urllib.request import Request, urlopen

from functions_admin_list import inventory, response_differences


PHASES = ("empty", "waiting", "dispatching", "completed", "failed", "event-running", "event-completed", "reset")


def advance_and_release(descriptor, read, markers, *, restore=False):
    origin = descriptor["controlUrl"].split("/v1", 1)[0].rstrip("/")
    auth = {"Authorization": "Bearer " + descriptor["controlToken"], "Content-Type": "application/json"}
    def post(route, body):
        request = Request(origin + "/v1/sessions/default" + route, headers=auth, data=json.dumps(body).encode())
        with urlopen(request, timeout=10) as response:
            assert response.status == 200
            return json.load(response)

    post("/clock:advance", {"seconds": 31})
    deadline = time.monotonic() + 10
    while not (markers / "started").exists():
        assert time.monotonic() < deadline, "the first due task did not reach its handler"
        time.sleep(0.01)
    dispatching = read()
    (markers / "release").touch()
    assert post(":awaitIdle", {"scope": "runnable"})["idle"]
    assert (markers / "completed").exists()
    completed = read()

    post("/clock:advance", {"seconds": 30})
    assert post(":awaitIdle", {})["idle"]
    assert (markers / "failed").exists()
    failed = read()
    if restore:
        post("/snapshots", {"name": "causality-start"})

    post("/clock:advance", {"seconds": 60})
    deadline = time.monotonic() + 10
    while not (markers / "scheduled-started").exists():
        assert time.monotonic() < deadline, "the due background event did not reach its handler"
        time.sleep(0.01)
    event_running = read()
    (markers / "release-scheduled").touch()
    assert post(":awaitIdle", {})["idle"]
    event_completed = read()

    clear = "/snapshots/causality-start:restore" if restore else "/reset"
    post(clear, {"waitForFunctions": True})
    deadline = time.monotonic() + 10
    reset = read()
    while not reset[1]["status"]["runnerAlive"]:
        assert time.monotonic() < deadline, "the reset runner did not come back"
        time.sleep(0.01)
        reset = read()
    return [dispatching, completed, failed, event_running, event_completed, reset]


def sample(binary, reference, root, profile, modules, *, restore=False):
    source = root / "codebase"
    output = root / "output"
    markers = root / "markers"
    for directory in (source, output, markers):
        directory.mkdir(parents=True)
    (source / "node_modules").symlink_to(modules, target_is_directory=True)
    (source / "settings.json").write_text(json.dumps({
        "schemaVersion": 1, "profile": profile, "appCheck": {"enabled": False},
        "daemon": {"clockStart": "2026-02-01T08:00:00Z"},
        "functions": {"source": ".", "clock": {"tasks": "virtual"}},
    }))
    (source / "package.json").write_text('{"name":"status-fixture","main":"index.cjs"}')
    (source / "index.cjs").write_text("""
const {onTaskDispatched} = require("firebase-functions/v2/tasks");
const {onSchedule} = require("firebase-functions/v2/scheduler");
const fs = require("node:fs");
const path = require("node:path");
const marker = (name) => path.join(__dirname, "../markers", name);
exports.mQueue = onTaskDispatched({retryConfig: {maxAttempts: 1}}, async (request) => {
    if (request.data.id === "z-job") {
        fs.writeFileSync(marker("failed"), "");
        throw new Error("fixture failure");
    }
    fs.writeFileSync(marker("started"), "");
    while (!fs.existsSync(marker("release"))) await new Promise(setImmediate);
    fs.writeFileSync(marker("completed"), "");
});
exports.minuteMark = onSchedule({schedule: "2 8 * * *", timeZone: "UTC"}, async () => {
    fs.writeFileSync(marker("scheduled-started"), "");
    while (!fs.existsSync(marker("release-scheduled"))) await new Promise(setImmediate);
});
""")
    result = inventory(binary, source, output, reference,
                       after_enqueue=lambda descriptor, read: advance_and_release(descriptor, read, markers, restore=restore))
    assert len(result) == len(PHASES)
    assert all(code == 200 for code, _ in result)
    return [body["status"] for _, body in result]


def normalize_causality(causal, ids):
    events = []
    seen = set()
    for event in causal["events"]:
        raw_id = event["eventId"]
        assert isinstance(raw_id, str) and raw_id.isascii() and raw_id.isdecimal(), event
        assert raw_id not in seen, event
        seen.add(raw_id)
        events.append({**event, "eventId": ids.setdefault(raw_id, len(ids) + 1)})
    return {**causal, "events": events}


def main():
    native, reference, modules = (Path(arg).resolve() for arg in sys.argv[1:])
    failed = []
    for profile in ("strict", "emulator"):
        with tempfile.TemporaryDirectory(prefix="femu-ui-status-") as scratch:
            root = Path(scratch)
            rust = sample(reference, True, root / "rust", profile, modules)
            c = sample(native, False, root / "c", profile, modules)
            assert [status["epoch"] for status in rust] == [0, 0, 0, 0, 0, 0, 0, 1]
            assert [status["tasksInFlight"] for status in rust] == [0, 2, 2, 1, 0, 0, 0, 0]
            assert [status["tasks"]["failedTotal"] for status in rust] == [0, 0, 0, 0, 1, 1, 1, 0]
            assert [status["succeeded"] for status in rust] == [0, 0, 0, 0, 0, 0, 1, 1]
            rust_ids, native_ids = {}, {}
            for phase, expected, actual in zip(PHASES, rust, c):
                expected = {**expected, "causality": normalize_causality(expected["causality"], rust_ids)}
                actual = {**actual, "causality": normalize_causality(actual["causality"], native_ids)}
                if "authEventsPending" not in actual:
                    expected.pop("authEventsPending")
                differences = response_differences(expected, actual)
                print(json.dumps({"profile": profile, "phase": phase, "rust": expected, "c": actual,
                                  "differences": differences}), flush=True)
                if actual != expected:
                    failed.append((profile, phase))
    assert not failed, failed


if __name__ == "__main__":
    main()
