"""Compare Functions status, completed invocations and runner logs on the control port."""

import csv
import json
from pathlib import Path
import random
import sys
import tempfile
from urllib.request import urlopen

from functions_admin_list import inventory, response_differences
from functions_outbox_records import ROOT, SESSION, wait_for
from functions_ui_worker_logs import HANDLER
from resources_session_scope import call

TABLE = ROOT / "verification/pict/functions-control-view.tsv"
ROUTES = {"status": "", "history": "/history", "logs": "/logs"}
PHASES = ("waiting", "http", "long", "overflow", "failed", "task_success", "task_failure", "reset")
EXTRA = """
const {onTaskDispatched} = require("firebase-functions/v2/tasks");
const {onSchedule} = require("firebase-functions/v2/scheduler");
exports.mQueue = onTaskDispatched({retryConfig: {maxAttempts: 1}}, request => {
    console.log("task", request.data.id);
    if (request.data.id === "z-job") throw new Error("failed-task");
});
// Make Error stacks independent of temporary source and runner directory names.
Error.prepareStackTrace = (error) => error.name + ": " + error.message;
exports.failure = onSchedule({schedule: "0 0 * * *", timeZone: "UTC"}, event => {
    console.log("scheduled", event.jobName, event.scheduleTime, event.context?.eventId);
    throw new Error("fixture-terminal");
});
"""


def sample(binary, reference, root, profile, sdk, rows):
    source = root / "functions"
    source.mkdir(parents=True)
    (source / "node_modules").symlink_to(sdk, target_is_directory=True)
    (source / "package.json").write_text('{"name":"control-fixture","main":"index.cjs"}')
    (source / "index.cjs").write_text(HANDLER + EXTRA)
    (source / "settings.json").write_text(json.dumps({
        "schemaVersion": 1, "profile": profile, "appCheck": {"enabled": False},
        "daemon": {"clockStart": "2026-02-01T08:00:00Z", "clock": "frozen"},
        "functions": {"source": ".", "clock": {"tasks": "virtual"}},
    }))

    def exercise(descriptor, read):
        control = descriptor["controlUrl"].split("/v1", 1)[0].rstrip("/")
        token = descriptor["controlToken"]
        probe = "http://" + read()[1]["functionsAddr"] + "/demo-app/us-central1/probe"
        base = SESSION + "/functions"
        results = {}

        def post(path, payload):
            status, _, body = call(control, SESSION + path, token, method="POST", payload=payload)
            assert status == 200, (path, body)
            return body

        def observe(phase):
            for row in rows:
                if row["Phase"] != phase:
                    continue
                route = row["Route"]
                path = base + ROUTES[route]
                status, cache, body = call(control, path, token, browser=True)
                assert status == 200, (row, body)
                assert cache == (None if route == "status" else "no-store"), row
                repeated, policy, again = call(control, path + "?x=1", None)
                assert repeated == status and policy == cache and again == body, row
                results[phase, route] = body

        observe("waiting")
        rng = random.Random(793)
        invalid = ["/", "/%68istory", "/logs:extra", "/history/", "/LOGS", "/logs/next"]
        for name in ("/logs", "/history"):
            for index in range(1, len(name)):
                invalid.append(name[:index] + "_" + name[index + 1:])
        invalid.extend("/" + "".join(rng.choices("logshi_try", k=rng.randrange(1, 12))) for _ in range(12))
        for path in invalid:
            status, _, body = call(control, base + path, token)
            assert (status, body) == (404, {"error": {"code": 404, "message": "NOT_FOUND"}}), (path, status, body)

        def invoke(route, suffix):
            with urlopen(probe + "/" + route, timeout=10) as response:
                assert response.read() == b"ok"

            def observed():
                lines = read()[1]["logs"]
                return lines and lines[-1].endswith(suffix)

            wait_for(observed, suffix)

        invoke("raw", "fixture-raw")
        invoke("structured", "info fixture-structured")
        observe("http")
        invoke("long", "...[truncated]")
        observe("long")
        invoke("overflow", "fixture-ring-1000")
        observe("overflow")
        assert post("/functions/failure:run", {})["enqueued"]
        assert post(":awaitIdle", {"scope": "runnable"})["idle"]
        observe("failed")
        for phase, seconds in (("task_success", 31), ("task_failure", 30)):
            post("/clock:advance", {"seconds": seconds})
            assert post(":awaitIdle", {"scope": "runnable"})["idle"]
            observe(phase)
        post("/reset", {"waitForFunctions": True})
        wait_for(lambda: read()[1]["status"]["runnerAlive"], "worker restart")
        observe("reset")
        return [results]

    return inventory(binary, source, root, reference, after_enqueue=exercise)[-1]


def main():
    native, reference, sdk = (Path(arg).resolve() for arg in sys.argv[1:])
    with TABLE.open(newline="") as stream:
        table = list(csv.DictReader(stream, delimiter="\t"))
    for profile in ("strict", "emulator"):
        rows = [row for row in table if row["Profile"] == profile]
        assert {(r["Phase"], r["Route"]) for r in rows} == {(p, r) for p in PHASES for r in ROUTES}
        with tempfile.TemporaryDirectory(prefix="femu-functions-control-") as directory:
            root = Path(directory)
            expected = sample(reference, True, root / "rust", profile, sdk, rows)
            actual = sample(native, False, root / "native", profile, sdk, rows)
        for key, want in expected.items():
            got = actual[key]
            assert got == want, (profile, key, response_differences(want, got))
        assert actual["waiting", "status"]["tasksInFlight"] == 2
        assert actual["waiting", "history"] == {"history": [], "deadLetters": []}
        assert actual["http", "history"]["history"][-1]["httpMethod"] == "GET"
        assert actual["http", "logs"]["logs"][0]["function"] is None
        assert actual["http", "logs"]["logs"][-1]["function"] == "probe"
        assert actual["long", "logs"]["logs"][-1]["truncated"] is True
        assert actual["overflow", "logs"]["lines"] == [f"fixture-ring-{i}" for i in range(1, 1001)]
        event = actual["failed", "status"]["causality"]["events"][0]
        assert event["eventId"] == "5" and event["source"] == "manual"
        assert actual["failed", "logs"]["logs"][-1]["invocationId"] == "5-1"
        assert actual["failed", "history"]["deadLetters"] == actual["failed", "history"]["history"][-1:]
        assert actual["task_success", "logs"]["lines"][-1] == "info task a-job"
        assert actual["task_failure", "logs"]["logs"][-1]["invocationId"] is None
        assert actual["task_failure", "history"]["history"][-1]["outcome"] == "http 500"
        assert actual["reset", "history"] == actual["task_failure", "history"]
        assert actual["reset", "logs"] == {"lines": [], "logs": []}
        print(profile, len(rows), "Functions control views matched")


if __name__ == "__main__":
    main()
