"""Compare the raw Functions control path and JSON error order with a configured daemon."""

import csv
from http.client import HTTPConnection
import json
from pathlib import Path
import sys
import tempfile
from urllib.parse import urlsplit

from functions_admin_list import inventory
from functions_outbox_records import ROOT, SESSION, wait_for
from functions_task_run_now import FIXTURE

TABLE = ROOT / "verification/pict/functions-task-route.tsv"
NAMES = {
    "queue": "mQueue", "schedule": "scheduled", "http": "plain", "unknown": "other",
    "empty": "", "slash": "/", "nested": "scheduled/inner", "escapedQueue": "%6DQueue",
    "escapedSchedule": "%73cheduled", "escapedSlash": "x%2Fy", "invalidEscape": "%xx",
    "extraColon": "scheduled:run", "long": "z" * 256,
}
BODIES = {
    "malformed": b'{"task":', "empty": b"", "object": b"{}", "invalidTask": b'{"task":0}',
    "missing": b'{"task":"missing"}', "present": b'{"task":"a-job"}',
}


def sample(binary, reference, root, profile, sdk, rows):
    source = root / "functions"
    source.mkdir(parents=True)
    (source / "node_modules").symlink_to(sdk, target_is_directory=True)
    (source / "package.json").write_text('{"name":"task-route-fixture","main":"index.cjs"}')
    (source / "index.cjs").write_text("const state = " + json.dumps(str(root)) + ";\n" + FIXTURE + """
const {onRequest} = require("firebase-functions/v2/https");
exports.plain = onRequest((req, res) => res.send("ok"));
""")
    (source / "settings.json").write_text(json.dumps({
        "schemaVersion": 1, "profile": profile, "appCheck": {"enabled": False},
        "daemon": {"clockStart": "2026-02-01T08:00:00Z", "clock": "frozen"},
        "functions": {"source": ".", "clock": {"tasks": "virtual"}},
    }))

    def exercise(descriptor, read):
        control = urlsplit(descriptor["controlUrl"]).netloc
        headers = {"Authorization": "Bearer " + descriptor["controlToken"], "Content-Type": "application/json"}

        def post(path, payload):
            client = HTTPConnection(control, timeout=5)
            try:
                client.request("POST", SESSION + path, payload, headers)
                response = client.getresponse()
                return response.status, json.load(response)
            finally:
                client.close()

        def pending():
            status, state = read()
            assert status == 200
            return next(item["pendingTasks"] for item in state["functions"] if item["name"] == "mQueue")

        initial = pending()
        results = []
        for row in rows:
            name = row["Name"]
            if name == "escapedColon":
                path = "mQueue%3Arun"
            elif name == "wrongVerb":
                path = "scheduled:Run"
            else:
                path = NAMES[name] + ":run"
            if row["Query"] == "suffix":
                path += "?next=scheduled:run"
            result = post("/functions/" + path, BODIES[row["Payload"]])
            results.append(result)
            assert result[0] >= 400, (row, result)
        assert post(":awaitIdle", b'{"scope":"runnable"}')[1]["idle"]
        assert pending() == initial
        assert not any((root / name).exists() for name in ("scheduled", "runs", "peer"))

        # Refill the emulator's dispatch bucket while both schedule times remain in the future.
        assert post("/clock:advance", b'{"seconds":1}')[0] == 200
        assert post("/functions/scheduled:run?x=1", BODIES["invalidTask"]) == (
            200, {"enqueued": True, "function": "scheduled"})
        assert post("/functions/mQueue:run?x=1", BODIES["present"]) == (
            200, {"released": 1, "function": "mQueue"})
        wait_for(lambda: (root / "scheduled").exists() and (root / "runs").exists(), "both manual runs")
        assert post(":awaitIdle", b'{"scope":"runnable"}')[1]["idle"]
        assert (root / "scheduled").read_text() == "1"
        assert [json.loads(line) for line in (root / "runs").read_text().splitlines()] == [["a-job", 0]]
        assert pending() == [task for task in initial if task["id"] != "a-job"]
        return results

    def check(descriptor, read):
        try:
            return exercise(descriptor, read)
        finally:
            (root / "release").touch()

    return inventory(binary, source, root, reference, after_enqueue=check)[2:]


def main():
    native, reference, sdk = (Path(arg).resolve() for arg in sys.argv[1:])
    with TABLE.open(newline="") as stream:
        table = list(csv.DictReader(stream, delimiter="\t"))
    for profile in ("strict", "emulator"):
        rows = [row for row in table if row["Profile"] == profile]
        assert rows
        with tempfile.TemporaryDirectory(prefix="femu-task-route-") as directory:
            root = Path(directory)
            expected = sample(reference, True, root / "rust", profile, sdk, rows)
            actual = sample(native, False, root / "native", profile, sdk, rows)
        assert len(actual) == len(expected) == len(rows)
        for row, want, got in zip(rows, expected, actual):
            assert got == want, (row, want, got)
        print(profile, len(rows), "manual route refusals and two subsequent runs matched")


if __name__ == "__main__":
    main()
