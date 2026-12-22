"""Compare manual task release, held dispatches and retries with the public Rust daemon."""

import base64
import csv
from http.client import HTTPConnection
import json
from pathlib import Path
import random
import sys
import tempfile
from urllib.parse import urlsplit

from functions_admin_list import inventory
from functions_outbox_records import ROOT, SESSION, wait_for
from resources_session_scope import call


TABLE = ROOT / "verification/pict/functions-task-run-now.tsv"
PREFIX = "projects/demo-app/locations/us-central1/queues/"
FUTURE = "2026-02-01T10:00:00Z"
FIXTURE = """
const {appendFileSync, existsSync} = require("node:fs");
const {onTaskDispatched} = require("firebase-functions/v2/tasks");
const {onSchedule} = require("firebase-functions/v2/scheduler");
const wake = new Int32Array(new SharedArrayBuffer(4));
exports.mQueue = onTaskDispatched({
  rateLimits: {maxConcurrentDispatches: 1, maxDispatchesPerSecond: 500},
  retryConfig: {maxAttempts: 2, minBackoffSeconds: 2, maxBackoffSeconds: 2}
}, async ({data, retryCount}) => {
  appendFileSync(state + "/runs", JSON.stringify([data.id, retryCount]) + "\\n");
  if (data.id === "z-job" && retryCount === 0) {
    while (!existsSync(state + "/release")) await Atomics.waitAsync(wake, 0, 0, 10).value;
    throw new Error("retry once");
  }
});
exports.scheduled = onSchedule({schedule: "0 0 1 1 *", timeZone: "UTC"}, () => {
  appendFileSync(state + "/scheduled", "1");
});
exports.peer = onTaskDispatched({rateLimits: {maxDispatchesPerSecond: 2}}, () => {
  appendFileSync(state + "/peer", "1");
});
"""


def exercise(descriptor, read, root, profile, rows):
    control = descriptor["controlUrl"].split("/v1", 1)[0].rstrip("/")
    token = descriptor["controlToken"]
    tasks = "http://" + descriptor["environment"]["CLOUD_TASKS_EMULATOR_HOST"]
    results = []
    rng = random.Random(793)

    def command(path, payload):
        status, _, body = call(control, SESSION + path, token, method="POST", payload=payload)
        assert status == 200, (path, status, body)
        return body

    def run(payload, released=None, queue="mQueue", *, error=None):
        path = SESSION + f"/functions/{queue}:run"
        if isinstance(payload, bytes):
            client = HTTPConnection(urlsplit(control).netloc, timeout=5)
            try:
                client.request("POST", path, payload, {"Authorization": "Bearer " + token, "Content-Type": "application/json"})
                response = client.getresponse()
                status, body = response.status, json.load(response)
            finally:
                client.close()
        else:
            status, _, body = call(control, path, token, method="POST", payload=payload)
        if error == "malformed":
            expected = 400, {"error": {"code": 400, "message": "INVALID_JSON_PAYLOAD"}}
        elif error == "invalid":
            expected = 400, {"error": {"code": 400, "message": "INVALID_ARGUMENT : task must be a non-empty string"}}
        elif error == "missing":
            expected = 404, {"error": {"code": 404, "message": "NOT_FOUND : no pending task with that id"}}
        else:
            expected = 200, {"released": released, "function": queue}
        assert (status, body) == expected, (queue, payload, status, body, expected)
        results.append((status, body))

    def pending(queue):
        status, snapshot = read()
        assert status == 200, snapshot
        entry = next(item for item in snapshot["functions"] if item["name"] == queue)
        assert entry["pendingTaskCount"] == len(entry["pendingTasks"])
        return entry["pendingTasks"]

    def enqueue(queue, task_id, due=FUTURE):
        path = PREFIX + queue + "/tasks"
        name = path + "/" + task_id
        encoded = base64.b64encode(json.dumps({"data": {"id": task_id}}).encode()).decode()
        status, _, body = call(tasks, "/" + path, None, method="POST", payload={"task": {
            "name": name, "scheduleTime": due, "httpRequest": {"body": encoded},
        }})
        assert status == 200, body
        return {"id": task_id, "name": name, "scheduleTime": body.get("task", body)["scheduleTime"], "runNow": False}

    def lookup(task_id):
        status, _, body = call(tasks, "/" + PREFIX + "mQueue/tasks/" + task_id, None)
        assert status == 200, body
        return body

    def runs():
        path = root / "runs"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    # The inventory helper enqueues two tasks at different future instants before calling us.
    first, second = pending("mQueue")
    assert command("/functions/scheduled:run", {}) == {"function": "scheduled", "enqueued": True}
    wait_for((root / "scheduled").exists, "manual schedule alongside queue functions")
    foreign = enqueue("peer", first["id"])
    rate_limited = enqueue("peer", "throttled")
    due = enqueue("peer", "at-boundary", "2026-02-01T08:00:01Z")
    run({"task": "throttled"}, 1, "peer")
    assert pending("peer") == [foreign, {**rate_limited, "runNow": True}, due]
    assert not (root / "peer").exists()
    command("/clock:advance", {"seconds": 1})
    wait_for(lambda: (root / "peer").exists() and (root / "peer").read_text() == "11",
             "rate token refill and ordinary dispatch at exact scheduleTime")
    assert pending("peer") == [foreign]

    run(b'{"task":', error="malformed")
    run({"task": first["id"]}, 1)
    wait_for(lambda: runs() == [["z-job", 0]], "first invocation before scheduleTime")
    run({"task": first["name"]}, error="missing")
    if profile == "strict":
        task = lookup(first["id"])
        assert task["scheduleTime"] == task["lastAttempt"]["scheduleTime"] == first["scheduleTime"]
        results.append(task["firstAttempt"])

    single = enqueue("mQueue", "x")
    run({"task": single["name"][:-1]}, error="missing")
    run({"task": single["name"]}, 1)
    waiting = [second, {**single, "runNow": True}]
    for row in rows:
        task_id = f"r{rng.getrandbits(32):08x}"
        if row["Length"] == "max":
            task_id = task_id.ljust(500, "x")
        record = enqueue("mQueue", task_id)
        waiting.append(record)
        mode = row["Selector"]
        selector = {"id": task_id, "full": record["name"], "repeated": task_id, "null": None,
                    "empty": "", "number": 7, "absent": "absent", "nulSuffix": task_id + "\x00",
                    "foreign": record["name"].replace("/mQueue/", "/peer/")}
        if mode in ("omitted", "null"):
            count = sum(not item["runNow"] for item in waiting)
            run({} if mode == "omitted" else {"task": None}, count)
            for item in waiting:
                item["runNow"] = True
        elif mode in ("id", "full", "repeated"):
            run({"task": selector[mode]}, 1)
            record["runNow"] = True
            if mode == "repeated":
                run({"task": task_id}, error="missing")
        else:
            run({"task": selector[mode]}, error="invalid" if mode in ("empty", "number") else "missing")
        actual = pending("mQueue")
        assert actual == waiting, (row, actual, waiting)
        assert pending("peer") == [foreign]
        if profile == "strict":
            task = lookup(task_id)
            assert task["scheduleTime"] == record["scheduleTime"] and "dispatchCount" not in task
        results.append(actual)

    # Fill the initial 32 outbox slots, including the held callback and the other queue's task.
    while len(waiting) < 30:
        waiting.append(enqueue("mQueue", f"tail-{len(waiting)}"))
    run({}, sum(not item["runNow"] for item in waiting))
    run({"task": None}, 0)
    run(b"", 0)
    assert runs() == [["z-job", 0]]
    (root / "release").touch()
    wait_for(lambda: any(entry["function"] == "mQueue" for entry in read()[1]["history"]), "first failure")
    run({"task": "z-job"}, error="missing")
    run({}, 0)
    command("/clock:advance", {"seconds": 1})
    assert runs() == [["z-job", 0]]
    command("/clock:advance", {"seconds": 1})
    wait_for(lambda: len(runs()) >= len(waiting) + 2, "retry and remaining callbacks")
    assert command(":awaitIdle", {"scope": "runnable"})["idle"]
    callbacks = runs()
    assert callbacks[:2] == [["z-job", 0], ["z-job", 1]]
    assert callbacks[2:] == [[item["id"], 0] for item in waiting]
    assert pending("mQueue") == [] and pending("peer") == [foreign]
    assert (root / "peer").read_text() == "11"
    assert (root / "scheduled").read_text() == "1"
    return results + [callbacks]


def sample(binary, reference, root, profile, sdk, rows):
    source = root / "functions"
    source.mkdir(parents=True)
    (source / "node_modules").symlink_to(sdk, target_is_directory=True)
    (source / "package.json").write_text('{"name":"run-now-fixture","main":"index.cjs"}')
    (source / "index.cjs").write_text("const state = " + json.dumps(str(root)) + ";\n" + FIXTURE)
    (source / "settings.json").write_text(json.dumps({
        "schemaVersion": 1, "profile": profile, "appCheck": {"enabled": False},
        "daemon": {"clockStart": "2026-02-01T08:00:00Z", "clock": "frozen"},
        "functions": {"source": ".", "clock": {"tasks": "virtual"}, "maxGlobalConcurrency": 3},
    }))

    def check(descriptor, read):
        try:
            return exercise(descriptor, read, root, profile, rows)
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
        with tempfile.TemporaryDirectory(prefix="femu-task-run-now-") as directory:
            root = Path(directory)
            rust = sample(reference, True, root / "rust", profile, sdk, rows)
            c = sample(native, False, root / "native", profile, sdk, rows)
        assert rust == c, profile
        print(profile, len(rows), "manual task release cases match")


if __name__ == "__main__":
    main()
