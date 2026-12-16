"""Compare manual task admission, shared worker ordering and idle scopes against Rust."""

import base64
import csv
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from functions_outbox_records import PROJECT, ROOT, SESSION, wait_for
from resources_session_scope import call


TABLE = ROOT / "verification/pict/functions-task-manual-state.tsv"
QUEUE = f"projects/{PROJECT}/locations/us-central1/queues/work/tasks"
FIXTURE = """
const {existsSync, appendFileSync, writeFileSync} = require("node:fs");
const {onRequest} = require("firebase-functions/v2/https");
const {onTaskDispatched} = require("firebase-functions/v2/tasks");
const {onSchedule} = require("firebase-functions/v2/scheduler");
const wake = new Int32Array(new SharedArrayBuffer(4));
exports.hold = onRequest(async (req, res) => {
  writeFileSync(state + "/held", "");
  while (!existsSync(state + "/release")) await Atomics.waitAsync(wake, 0, 0, 10).value;
  res.send("released");
});
exports.work = onTaskDispatched({rateLimits: {maxConcurrentDispatches: 1, maxDispatchesPerSecond: 500}},
    ({data}) => { appendFileSync(state + "/runs", data.id + "\\n"); });
exports.job = onSchedule({schedule: "* * * * *", timeZone: "UTC"},
    () => { appendFileSync(state + "/runs", "job\\n"); });
"""


def exercise(root, info, reference, row, index):
    env, token = info["environment"], info["controlToken"]
    control = info["controlUrl"].split("/v1", 1)[0].rstrip("/")
    held, release, runs = (root / name for name in ("held", "release", "runs"))
    for marker in (held, release, runs):
        marker.unlink(missing_ok=True)

    def command(path, payload):
        code, _, body = call(control, SESSION + path, token, method="POST", payload=payload)
        assert code == 200, (path, code, body)
        return body

    def idle(scope=None, timeout=0):
        payload = {"compact": True, "timeoutSeconds": timeout}
        if scope is not None:
            payload["scope"] = scope
        code, _, body = call(control, SESSION + ":awaitIdle", token, method="POST", payload=payload)
        if code == 200:
            assert body["idle"], body
        else:
            assert code == body["error"]["code"] == 504, body
        return code

    enabled = row["Background"] == "enabled"
    switch = "enable" if enabled else "disable"
    # The native daemon exposes the Hub toggle through the session's control listener.
    hub = "http://" + env["FIREBASE_EMULATOR_HUB"] if reference else control + SESSION
    code, _, reply = call(hub, f"/functions/{switch}BackgroundTriggers", token, method="PUT")
    assert code == 200 and reply["enabled"] is enabled, (code, reply)
    first, peer = f"first-{index}", f"peer-{index}"
    select_one = row["Release"] == "one"
    result = {}

    def enqueue_tasks():
        codes = []
        for name in (first, peer):
            encoded = base64.b64encode(json.dumps({"data": {"id": name}}).encode()).decode()
            request = json.dumps({"task": {
                "name": QUEUE + "/" + name, "scheduleTime": "2026-02-01T10:00:00Z",
                "httpRequest": {"body": encoded},
            }})
            queue = HTTPConnection(env["CLOUD_TASKS_EMULATOR_HOST"], timeout=10)
            try:
                queue.request("POST", "/" + QUEUE, request, {"Content-Type": "application/json"})
                response = queue.getresponse()
                codes.append(response.status)
                response.read()
            finally:
                queue.close()
        result["created"] = codes
        if codes == [200, 200]:
            result["released"] = command("/functions/work:run", {"task": first} if select_one else {})["released"]

    def schedule():
        result["scheduled"] = command("/functions/job:run", {})["enqueued"]

    client = HTTPConnection(env["FIREEMU_FUNCTIONS_HOST"], timeout=10)
    try:
        client.request("GET", f"/{PROJECT}/us-central1/hold")
        wait_for(held.exists, "HTTP worker acquired the sole slot")
        if row["First"] == "tasks":
            enqueue_tasks()
            schedule()
        else:
            schedule()
            enqueue_tasks()
        if row["Profile"] == "strict" and not enabled:
            # A manual run occupies one of two catch-up slots. Defer the second minute.
            command("/clock:advance", {"seconds": 120})
            code, _, body = call(control, SESSION + ":awaitIdle", token, method="POST",
                                 payload={"scope": "all", "compact": True, "timeoutSeconds": 0})
            assert code == 504 and body["error"]["status"]["catchUpPending"], body
        assert not runs.exists() and idle("all") == idle("runnable") == 504
        release.touch()
        response = client.getresponse()
        assert response.status == 200 and response.read() == b"released"
    finally:
        release.touch(exist_ok=True)
        client.close()

    result["runnable"] = idle("runnable", 5)
    assert result["runnable"] == 200, result
    result["all"] = idle("all")
    assert idle() == result["all"], result
    result["order"] = runs.read_text().splitlines() if runs.exists() else []
    if select_one and result.get("released") == 1:
        assert command("/functions/work:run", {"task": peer})["released"] == 1
    assert idle("all", 5) == idle("runnable") == 200
    command("/clock:advance", {"seconds": 60})
    assert idle("all", 5) == 200
    result["complete"] = runs.read_text().splitlines() if runs.exists() else []
    return result


def sample(binary, reference, sdk, root, profile, rows):
    source = root / "functions"
    source.mkdir(parents=True)
    (source / "node_modules").symlink_to(sdk, target_is_directory=True)
    (source / "package.json").write_text('{"name":"manual-state","main":"index.cjs"}')
    (source / "index.cjs").write_text(f"const state = {json.dumps(str(root))};\n" + FIXTURE)
    config, ready = root / "settings.json", root / "ready"
    config.write_text(json.dumps({
        "schemaVersion": 1, "profile": profile, "appCheck": {"enabled": False},
        "daemon": {"clock": "frozen", "clockStart": "2026-02-01T08:00:00Z"},
        "functions": {"source": "functions", "maxGlobalConcurrency": 1, "clock": {"tasks": "virtual"}},
        "scheduler": {"overlap": "queue" if profile == "strict" else "allow", "catchUp": "all", "maxCatchUpRuns": 2},
    }))
    args = [binary, "up", "--only", "functions", "--project", PROJECT, "--config", config,
            "--owner-stdin", "--ready-file", ready, "--http-port", "0", "--firestore-port", "0",
            "--functions-port", "0", "--tasks-port", "0", "--storage-port", "0", "--ui-port", "auto"]
    if reference:
        args += ["--eventarc-port", "0", "--hub-port", "auto", "--logging-port", "0"]
    else:
        args += ["--runner-script", ROOT / "tools/runner-node/femu_runner.mjs"]
    environment = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(root / "home"), "TMPDIR": str(root)}
    # A reference built outside a release package finds its Node runner only through this variable.
    environment.update({key: os.environ[key] for key in ("FIREEMU_RUNNER_NODE",) if key in os.environ})
    if not reference:
        environment.update({key: os.environ[key] for key in ("TMT_C_TRACE_DIR", "TMT_C_MUTANT") if key in os.environ})
    with (root / "daemon.log").open("w") as stream:
        child = subprocess.Popen(args, cwd=root, env=environment,
                                 stdin=subprocess.PIPE, stdout=stream, stderr=stream)
        try:
            wait_for(lambda: ready.is_file() or child.poll() is not None, binary.name)
            if not ready.is_file():
                raise AssertionError((root / 'daemon.log').read_text())
            info = json.loads(ready.read_text())
            control = info["controlUrl"].split("/v1", 1)[0].rstrip("/")
            code, _, body = call(control, SESSION + "/clock:advance", info["controlToken"],
                                 method="POST", payload={"seconds": 1})
            assert code == 200, body
            return [exercise(root, info, reference, row, index) for index, row in enumerate(rows)]
        finally:
            (root / "release").touch(exist_ok=True)
            child.stdin.close()
            try:
                child.wait(8)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(5)


def main():
    native, reference, sdk = (Path(arg).resolve() for arg in sys.argv[1:])
    with TABLE.open(newline="") as stream:
        table = list(csv.DictReader(stream, delimiter="\t"))
    failures = []
    for profile in ("strict", "emulator"):
        rows = [row for row in table if row["Profile"] == profile]
        with tempfile.TemporaryDirectory(prefix="femu-manual-") as folder:
            root = Path(folder)
            rust = sample(reference, True, sdk, root / "rust", profile, rows)
            c = sample(native, False, sdk, root / "native", profile, rows)
        for index, row in enumerate(rows):
            count = 1 if row["Release"] == "one" else 2
            jobs = 3 if profile == "strict" and row["Background"] == "disabled" else 1
            runs = ["job"] * jobs + [f"first-{index}", f"peer-{index}"]
            want = {"created": [200, 200], "released": count, "scheduled": True,
                    "runnable": 200, "all": 504 if count == 1 else 200,
                    "order": runs[:jobs + count], "complete": runs + ["job"]}
            print(json.dumps({**row, "rust": rust[index], "native": c[index]}), flush=True)
            if rust[index] != want or c[index] != want:
                failures.append(row)
    assert not failures, failures


if __name__ == "__main__":
    main()
