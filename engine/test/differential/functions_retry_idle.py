"""Compare ordinary event and queue retry waits with the public Rust daemon."""

import base64
import csv
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from functions_outbox_records import PROJECT, ROOT, SESSION, wait_for
from resources_session_scope import call


TABLE = ROOT / "verification/pict/functions-retry-idle.tsv"
FIXTURE = """
const {existsSync, writeFileSync} = require("node:fs");
const {onSchedule} = require("firebase-functions/v2/scheduler");
const {onTaskDispatched} = require("firebase-functions/v2/tasks");
const wake = new Int32Array(new SharedArrayBuffer(4));
async function deliver(name) {
    if (!existsSync(state + "/" + name + "-failed")) {
        writeFileSync(state + "/" + name + "-failed", "");
        throw new Error("retry once");
    }
    writeFileSync(state + "/" + name + "-running", "");
    while (!existsSync(state + "/release")) await Atomics.waitAsync(wake, 0, 0, 10).value;
}
exports.event = onSchedule({
    schedule: "1,2 8 * * *", timeZone: "UTC", retryCount: 1, minBackoffSeconds: 10, maxBackoffSeconds: 10
}, () => deliver("event"));
exports.queue = onTaskDispatched({
    rateLimits: {maxConcurrentDispatches: 2, maxDispatchesPerSecond: 500},
    retryConfig: {maxAttempts: 2, minBackoffSeconds: 10, maxBackoffSeconds: 10}
}, () => deliver("task"));
"""


def exercise(info, root, rows, *, check_message=False):
    control = info["controlUrl"].split("/v1", 1)[0].rstrip("/")
    token = info["controlToken"]
    tasks = "http://" + info["environment"]["CLOUD_TASKS_EMULATOR_HOST"]
    results = {}

    def command(path, payload):
        code, _, body = call(control, SESSION + path, token, method="POST", payload=payload)
        assert code == 200, (path, code, body)
        return body

    def idle(scope, timeout=0):
        payload = {"compact": True, "timeoutSeconds": timeout}
        if scope != "default":
            payload["scope"] = scope
        code, _, body = call(control, SESSION + ":awaitIdle", token, method="POST", payload=payload)
        if code == 200:
            assert body["idle"] and body["scope"] == ("all" if scope == "default" else scope), body
        else:
            assert code == body["error"]["code"] == 504, body
            if check_message and work != "mixed":
                self_name = "queue" if work == "task" else "event"
                assert self_name in body["error"]["message"], body
        return code

    def attempts_settled():
        if not all((root / (name + "-failed")).exists() for name in active):
            return False
        code, _, body = call(control, SESSION + "/resources", token)
        assert code == 200, body
        service = next(row for row in body["services"] if row["service"] == "functions")
        gauges = {g["id"]: g["current"] for g in service["gauges"]}
        if (gauges["invocations.running"] != 0 or gauges["outbox.records"] != int("event" in active)
                or gauges["tasks.in_flight"] != int("task" in active)):
            return False
        # A worker may finish before the scheduler publishes its retry deadline.
        code, _, body = call(control, SESSION + ":awaitIdle", token, method="POST",
                             payload={"scope": "all", "timeoutSeconds": 0})
        assert code == body["error"]["code"] == 504, body
        if "diagnostics" in body:
            return body["diagnostics"]["retryWaiting"] == len(active)
        status = body["error"]["status"]
        return (status["retryWaiting"] == int("event" in active)
                and status["tasks"]["reasons"].get("retryBackoff", 0) == int("task" in active))

    def capture(phase):
        for i, row in enumerate(rows):
            if row["Work"] == work and row["Phase"] == phase:
                results[i] = idle(row["Scope"])

    # The timer fires at 08:01 and 08:02. Start at 08:00:01 so the task queue has a rate token.
    for work, advance in (("task", 1), ("event", 49), ("mixed", 50)):
        active = ("event", "task") if work == "mixed" else (work,)
        for name in active:
            for suffix in ("-failed", "-running"):
                (root / (name + suffix)).unlink(missing_ok=True)
        (root / "release").unlink(missing_ok=True)
        command("/clock:advance", {"seconds": advance})
        if "task" in active:
            queue = f"projects/{PROJECT}/locations/us-central1/queues/queue/tasks"
            code, _, body = call(tasks, "/" + queue, None, method="POST", payload={"task": {
                "name": queue + "/" + work, "httpRequest": {"body": base64.b64encode(b'{"data":{}}').decode()},
            }})
            assert code == 200, body
        wait_for(attempts_settled, (work, "first attempts"))
        capture("failed")
        command("/clock:advance", {"seconds": 9})
        assert not any((root / (name + "-running")).exists() for name in active)
        capture("before")
        command("/clock:advance", {"seconds": 1})
        wait_for(lambda: all((root / (name + "-running")).exists() for name in active), (work, "retry"))
        capture("running")
        (root / "release").touch()
        assert idle("all", 5) == 200
        capture("drained")
    return results


def sample(binary, reference, sdk, root, profile, rows, fixture=FIXTURE, observe=exercise, seed=None, *, exact=False, backoff=None, clock=None, products="functions", isolation=None, event_options=None, local_secrets=None, runner=None):
    source = root / "functions"
    source.mkdir(parents=True)
    if local_secrets is not None:
        (source / ".secret.local").write_text(local_secrets)
    (source / "node_modules").symlink_to(sdk, target_is_directory=True)
    (source / "package.json").write_text('{"name":"retry-idle","main":"index.cjs"}')
    (source / "index.cjs").write_text(f"const state = {json.dumps(str(root))};\n" + fixture)
    config, ready = root / "settings.json", root / "ready"
    config.write_text(json.dumps({
        "schemaVersion": 1, "profile": profile, **({"productionExact": True} if exact else {}), "appCheck": {"enabled": False},
        "daemon": {**({"seed": seed} if seed is not None else {}), "clock": "frozen", "clockStart": "2026-02-01T08:00:00Z"},
        "functions": {**({"isolation": isolation} if isolation is not None else {}),
                      **({"taskRetryBackoff": backoff} if backoff is not None else {}),
                      "source": "functions", "maxGlobalConcurrency": 3, **(event_options or {}), "clock": {"tasks": "virtual"} if clock is None else clock},
    }))
    args = [binary, "up", "--only", products, "--project", PROJECT, "--config", config,
            "--owner-stdin", "--ready-file", ready, "--http-port", "0", "--firestore-port", "0",
            "--functions-port", "0", "--tasks-port", "0", "--storage-port", "0", "--ui-port", "auto"]
    if "database" in products.split(","):
        args += ["--database-port", "0"]
    if "pubsub" in products.split(","):
        args += ["--pubsub-port", "0"]
    if reference:
        args += ["--eventarc-port", "0", "--hub-port", "auto", "--logging-port", "0"]
    else:
        args += ["--runner-script", runner or ROOT / "tools/runner-node/femu_runner.mjs"]
    environment = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(root / "home"), "TMPDIR": str(root)}
    if reference and (sdk.parent.parent / "tools/runner-node/index.mjs").is_file():
        environment["FIREEMU_RUNNER_NODE"] = str(sdk.parent.parent / "tools/runner-node/index.mjs")
    if not reference:
        environment.update({key: os.environ[key] for key in ("TMT_C_TRACE_DIR", "TMT_C_MUTANT") if key in os.environ})
    with (root / "daemon.log").open("w") as stream:
        child = subprocess.Popen(args, cwd=root, env=environment, stdin=subprocess.PIPE, stdout=stream, stderr=stream)
        try:
            wait_for(lambda: ready.is_file() or child.poll() is not None, binary.name)
            if not ready.is_file():
                raise AssertionError((root / 'daemon.log').read_text())
            return observe(json.loads(ready.read_text()), root, rows)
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
        with tempfile.TemporaryDirectory(prefix="femu-retry-idle-") as folder:
            root = Path(folder)
            rust = sample(reference, True, sdk, root / "rust", profile, rows)
            c = sample(native, False, sdk, root / "native", profile, rows,
                       observe=lambda *args: exercise(*args, check_message=True))
        for index, row in enumerate(rows):
            deferred = row["Phase"] in ("failed", "before") and row["Work"] == "task"
            idle = row["Phase"] == "drained" or (deferred and row["Scope"] == "runnable")
            assert rust[index] == (200 if idle else 504), (row, rust[index])
            print(json.dumps({**row, "rust": rust[index], "native": c[index]}), flush=True)
            if c[index] != rust[index]:
                failures.append(row)
    assert not failures, failures


if __name__ == "__main__":
    main()
