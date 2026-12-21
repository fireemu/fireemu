#!/usr/bin/env python3
"""Compare cumulative terminal failure counters on the Functions session control route."""

import base64
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from functions_auth_pending import await_value, request


FIXTURE = """
const {onSchedule} = require("firebase-functions/v2/scheduler");
const {onTaskDispatched} = require("firebase-functions/v2/tasks");
exports.failureEvent = onSchedule({schedule: "0 0 * * *", timeZone: "UTC"}, () => { throw new Error("event failed"); });
exports.queue = onTaskDispatched({retryConfig: {maxAttempts: 1}}, request => {
    if (request.data.fail) throw new Error("task failed");
});
"""
EXPECTED = [(200, 0, 0), (200, 0, 1), (200, 1, 1), (200, 1, 1), (200, 1, 1)]


def sample(binary, reference, root, modules, profile):
    source = root / "codebase"
    source.mkdir(parents=True)
    (source / "node_modules").symlink_to(modules, target_is_directory=True)
    (source / "package.json").write_text('{"name":"control-counters","main":"index.cjs"}')
    (source / "index.cjs").write_text(FIXTURE)
    (root / "settings.json").write_text(json.dumps({
        "schemaVersion": 1, "profile": profile, "appCheck": {"enabled": False},
        "daemon": {"clockStart": "2026-02-01T08:00:00Z", "clock": "frozen"},
        "functions": {"source": "codebase", "clock": {"tasks": "virtual"}},
    }))
    ready = root / "ready.json"
    command = [str(binary), "up", "--config", "settings.json", "--only", "functions", "--project", "demo-app",
               "--http-port", "0", "--firestore-port", "0", "--functions-port", "0", "--tasks-port", "0", "--ui-port", "auto",
               "--owner-stdin", "--ready-file", str(ready)]
    if reference:
        command += ["--eventarc-port", "0", "--hub-port", "auto", "--logging-port", "0"]
    else:
        command += ["--runner-script", str(Path(__file__).resolve().parents[2] / "tools/runner-node/femu_runner.mjs")]
    log = root / "daemon.log"
    with log.open("wb") as output, subprocess.Popen(
        command, cwd=root, stdin=subprocess.PIPE, stdout=output, stderr=subprocess.STDOUT
    ) as child:
        try:
            await_value(lambda: ready.is_file() or child.poll() is not None)
            if not ready.is_file():
                raise AssertionError(log.read_text())
            descriptor = json.loads(ready.read_text())
            control = descriptor["controlUrl"].split("/v1", 1)[0].rstrip("/") + "/v1/sessions/default"
            token = descriptor["controlToken"]
            tasks = descriptor["environment"]["CLOUD_TASKS_EMULATOR_HOST"]
            tasks_url = f"http://{tasks}/projects/demo-app/locations/us-central1/queues/queue/tasks"

            def status():
                code, body = request(control + "/functions", token=token)
                dead_lettered = body.get("deadLettered")
                failed_tasks = body.get("tasks", {}).get("failedTotal")
                assert type(dead_lettered) in (int, type(None)) and type(failed_tasks) in (int, type(None)), body
                return code, dead_lettered, failed_tasks

            def settle():
                code, body = request(control + ":awaitIdle", {"scope": "runnable", "timeoutSeconds": 10}, token)
                assert code == 200 and body["idle"], body

            def enqueue(fail):
                encoded = base64.b64encode(json.dumps({"data": {"fail": fail}}).encode()).decode()
                code, body = request(tasks_url, {"task": {"httpRequest": {"body": encoded}}})
                assert 200 <= code < 300, (code, body)
                # Make the task eligible even when the emulator profile initially
                # applies a one-second queue rate limit to a frozen task clock.
                code, body = request(control + "/clock:advance", {"seconds": 1}, token)
                assert code == 200, body
                settle()

            initial = status()
            enqueue(True)
            task_failure = status()
            code, body = request(control + "/functions/failureEvent:run", {}, token)
            assert code == 200 and body["enqueued"], body
            settle()
            event_failure = status()
            enqueue(False)
            return [initial, task_failure, event_failure, status(), status()]
        except BaseException:
            print(log.read_text(), file=sys.stderr)
            raise
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()


def main():
    native, reference, modules = (Path(arg).resolve() for arg in sys.argv[1:])
    for profile in ("strict", "emulator"):
        with tempfile.TemporaryDirectory(prefix="femu-control-counters-") as scratch:
            root = Path(scratch)
            rust = sample(reference, True, root / "rust", modules, profile)
            assert rust == EXPECTED, (profile, rust)
            actual = sample(native, False, root / "native", modules, profile)
            assert actual == rust, (profile, actual, rust)


if __name__ == "__main__":
    main()
