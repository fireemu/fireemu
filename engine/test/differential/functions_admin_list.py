#!/usr/bin/env python3
"""Compare the Functions console inventory against a built Rust reference."""

import base64
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen


def inventory(binary, fixture, scratch, reference, *, configured=True, enqueue=True, after_enqueue=None, console=None):
    ready = scratch / "ready.json"
    argv = [str(binary), "up", "--only", "functions" if configured else "firestore",
            "--project", "demo-app", "--http-port", "0", "--firestore-port", "0",
            "--functions-port", "0", "--tasks-port", "0", "--ui-port", "auto", "--owner-stdin",
            "--config", str(fixture / "settings.json"), "--ready-file", str(ready)]
    if reference:
        argv += ["--eventarc-port", "0", "--hub-port", "auto", "--logging-port", "0"]
    else:
        argv += ["--runner-script", str(Path(__file__).resolve().parents[2] / "tools/runner-node/femu_runner.mjs")]
    log = scratch / "daemon.log"
    with log.open("wb") as output:
        child = subprocess.Popen(argv, cwd=fixture, stdin=subprocess.PIPE, stdout=output, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 20
            url = None
            while time.monotonic() < deadline and child.poll() is None:
                if ready.is_file():
                    url = json.loads(ready.read_text()).get("uiUrl")
                    if not url:
                        match = re.search(r"Emulator UI: (http://127\.0\.0\.1:[0-9]+)", log.read_text())
                        if match:
                            url = match[1]
                    if url:
                        break
                time.sleep(0.05)
            assert url, log.read_text()
            endpoint = re.sub(r"/ui/?$", "", url.rstrip("/")) + "/ui/api/functions"
            descriptor = json.loads(ready.read_text())
            auth = {"Authorization": "Bearer " + descriptor["controlToken"]}
            def read():
                try:
                    with urlopen(Request(endpoint, headers=auth), timeout=5) as response:
                        return response.status, json.load(response)
                except HTTPError as error:
                    return error.code, json.load(error)
            if console is not None:
                return console(endpoint, auth)
            snapshots = [read()]
            if configured and not enqueue:
                control = descriptor["controlUrl"].split("/v1", 1)[0].rstrip("/")
                request = Request(control + "/v1/sessions/default/functions", headers=auth)
                with urlopen(request, timeout=5) as response:
                    functions = json.load(response)["functions"]
                assert all(isinstance(entry, str) for entry in functions)
                assert [entry["name"] for entry in snapshots[0][1]["functions"]] == functions
            if not configured or not enqueue:
                return snapshots
            # Insertion order differs from alphabetical name and schedule order.
            tasks = descriptor["environment"]["CLOUD_TASKS_EMULATOR_HOST"]
            queue = "projects/demo-app/locations/us-central1/queues/mQueue/tasks"
            created_times = {}
            for name, due in (("z-job", "2026-02-01T17:01:00.25+09:00"), ("a-job", "2026-02-01T08:00:30.250Z")):
                msg = {"task": {"name": f"{queue}/{name}", "scheduleTime": due,
                                "httpRequest": {"body": base64.b64encode(json.dumps({"data": {"id": name}}).encode()).decode()}}}
                post = Request(f"http://{tasks}/{queue}", data=json.dumps(msg).encode(),
                               headers={"Content-Type": "application/json"})
                with urlopen(post, timeout=5) as response:
                    assert response.status == 200
                    created = json.load(response)
                    created_times[name] = created.get("task", created)["scheduleTime"]
            queued = read()
            tasks = next(row["pendingTasks"] for row in queued[1]["functions"] if row["name"] == "mQueue")
            assert {task["id"]: task["scheduleTime"] for task in tasks} == created_times
            later = [] if after_enqueue is None else after_enqueue(descriptor, read)
            return snapshots + [queued] + later
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=8)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


def response_differences(reference, native):
    """Report missing or differing public JSON Pointer paths."""
    paths = {"referenceOnly": [], "nativeOnly": [], "differentValue": []}

    def walk(expected, actual, path):
        if isinstance(expected, dict) and isinstance(actual, dict):
            for key in sorted(expected.keys() | actual.keys()):
                child = f"{path}/{key.replace('~', '~0').replace('/', '~1')}"
                if key not in actual:
                    paths["referenceOnly"].append(child)
                elif key not in expected:
                    paths["nativeOnly"].append(child)
                else:
                    walk(expected[key], actual[key], child)
        elif isinstance(expected, list) and isinstance(actual, list) and len(expected) == len(actual):
            for index, (ref, got) in enumerate(zip(expected, actual)):
                walk(ref, got, f"{path}/{index}")
        elif expected != actual:
            paths["differentValue"].append(path)

    def normalize(body):
        if "functionsAddr" not in body:
            return body
        match = re.fullmatch(r"(127\.0\.0\.1):[1-9][0-9]*", body["functionsAddr"])
        assert match, body["functionsAddr"]
        return {**body, "functionsAddr": match[1]}

    walk(normalize(reference), normalize(native), "")
    return {"counts": {kind: len(values) for kind, values in paths.items()}, **paths}


def main():
    native, reference, sdk = (Path(arg).resolve() for arg in sys.argv[1:])
    for profile in ("strict", "emulator"):
        with tempfile.TemporaryDirectory(prefix="femu-functions-inventory-") as path:
            directory = Path(path) / "codebase"
            directory.mkdir()
            (directory / "node_modules").symlink_to(sdk, target_is_directory=True)
            (directory / "settings.json").write_text(json.dumps({
                "schemaVersion": 1, "profile": profile, "appCheck": {"enabled": False},
                "daemon": {"clockStart": "2026-02-01T08:00:00Z"},
                "functions": {"source": ".", "clock": {"tasks": "virtual"}},
            }))
            (directory / "package.json").write_text('{"name":"inventory-fixture","main":"index.cjs","engines":{"node":"22"}}')
            (directory / "index.cjs").write_text("""
const {onCall, onRequest} = require("firebase-functions/v2/https");
const {onTaskDispatched} = require("firebase-functions/v2/tasks");
exports.zHttp = onRequest({region: "europe-west1", timeoutSeconds: 31, concurrency: 3}, (req, res) => res.send("ok"));
exports.mQueue = onTaskDispatched({retryConfig: {maxAttempts: 4}, rateLimits: {maxConcurrentDispatches: 7}}, () => {});
exports.aCallable = onCall(() => "ok");
""")
            results = []
            for binary, is_reference in ((reference, True), (native, False)):
                base = directory.parent / ("rust" if is_reference else "c")
                base.mkdir()
                (base / "loaded").mkdir()
                (base / "unloaded").mkdir()
                responses = inventory(binary, directory, base / "loaded", is_reference)
                responses += inventory(binary, directory, base / "unloaded", is_reference, configured=False)
                print(json.dumps({"profile": profile, "reference": is_reference, "responses": responses}), flush=True)
                results.append(responses)
            expected, actual = results
            for phase, (ref, got) in zip(("empty", "queued", "unconfigured"), zip(expected, actual)):
                assert ref[0] == got[0] == 200, (phase, ref, got)
                print(json.dumps({"profile": profile, "phase": phase,
                                  "responseDelta": response_differences(ref[1], got[1])}), flush=True)
                if phase == "unconfigured":
                    assert ref == got and ref[1]["configured"] is False
                    continue
                keys = ("configured", "project", "session", "source", "clock", "codebases", "functions")
                for key in keys:
                    assert ref[1][key] == got[1][key], (profile, phase, key, ref[1][key], got[1][key])
                assert [f["name"] for f in got[1]["functions"]] == ["zHttp", "mQueue", "aCallable"]

            # A configured manifest replaces the discovered inventory while the same worker serves it.
            settings_path = directory / "settings.json"
            settings = json.loads(settings_path.read_text())
            settings["functions"]["manifest"] = "manifest.json"
            settings_path.write_text(json.dumps(settings))
            (directory / "manifest.json").write_text(json.dumps({"functions": [
                {"name": "mQueue", "generation": 2, "eventConcurrency": 5, "configuredConcurrency": 5,
                 "trigger": {"type": "tasks",
                    "retryConfig": {"maxAttempts": 4}, "rateLimits": {"maxConcurrentDispatches": 7}}},
                {"name": "zHttp", "generation": 2, "region": "asia-northeast1",
                 "timeoutSeconds": 29, "concurrency": 3,
                 "trigger": {"type": "http", "callable": False}},
            ]}))
            manifests = []
            for binary, is_reference in ((reference, True), (native, False)):
                run_dir = directory.parent / ("rust-manifest" if is_reference else "c-manifest")
                run_dir.mkdir()
                result, = inventory(binary, directory, run_dir, is_reference, enqueue=False)
                assert result[0] == 200, result
                manifests.append(result[1]["functions"])
            expected, actual = manifests
            assert actual == expected, (profile, expected, actual)
            assert [fn["name"] for fn in actual] == ["mQueue", "zHttp"]
            assert (actual[0]["concurrency"], actual[0]["configuredConcurrency"]) == (80, None)
            assert (actual[1]["concurrency"], actual[1]["configuredConcurrency"]) == (3, 3)
            assert actual[1]["region"] == "asia-northeast1" and actual[1]["timeoutSeconds"] == 29
            path = directory / "manifest.json"
            scaled = json.loads(path.read_text())
            scaled["functions"][1]["platformOptions"] = {"maxInstances": 3}
            path.write_text(json.dumps(scaled))
            scaled_dir = directory.parent / "c-instances"
            scaled_dir.mkdir()
            response, = inventory(native, directory, scaled_dir, False, enqueue=False)
            assert response[1]["functions"] == [actual[0], dict(actual[1], maxInstances=3)]
            print(json.dumps({"profile": profile, "phase": "configured-manifest",
                              "inventory": actual}), flush=True)



if __name__ == "__main__":
    main()
