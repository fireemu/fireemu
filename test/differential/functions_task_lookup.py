"""Compare task creation, manual selection, displayed names and retention through the public daemon."""

import base64
import csv
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import random
import re
import subprocess
import sys
import tempfile

from functions_outbox_records import PROJECT, ROOT, SESSION, wait_for
from resources_session_scope import call


TABLE = ROOT / "verification/pict/functions-task-lookup.tsv"
QUEUES = f"projects/{PROJECT}/locations/us-central1/queues/"
FIXTURE = """
const {appendFileSync} = require("node:fs");
const {onTaskDispatched} = require("firebase-functions/v2/tasks");
for (const queue of ["work", "peer"]) {
  exports[queue] = onTaskDispatched({retryConfig: {maxAttempts: 1}, rateLimits: {maxConcurrentDispatches: 1, maxDispatchesPerSecond: 500}},
    ({data, id}) => appendFileSync(state + "/runs", JSON.stringify([queue, data.tag, id]) + "\\n"));
}
"""


INVALID_BODIES = [b"[1,]", b'{\n"x":}', b'{"x":', b'1 true']


def exercise(root, info, ui, rows):
    control = info["controlUrl"].split("/v1", 1)[0].rstrip("/")
    token = info["controlToken"]
    runs = root / "runs"
    rng = random.Random(793)

    def tasks(queue, name, tag):
        conn = HTTPConnection(info["environment"]["CLOUD_TASKS_EMULATOR_HOST"], timeout=10)
        path = "/" + QUEUES + queue + "/tasks"
        try:
            if tag is None:
                conn.request("DELETE", path + "/" + name)
            else:
                body = base64.b64encode(json.dumps({"data": {"tag": tag}}).encode()).decode()
                task = {"name": name, "httpRequest": {"body": body}, "scheduleTime": "2026-02-02T10:00:00Z"}
                conn.request("POST", path, json.dumps({"task": task}), {"Content-Type": "application/json"})
            reply = conn.getresponse()
            data = reply.read()
            if tag is not None and reply.status == 200:
                resource = json.loads(data)
                return reply.status, resource.get("task", resource)["name"]
            return reply.status
        finally:
            conn.close()

    def run(queue, selector=None):
        payload = {} if selector is None else {"task": selector}
        status, _, result = call(control, SESSION + f"/functions/{queue}:run", token, method="POST", payload=payload)
        return status, result

    def idle():
        status, _, reply = call(control, SESSION + ":awaitIdle", token, method="POST",
                                payload={"scope": "runnable", "compact": True, "timeoutSeconds": 5})
        assert status == 200 and reply["idle"], reply

    def pending():
        status, _, snapshot = call(ui, "/ui/api/functions", token)
        assert status == 200, snapshot
        return {fn["name"]: fn["pendingTasks"] for fn in snapshot["functions"]}

    def callbacks():
        return sorted(json.loads(line) for line in runs.read_text().splitlines()) if runs.exists() else []

    outcomes = []
    for raw in INVALID_BODIES:
        conn = HTTPConnection(info["environment"]["CLOUD_TASKS_EMULATOR_HOST"], timeout=10)
        try:
            task = {"httpRequest": {"body": base64.b64encode(raw).decode()}}
            conn.request("POST", "/" + QUEUES + "work/tasks", json.dumps({"task": task}), {"Content-Type": "application/json"})
            reply = conn.getresponse()
            assert reply.status == 400, reply.status
            outcomes.append({"error": reply.read().decode()})
        finally:
            conn.close()
    prefix = QUEUES + "work/tasks/"
    for row in rows:
        # Refill both token buckets on the virtual task clock.
        status, _, reply = call(control, SESSION + "/clock:advance", token, method="POST", payload={"seconds": 1})
        assert status == 200, reply
        runs.unlink(missing_ok=True)
        key = f"id{rng.getrandbits(32):08x}"
        shape = row["Name"]
        leaf = key.ljust(501, "x") if shape == "extended" else key
        canonical = prefix + leaf
        name = {"legacy": "legacy/a/" + key, "canonical": canonical, "bare": key, "nested": prefix + "nested/" + key,
                "extended": canonical, "zero": "legacy/\x00tail/" + key, "trailing": "legacy/" + key + "/",
                "empty": ""}[shape]
        sibling = row["Sibling"]
        other = {"alias": "legacy/b/" + leaf, "normal": canonical, "peer": name}[sibling]
        if shape == "zero" and sibling == "alias":
            other = "legacy/\x00different/" + key
        selector = {"id": name.rsplit("/", 1)[-1], "full": name, "canonical": canonical, "other": "other/" + leaf}
        result = {"created": tasks("work", name, "first"), "duplicate": tasks("work", name, "duplicate"),
                  "second": tasks("peer" if sibling == "peer" else "work", other, "second"), "pending": pending()}
        result["run"] = run("work", selector[row["Selector"]])
        idle()
        result["selected"] = callbacks()
        result["remaining"] = pending()
        result["delete"] = tasks("work", leaf, None)
        result["repeatDelete"] = tasks("work", leaf, None)
        result["rest"] = [run("work"), run("peer")]
        idle()
        result["complete"] = callbacks()
        result["retained"] = tasks("work", name, "retained")
        result["peerAfter"] = tasks("peer", name, "peerAfter")
        result["reused"] = [run("work"), run("peer")]
        idle()
        result["reusedCallbacks"] = callbacks()
        outcomes.append(result)
    # Non-string names use the queue's generated ID even after duplicate reservations.
    for supplied in (None, 42):
        generated = tasks("work", supplied, "auto")
        assert generated[0] == 200 and generated[1].startswith(prefix) and generated[1][len(prefix):].isdigit()
        assert run("work", generated[1]) == (200, {"released": 1, "function": "work"})
        idle()
        outcomes.append({"generated": generated})
    return outcomes


def sample(binary, reference, sdk, root, reuse, rows):
    source = root / "functions"
    source.mkdir(parents=True)
    (source / "node_modules").symlink_to(sdk, target_is_directory=True)
    (source / "package.json").write_text('{"name":"lookup","main":"index.cjs"}')
    (source / "index.cjs").write_text(f"const state = {json.dumps(str(root))};\n" + FIXTURE)
    config, ready, log = root / "settings.json", root / "ready", root / "daemon.log"
    config.write_text(json.dumps({
        "schemaVersion": 1, "profile": "emulator", "appCheck": {"enabled": False},
        "daemon": {"clock": "frozen", "clockStart": "2026-02-01T08:00:00Z"},
        "functions": {"source": "functions", "maxGlobalConcurrency": 1, "taskNameReuse": reuse, "clock": {"tasks": "virtual"}},
    }))
    args = [binary, "up", "--only", "functions", "--project", PROJECT, "--config", config,
            "--owner-stdin", "--ready-file", ready, "--http-port", "0", "--firestore-port", "0",
            "--functions-port", "0", "--tasks-port", "0", "--storage-port", "0", "--ui-port", "auto"]
    env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(root / "home"), "TMPDIR": str(root)}
    # A reference built outside a release package finds its Node runner only through this variable.
    env.update({key: os.environ[key] for key in ("FIREEMU_RUNNER_NODE",) if key in os.environ})
    if reference:
        args += ["--eventarc-port", "0", "--hub-port", "auto", "--logging-port", "0"]
    else:
        args += ["--runner-script", ROOT / "tools/runner-node/femu_runner.mjs"]
        env.update({k: os.environ[k] for k in ("TMT_C_TRACE_DIR", "TMT_C_MUTANT") if k in os.environ})
    with log.open("w") as stream:
        child = subprocess.Popen(args, cwd=root, env=env, stdin=subprocess.PIPE, stdout=stream, stderr=stream)
        try:
            wait_for(lambda: ready.is_file() or child.poll() is not None, binary.name)
            if not ready.is_file():
                raise AssertionError(log.read_text())
            info = json.loads(ready.read_text())
            ui = info.get("uiUrl") or re.search(r"Emulator UI: (http://127\.0\.0\.1:[0-9]+)", log.read_text())[1]
            return exercise(root, info, re.sub(r"/ui/?$", "", ui.rstrip("/")), rows)
        finally:
            child.stdin.close()
            try:
                child.wait(8)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(5)


def main():
    native, reference, sdk = (Path(arg).resolve() for arg in sys.argv[1:])
    with TABLE.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    failures = []
    for reuse in ("retained", "immediate"):
        cases = [row for row in rows if row["Reuse"] == reuse]
        assert cases
        with tempfile.TemporaryDirectory(prefix="femu-task-lookup-") as directory:
            root = Path(directory)
            rust = sample(reference, True, sdk, root / "rust", reuse, cases)
            c = sample(native, False, sdk, root / "native", reuse, cases)
        cases[:0] = [{"Reuse": reuse, "InvalidBody": raw.decode()} for raw in INVALID_BODIES]
        cases.extend({"Reuse": reuse, "Generated": v} for v in ("null", "number"))
        assert len(cases) == len(rust) == len(c)
        for row, expected, actual in zip(cases, rust, c):
            if row.get("Name") == "legacy" and row["Selector"] == "id" and row["Sibling"] == "alias":
                assert expected["run"] == (200, {"released": 2, "function": "work"})
                assert len(expected["selected"]) == 2 and expected["duplicate"] == 409
                assert expected["retained"] == (409 if reuse == "retained" else expected["created"])
            diff = {key: [expected[key], actual[key]] for key in expected if expected[key] != actual[key]}
            if diff:
                print(json.dumps({**row, "difference": diff}), flush=True)
                failures.append(row)
    assert not failures, failures
    print(len(rows), "task name and lookup cases plus four generated names and eight invalid bodies match")


if __name__ == "__main__":
    main()
