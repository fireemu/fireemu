"""Compare module identity and process reuse across public HTTP function calls."""

from concurrent.futures import ThreadPoolExecutor
import csv
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from urllib.error import HTTPError
from urllib.request import urlopen

from functions_isolation_timers import compare_timers
from functions_outbox_records import PROJECT, ROOT, wait_for


TABLE = ROOT / "verification/pict/functions-isolation.tsv"
FIXTURE = """
const {onRequest} = require("firebase-functions/v2/https");
const fs = require("node:fs");
const path = require("node:path");
const identity = () => [
    process.env.FUNCTION_TARGET ?? null,
    process.env.K_SERVICE ?? null,
    process.env.FUNCTION_SIGNATURE_TYPE ?? null,
];
const initial = identity();
let count = 0;
const make = name => onRequest(async (req, res) => {
    if (req.query.crash) process.exit(33);
    const entry = identity();
    const number = ++count;
    if (req.query.hold) {
        const marker = key => path.join(__dirname, "..", key);
        fs.writeFileSync(marker("entered-" + number), "");
        while (!fs.existsSync(marker("release-" + number))) await new Promise(resolve => setTimeout(resolve, 10));
    }
    res.json({name, initial, entry, after: identity(), pid: process.pid, count: number});
});
const handlers = {alpha: make("alpha"), beta: make("beta")};
"""


def isolated(row):
    return row["Isolation"] == "function" or (
        row["Isolation"] == "implicit" and row["ProductionExact"] == "enabled")


def observe(address, prefix, markers, dedicated, reference):
    def invoke(name):
        with urlopen(f"http://{address}/{PROJECT}/us-central1/{prefix}{name}", timeout=15) as response:
            assert response.status == 200
            return json.load(response)

    # Both requests arrive before the cold worker responds. Keep the second open while beta runs.
    with ThreadPoolExecutor(2) as pool:
        pending = [pool.submit(invoke, f"alpha?hold={index}") for index in range(2)]
        try:
            wait_for(lambda: (markers / "entered-2").exists(), "cold alpha requests")
            (markers / "release-1").touch()
            wait_for(lambda: any(job.done() for job in pending), "first cold response")
            beta = invoke("beta")
        finally:
            (markers / "release-1").touch()
            (markers / "release-2").touch()
        trace = sorted((job.result() for job in pending), key=lambda body: body["count"])
    trace.append(beta)
    trace.extend(invoke(name) for name in ("alpha", "beta", "alpha"))
    try:
        invoke("alpha?crash=1")
        raise AssertionError("the worker exited without failing the request")
    except HTTPError as error:
        crash = error.code
        assert error.headers["Content-Type"] == "text/plain; charset=utf-8"
        body = error.read()
        if reference:
            assert body == b"malformed response from the functions runner"
        else:
            assert b"functions runner exited unexpectedly" in body, body
        error.close()
    trace.extend(invoke(name) for name in ("beta", "alpha", "alpha"))

    processes = {}
    for body in trace:
        pid = body.pop("pid")
        assert type(pid) is int and pid > 0, pid
        # Compare PID equality within each run, since the daemons start different OS processes.
        body["worker"] = processes.setdefault(pid, len(processes))
    return trace, crash


def sample(binary, reference, sdk, root, row, prefix):
    root.mkdir()
    for marker in ("entered-1", "entered-2", "release-1", "release-2"):
        (root.parent / marker).unlink(missing_ok=True)
    (root / "node_modules").symlink_to(sdk, target_is_directory=True)
    (root / "package.json").write_text('{"name":"isolation-fixture","main":"index.cjs"}')
    export = "exports.group = handlers;" if prefix else "module.exports = handlers;"
    (root / "index.cjs").write_text(FIXTURE + export)
    functions = {"source": "."}
    if row["Isolation"] != "implicit":
        functions["isolation"] = row["Isolation"]
    settings = {"schemaVersion": 1, "profile": row["Profile"], "functions": functions}
    if row["ProductionExact"] == "enabled":
        settings["productionExact"] = True
    (root / "settings.json").write_text(json.dumps(settings))
    args = [binary, "up", "--only", "functions", "--project", PROJECT, "--config", "settings.json",
            "--owner-stdin", "--ready-file", "ready.json", "--http-port", "0", "--firestore-port", "0",
            "--functions-port", "0", "--tasks-port", "0"]
    if reference:
        args += ["--eventarc-port", "0", "--hub-port", "auto", "--logging-port", "0"]
    else:
        args += ["--runner-script", ROOT / "tools/runner-node/femu_runner.mjs"]
    env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(root), "TMPDIR": str(root)}
    # A reference built outside a release package finds its Node runner only through this variable.
    env.update({key: os.environ[key] for key in ("FIREEMU_RUNNER_NODE",) if key in os.environ})
    if not reference:
        env.update({key: os.environ[key] for key in ("TMT_C_TRACE_DIR", "TMT_C_MUTANT") if key in os.environ})
    ready = root / "ready.json"
    log = root / "daemon.log"
    with log.open("w") as stream:
        child = subprocess.Popen(args, cwd=root, env=env, stdin=subprocess.PIPE, stdout=stream, stderr=stream)
        try:
            wait_for(lambda: ready.is_file() or child.poll() is not None, (binary.name, row))
            if not ready.is_file():
                raise AssertionError((row, log.read_text()))
            return observe(json.loads(ready.read_text())["environment"]["FIREEMU_FUNCTIONS_HOST"], prefix, root.parent, isolated(row), reference)
        finally:
            child.stdin.close()
            try:
                child.wait(8)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(5)


def expected(row, prefix):
    dedicated = isolated(row)

    def identity(name):
        return [prefix + name, prefix + name, "http"]

    def response(name, count, worker=0, resumed_as=None):
        return {"name": name, "initial": identity(name) if dedicated else ["", "", ""],
                "entry": identity(name), "after": identity(resumed_as or name), "count": count, "worker": worker}

    if dedicated:
        return [
            response("alpha", 1), response("alpha", 2), response("beta", 1, 1),
            response("alpha", 3), response("beta", 2, 1), response("alpha", 4),
            response("beta", 3, 1), response("alpha", 1, 2), response("alpha", 2, 2),
        ], 502
    return [
        response("alpha", 1), response("alpha", 2, resumed_as="beta"), response("beta", 3),
        response("alpha", 4), response("beta", 5), response("alpha", 6),
        response("beta", 1, 1), response("alpha", 2, 1), response("alpha", 3, 1),
    ], 502


def main():
    native, reference, sdk = (Path(arg).resolve() for arg in sys.argv[1:])
    compare_timers(native, reference, sdk)
    with TABLE.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    failures = []
    for row in rows:
        prefix = "group-" if row["Exports"] == "nested" else ""
        with tempfile.TemporaryDirectory(prefix="femu-functions-isolation-") as folder:
            root = Path(folder)
            rust = sample(reference, True, sdk, root / "rust", row, prefix)
            assert rust == expected(row, prefix), (row, rust)
            actual = sample(native, False, sdk, root / "native", row, prefix)
            if actual != rust:
                failures.append((row, rust, actual))
    assert not failures, (len(failures), failures[0])
    print(f"Functions isolation matched for {len(rows)} configurations")


if __name__ == "__main__":
    main()
