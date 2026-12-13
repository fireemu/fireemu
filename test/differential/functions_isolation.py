"""Compare module identity and process reuse across public HTTP function calls."""

import csv
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from urllib.request import urlopen

from functions_isolation_timers import compare_timers
from functions_outbox_records import PROJECT, ROOT, wait_for


TABLE = ROOT / "verification/pict/functions-isolation.tsv"
FIXTURE = """
const {onRequest} = require("firebase-functions/v2/https");
const target = process.env.FUNCTION_TARGET ?? null;
const service = process.env.K_SERVICE ?? null;
const signature = process.env.FUNCTION_SIGNATURE_TYPE ?? null;
let count = 0;
const make = name => onRequest((req, res) => {
    res.json({name, target, service, signature, pid: process.pid, count: ++count});
});
const handlers = {alpha: make("alpha"), beta: make("beta")};
"""
SEQUENCE = ("alpha", "beta", "alpha")


def observe(address, prefix):
    processes = {}
    trace = []
    for name in SEQUENCE:
        with urlopen(f"http://{address}/{PROJECT}/us-central1/{prefix}{name}", timeout=5) as response:
            assert response.status == 200
            body = json.load(response)
        pid = body.pop("pid")
        assert type(pid) is int and pid > 0, pid
        # Compare PID equality within each run, since the daemons start different OS processes.
        body["worker"] = processes.setdefault(pid, len(processes))
        trace.append(body)
    return trace


def sample(binary, reference, sdk, root, row, prefix):
    root.mkdir()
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
    if not reference:
        env.update({key: os.environ[key] for key in ("TMT_C_TRACE_DIR", "TMT_C_MUTANT") if key in os.environ})
    ready = root / "ready.json"
    log = root / "daemon.log"
    with log.open("w") as stream:
        child = subprocess.Popen(args, cwd=root, env=env, stdin=subprocess.PIPE, stdout=stream, stderr=stream)
        try:
            wait_for(lambda: ready.is_file() or child.poll() is not None, (binary.name, row))
            assert ready.is_file(), (row, log.read_text())
            return observe(json.loads(ready.read_text())["environment"]["FIREEMU_FUNCTIONS_HOST"], prefix)
        finally:
            child.stdin.close()
            try:
                child.wait(8)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(5)


def expected(row, prefix):
    isolated = row["Isolation"] == "function" or (
        row["Isolation"] == "implicit" and row["ProductionExact"] == "enabled")
    trace = []
    for index, name in enumerate(SEQUENCE):
        target = prefix + name if isolated else ""
        trace.append({"name": name, "target": target, "service": target, "signature": "http" if isolated else "",
                      "worker": int(isolated and name == "beta"), "count": (1, 1, 2)[index] if isolated else index + 1})
    return trace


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
