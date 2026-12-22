"""Compare the Functions UI worker inventory before and after two HTTP exports start."""

import csv
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.request import Request, urlopen

from functions_isolation import FIXTURE
from functions_outbox_records import PROJECT, ROOT
from functions_ui_worker_logs import wait_until

TABLE = ROOT / "verification/pict/functions-isolation-status.tsv"
NAMES = ("alpha", "beta", "gamma")


def observe(descriptor, base, prefix):
    endpoint = base.rstrip("/").removesuffix("/ui") + "/ui/api/functions"
    request = Request(endpoint, headers={"Authorization": "Bearer " + descriptor["controlToken"]})
    address = descriptor["environment"]["FIREEMU_FUNCTIONS_HOST"]
    snapshots = []
    for name in (None, "alpha", "beta"):
        if name:
            with urlopen(f"http://{address}/{PROJECT}/us-central1/{prefix}{name}", timeout=5) as response:
                assert response.status == 200 and json.load(response)["name"] == name
        with urlopen(request, timeout=5) as response:
            assert response.status == 200
            status = json.load(response)["status"]
            snapshots.append({key: status[key] for key in ("runnerAlive", "codebases")})
    return snapshots


def sample(binary, reference, sdk, root, row, count=None):
    root.mkdir()
    (root / "node_modules").symlink_to(sdk, target_is_directory=True)
    (root / "package.json").write_text('{"name":"isolation-status","main":"index.cjs"}')
    prefix = "group-" if row["Exports"] == "nested" else ""
    export = "exports.group = handlers;" if prefix else "module.exports = handlers;"
    if count is None:
        source = 'handlers.gamma = make("gamma");\n' + export
    else:
        source = f'for (let i = 0; i < {count}; ++i) exports["f" + i] = make("f" + i);'
    (root / "index.cjs").write_text(FIXTURE + source)
    functions = {"source": "."}
    if row["Isolation"] != "implicit":
        functions["isolation"] = row["Isolation"]
    settings = {"schemaVersion": 1, "profile": row["Profile"], "functions": functions}
    if row["ProductionExact"] == "enabled":
        settings["productionExact"] = True
    (root / "settings.json").write_text(json.dumps(settings))
    ready, log = root / "ready.json", root / "daemon.log"
    args = [binary, "up", "--only", "functions", "--project", PROJECT, "--config", "settings.json",
            "--owner-stdin", "--ready-file", ready, "--http-port", "0", "--firestore-port", "0",
            "--functions-port", "0", "--tasks-port", "0", "--eventarc-port", "0", "--ui-port", "auto"]
    # Both get a free Eventarc port: on the default one, a busy 9299 makes the native warn and the outputs differ.
    args += (["--hub-port", "auto", "--logging-port", "0"] if reference else
             ["--runner-script", ROOT / "tools/runner-node/femu_runner.mjs"])
    env = {"PATH": os.environ["PATH"], "HOME": str(root), "TMPDIR": str(root)}
    # A reference built outside a release package finds its Node runner only through this variable.
    env.update({key: os.environ[key] for key in ("FIREEMU_RUNNER_NODE",) if key in os.environ})
    if not reference:
        env.update({key: os.environ[key] for key in ("TMT_C_TRACE_DIR", "TMT_C_MUTANT") if key in os.environ})
    refused = count is not None and count > 64 and row["Isolation"] == "function"
    with log.open("w") as output:
        child = subprocess.Popen(args, cwd=root, env=env, stdin=subprocess.PIPE, stdout=output,
                                 stderr=subprocess.PIPE if refused else subprocess.STDOUT)
        try:
            if refused:
                result = child.wait(timeout=12)
                if ready.exists() or result != 1:
                    raise AssertionError("Expected exit status 1 without a ready file")
                return result, log.read_bytes(), child.stderr.read()
            def ui_ready():
                if child.poll() is not None:
                    raise AssertionError((row, log.read_text()))
                if not ready.is_file():
                    return None
                descriptor = json.loads(ready.read_text())
                match = re.search(r"Emulator UI: (http://127\.0\.0\.1:[0-9]+)", log.read_text())
                url = descriptor.get("uiUrl") or (match[1] if match else None)
                return (descriptor, url) if url else None

            descriptor, base = wait_until(ui_ready, bool, (binary.name, row))
            if count is not None:
                return "ready"
            return observe(descriptor, base, prefix)
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=8)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)


def expected(row, calls):
    isolated = row["Isolation"] == "function" or (
        row["Isolation"] == "implicit" and row["ProductionExact"] == "enabled")
    prefix = "group-" if row["Exports"] == "nested" else ""
    names = [prefix + name for name in NAMES]
    base = {"codebase": "default", "generation": 0, "runnerAlive": True}
    if isolated:
        entries = [{**base, "function": name, "functions": [name], "started": i < calls}
                   for i, name in enumerate(names)]
    else:
        entries = [{**base, "functions": names}]
    return {"runnerAlive": True, "codebases": entries}


def main():
    native, reference, sdk = (Path(arg).resolve() for arg in sys.argv[1:])
    for mode in ("function", "codebase"):
        row = dict(Isolation=mode, Profile="strict", Exports="flat", ProductionExact="disabled")
        for count in (64, 65):
            with tempfile.TemporaryDirectory(prefix="femu-isolation-count-") as directory:
                root = Path(directory)
                rust = sample(reference, True, sdk, root / "rust", row, count)
                actual = sample(native, False, sdk, root / "native", row, count)
                assert rust == actual, (mode, count, rust, actual)
    with TABLE.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    assert rows
    differences = []
    for row in rows:
        with tempfile.TemporaryDirectory(prefix="femu-isolation-status-") as directory:
            root = Path(directory)
            rust = sample(reference, True, sdk, root / "rust", row)
            assert rust == [expected(row, calls) for calls in range(3)], (row, rust)
            actual = sample(native, False, sdk, root / "native", row)
            for phase, wanted, observed in zip(("ready", "alpha", "beta"), rust, actual):
                if observed != wanted:
                    differences.append((row, phase, wanted, observed))
    assert not differences, (len(differences), differences[0])
    print(f"Functions worker status matched at three phases for {len(rows)} configurations")


if __name__ == "__main__":
    main()
