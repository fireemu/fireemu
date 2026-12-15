"""Check worker selection, the isolation limit and timer ownership against the served manifest."""

import csv
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.request import Request, urlopen

from functions_outbox_records import PROJECT, ROOT
from functions_retry_idle import SESSION, call
from functions_ui_worker_logs import wait_until

TABLE = ROOT / "verification/pict/functions-isolation-manifest.tsv"
COUNTS = {"none": 0, "two": 2, "limit": 64, "over": 65}
FIXTURE = """
const {onRequest} = require("firebase-functions/v2/https");
setTimeout(() => {}, 1000);
for (let i = 0; i < COUNT; i++) {
    const name = i === 0 ? "alpha" : i === 1 ? "beta" : "extra" + i;
    exports[name] = onRequest((req, res) => res.end("ok"));
}
"""


def observe(descriptor, base):
    endpoint = base.rstrip("/").removesuffix("/ui") + "/ui/api/functions"
    token = descriptor["controlToken"]
    request = Request(endpoint, headers={"Authorization": "Bearer " + token})
    with urlopen(request, timeout=5) as response:
        status = json.load(response)["status"]
    control = descriptor["controlUrl"].split("/v1", 1)[0].rstrip("/")

    def clock(action, payload):
        code, _, body = call(control, SESSION + "/clock:" + action, token, method="POST", payload=payload)
        assert code == 200, (action, body)
        return body

    before = clock("runDue", {"budget": 1})
    clock("advance", {"seconds": 1})
    after = clock("runDue", {"budget": 1})
    return status["runnerAlive"], status["codebases"], before, after


def sample(binary, reference, sdk, root, row):
    root.mkdir()
    (root / "node_modules").symlink_to(sdk, target_is_directory=True)
    (root / "package.json").write_text('{"name":"isolation-manifest","main":"index.cjs"}')
    (root / "index.cjs").write_text(FIXTURE.replace("COUNT", str(COUNTS[row["Exports"]])))
    functions = {"source": ".", "isolation": row["Isolation"], "clock": {"timers": "virtual", "date": "virtual"}}
    if row["Manifest"] != "discovered":
        functions["manifest"] = "manifest.json"
        alpha = {"name": "alpha", "generation": 2, "trigger": {"type": "http", "callable": False}}
        entries = [alpha] if row["Manifest"] == "alpha" else []
        (root / "manifest.json").write_text(json.dumps({"functions": entries}))
    settings = {"schemaVersion": 1, "profile": "strict", "functions": functions,
                "daemon": {"clock": "frozen", "clockStart": "2026-02-01T08:00:00Z"}}
    (root / "settings.json").write_text(json.dumps(settings))
    ready, log = root / "ready.json", root / "daemon.log"
    args = [binary, "up", "--only", "functions", "--project", PROJECT, "--config", "settings.json",
            "--owner-stdin", "--ready-file", ready, "--http-port", "0", "--firestore-port", "0",
            "--functions-port", "0", "--tasks-port", "0", "--ui-port", "auto"]
    args += (["--eventarc-port", "0", "--hub-port", "auto", "--logging-port", "0"] if reference else
             ["--runner-script", ROOT / "tools/runner-node/femu_runner.mjs"])
    env = {"PATH": os.environ["PATH"], "HOME": str(root), "TMPDIR": str(root)}
    # A reference built outside a release package finds its Node runner only through this variable.
    env.update({key: os.environ[key] for key in ("FIREEMU_RUNNER_NODE",) if key in os.environ})
    if not reference:
        env.update({key: os.environ[key] for key in ("TMT_C_TRACE_DIR", "TMT_C_MUTANT") if key in os.environ})
    with log.open("w") as output:
        child = subprocess.Popen(args, cwd=root, env=env, stdin=subprocess.PIPE, stdout=output, stderr=subprocess.STDOUT)
        try:
            def ui_ready():
                if child.poll() is not None:
                    if child.returncode > 0 and "64" in log.read_text() and "functions.isolation" in log.read_text():
                        return "limit", None
                    raise AssertionError((row, log.read_text()))
                if not ready.is_file():
                    return None
                descriptor = json.loads(ready.read_text())
                match = re.search(r"Emulator UI: (http://127\.0\.0\.1:[0-9]+)", log.read_text())
                url = descriptor.get("uiUrl") or (match[1] if match else None)
                return (descriptor, url) if url else None

            descriptor, base = wait_until(ui_ready, bool, (binary.name, row))
            return "limit" if base is None else observe(descriptor, base)
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=8)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)


def check_reference(row, result):
    isolated = row["Isolation"] == "function"
    if isolated and row["Exports"] == "over" and row["Manifest"] == "discovered":
        assert result == "limit", (row, result)
        return
    alive, workers, before, after = result
    assert alive is True
    names = ["alpha", "beta"] + [f"extra{i}" for i in range(2, COUNTS[row["Exports"]])]
    if row["Manifest"] == "empty" or row["Exports"] == "none":
        names = []
    elif row["Manifest"] == "alpha":
        names = ["alpha"]
    base = {"codebase": "default", "generation": 0, "runnerAlive": True}
    if isolated and names:
        assert workers == [dict(base, function=name, functions=[name], started=False) for name in names]
        assert before == after == {"codebases": [
            {"codebase": "default", "function": name, "timers": None} for name in names]}
    else:
        assert workers == [dict(base, functions=names)], workers
        for step, body in enumerate((before, after)):
            timers = {"due": 0, "executed": step, "pending": 1 - step, "elapsedNanos": str(step * 10**9),
                      "instantNanos": str((1769932800 + step) * 10**9)}
            assert body == {"codebases": [{"codebase": "default", "timers": timers}]}, (row, body)


def main():
    native, reference, sdk = (Path(arg).resolve() for arg in sys.argv[1:])
    with TABLE.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    assert rows
    differences = []
    for row in rows:
        with tempfile.TemporaryDirectory(prefix="femu-isolation-manifest-") as directory:
            root = Path(directory)
            expected = sample(reference, True, sdk, root / "rust", row)
            check_reference(row, expected)
            actual = sample(native, False, sdk, root / "native", row)
            if actual != expected:
                differences.append((row, str(expected)[:512], str(actual)[:512]))
    assert not differences, differences
    print(f"Functions manifest selection and timer ownership matched for {len(rows)} configurations")


if __name__ == "__main__":
    main()
