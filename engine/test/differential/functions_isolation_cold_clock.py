"""Check the clock visible during asynchronous module evaluation and after worker startup."""

from concurrent.futures import ThreadPoolExecutor
import csv
from datetime import datetime
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from urllib.request import urlopen

from functions_retry_idle import PROJECT, ROOT, SESSION, call, wait_for


TABLE = ROOT / "verification/pict/functions-isolation-cold-clock.tsv"
TARGET = "2035-02-01T08:00:00Z"
FIXTURE = """
import fs from 'node:fs';
import {setTimeout as delay} from 'node:timers/promises';
import {onRequest} from 'firebase-functions/v2/https';

const before = Date.now();
if (process.env.FUNCTION_TARGET === cold && fs.existsSync('hold')) {
    fs.writeFileSync('entered', '');
    while (!fs.existsSync('release')) await delay(10);
}
const after = Date.now();
const handler = () => onRequest((req, res) => res.json({before, after, now: Date.now()}));
export const alpha = handler();
export const beta = handler();
"""


def millis(stamp):
    assert stamp.endswith("Z"), stamp
    whole, _, fraction = stamp[:-1].partition(".")
    return int(datetime.fromisoformat(whole + "+00:00").timestamp()) * 1000 + int(fraction.ljust(3, "0")[:3])


def observe(info, root, row):
    cold = row["Cold"]
    warm = "alpha" if cold == "beta" else "beta"
    functions = info["environment"]["FIREEMU_FUNCTIONS_HOST"]
    control = info["controlUrl"].split("/v1", 1)[0].rstrip("/")
    token = info["controlToken"]

    def invoke(name):
        with urlopen(f"http://{functions}/{PROJECT}/us-central1/{name}", timeout=15) as response:
            return json.load(response)

    def session_time():
        status, _, data = call(control, SESSION, token)
        assert status == 200, data
        return millis(data["clock"]["clock"])

    initial = invoke(warm)
    if row["Clock"] == "frozen":
        (root / "hold").touch()
        with ThreadPoolExecutor(1) as pool:
            pending = pool.submit(invoke, cold)
            try:
                wait_for(lambda: (root / "entered").exists() or pending.done(), row)
                assert (root / "entered").exists(), pending.result()
                status, _, data = call(control, SESSION + "/clock:set", token, method="POST",
                                       payload={"instant": TARGET, "allowBackwards": True})
                assert status == 200 and data["clock"] == TARGET, data
            finally:
                (root / "release").touch()
            first = pending.result()
        # Rust applies the pending revision between module evaluation and the first HTTP invocation.
        return (first["before"] == first["after"] == initial["now"],
                first["now"] == invoke(warm)["now"] == invoke(cold)["now"] == millis(TARGET))

    prior = invoke(warm)
    first = invoke(cold)
    # Bracket warm calls with the daemon clock. Allow 20 ms for delivery of a clock sample over IPC.
    lower = session_time()
    readings = [invoke(name)["now"] for name in (warm, cold)]
    upper = session_time()
    aligned = all(lower - 20 <= value <= upper + 20 for value in readings)
    if not aligned:
        print(f"{root.name} {row}: session interval [{lower}, {upper}] ms, warm readings {readings} ms")
    return (initial["now"] <= prior["now"] <= first["now"], aligned)


def sample(binary, reference, sdk, root, row):
    root.mkdir()
    (root / "node_modules").symlink_to(sdk, target_is_directory=True)
    (root / "package.json").write_text('{"name":"cold-clock","main":"index.mjs","type":"module"}')
    (root / "index.mjs").write_text(f"const cold = {json.dumps(row['Cold'])};\n" + FIXTURE)
    settings = {"schemaVersion": 1, "profile": row["Profile"], "daemon": {"clock": row["Clock"]},
                "functions": {"source": ".", "isolation": "function", "clock": {"date": "virtual"}}}
    (root / "settings.json").write_text(json.dumps(settings))
    ready, log = root / "ready.json", root / "daemon.log"
    args = [binary, "up", "--only", "functions", "--project", PROJECT, "--config", "settings.json",
            "--owner-stdin", "--ready-file", ready, "--http-port", "0", "--firestore-port", "0",
            "--functions-port", "0", "--tasks-port", "0"]
    if reference:
        args += ["--eventarc-port", "0", "--hub-port", "auto", "--logging-port", "0"]
    else:
        args += ["--runner-script", ROOT / "tools/runner-node/femu_runner.mjs"]
    env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(root), "TMPDIR": str(root)}
    # A reference built outside a release package finds its Node runner only through this variable.
    env.update({key: os.environ[key] for key in ("FIREEMU_RUNNER_NODE",) if key in os.environ})
    with log.open("w") as stream:
        child = subprocess.Popen(args, cwd=root, env=env, stdin=subprocess.PIPE, stdout=stream, stderr=stream)
        try:
            wait_for(lambda: ready.is_file() or child.poll() is not None, (binary.name, row))
            if not ready.is_file():
                raise AssertionError((row, log.read_text()))
            return observe(json.loads(ready.read_text()), root, row)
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
    for row in rows:
        with tempfile.TemporaryDirectory(prefix="femu-cold-clock-") as folder:
            root = Path(folder)
            rust = sample(reference, True, sdk, root / "rust", row)
            assert all(rust), (row, rust)
            actual = sample(native, False, sdk, root / "native", row)
            if actual != rust:
                failures.append((row, rust, actual))
    assert not failures, failures
    print(f"Functions cold clocks matched for {len(rows)} configurations")


if __name__ == "__main__":
    main()
