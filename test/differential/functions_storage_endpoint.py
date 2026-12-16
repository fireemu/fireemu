#!/usr/bin/env python3
"""Compare the Storage endpoint visible through a live Functions worker."""

import argparse
import csv
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time
from urllib.request import ProxyHandler, Request, build_opener


ROOT = Path(__file__).resolve().parents[2]
PROJECT = "demo-functions-storage"
FIREBASE = "FIREBASE_STORAGE_EMULATOR_HOST"
GOOGLE = "STORAGE_EMULATOR_HOST"
DOTENV_PORT = 1
LOOPBACK_HTTP = build_opener(ProxyHandler({}))


def local_port(value, prefix=""):
    if value is None:
        return None
    match = re.fullmatch(re.escape(prefix) + r"127\.0\.0\.1:([0-9]+)", value)
    assert match is not None, "expected an ordinary loopback endpoint"
    port = int(match[1])
    assert 0 < port <= 65535, "expected a bound port"
    return port


def fixture(root, modules, row):
    source = root / "codebase"
    source.mkdir(parents=True)
    (root / "home").mkdir()
    (source / "node_modules").symlink_to(modules, target_is_directory=True)
    (source / "package.json").write_text('{"name":"storage-endpoint-fixture","main":"index.cjs"}')
    (source / "index.cjs").write_text(r"""
const {onRequest} = require("firebase-functions/v2/https");

function loopbackPort(value, pattern) {
    if (value === undefined) return null;
    const match = pattern.exec(value);
    return match === null ? 0 : Number(match[1]);
}

exports.storagePorts = onRequest((req, res) => {
    res.json({
        marker: process.env.ENDPOINT_FIXTURE_MARKER === "kept",
        firebase: loopbackPort(process.env.FIREBASE_STORAGE_EMULATOR_HOST, /^127[.]0[.]0[.]1:([0-9]+)$/),
        google: loopbackPort(process.env.STORAGE_EMULATOR_HOST, /^http:\/\/127[.]0[.]0[.]1:([0-9]+)$/),
    });
});
""")
    if row["Dotenv"] == "fixture":
        (source / ".env.local").write_text(f"{GOOGLE}=http://127.0.0.1:{DOTENV_PORT}\nENDPOINT_FIXTURE_MARKER=kept\n")
    full_environment = row["Environment"] == "maximum"
    functions = {"source": "codebase"}
    if full_environment:
        functions["clock"] = {"date": "virtual"}
    config = root / "settings.json"
    config.write_text(json.dumps({
        "schemaVersion": 1, "profile": row["Profile"], "appCheck": {"enabled": full_environment},
        "functions": functions,
    }))
    return config


def observe(binary, reference, root, modules, functions_port, row):
    config = fixture(root, modules, row)
    selected = row["Selection"] == "selected"
    port_source = row["Port"]
    ready = root / "ready.json"
    products = "auth,firestore,functions,storage" if selected else "auth,firestore,functions"
    if row["Environment"] == "maximum":
        products += ",appcheck"
    args = [binary, "up", "--only", products,
            "--project", PROJECT, "--http-port", "0", "--firestore-port", "0",
            "--functions-port", str(functions_port), "--tasks-port", "0", "--ui-port", "auto",
            "--owner-stdin", "--ready-file", ready, "--config", config]
    if reference:
        args += ["--eventarc-port", "0", "--hub-port", "auto", "--logging-port", "0"]
    else:
        args += ["--runner-script", ROOT / "tools/runner-node/femu_runner.mjs"]

    with socket.socket() as occupied:
        if port_source in {"firebase_auto", "cli_override"}:
            firebase_port = 0
            if port_source == "cli_override":
                occupied.bind(("127.0.0.1", 0))
                occupied.listen()
                firebase_port = occupied.getsockname()[1]
            firebase = root / "firebase.json"
            firebase.write_text(json.dumps({"emulators": {"storage": {"port": firebase_port}}}))
            args += ["--firebase-json", firebase]
        if port_source in {"cli_auto", "cli_override"}:
            args += ["--storage-port", "0"]

        log = root / "daemon.log"
        env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(root / "home"), "LANG": "C"}
        if reference:
            # A reference built outside a release package has no runner beside it.
            env["FIREEMU_RUNNER_NODE"] = os.environ.get(
                "FIREEMU_RUNNER_NODE", str(Path(modules).resolve().parents[1] / "tools/runner-node/index.mjs"))
        with log.open("w") as stream:
            child = subprocess.Popen(args, cwd=root, env=env, stdin=subprocess.PIPE, stdout=stream, stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + 20
                while not ready.exists():
                    if child.poll() is not None or time.monotonic() >= deadline:
                        raise AssertionError((binary.name, row, child.returncode, 'missing ready file'))
                    time.sleep(.02)
                ports = json.loads(ready.read_text())["environment"]
                if row["Environment"] == "maximum":
                    assert "CLOUD_TASKS_EMULATOR_HOST" in ports
                    assert "FIREEMU_APP_CHECK_EMULATOR_HOST" in ports
                functions = local_port(ports["FIREEMU_FUNCTIONS_HOST"])
                firestore = local_port(ports["FIRESTORE_EMULATOR_HOST"])
                storage = local_port(ports.get(FIREBASE))
                assert local_port(ports.get(GOOGLE), "http://") == storage
                assert (storage is not None) == selected, (row, storage)
                if selected:
                    assert storage != firestore, (row, storage, firestore)
                    if port_source == "default":
                        assert storage == 9199, (row, storage)
                    request = Request(f"http://127.0.0.1:{storage}/storage/v1/b/{PROJECT}.appspot.com/o",
                                      headers={"Authorization": "Bearer owner"})
                    with LOOPBACK_HTTP.open(request, timeout=10) as response:
                        assert response.status == 200
                        assert json.load(response)["kind"] == "storage#objects"
                with LOOPBACK_HTTP.open(f"http://127.0.0.1:{functions}/{PROJECT}/us-central1/storagePorts", timeout=10) as response:
                    assert response.status == 200
                    worker = json.load(response)
                assert worker.pop("marker") is (row["Dotenv"] == "fixture"), row
                assert worker.keys() == {"firebase", "google"}
                assert all(port is None or type(port) is int for port in worker.values())
                return storage, worker
            finally:
                child.stdin.close()
                try:
                    child.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    parser.add_argument("node_modules", type=Path)
    parser.add_argument("--functions-port", type=int, default=0)
    args = parser.parse_args()
    with (ROOT / "verification/pict/functions-storage-endpoint.tsv").open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    failures = []
    for row in rows:
        with tempfile.TemporaryDirectory(prefix="functions-storage-endpoint-") as directory:
            root = Path(directory)
            for binary, reference in ((args.reference, True), (args.native, False)):
                ready, worker = observe(binary.resolve(), reference, root / binary.name,
                                        args.node_modules.resolve(), args.functions_port, row)
                expected = {"firebase": ready, "google": ready}
                if ready is None and row["Dotenv"] == "fixture":
                    expected["google"] = DOTENV_PORT
                print(json.dumps({**row, "implementation": binary.name, "readyPort": ready, "workerPorts": worker}), flush=True)
                if reference:
                    assert worker == expected, (row, worker, expected)
                elif worker != expected:
                    failures.append((row, worker, expected))
    assert not failures, failures


if __name__ == "__main__":
    main()
