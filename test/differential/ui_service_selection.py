#!/usr/bin/env python3
"""Compare UI service visibility against the Rust CLI and each daemon's live endpoints."""

from contextlib import closing
import csv
from http.client import HTTPConnection
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time


TABLE = Path(__file__).resolve().parents[2] / "verification/pict/ui-service-selection.tsv"
HOSTS = {
    "Storage": "FIREBASE_STORAGE_EMULATOR_HOST",
    "Database": "FIREBASE_DATABASE_EMULATOR_HOST",
    "PubSub": "PUBSUB_EMULATOR_HOST",
}


def wait_ready(process, ready, log):
    deadline = time.monotonic() + 10
    while process.poll() is None and time.monotonic() < deadline:
        if ready.is_file():
            state = json.loads(ready.read_text())
            # The native daemon announces the ephemeral UI port on stderr.
            address = re.search(r"http://127\.0\.0\.1:([0-9]+)/ui/", state.get("uiUrl") or log.read_text())
            if address:
                return state, int(address[1])
        time.sleep(0.01)
    raise AssertionError(f"Missing UI address, daemon exit code {process.poll()}")


def inspect_ui(state, port, row):
    def get(path, headers):
        with closing(HTTPConnection("127.0.0.1", port, timeout=5)) as client:
            client.request("GET", path, headers=headers)
            response = client.getresponse()
            assert response.status == 200, (path, response.status)
            return response.read().decode()

    config = json.loads(get("/ui/api/config", {"Authorization": "Bearer " + state["controlToken"]}))
    page = get("/ui/", {})
    injected, _ = json.JSONDecoder().raw_decode(page.split("window.__FIREEMU__ = ", 1)[1])
    env = state["environment"]
    seen = {env["FIRESTORE_EMULATOR_HOST"], f"127.0.0.1:{port}"}
    observed = {}
    for service, key in HOSTS.items():
        name = service.lower()
        expected = row[service] == "on"
        assert (key in env) == expected, (row, key)
        addr = env.get(key)
        if expected:
            assert re.fullmatch(r"127\.0\.0\.1:[1-9][0-9]{0,4}", addr) and addr not in seen, (row, key, addr)
            seen.add(addr)
            with socket.create_connection(("127.0.0.1", int(addr.split(":")[1])), timeout=5):
                pass
        for surface, data in (("config", config), ("page", injected)):
            actual = data[name + "Addr"]
            enabled = data[name + "Enabled"]
            assert actual == addr and enabled is expected, (row, surface, name, actual, enabled, addr)
        # Each CLI gets independent ephemeral ports. Compare only after checking their exact local values.
        observed[name] = (enabled, actual.split(":")[0] if enabled else None)
    return observed


def sample(binary, reference, row):
    with tempfile.TemporaryDirectory(prefix="femu-ui-selection-") as scratch:
        root = Path(scratch)
        ready, config, log = root / "ready.json", root / "config.json", root / "daemon.log"
        config.write_text(json.dumps({"schemaVersion": 1, "appCheck": {"enabled": False}}))
        args = [binary, "up", "--project", "demo-ui-selection", "--config", config, "--owner-stdin",
                "--ready-file", ready, "--ui-port", "auto", "--http-port", "0", "--firestore-port", "0",
                "--storage-port", "0"]
        if reference:
            args += ["--auth-port", "0", "--eventarc-port", "0", "--hub-port", "auto", "--logging-port", "0"]
        # Explicit selection must override a port request for an excluded product.
        explicit = row["Selection"] == "only"
        if explicit:
            selected = [service.lower() for service in HOSTS if row[service] == "on"]
            args += ["--only", ",".join(["firestore", *selected])]
        for service in ("Database", "PubSub"):
            if explicit or row[service] == "on":
                args += [f"--{service.lower()}-port", "0"]
        with log.open("wb") as output:
            child = subprocess.Popen(args, cwd=root, stdin=subprocess.PIPE, stdout=output, stderr=subprocess.STDOUT)
            try:
                state, port = wait_ready(child, ready, log)
                return inspect_ui(state, port, row)
            finally:
                child.stdin.close()
                try:
                    child.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
                    raise


def main():
    native, reference = (Path(arg).resolve() for arg in sys.argv[1:])
    with TABLE.open() as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    assert len(rows) == 12
    for row in rows:
        rust = sample(reference, True, row)
        c = sample(native, False, row)
        assert rust == c, (row, rust, c)
    print(f"UI service selection matched across {len(rows)} configurations and both UI surfaces")


if __name__ == "__main__":
    main()
