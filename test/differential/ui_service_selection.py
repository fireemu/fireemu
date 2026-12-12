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
from urllib.parse import urlsplit


TABLE = Path(__file__).resolve().parents[2] / "verification/pict/ui-service-selection.tsv"
HOSTS = {
    "Auth": "FIREBASE_AUTH_EMULATOR_HOST",
    "Firestore": "FIRESTORE_EMULATOR_HOST",
    "Storage": "FIREBASE_STORAGE_EMULATOR_HOST",
    "Database": "FIREBASE_DATABASE_EMULATOR_HOST",
    "PubSub": "PUBSUB_EMULATOR_HOST",
}
ROUTES = {
    "Auth": ("auth/emulator/v1/projects/demo-ui-selection/oobCodes",
             "auth/identitytoolkit.googleapis.com/v1/projects/demo-ui-selection/accounts:batchGet"),
    "Firestore": ("firestore/v1/projects/demo-ui-selection/databases/(default)/documents/events",),
    "Storage": ("storage/buckets", "storage/storage/v1/b/demo-ui-selection.appspot.com/o"),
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

    headers = {"Authorization": "Bearer " + state["controlToken"]}
    config = json.loads(get("/ui/api/config", headers))
    page = get("/ui/", {})
    injected, _ = json.JSONDecoder().raw_decode(page.split("window.__FIREEMU__ = ", 1)[1])
    for data in (config, injected):
        assert data["appCheckEnabled"] is False and data["clockMode"] == "realtime" and data["clockPinned"] is False
    env = state["environment"]
    control = urlsplit(state["controlUrl"]).netloc
    seen = {f"127.0.0.1:{port}"}
    observed = {}
    for service, key in HOSTS.items():
        name = service.lower()
        expected = row[service] == "on"
        assert (key in env) == expected, (row, key)
        # The control listener remains live even when Auth is excluded.
        addr = control if service == "Auth" else env.get(key)
        if service == "Auth" and expected:
            assert env[key] == control, row
        if addr is not None:
            assert re.fullmatch(r"127\.0\.0\.1:[1-9][0-9]{0,4}", addr) and addr not in seen, (row, key, addr)
            seen.add(addr)
            with socket.create_connection(("127.0.0.1", int(addr.split(":")[1])), timeout=5):
                pass
        for surface, data in (("config", config), ("page", injected)):
            actual = data["httpAddr" if service == "Auth" else name + "Addr"]
            enabled = data[name + "Enabled"]
            assert actual == addr and enabled is expected, (row, surface, name, actual, enabled, addr)
        # Each CLI gets independent ephemeral ports. Compare only after checking their exact local values.
        observed[name] = (enabled, actual.split(":")[0] if actual else None)
        if expected:
            for path in ROUTES.get(service, ()):
                observed[path] = json.loads(get("/ui/api/" + path, headers))
    return observed


def sample(binary, reference, row, require_control=False):
    with tempfile.TemporaryDirectory(prefix="femu-ui-selection-") as scratch:
        root = Path(scratch)
        ready, config, log = root / "ready.json", root / "config.json", root / "daemon.log"
        config.write_text(json.dumps({"schemaVersion": 1, "appCheck": {"enabled": False}}))
        args = [binary, "up", "--project", "demo-ui-selection", "--config", config, "--owner-stdin",
                "--ready-file", ready, "--ui-port", "auto", "--http-port", "0", "--firestore-port", "0",
                "--storage-port", "0"]
        if reference:
            args += ["--auth-port", "0", "--eventarc-port", "0", "--hub-port", "auto", "--logging-port", "0"]
        if require_control:
            args += ["--require-control-token"]
        # Explicit selection must override a port request for an excluded product.
        explicit = row["Selection"] == "only"
        if explicit:
            selected = [service.lower() for service in HOSTS if row[service] == "on"]
            args += ["--only", ",".join(selected)]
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
    assert len(rows) == 35
    for row in rows:
        rust = sample(reference, True, row)
        c = sample(native, False, row)
        assert rust == c, (row, rust, c)
        if row["Auth"] == "on" and all(row[name] == "off" for name in HOSTS if name != "Auth"):
            assert sample(native, False, row, require_control=True) == rust
    print(f"UI service selection matched across {len(rows)} configurations, both UI surfaces and selected fronts")


if __name__ == "__main__":
    main()
