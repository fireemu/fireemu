"""Compare Firebase listener settings against the ports the public CLI actually binds."""
from contextlib import ExitStack
import csv
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

from functions_storage_endpoint import fixture, PROJECT, ROOT

from fixed_ports import bind_fixed

TABLE = ROOT / "verification/pict/firebase-listener-ports.tsv"
KEYS = {"auth": "http", "firestore": "firestore", "functions": "functions"}


def reserve(stack):
    sock = stack.enter_context(socket.socket())
    bind_fixed(sock)
    sock.listen()
    return sock


def observe(binary, reference, modules, case):
    product = case["Product"]
    name = KEYS[product]
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        root = Path(tmp)
        ready = root / "ready.json"
        project = root / "firebase.json"
        cfg = root / "settings.json"
        doc = {"schemaVersion": 1, "profile": "emulator"}
        if product == "functions":
            cfg = fixture(root, modules, {"Profile": "emulator", "Dotenv": "absent", "Environment": "ordinary"})
            doc = json.loads(cfg.read_text())
        slots = {key: reserve(stack) for key in ("Daemon", "Firebase", "Flag")}
        ports = {key: sock.getsockname()[1] for key, sock in slots.items()}
        daemon = {v + "Port": 0 for v in KEYS.values()}
        daemon[name + "Port"] = 0 if case["Daemon"] == "zero" else ports["Daemon"]
        doc["daemon"] = daemon
        overlay = case["Firebase"]
        emulators = {}
        if overlay == "host":
            emulators[product] = {"host": "127.0.0.1"}
        elif overlay != "absent":
            emulators[product] = {"port": 0 if overlay == "zero" else ports["Firebase"]}
        project.write_text(json.dumps({"emulators": emulators}))
        args = [binary, "up", "--config", cfg, "--only", product, "--storage-port", "0",
                "--project", PROJECT, "--ui-port", "auto", "--ready-file", ready, "--owner-stdin"]
        if reference:
            args += ["--eventarc-port", "0", "--hub-port", "0", "--logging-port", "0"]
        elif product == "functions":
            args += ["--runner-script", ROOT / "tools/runner-node/femu_runner.mjs"]
        if case["Input"] == "canonical":
            doc["firebaseJson"] = project.name
        else:
            args += ["--firebase-json", project]
        cfg.write_text(json.dumps(doc))
        flag = case["Flag"]
        winner = "Daemon" if overlay in ("host", "absent") else "Firebase"
        if flag != "absent":
            winner = "Flag"
            option = f"--{name}-port"
            if flag in ("repeat", "alias"):
                args[2:2] = [option, str(ports["Firebase"])]
            args += ["--auth-port" if flag == "alias" else option,
                     "+000000" if flag == "zero" else str(ports["Flag"])]
        busy = winner == "Firebase" and overlay == "busy"
        expected = 0 if case[winner] == "zero" else ports[winner]
        if not busy and expected:
            slots[winner].close()
        with (root / "log").open("w") as log:
            child = subprocess.Popen(args, cwd=root, stdin=subprocess.PIPE, stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 20
                while not ready.exists():
                    if child.poll() is not None:
                        return "refused" if child.returncode > 0 else "exited"
                    if time.monotonic() >= deadline:
                        raise AssertionError((binary, case))
                    time.sleep(.01)
                info = json.loads(ready.read_text())
                env = info["environment"]
                if product == "auth":
                    port = urlsplit(info["controlUrl"]).port
                else:
                    key = "FIRESTORE_EMULATOR_HOST" if product == "firestore" else "FIREEMU_FUNCTIONS_HOST"
                    port = int(env[key].rsplit(":", 1)[1])
                if busy or not port or (expected and port != expected) or (not expected and port in ports.values()):
                    return "wrong port"
                with socket.create_connection(("127.0.0.1", port), timeout=5):
                    return "listening"
            finally:
                child.stdin.close()
                try:
                    child.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
                    raise


def main(native, reference, modules):
    with TABLE.open() as data:
        rows = list(csv.DictReader(data, delimiter="\t"))
    errors = []
    for row in rows:
        expected = "refused" if row["Flag"] == "absent" and row["Firebase"] == "busy" else "listening"
        rust = observe(reference, True, modules, row)
        assert rust == expected, (row, rust, expected)
        actual = observe(native, False, modules, row)
        if actual != rust:
            errors.append((row, actual, rust))
    assert not errors, (len(errors), errors[:4])
    print(f"{len(rows)} Firebase listener cases match with real sockets and CLI overrides")


if __name__ == "__main__":
    main(*(Path(arg).resolve() for arg in sys.argv[1:]))
