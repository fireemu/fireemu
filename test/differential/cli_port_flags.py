"""Compare CLI port syntax, repeated flags and selected loopback listeners with Rust."""
import csv
import json
from pathlib import Path
import random
import re
import socket
import subprocess
import sys
import tempfile
import time

TABLE = Path(__file__).resolve().parents[2] / "verification/pict/cli-port-flags.tsv"
SIGN = {"none": "", "plus": "+", "minus": "-", "repeated": "++"}
PADDING = {"none": "", "extra": "000000", "long": "0" * 1024}
BODY = {"empty": "", "zero": "0", "one": "1", "max": "65535", "over": "65536",
        "bad": "1x", "initialSpace": " 0", "finalSpace": "0 ", "automatic": "auto"}


def observe(binary, reference, root, name, value, *, active=False):
    ready, log = root / "ready.json", root / "log"
    flag = f"--{name}-port"
    command = [binary, "up", "--only", "auth,database,pubsub", "--project", "demo-port-flags",
               "--config", root / "config.json", "--ready-file", ready, "--owner-stdin",
               "--storage-port", "0", "--firestore-port", "0", "--http-port", "0",
               "--pubsub-port", "0", "--database-port", "0", "--ui-port", "0"]
    if reference:
        command += ["--hub-port", "0", "--logging-port", "0", "--eventarc-port", "0"]
    command += [flag, value]
    if not active:
        # Test the full u16 range without binding a privileged or machine-specific port.
        command += [flag, "0"]
    with log.open("wb") as output:
        child = subprocess.Popen(command, cwd=root, stdin=subprocess.PIPE, stdout=output, stderr=output)
        try:
            deadline = time.monotonic() + 12
            while not ready.is_file():
                if child.poll() is not None:
                    diagnostic = log.read_text()
                    if child.returncode != 2 or flag not in diagnostic or 'Sanitizer' in diagnostic:
                        raise AssertionError((name, child.returncode))
                    return "refused"
                if time.monotonic() >= deadline:
                    raise AssertionError((binary, name, 'startup timeout'))
                time.sleep(.005)
            info = json.loads(ready.read_text())
            env = info["environment"]
            for service, key in (("database", "FIREBASE_DATABASE_EMULATOR_HOST"), ("pubsub", "PUBSUB_EMULATOR_HOST")):
                host, port = env[key].split(":")
                assert host == "127.0.0.1" and 0 < int(port) <= 65535
                if active and name == service and int(value):
                    assert int(port) == int(value), (name, port, value)
                    with socket.create_connection((host, int(port)), timeout=3):
                        pass
            if active and name == "ui":
                enabled = value == "auto" or int(value) != 0
                while True:
                    address = info.get("uiUrl") if reference else log.read_text()
                    match = re.search(r"http://127[.]0[.]0[.]1:([0-9]+)/ui/", address or "")
                    if match or reference or not enabled or child.poll() is not None:
                        break
                    if time.monotonic() >= deadline:
                        raise AssertionError("Timed out waiting for the expected event")
                    time.sleep(.005)
                assert bool(match) == enabled
                if match:
                    port = int(match[1])
                    assert port > 0 and (value == "auto" or port == int(value))
                    with socket.create_connection(("127.0.0.1", port), timeout=3):
                        pass
            return "started"
        finally:
            started = ready.is_file()
            child.stdin.close()
            try:
                child.wait(timeout=8)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                raise
            if started:
                if child.returncode != 0 or ready.exists():
                    raise AssertionError((binary, name, child.returncode))
                if active and name == "ui" and value != "auto" and int(value) == 0:
                    assert "Emulator UI: http://" not in log.read_text()


def main(native, reference):
    errors = []
    with TABLE.open() as data:
        rows = list(csv.DictReader(data, delimiter="\t"))
    with tempfile.TemporaryDirectory(prefix="femu-cli-port-") as directory:
        root = Path(directory)
        (root / "config.json").write_text(json.dumps({"schemaVersion": 1, "appCheck": {"enabled": False}}))

        def compare(name, value, active=False):
            expected = "refused"
            if (name == "ui" and value == "auto") or (re.fullmatch(r"\+?[0-9]+", value) and int(value) <= 65535):
                expected = "started"
            rust = observe(reference, True, root, name, value, active=active)
            assert rust == expected, (name, value[:30], rust, expected)
            actual = observe(native, False, root, name, value, active=active)
            if actual != rust:
                errors.append((name, value[:30], rust, actual))

        for row in rows:
            compare(row["Flag"], SIGN[row["Sign"]] + PADDING[row["Padding"]] + BODY[row["Body"]])
        rng = random.Random(793)
        for name in ("database", "pubsub", "tasks", "ui"):
            for _ in range(4):
                compare(name, "+" + "0" * rng.randrange(20) + str(rng.randrange(65530, 65542)))
        for name in ("database", "pubsub", "ui"):
            with socket.socket() as reservation:
                reservation.bind(("127.0.0.1", 0))
                port = reservation.getsockname()[1]
            compare(name, f"+000000{port}", active=True)
            compare(name, "+000000", active=True)
        compare("ui", "auto", active=True)
    assert not errors, (len(errors), errors[:6])
    print(f"{len(rows)} CLI port syntax rows, 16 randomized boundaries and 7 live endpoint checks match")


if __name__ == "__main__":
    main(*(Path(arg).resolve() for arg in sys.argv[1:]))
