"""Compare default and explicit Storage ports, CLI precedence, selection and readiness against the Rust CLI."""

from contextlib import ExitStack
import csv
import json
from pathlib import Path
import random
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

from storage_gcs_cancel_id import request
from storage_max_object_bytes import BUCKET, launch_command

from fixed_ports import bind_fixed


TABLE = Path(__file__).resolve().parents[2] / "verification/pict/storage-config-port.tsv"
NUMBER_TABLE = TABLE.with_name("firebase-port-number.tsv")
ONLY = {"storage": "storage", "mixed": "auth,storage", "auth": "auth", "default": None}


def run(binary, reference, root, config, firebase, selection, flags, send_flag=True):
    ready, canonical, project = root / "ready.json", root / "fireemu.json", root / "firebase.json"
    canonical.write_text(json.dumps({"schemaVersion": 1, "profile": "emulator", **config}))
    project.write_text(firebase if isinstance(firebase, str) else json.dumps({"emulators": firebase}))
    command = launch_command(binary, canonical, ready, reference)
    i = command.index("--storage-port")
    del command[i:i + 2]
    i = command.index("--only")
    if selection == "default":
        del command[i:i + 2]
    else:
        command[i + 1] = ONLY[selection]
    if send_flag:
        command += ["--firebase-json", project]
    # Arguments before and after the project path must have the same precedence.
    for j, value in enumerate(flags):
        offset = 2 if j == 0 else len(command)
        command[offset:offset] = ["--storage-port", str(value)]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as child:
        started = False
        try:
            deadline = time.monotonic() + 12
            while not ready.exists():
                if child.poll() is not None:
                    error = child.stderr.read()
                    if child.returncode <= 0 or b'Sanitizer' in error:
                        raise AssertionError((binary, error))
                    for line in error.splitlines():
                        if line.startswith(b"error: firebase.json: emulators."):
                            return line.split(b"firebase.json: ")[-1].decode()
                    if b"firebase.json does not parse" in error:
                        return "invalid document"
                    return "invalid flag" if b"--storage-port" in error else "bind failed"
                if time.monotonic() >= deadline:
                    raise AssertionError(binary)
                time.sleep(.01)
            started = True
            env = json.loads(ready.read_text())["environment"]
            host = env.get("FIREBASE_STORAGE_EMULATOR_HOST")
            endpoint = env.get("STORAGE_EMULATOR_HOST")
            if host is None:
                assert endpoint is None, env.keys()
                return "off"
            url = urlsplit(endpoint)
            assert url.scheme == "http" and url.port and f"{url.hostname}:{url.port}" == host, host
            if host == env.get("FIRESTORE_EMULATOR_HOST"):
                return "shared"
            status, _, body = request(host, "GET", f"/storage/v1/b/{BUCKET}")
            assert status == 200 and json.loads(body)["name"] == BUCKET, (binary, status, body)
            return url.port
        finally:
            child.stdin.close()
            try:
                child.wait(8)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(8)
            if started:
                if child.returncode != 0:
                    raise AssertionError(child.stderr.read())


def reserve(stack):
    sock = stack.enter_context(socket.socket())
    bind_fixed(sock)
    return sock


def observe(binary, reference, row):
    with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
        root = Path(directory)
        slots = {}
        for source in ("Daemon", "Firebase", "CLI"):
            if row[source] == "fixed":
                slots[source] = reserve(stack)
        ports = {k: s.getsockname()[1] for k, s in slots.items()}
        config, firebase, flags = {}, {}, []
        if row["Daemon"] != "absent":
            config["daemon"] = {"storagePort": ports.get("Daemon", 0)}
        if row["Firebase"] != "absent":
            firebase["storage"] = {"host": "127.0.0.1"}
            if row["Firebase"] != "empty":
                firebase["storage"]["port"] = ports.get("Firebase", 0)
        if row["CLI"] != "absent":
            flags = [ports.get("CLI", 0)]
        if row["Source"] == "reference":
            config["firebaseJson"] = "firebase.json"
        if row["Source"] == "override":
            # An explicit path supersedes the canonical reference. Occupied ports also expose losing overlays.
            alternate = root / "alternate.json"
            alternate.write_text(json.dumps({"emulators": {"storage": {"port": reserve(stack).getsockname()[1]}}}))
            config["firebaseJson"] = alternate.name
        winner = next((k for k in ("CLI", "Firebase", "Daemon") if row[k] in ("fixed", "auto")), None)
        if row["Selection"] != "auth" and winner in slots:
            slots[winner].close()
        value = run(binary, reference, root, config, firebase, row["Selection"], flags, row["Source"] != "reference")
        if not isinstance(value, int):
            return value
        if winner is None:
            return value
        return next((source for source, port in ports.items() if port == value), "auto")


def number_boundaries(binary, reference):
    # JSON serialization would turn bare -0 into the integer 0 or the float -0.0.
    outcomes = []
    numbers = {"negative_zero": "-0", "zero": "0", "decimal": "-0.0", "exponent": "-0e0", "uint64": "18446744073709551615"}
    with NUMBER_TABLE.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    for row in rows:
        service = row["Service"]
        value = numbers[row["Number"]]
        raw = '{"emulators":{"%s":{"port":%s}}}' % (service, value)
        explicit = row["Source"] == "flag"
        config = {} if explicit else {"firebaseJson": "firebase.json"}
        flags = [0] if row["Override"] == "auto" else []
        with tempfile.TemporaryDirectory() as directory:
            result = run(binary, reference, Path(directory), config, raw, row["Selection"], flags, explicit)
            outcomes.append((result, "off" if value == "0" else f"emulators.{service}.port must be an integer from 0 to 65535"))
    for fields, valid in ((r'"po\u0072t":-0', False), ('"port":0,"port":-0', False),
                          ('"port":-0,"port":0', True), ('"port":0,"other":-0', True)):
        with tempfile.TemporaryDirectory() as directory:
            raw = '{"emulators":{"storage":{%s}}}' % fields
            result = run(binary, reference, Path(directory), {}, raw, "auth", [])
            outcomes.append((result, "off" if valid else "emulators.storage.port must be an integer from 0 to 65535"))
    return outcomes


def boundaries(binary, reference):
    outcomes = number_boundaries(binary, reference)
    for entry in (None, [], 1, {"host": 1}, *({"port": p} for p in (-1, 65536, 0.5, 1.0, "0", True, None, [], {}))):
        with tempfile.TemporaryDirectory() as directory:
            outcome = run(binary, reference, Path(directory), {}, {"storage": entry}, "auth", [0])
            outcomes.append((outcome, "emulators.storage" + (
                " must be an object" if not isinstance(entry, dict) else ".host must be a string" if "host" in entry else
                ".port must be an integer from 0 to 65535")))
    for flag in ("", "+", "-0", "-1", " 0", "0 ", "1x", "65536", "999999999999999999999", "++0"):
        with tempfile.TemporaryDirectory() as directory:
            outcome = run(binary, reference, Path(directory), {}, {"storage": {"port": 0}}, "auth", [flag])
            outcomes.append((outcome, "invalid flag"))
    for flag in ("+0", "000000", "+0000000", "65535"):
        with tempfile.TemporaryDirectory() as directory:
            outcomes.append((run(binary, reference, Path(directory), {}, {"storage": {"port": 65535}}, "auth", [flag]), "off"))
    for override in (False, True):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            busy = reserve(stack).getsockname()[1]
            flags = [busy, 0] if override else []
            outcome = run(binary, reference, Path(directory), {}, {"storage": {"port": busy}}, "storage", flags)
            outcomes.append(("dedicated" if isinstance(outcome, int) else outcome, "dedicated" if override else "bind failed"))
    with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
        busy = reserve(stack).getsockname()[1]
        entries = {"storage": {"port": 0}, "tasks": {"port": busy}}
        outcome = run(binary, reference, Path(directory), {}, entries, "storage", [])
        outcomes.append(("dedicated" if isinstance(outcome, int) else outcome, "dedicated"))
    return outcomes


def main():
    native = Path(sys.argv[1]).resolve()
    rust = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else None
    with TABLE.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    failures = []
    for row in rows:
        winner = next((k for k in ("CLI", "Firebase", "Daemon") if row[k] in ("auto", "fixed")), None)
        expected = "off" if row["Selection"] == "auth" else 9199 if winner is None else "auto" if row[winner] == "auto" else winner
        if rust:
            assert observe(rust, True, row) == expected, row
        actual = observe(native, False, row)
        if actual != expected:
            failures.append((row, actual, expected))
    edges = boundaries(native, False)
    if rust:
        for actual, expected in boundaries(rust, True):
            assert actual == expected, (actual, expected)
    failures += [(i, actual, expected) for i, (actual, expected) in enumerate(edges) if actual != expected]
    binaries = [(native, False)] + ([(rust, True)] if rust else [])
    for binary, reference in binaries:
        for entry in ({}, {"storage": {}}, {"storage": {"host": "127.0.0.1"}}):
            with tempfile.TemporaryDirectory() as directory:
                actual = run(binary, reference, Path(directory), {}, entry, "storage", [])
                if actual != 9199:
                    failures.append((binary.name, entry, actual, 9199))
        with socket.socket() as busy:
            busy.bind(("127.0.0.1", 9199))
            busy.listen()
            for selection, flags, expected in (("storage", [], "bind failed"), ("default", [], "bind failed"),
                                               ("auth", [], "off"), ("storage", [0], "auto")):
                with tempfile.TemporaryDirectory() as directory:
                    actual = run(binary, reference, Path(directory), {}, {}, selection, flags)
                    if expected == "auto" and type(actual) is int and actual != 9199:
                        actual = "auto"
                    if actual != expected:
                        failures.append((binary.name, selection, flags, actual, expected))
    rng = random.Random(9199)
    for _ in range(12):
        case = {name: rng.choice(values) for name, values in (
            ("Source", ("flag", "override", "reference")), ("Daemon", ("absent", "fixed", "auto")),
            ("Firebase", ("empty", "fixed", "auto", "absent")), ("CLI", ("absent", "auto", "fixed")),
            ("Selection", tuple(ONLY)))}
        if rust:
            observed, wanted = observe(native, False, case), observe(rust, True, case)
            if observed != wanted:
                failures.append((case, observed, wanted))
    # The native loader caps document depth at 32 even when number kinds are preserved.
    for levels, expected in ((31, "off"), (32, "invalid document")):
        raw = '{"other":' + '[' * levels + '0' + ']' * levels + ',"emulators":{"storage":{"port":0}}}'
        with tempfile.TemporaryDirectory() as directory:
            assert run(native, False, Path(directory), {}, raw, "auth", []) == expected
    assert not failures, (len(failures), failures[:5])
    print(f"{len(rows)} Storage port cases, {len(edges)} boundaries, 3 defaults, 4 busy-port cases and 2 depth checks passed")


if __name__ == "__main__":
    main()
