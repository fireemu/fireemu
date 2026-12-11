"""Compare ordinary local Auth account artifacts across the Rust and C CLIs."""

import argparse
from contextlib import contextmanager
import csv
import http.client
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
PROJECT = "demo-file-compat"
ROUTE = f"/identitytoolkit.googleapis.com/v1/projects/{PROJECT}/accounts"
CLOCK = "2026-02-01T08:00:00.123456789Z"
ACCOUNT = {
    "localId": "ordinary-account", "email": "ordinary@example.test", "emailVerified": True,
    "displayName": "Ordinary account", "photoUrl": "https://example.test/photo",
}
HEADERS = {"Content-Type": "application/json", "Authorization": "Bearer owner"}


def request(address, operation, body):
    assert address.startswith("127.0.0.1:"), "expected the loopback Auth endpoint"
    connection = http.client.HTTPConnection(address, timeout=5)
    try:
        connection.request("POST", ROUTE + operation, json.dumps(body), HEADERS)
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    finally:
        connection.close()


def launch(binary, reference, config, ready, flags, portctl):
    command = [str(binary), "up", "--only", "auth", "--project", PROJECT, "--config", str(config),
               "--http-port", "$PORT" if portctl else "0", "--firestore-port", "0", "--ui-port", "0",
               "--owner-stdin", "--ready-file", str(ready), *flags]
    if reference:
        command += ["--auth-port", "0", "--hub-port", "0", "--logging-port", "0", "--eventarc-port", "0"]
    if not portctl:
        return command
    # Rust has a distinct Auth listener and must honor the port selected by the registry.
    if reference:
        command[command.index("--auth-port") + 1] = "$PORT"
        command[command.index("--http-port") + 1] = "0"
    launcher = ("import os,sys; from pathlib import Path;"
                " Path(sys.argv[1]).write_text(str(os.getpid()));"
                " args=[os.environ['PORT'] if arg=='$PORT' else arg for arg in sys.argv[2:]];"
                " os.execv(args[0],args)")
    return [sys.executable, str(portctl), "run", "--service", "cli-auth-artifact-probe",
            "--range", "24100-24299", "--random", "--", sys.executable, "-c", launcher, str(ready.with_suffix(".pid")), *command]


@contextmanager
def running(binary, reference, config, flags, portctl, *, terminate=False):
    root = config.parent
    ready, log = root / "ready.json", root / "daemon.log"
    with log.open("wb") as diagnostic:
        command = launch(binary, reference, config, ready, flags, portctl)
        child = subprocess.Popen(command, cwd=root, stdin=subprocess.PIPE, stdout=diagnostic,
                                 stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 10
            while not ready.exists():
                if child.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError(log.read_text())
                time.sleep(0.02)
            yield json.loads(ready.read_text())["environment"]["FIREBASE_AUTH_EMULATOR_HOST"]
            if terminate:
                actual_pid = int(ready.with_suffix(".pid").read_text()) if portctl else child.pid
                os.kill(actual_pid, signal.SIGTERM)
                child.wait(timeout=5)
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.terminate()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=3)
        assert child.returncode == 0 and not ready.exists(), log.read_text()


def artifact(path):
    return {file.relative_to(path).as_posix(): json.loads(file.read_text())
            for file in path.rglob("*.json")}


def roundtrip(root, profile, reference, native, portctl):
    config = root / "fireemu.json"
    config.write_text(json.dumps({"schemaVersion": 1, "profile": profile, "daemon": {"clockStart": CLOCK}}))
    initial = {}
    for binary, rust, name in ((reference, True, "rust"), (native, False, "native")):
        out = root / name
        with running(binary, rust, config, ["--export-on-exit", str(out)], portctl) as address:
            assert not out.exists()
            status, body = request(address, ":batchCreate", {"users": [ACCOUNT]})
            assert status == 200 and "error" not in body, body
        initial[name] = artifact(out)
    assert initial["rust"] == initial["native"], (initial["rust"], initial["native"])
    for binary, rust, source in ((reference, True, "native"), (native, False, "rust")):
        out = root / f"from-{source}"
        with running(binary, rust, config, ["--import", str(root / source), "--export-on-exit", str(out)], portctl) as address:
            status, body = request(address, ":lookup", {"localId": [ACCOUNT["localId"]]})
            assert status == 200 and len(body["users"]) == 1, body
            for key, value in ACCOUNT.items():
                assert body["users"][0][key] == value, key
        assert artifact(out) == initial[source]
        assert artifact(root / source) == initial[source]
    return initial


def matrix_case(root, case, binaries, portctl, expected):
    source = root / "input"
    source_name = case["Source"]
    shutil.copytree(root / ("native" if source_name == "Native" else "rust"), source)
    if source_name == "Unsupported":
        manifest = source / "firebase-export-metadata.json"
        data = json.loads(manifest.read_text())
        data["storage"] = {"version": "15.28.2", "path": "storage_export"}
        manifest.write_text(json.dumps(data))
    if source_name == "Malformed":
        (source / "auth_export/accounts.json").write_text("{broken")
    original = {file.relative_to(source): file.read_bytes() for file in source.rglob("*") if file.is_file()}
    out = root / "matrix-output"
    if case["Destination"] == "Occupied":
        out.mkdir()
        (out / "fixture.txt").write_text("preserve this fixture")
    flags = ["--import", str(source)]
    if case["Destination"] != "Absent":
        flags.extend(["--export-on-exit", str(out)])
    config = root / "fireemu.json"
    if case["Lifecycle"] == "StartupRefusal":
        # These cases establish the native slice boundary and never rewrite the fixture.
        ready = root / "ready.json"
        result = subprocess.run(launch(binaries[1], False, config, ready, flags, portctl),
                                cwd=root, input=b"", capture_output=True, timeout=10)
        assert result.returncode in (1, 2) and not ready.exists(), result.stderr.decode()
        if out.exists():
            assert list(out.iterdir()) == [out / "fixture.txt"]
            assert (out / "fixture.txt").read_text() == "preserve this fixture"
    else:
        stop_with_term = case["Lifecycle"] == "Term"
        for binary, reference in ((binaries[0], True), (binaries[1], False)):
            with running(binary, reference, config, flags, portctl, terminate=stop_with_term) as address:
                status, response = request(address, ":lookup", {"localId": [ACCOUNT["localId"]]})
                assert status == 200 and response["users"][0]["email"] == ACCOUNT["email"], status
            if case["Destination"] == "Fresh":
                assert artifact(out) == expected
                shutil.rmtree(out)
            else:
                assert not out.exists()
    assert {rel: (source / rel).read_bytes() for rel in original} == original
    shutil.rmtree(source)
    if out.exists():
        shutil.rmtree(out)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--portctl", type=Path)
    args = parser.parse_args()
    with (ROOT / "verification/pict/cli-auth-file-roundtrip.tsv").open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    with tempfile.TemporaryDirectory(prefix="auth-cli-file-roundtrip-") as scratch:
        root = Path(scratch)
        for profile in ("emulator", "strict"):
            directory = root / profile
            directory.mkdir()
            binaries = (args.reference.resolve(), args.native.resolve())
            expected = roundtrip(directory, profile, *binaries, args.portctl)
            for case in cases:
                if case["Profile"].lower() == profile:
                    matrix_case(directory, case, binaries, args.portctl, expected["rust"])
    print(f"Rust-to-C and C-to-Rust Auth account artifacts match in both profiles, {len(cases)} PICT rows passed")


if __name__ == "__main__":
    main()
