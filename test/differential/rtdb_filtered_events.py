"""Compare anonymous filtered RTDB events on the two public CLIs."""

import argparse
from contextlib import contextmanager
import http.client
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

PROJECT = "demo-rtdb-sse"
ROWS = f"/rows.json?ns={PROJECT}"
STREAM = ROWS + "&orderBy=%22%24key%22&startAt=%22b%22&limitToFirst=2"
SETTINGS = f"/.settings/rules.json?ns={PROJECT}"
OWNER = {"Authorization": "Bearer owner"}
SSE = {"Accept": "text/event-stream"}
RULES = json.dumps({"rules": {
    "rows": {".read": "root.child('gate').val() === true && query.orderByKey && "
                      "query.startAt === 'b' && query.limitToFirst == 2",
             ".write": True},
}})


@contextmanager
def running(binary, reference, profile, portctl, imports=None):
    with tempfile.TemporaryDirectory(prefix="rtdb-filtered-events-") as tmp:
        root = Path(tmp)
        config, ready = root / "fireemu.json", root / "ready.json"
        config.write_text(json.dumps({"schemaVersion": 1, "profile": profile}))
        command = [str(binary), "up", "--config", str(config), "--only", "database",
                   "--project", PROJECT, "--database-port", "$PORT" if portctl else "0",
                   "--ui-port", "0", "--ready-file", str(ready), "--owner-stdin"]
        command += ["--hub-port", "0", "--logging-port", "0"] if reference else [
            "--http-port", "0", "--firestore-port", "0"]
        if imports:
            snapshot = root / "snapshot"
            data = snapshot / "database_export"
            data.mkdir(parents=True)
            (snapshot / "firebase-export-metadata.json").write_text('{"version":"1","database":{"path":"database_export"}}')
            for namespace, body in imports.items():
                (data / f"{namespace}.json").write_text(body)
            command += ["--import", str(snapshot)]
        if portctl:
            launcher = ("import os,sys; args=[os.environ['PORT'] if arg=='$PORT' else arg"
                        " for arg in sys.argv[1:]]; os.execv(args[0],args)")
            command = [sys.executable, str(portctl), "run", "--service", "rtdb-filtered-events",
                       "--range", "24300-24499", "--random", "--", sys.executable, "-c", launcher, *command]
        log = root / "daemon.log"
        with log.open("wb") as diagnostic:
            daemon = subprocess.Popen(command, cwd=root, stdin=subprocess.PIPE, stdout=diagnostic,
                                      stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + 10
                while not ready.exists():
                    if daemon.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError(log.read_text())
                    time.sleep(0.02)
                address = json.loads(ready.read_text())["environment"]["FIREBASE_DATABASE_EMULATOR_HOST"]
                if not address.startswith('127.0.0.1:'):
                    raise AssertionError(address)
                yield address
            finally:
                daemon.stdin.close()
                try:
                    status = daemon.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait()
                    raise
                if status != 0:
                    raise AssertionError(f"Daemon exited with status {status}\n{log.read_text()}")
                if ready.exists():
                    raise AssertionError(log.read_text())


def request(address, method, path, body=None, headers=None, status=200):
    connection = http.client.HTTPConnection(address, timeout=3)
    try:
        connection.request(method, path, body, headers or {})
        response = connection.getresponse()
        received = response.read()
        if response.status != status:
            raise AssertionError((method, path, response.status, received))
        return received
    finally:
        connection.close()


def expect_event(response, expected, records):
    received = b"".join(response.readline() for _ in range(3))
    if received != expected:
        raise AssertionError((expected, received))
    records.append(received)


def expect_put(response, path, data, records):
    expect_event(response, f'event: put\ndata: {{"path":"{path}","data":{data}}}\n\n'.encode(), records)


def open_stream(connection):
    connection.request("GET", STREAM, headers=SSE)
    response = connection.getresponse()
    if response.status != 200:
        raise AssertionError(response.status)
    return response


def expect_cancel(response, records):
    expect_event(response, b"event: cancel\ndata: Permission denied\n\n", records)
    if response.read():
        raise AssertionError("Unexpected data after cancellation")


def exercise(address):
    request(address, "PUT", SETTINGS, RULES, OWNER)
    request(address, "PUT", f"/.json?ns={PROJECT}", '{"gate":true,"rows":{"a":0,"b":1,"c":2,"d":3}}', OWNER)
    request(address, "GET", STREAM.replace("limitToFirst=2", "limitToFirst=3"), headers=SSE, status=401)
    records = []
    connection = http.client.HTTPConnection(address, timeout=3)
    try:
        response = open_stream(connection)
        expect_put(response, "/", '{"b":1,"c":2}', records)
        request(address, "PUT", SETTINGS, RULES, OWNER)
        request(address, "PUT", f"/rows/a.json?ns={PROJECT}", "9")
        request(address, "PUT", "/rows/b.json?ns=demo-rtdb-other", "9", OWNER)
        request(address, "PUT", f"/private.json?ns={PROJECT}", "9", status=401)
        request(address, "PUT", f"/rows/b.json?ns={PROJECT}", "4")
        expect_put(response, "/b", "4", records)
        request(address, "DELETE", f"/rows/b.json?ns={PROJECT}")
        expect_put(response, "/", '{"c":2,"d":3}', records)
        request(address, "PATCH", ROWS, '{"c":7,"d":8}')
        expect_put(response, "/", '{"c":7,"d":8}', records)
        request(address, "PUT", SETTINGS, RULES.replace("limitToFirst == 2", "limitToFirst == 3"), OWNER)
        expect_cancel(response, records)
    finally:
        connection.close()
    request(address, "PUT", SETTINGS, RULES, OWNER)
    connection = http.client.HTTPConnection(address, timeout=3)
    try:
        response = open_stream(connection)
        expect_put(response, "/", '{"c":7,"d":8}', records)
        request(address, "PATCH", f"/.json?ns={PROJECT}", '{"gate":false,"rows/c":9}', OWNER)
        request(address, "PUT", f"/rows/c.json?ns={PROJECT}", "10", OWNER)
        expect_cancel(response, records)
    finally:
        connection.close()
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("native", type=Path)
    parser.add_argument("--portctl", type=Path)
    args = parser.parse_args()
    for profile in ("strict", "emulator"):
        with running(args.reference.resolve(), True, profile, args.portctl) as address:
            reference = exercise(address)
        with running(args.native.resolve(), False, profile, args.portctl) as address:
            native = exercise(address)
        if reference != native:
            raise AssertionError((profile, reference, native))
        print(f"{profile}: {len(native)} anonymous filtered SSE records match")


if __name__ == "__main__":
    main()
