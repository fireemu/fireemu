"""A slow diagnostic reader must not stop the HTTP reactor."""
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from rules_denial_log import PROJECT, wait_ready


def drain(fd):
    data = bytearray()
    while True:
        try:
            data.extend(os.read(fd, 65536))
        except BlockingIOError:
            return data


def check(binary, quiet, root):
    rules = root / "firestore.rules"
    rules.write_text("rules_version = '2'; service cloud.firestore { match /databases/{database}/documents { match /{document=**} { allow read, write: if false; } } }")
    config = root / "fireemu.json"
    config.write_text(json.dumps({"schemaVersion": 1, "profile": "strict", "rules": {"source": str(rules)}}))
    ready = root / "ready.json"
    args = [binary, "up", "--only", "firestore", "--project", PROJECT, "--config", config,
            "--owner-stdin", "--ready-file", ready, "--http-port", "0", "--firestore-port", os.getenv("PORT", "0")]
    if quiet:
        args.extend(["--log-verbosity", "quiet"])
    reader, writer = os.pipe()
    os.set_blocking(reader, False)
    proc = subprocess.Popen(args, cwd=root, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=writer)
    try:
        info = wait_ready(ready, proc, "denial")
        port = int(info["environment"]["FIRESTORE_EMULATOR_HOST"].rpartition(":")[2])
        drain(reader)
        os.set_blocking(writer, False)
        for size in (4096, 1):
            try:
                while True:
                    os.write(writer, b"x" * size)
            except BlockingIOError:
                pass
        os.set_blocking(writer, True)
        for phase in ("full", "drained"):
            start = time.monotonic()
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            try:
                conn.request("GET", f"/v1/projects/{PROJECT}/databases/(default)/documents/items/one")
                response = conn.getresponse()
                response.read()
                assert response.status == 403
            finally:
                conn.close()
            print(quiet, phase, round(time.monotonic() - start, 4))
            assert os.get_blocking(writer)
            data = drain(reader)
            if phase == "drained":
                assert (b"Security Rules denied get" in data) == (not quiet)
    finally:
        drain(reader)
        proc.stdin.close()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        os.close(reader)
        os.close(writer)


if __name__ == "__main__":
    for quiet in (True, False):
        with tempfile.TemporaryDirectory() as folder:
            check(Path(sys.argv[1]).resolve(), quiet, Path(folder))
