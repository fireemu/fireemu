"""Exercise stderr on the native data and control ports."""
from contextlib import closing
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

from firestore_listen_stream_lifetime import H2ListenClient
from firestore_webchannel_document import PROJECT, Subscription, add_target, boundary, request


def check():
    with tempfile.TemporaryDirectory() as tmp:
        ready = Path(tmp) / "ready.json"
        log = Path(tmp) / "stderr"
        binary = Path(__file__).resolve().parents[2] / "build/femu_cli"
        with log.open("w") as err, subprocess.Popen(
            [binary, "up", "--only", "firestore,storage", "--project", PROJECT, "--http-port", "0",
             "--firestore-port", "0", "--storage-port", "0", "--owner-stdin", "--ready-file", ready],
            stdin=subprocess.PIPE, stderr=err, stdout=subprocess.DEVNULL,
            env=dict(os.environ, FIREEMU_STORAGE_REQUEST_LOG="1"),
        ) as child:
            try:
                deadline = time.monotonic() + 10
                while not ready.exists():
                    assert child.poll() is None and time.monotonic() < deadline, log.read_text()
                    time.sleep(0.02)
                data = json.loads(ready.read_text())
                env = data["environment"]

                def post(action, **fields):
                    status, _, body = request(urlsplit(data["controlUrl"]).netloc, "POST",
                                              "/v1/sessions/default/" + action, json.dumps(fields), data["controlToken"])
                    assert 200 <= status < 300, (status, body)

                post("clock:freeze")
                post("clock:advance", duration="-PT1S", allowBackwards=True)
                post("clock:set", instant="2026-02-01T08:00:00Z", allowBackwards=True)
                post("snapshots", name="early")
                sub = Subscription(env["FIRESTORE_EMULATOR_HOST"], add_target())
                sub.until(lambda rows: any(boundary(row) for row in rows))
                post("clock:advance", seconds=3)
                assert "readTime" not in log.read_text()
                post("clock:advance", duration="-PT1S", allowBackwards=True)
                assert log.read_text().count("1 active Firestore listener") == 1, log.read_text()
                port = int(env["FIRESTORE_EMULATOR_HOST"].rsplit(":", 1)[1])
                with closing(H2ListenClient(port, PROJECT, "Bearer owner")):
                    post("clock:set", instant="2026-02-01T08:00:02Z", allowBackwards=True)
                    post("clock:set", instant="2026-02-01T08:00:02.000000999Z")
                    post("clock:set", instant="2026-02-01T08:00:02Z", allowBackwards=True)
                    assert log.read_text().count("readTime") == 1, log.read_text()
                    post("clock:set", instant="2026-02-01T08:00:01Z", allowBackwards=True)
                    post("snapshots/early:restore")
                warnings = [line for line in log.read_text().splitlines() if "readTime" in line]
                assert len(warnings) == 3 and all("2 active Firestore listeners" in line for line in warnings[1:]), warnings
                assert all("reconnect" in line and "IndexedDB" in line for line in warnings)
                for prefix in ("//storage/", "/storage/", "//upload/storage/", "//download/storage/", "//other/"):
                    path = prefix + "v1/b/demo"
                    request(env["FIREBASE_STORAGE_EMULATOR_HOST"], "GET", path + "?token=hidden")
                    expected = path if prefix == "//other/" else "/" + path.lstrip("/")
                    assert log.read_text().splitlines()[-1].endswith(" " + expected), log.read_text()
            finally:
                child.stdin.close()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.terminate()


if __name__ == "__main__":
    check()
