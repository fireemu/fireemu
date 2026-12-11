"""Compare known-length large Storage objects, file retention, and upload refusal."""

import csv
import hashlib
import http.client
import json
import os
import socket
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlparse


MIB = 1024 * 1024
LARGE = b"0123456789abcdef" * (17 * MIB // 16)
LARGE_SHA = hashlib.sha256(LARGE).hexdigest()
PROJECT = "demo-storage-large-objects"


def request(address, method, route, payload=None, token="owner", extra_headers=None):
    connection = http.client.HTTPConnection(address, timeout=30)
    try:
        headers = {"Authorization": "Bearer " + token, "Content-Type": "application/octet-stream",
                   **(extra_headers or {})}
        if payload is not None and len(payload) > MIB:
            connection.putrequest(method, route)
            for key, value in headers.items():
                connection.putheader(key, value)
            connection.putheader("Content-Length", str(len(payload)))
            connection.putheader("Expect", "100-continue")
            connection.endheaders()
            deadline = time.monotonic() + 5
            while True:
                line = connection.sock.recv(4096, socket.MSG_PEEK)
                if b"\r\n\r\n" in line:
                    break
                assert line and time.monotonic() < deadline, line
                time.sleep(.01)
            if line.startswith(b"HTTP/1.1 100 "):
                remaining = line.index(b"\r\n\r\n") + 4
                while remaining:
                    chunk = connection.sock.recv(remaining)
                    assert chunk, "connection closed on the interim response"
                    remaining -= len(chunk)
                connection.send(payload)
        else:
            connection.request(method, route, payload, headers)
        response = connection.getresponse()
        status = response.status
        retry = response.getheader("Retry-After")
        body = response.read()
        return status, retry, (len(body), hashlib.sha256(body).hexdigest()) if len(body) > MIB else body
    except BrokenPipeError:
        response = connection.getresponse()
        return response.status, response.getheader("Retry-After"), response.read()
    finally:
        connection.close()


def wait_ready(child, ready, log):
    deadline = time.monotonic() + 15
    while not ready.exists() and child.poll() is None and time.monotonic() < deadline:
        time.sleep(.04)
    assert ready.exists(), log.read_text()
    return json.loads(ready.read_text())


def sample(binary, reference, root, profile, budget):
    root.mkdir()
    spool = root / "spool"
    spool.mkdir()
    config = root / "settings.json"
    config.write_text(json.dumps({
        "schemaVersion": 1, "profile": profile,
        "storage": {"maxObjectBytes": 20 * MIB, "bufferedBodyBudgetBytes": budget * MIB,
                    "spillObjectBytes": 8 * MIB},
    }))
    log = root / "server.log"
    ready = root / "ready.json"
    args = [str(binary), "up", "--config", str(config), "--project", PROJECT,
            "--only", "storage", "--storage-port", "0", "--http-port", "0", "--firestore-port", "0",
            "--ui-port", "0", "--ready-file", str(ready), "--owner-stdin"]
    if reference:
        args += ["--eventarc-port", "0", "--auth-port", "0", "--hub-port", "0", "--logging-port", "0"]
    with log.open("wb") as logs:
        daemon = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=logs, stderr=logs, cwd=root,
                                  env={**os.environ, "TMPDIR": str(spool)})
        try:
            desc = wait_ready(daemon, ready, log)
            storage = desc["environment"]["FIREBASE_STORAGE_EMULATOR_HOST"]
            control = urlparse(desc["controlUrl"]).netloc
            token = desc["controlToken"]
            collection = f"/v0/b/{PROJECT}.appspot.com/o"
            object_path = collection + "/synthetic.bin"
            media = object_path + "?alt=media"

            def blob_count():
                return sum(p.is_file() and p.stat().st_size == len(LARGE) for p in spool.rglob("*"))

            if budget == 24:
                addr = urlparse("http://" + storage)
                with socket.create_connection((addr.hostname, addr.port), timeout=10) as stalled:
                    stalled.sendall((
                        f"POST {collection}?name=stalled.bin HTTP/1.1\r\nHost: {storage}\r\n"
                        f"Authorization: Bearer owner\r\nContent-Type: application/octet-stream\r\n"
                        f"Content-Length: {12 * MIB}\r\nExpect: 100-continue\r\n\r\n"
                    ).encode())
                    interim = b""
                    while b"\r\n\r\n" not in interim:
                        chunk = stalled.recv(256)
                        assert chunk, interim
                        interim += chunk
                    assert interim.startswith(b"HTTP/1.1 100 "), interim
                    refused = request(storage, "POST", collection + "?name=synthetic.bin", LARGE)
                    assert refused[0:2] == (503, "1") and blob_count() == 0, refused
                assert request(storage, "GET", collection + "/stalled.bin?alt=media")[0] == 404

            if budget == 24:
                # Place the large object's key at the split boundary of the native B-tree.
                for prefix in ("a", "z"):
                    for index in range(8):
                        assert request(storage, "POST", collection + f"?name={prefix}{index}", b"inline")[0] == 200

            status, retry, body = request(storage, "POST", collection + "?name=synthetic.bin", LARGE)
            get, _, received = request(storage, "GET", media)
            if budget == 16:
                assert status == 503 and retry == "1", (status, retry, body)
                assert b"storage upload memory budget exhausted" in body, body
                assert get == 404 and blob_count() == 0, (get, blob_count())
                small = request(storage, "POST", collection + "?name=inline.bin", b"inline")
                assert small[0] == 200 and blob_count() == 0, small
                return {"upload": status, "load": get, "retry": retry, "files": blob_count()}

            assert status == 200 and get == 200 and received == (len(LARGE), LARGE_SHA), (status, get, received)
            assert blob_count() == 1, blob_count()
            ranged = request(storage, "GET", media, extra_headers={"Range": "bytes=7-10"})
            assert ranged == (206, None, LARGE[7:11]), ranged
            snapshot = request(control, "POST", "/v1/sessions/default/snapshots",
                               b'{"name":"large"}', token=token)
            assert snapshot[0] == 200, snapshot
            overwritten = request(storage, "POST", collection + "?name=synthetic.bin", b"new inline value")
            assert overwritten[0] == 200 and request(storage, "GET", media) == (200, None, b"new inline value")
            assert blob_count() == 1  # Only the snapshot still owns the old blob.
            deleted, _, _ = request(storage, "DELETE", object_path)
            assert deleted == 204 and request(storage, "GET", media)[0] == 404
            assert blob_count() == 1, blob_count()
            restored = request(control, "POST", "/v1/sessions/default/snapshots/large:restore", b"{}", token=token)
            assert restored[0] == 200, restored
            assert request(storage, "GET", media) == (200, None, (len(LARGE), LARGE_SHA))
            assert request(storage, "DELETE", object_path)[0] == 204
            assert request(control, "DELETE", "/v1/sessions/default/snapshots/large", token=token)[0] in (200, 204)
            assert blob_count() == 0, blob_count()
            # Inline separators must still work after the attached split and release.
            for index in range(18):
                assert request(storage, "POST", collection + f"?name=zz{index:02d}", b"inline")[0] == 200
            return {"upload": status, "load": get, "delete": deleted, "sha256": LARGE_SHA, "files": blob_count()}
        finally:
            daemon.stdin.close()
            try:
                daemon.wait(timeout=8)
            except subprocess.TimeoutExpired:
                daemon.terminate()
                daemon.wait(timeout=5)


def main():
    native, rust = (Path(path).resolve() for path in sys.argv[1:3])
    source = Path(__file__).resolve().parents[2] / "verification/pict/storage-large-objects.tsv"
    with source.open(newline="") as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    for profile, budget in dict.fromkeys((case["Profile"], int(case["BudgetMiB"])) for case in cases):
        with tempfile.TemporaryDirectory(prefix="femu-large-storage-") as folder:
            root = Path(folder)
            expected = sample(rust, True, root / "rust", profile, budget)
            print(profile, budget, "reference", expected, flush=True)
            actual = sample(native, False, root / "c", profile, budget)
            assert expected == actual, (profile, budget, expected, actual)
            print(profile, budget, "native", actual, flush=True)


if __name__ == "__main__":
    main()
