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


def request(address, method, route, payload=None, token="owner", extra_headers=None, response_headers=None):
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
                if not line or time.monotonic() >= deadline:
                    raise AssertionError(line)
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
        if response_headers is not None:
            response_headers.update((key.lower(), value) for key, value in response.getheaders())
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
    if not ready.exists():
        raise AssertionError(log.read_text())
    return json.loads(ready.read_text())


def sample(binary, reference, root, profile, budget, listener):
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
            "--only", "storage,firestore", "--storage-port", "0", "--http-port", "0", "--firestore-port", "0",
            "--ui-port", "0", "--ready-file", str(ready), "--owner-stdin"]
    if reference:
        args += ["--eventarc-port", "0", "--auth-port", "0", "--hub-port", "0", "--logging-port", "0"]
    with log.open("wb") as logs:
        daemon = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=logs, stderr=logs, cwd=root,
                                  env={**os.environ, "TMPDIR": str(spool)})
        try:
            desc = wait_ready(daemon, ready, log)
            storage = desc["environment"]["FIREBASE_STORAGE_EMULATOR_HOST"]
            shared = storage if reference else desc["environment"]["FIRESTORE_EMULATOR_HOST"]
            upload = shared if listener == "shared" else storage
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

            status, retry, body = request(upload, "POST", collection + "?name=synthetic.bin", LARGE)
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
            for endpoint in dict.fromkeys((storage, shared)):
                assert request(endpoint, "GET", media) == (200, None, (len(LARGE), LARGE_SHA))
                for range_header, offset, expected in (
                    ("bytes=7-10", 7, LARGE[7:11]), ("bytes=-7", len(LARGE) - 7, LARGE[-7:]),
                ):
                    headers = {}
                    ranged = request(endpoint, "GET", media, extra_headers={"Range": range_header},
                                     response_headers=headers)
                    assert ranged == (206, None, expected), ranged
                    assert headers["content-range"] == f"bytes {offset}-{offset + len(expected) - 1}/{len(LARGE)}"
                ranges = request(endpoint, "GET", media, extra_headers={"Range": f"bytes={len(LARGE)}-"})
                assert ranges[0] == (416 if profile == "strict" else 200), ranges
            if not reference:
                # The next pipelined request retains the default limit even while the large response is queued.
                host = urlparse("http://" + shared)
                with socket.create_connection((host.hostname, host.port), timeout=10) as sock:
                    sock.sendall((
                        f"GET {media} HTTP/1.1\r\nHost: {shared}\r\nAuthorization: Bearer owner\r\n\r\n"
                        f"GET /v1/projects/{PROJECT}/databases/(default)/documents/items/missing HTTP/1.1\r\n"
                        f"Host: {shared}\r\nAuthorization: Bearer owner\r\nConnection: close\r\n\r\n"
                    ).encode())
                    with sock.makefile("rb") as stream:
                        assert stream.readline().startswith(b"HTTP/1.1 200 ")
                        for line in iter(stream.readline, b"\r\n"):
                            assert line
                        assert hashlib.sha256(stream.read(len(LARGE))).hexdigest() == LARGE_SHA
                        assert stream.readline().startswith(b"HTTP/1.1 404 ")
                # A partial media response must not read bytes outside its requested window.
                blob = next(p for p in spool.rglob("*") if p.is_file() and p.stat().st_size == len(LARGE))
                with blob.open("r+b") as file:
                    file.truncate(64)
                    try:
                        part = request(shared, "GET", media, extra_headers={"Range": "bytes=7-10"})
                        assert part == (206, None, LARGE[7:11]), part
                    finally:
                        file.seek(64)
                        file.write(LARGE[64:])
            updated = request(shared, "PATCH", object_path, b'{"contentType":"application/custom"}',
                              extra_headers={"Content-Type": "application/json"})
            assert updated[0] == 200, updated
            for endpoint in dict.fromkeys((storage, shared)):
                headers = {}
                assert request(endpoint, "GET", media, response_headers=headers) == (200, None, (len(LARGE), LARGE_SHA))
                assert headers["content-type"] == "application/custom", headers
            snapshot = request(control, "POST", "/v1/sessions/default/snapshots",
                               b'{"name":"large"}', token=token)
            assert snapshot[0] == 200, snapshot
            overwritten = request(upload, "PUT", object_path, b"new inline value")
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
            if profile == "strict":
                bucket_path = f"/storage/v1/b/{PROJECT}.appspot.com"
                assert request(storage, "PATCH", bucket_path, b'{"versioning":{"enabled":true}}',
                               extra_headers={"Content-Type": "application/json"})[0] == 200
                upload_path = f"/upload{bucket_path}/o?uploadType=media&name=versioned.bin"
                code, _, created = request(upload, "POST", upload_path, LARGE)
                assert code == 200, created
                generation = json.loads(created)["generation"]
                assert request(upload, "POST", upload_path, b"new version")[0] == 200
                version = bucket_path + f"/o/versioned.bin?generation={generation}"
                metadata = request(shared, "PATCH", version, b'{"contentType":"application/archived"}',
                                   extra_headers={"Content-Type": "application/json"})
                assert metadata[0] == 200, metadata
                assert json.loads(metadata[2])["generation"] == generation
                for endpoint in dict.fromkeys((storage, shared)):
                    headers = {}
                    assert request(endpoint, "GET", version + "&alt=media", response_headers=headers) == (
                        200, None, (len(LARGE), LARGE_SHA))
                    assert headers["content-type"] == "application/archived", headers
                assert request(shared, "DELETE", version)[0] == 204
                assert blob_count() == 0, blob_count()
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
    for profile, budget, listener in dict.fromkeys(
        (case["Profile"], int(case["BudgetMiB"]), case["Listener"]) for case in cases
    ):
        with tempfile.TemporaryDirectory(prefix="femu-large-storage-") as folder:
            root = Path(folder)
            expected = sample(rust, True, root / "rust", profile, budget, listener)
            print(profile, budget, listener, "reference", expected, flush=True)
            actual = sample(native, False, root / "c", profile, budget, listener)
            assert expected == actual, (profile, budget, expected, actual)
            print(profile, budget, listener, "native", actual, flush=True)


if __name__ == "__main__":
    main()
