"""Compare incremental Storage request reservations and release on loopback."""
import csv
import http.client
import json
import pathlib
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse

from storage_max_object_bytes import BUCKET, launch_command

MIB = 1024 * 1024
PART = b"a" * (MIB // 2)
SECOND = b"b" * (MIB // 2)
COLLECTION = f"/v0/b/{BUCKET}/o"


def status(response):
    return response.status, response.getheader("Retry-After"), response.read()


def exercise(binary, config, reference, profile, rows):
    config.write_text(json.dumps({"schemaVersion": 1, "profile": profile, "storage": {
        "maxObjectBytes": 2 * MIB, "bufferedBodyBudgetBytes": 3 * MIB // 2,
    }}))
    ready = config.parent / "ready.json"
    ready.unlink(missing_ok=True)
    child = subprocess.Popen(launch_command(binary, config, ready, reference), stdin=subprocess.PIPE,
                             stdout=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 20
        while not ready.exists() and time.monotonic() < deadline:
            if child.poll() is not None:
                raise AssertionError(child.returncode)
            time.sleep(.02)
        address = json.loads(ready.read_text())["environment"]["FIREBASE_STORAGE_EMULATOR_HOST"]
        peer = urllib.parse.urlsplit("http://" + address)
        headers = {"Authorization": "Bearer owner", "Content-Type": "application/octet-stream"}

        def fetch(name):
            conn = http.client.HTTPConnection(address, timeout=5)
            try:
                conn.request("GET", f"{COLLECTION}/{name}?alt=media", headers=headers)
                answer = status(conn.getresponse())
                return answer[0], answer[2] if answer[0] == 200 else b""
            finally:
                conn.close()

        def upload(name):
            conn = http.client.HTTPConnection(address, timeout=5)
            try:
                conn.putrequest("POST", f"{COLLECTION}?name={name}")
                for key, value in headers.items():
                    conn.putheader(key, value)
                conn.putheader("Content-Length", str(len(SECOND)))
                conn.putheader("Expect", "100-continue")
                conn.endheaders()
                deadline = time.monotonic() + 5
                while True:
                    preview = conn.sock.recv(4096, socket.MSG_PEEK)
                    if b"\r\n\r\n" in preview:
                        break
                    if not preview or time.monotonic() >= deadline:
                        raise AssertionError("Missing or late response preview")
                    time.sleep(.01)
                if preview.startswith(b"HTTP/1.1 100 "):
                    remaining = preview.index(b"\r\n\r\n") + 4
                    while remaining:
                        chunk = conn.sock.recv(remaining)
                        assert chunk
                        remaining -= len(chunk)
                    conn.send(SECOND)
                response = conn.getresponse()
                code, retry, body = status(response)
                return code, retry, body if code == 503 else b""
            finally:
                conn.close()

        outputs = []
        for row in rows:
            framing, release = row["Framing"], row["Release"]
            first = f"first-{framing}-{release}"
            second = f"second-{framing}-{release}"
            stalled = socket.create_connection((peer.hostname, peer.port), timeout=5)
            with stalled:
                stalled.sendall((f"POST {COLLECTION}?name={first} HTTP/1.1\r\nHost: {address}\r\n"
                                 "Authorization: Bearer owner\r\nContent-Type: application/octet-stream\r\n"
                                 "Transfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n").encode())
                interim = b""
                while not interim.endswith(b"\r\n\r\n"):
                    data = stalled.recv(512)
                    assert data, interim
                    interim += data
                assert interim.startswith(b"HTTP/1.1 100 "), interim
                if framing == "chunk_boundary":
                    stalled.sendall(f"{len(PART):x}\r\n".encode() + PART + b"\r\n")
                    tail = b"0\r\n\r\n"
                    content = PART
                elif framing == "chunk_partial":
                    stalled.sendall(f"{2 * len(PART):x}\r\n".encode() + PART)
                    tail = PART + b"\r\n0\r\n\r\n"
                    content = PART + PART
                else:
                    tail = b"0\r\n\r\n"
                    content = b""
                # Give the first connection time to drain its burst while it still waits for the tail.
                time.sleep(.08)
                refused_or_accepted = upload(second)
                before_finishing = fetch(second)[0]
                if release == "finish":
                    stalled.sendall(tail)
                    done = http.client.HTTPResponse(stalled)
                    done.begin()
                    assert status(done)[0] == 200
                elif release == "refuse":
                    extra = b"a" * (3 * MIB // 4)
                    stalled.sendall(PART + b"\r\n" + f"{len(extra):x}\r\n".encode() + extra)
                    refused = http.client.HTTPResponse(stalled)
                    refused.begin()
                    assert status(refused) == (503, "1", b"storage upload memory budget exhausted")
                else:
                    stalled.shutdown(socket.SHUT_WR)
                    # Seeing connection close ensures its in-progress body has been released.
                    while stalled.recv(4096):
                        pass
                retried = upload(second)
                first_object = fetch(first)
                second_object = fetch(second)
                outputs.append((row, refused_or_accepted, before_finishing, retried,
                                first_object[0], first_object[1] == content,
                                second_object[0], second_object[1] == SECOND))
        return outputs
    finally:
        child.stdin.close()
        try:
            child.wait(8)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(8)


def main():
    native, reference = [pathlib.Path(arg).resolve() for arg in sys.argv[1:]]
    table = pathlib.Path(__file__).resolve().parents[2] / "verification/pict/storage-body-budget-progress.tsv"
    with table.open(newline="") as stream, tempfile.TemporaryDirectory() as directory:
        rows = list(csv.DictReader(stream, delimiter="\t"))
        failures = []
        for profile in ("strict", "emulator"):
            selected = [row for row in rows if row["Profile"] == profile]
            config = pathlib.Path(directory, "fireemu.json")
            rust = exercise(reference, config, True, profile, selected)
            c = exercise(native, config, False, profile, selected)
            failures.extend((want, got) for want, got in zip(rust, c) if want != got)
        assert not failures, failures
        print(f"{len(rows)} concurrent Storage body-budget cases match")


if __name__ == "__main__":
    main()
