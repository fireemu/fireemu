"""Compare resumable Storage across the dedicated and shared HTTP listeners."""
import csv
import http.client
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import urllib.parse

from storage_max_object_bytes import BUCKET, launch_command


def exercise(binary, reference, directory, case):
    root = pathlib.Path(directory)
    config, ready = root / "fireemu.json", root / "ready.json"
    spool = root / "spool"
    spool.mkdir()
    config.write_text(json.dumps({"schemaVersion": 1, "profile": case["Profile"], "storage": {
        "maxObjectBytes": 8192, "spillObjectBytes": 64,
    }}))
    child = subprocess.Popen(launch_command(binary, config, ready, reference, "storage,firestore"), stdin=subprocess.PIPE,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             env={**os.environ, "TMPDIR": str(spool)})
    try:
        deadline = time.monotonic() + 10
        while not ready.exists() and time.monotonic() < deadline:
            if child.poll() is not None:
                raise AssertionError(child.returncode)
            time.sleep(.02)
        environment = json.loads(ready.read_text())["environment"]
        dedicated = environment["FIREBASE_STORAGE_EMULATOR_HOST"]
        shared = dedicated if reference else environment["FIRESTORE_EMULATOR_HOST"]
        hosts = {"dedicated": dedicated, "shared": shared}

        def request(where, method, path, data=None, headers=None, *, streamed=False):
            connections = http.client.HTTPConnection(hosts[where], timeout=5)
            try:
                content = {"Authorization": "Bearer owner", "Content-Type": "application/json", **(headers or {})}
                if streamed:
                    data = iter((data[:20], data[20:]))
                connections.request(method, path, data, content, encode_chunked=streamed)
                reply = connections.getresponse()
                return reply.status, reply.headers, reply.read()
            finally:
                connections.close()

        def file_lengths():
            return sorted(p.stat().st_size for p in spool.rglob("*")
                          if p.name.startswith(("spill-", "femu-storage-blob.")) and p.is_file())

        first = case["Start"]
        middle = case["Continue"]
        last = "shared" if middle == "dedicated" else "dedicated"
        fb = case["Dialect"] == "firebase"
        coll = f"/v0/b/{BUCKET}/o" if fb else f"/storage/v1/b/{BUCKET}/o"
        if fb:
            start = request(first, "POST", coll + "?name=cross.bin", b"{}", {
                "x-goog-upload-protocol": "resumable", "x-goog-upload-command": "start"})
            location = start[1].get("x-goog-upload-url")
        else:
            start = request(first, "POST", "/upload" + coll + "?uploadType=resumable&name=cross.bin", b"{}")
            location = start[1].get("location")
        assert start[0] == 200 and location is not None, (start[0], start[2])
        address = urllib.parse.urlsplit(location)
        session = f"{address.path}?{address.query}"
        accepted = b"a" * 131072 + b"b" * 131072
        if fb:
            appended = request(middle, "POST", session, accepted, {
                "x-goog-upload-command": "upload", "x-goog-upload-offset": "0"},
                streamed=case["Framing"] == "chunked")
            query = request(last, "POST", session, b"", {"x-goog-upload-command": "query"})
            progress = query[1].get("x-goog-upload-size-received")
        else:
            appended = request(middle, "PUT", session, accepted, {"Content-Range": "bytes 0-262143/*"},
                               streamed=case["Framing"] == "chunked")
            query = request(last, "PUT", session, b"", {"Content-Range": "bytes */*"})
            progress = query[1].get("range")
        before = file_lengths()
        metadata = []
        if case["End"] == "cancel":
            if fb:
                completed = request(middle, "POST", session, b"", {"x-goog-upload-command": "cancel"})
            else:
                completed = request(middle, "DELETE", session)
        else:
            if fb:
                completed = request(last, "POST", session, b"z", {
                    "x-goog-upload-command": "upload, finalize", "x-goog-upload-offset": str(len(accepted))})
            else:
                completed = request(last, "PUT", session, b"z",
                                    {"Content-Range": f"bytes {len(accepted)}-{len(accepted)}/{len(accepted) + 1}"})
            if completed[0] == 200:
                obj = json.loads(completed[2])
                metadata = [obj["size"], obj.get("md5Hash"), obj.get("crc32c")]
        after = file_lengths()
        fetched = [request(where, "GET", coll + "/cross.bin?alt=media") for where in ("dedicated", "shared")]
        readback = [(code, body == accepted + b"z") for code, _, body in fetched]
        if completed[0] == 200 and case["End"] == "finalize":
            request("shared", "DELETE", coll + "/cross.bin")
        return appended[0], query[0], progress, before, completed[0], metadata, after, readback, file_lengths()
    finally:
        child.stdin.close()
        try:
            child.wait(8)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(8)


def main():
    native, reference = [pathlib.Path(arg).resolve() for arg in sys.argv[1:]]
    table = pathlib.Path(__file__).resolve().parents[2] / "verification/pict/storage-resumable-spill-shared.tsv"
    with table.open(newline="") as stream:
        cases = list(csv.DictReader(stream, delimiter="\t"))
    differences = []
    for case in cases:
        with tempfile.TemporaryDirectory() as left, tempfile.TemporaryDirectory() as right:
            expected = exercise(reference, True, left, case)
            actual = exercise(native, False, right, case)
        if expected != actual:
            differences.append((case, expected, actual))
    assert not differences, differences
    print(f"{len(cases)} cross-listener Storage resumable cases match")


if __name__ == "__main__":
    main()
