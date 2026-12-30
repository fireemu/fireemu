"""Compare cancellation IDs and ordinary DELETE through both Storage listeners."""
import csv
import http.client
import json
import pathlib
import subprocess
import sys
import tempfile
import time
import urllib.parse

from storage_max_object_bytes import BUCKET, launch_command


def request(host, method, path, data=None, headers=None):
    owned = not isinstance(host, http.client.HTTPConnection)
    conn = http.client.HTTPConnection(host, timeout=5) if owned else host
    try:
        conn.request(method, path, data, {
            "Authorization": "Bearer owner", "Content-Type": "application/octet-stream", **(headers or {}),
        })
        response = conn.getresponse()
        return response.status, response.headers, response.read()
    finally:
        if owned:
            conn.close()


def exercise(binary, reference, directory, case):
    root = pathlib.Path(directory)
    config, ready = root / "config.json", root / "ready.json"
    storage = {"spillObjectBytes": 64} if case["Spill"] == "on" else {}
    config.write_text(json.dumps({"schemaVersion": 1, "profile": case["Profile"], "storage": storage}))
    child = subprocess.Popen(launch_command(binary, config, ready, reference, "storage,firestore"), stdin=subprocess.PIPE,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 10
        while not ready.exists():
            if child.poll() is not None or time.monotonic() >= deadline:
                raise AssertionError(binary)
            time.sleep(.02)
        environment = json.loads(ready.read_text())["environment"]
        dedicated = environment["FIREBASE_STORAGE_EMULATOR_HOST"]
        shared = dedicated if reference else environment["FIRESTORE_EMULATOR_HOST"]
        listener = dedicated if case["Listener"] == "dedicated" else shared
        # Initiate on the other listener, including an inline session created through the shared path.
        creator = shared if case["Listener"] == "dedicated" else dedicated
        coll = f"/storage/v1/b/{BUCKET}/o"
        upload = "/upload" + coll
        payload = b"before" * 12
        assert request(dedicated, "POST", upload + "?uploadType=media&name=object", payload)[0] == 200
        start = request(creator, "POST", upload + "?uploadType=resumable&name=object", b"{}",
                        {"Content-Type": "application/json"})
        assert start[0] == 200, (case, start[0], start[2])
        address = urllib.parse.urlsplit(start[1]["Location"])
        active = urllib.parse.parse_qs(address.query)["upload_id"][0]
        session = f"{address.path}?{address.query}"
        assert request(dedicated, "PUT", session, b"x" * 262144, {"Content-Range": "bytes 0-262143/*"})[0] == 308
        query = {"missing": "", "empty": "?upload_id=", "unknown": "?upload_id=unknown",
                 "active": "?upload_id=" + urllib.parse.quote(active)}[case["Id"]]
        path = (upload if case["Target"] == "upload" else coll + "/object") + query
        removed = request(listener, "DELETE", path)
        progress = request(dedicated, "PUT", session, b"", {"Content-Range": "bytes */*"})
        readback = request(dedicated, "GET", coll + "/object?alt=media")
        return (removed[0], removed[2]), (progress[0], progress[1].get("Range")), (readback[0], readback[2] == payload)
    finally:
        child.stdin.close()
        try:
            child.wait(8)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(8)


def main():
    native, rust = [pathlib.Path(arg).resolve() for arg in sys.argv[1:]]
    table = pathlib.Path(__file__).resolve().parents[2] / "verification/pict/storage-gcs-cancel-id.tsv"
    with table.open(newline="") as stream:
        cases = list(csv.DictReader(stream, delimiter="\t"))
    differences = []
    for case in cases:
        with tempfile.TemporaryDirectory() as left, tempfile.TemporaryDirectory() as right:
            expected = exercise(rust, True, left, case)
            actual = exercise(native, False, right, case)
        if expected != actual:
            differences.append((case, expected, actual))
    assert not differences, differences
    print(f"{len(cases)} Storage DELETE and cancellation cases match")


if __name__ == "__main__":
    main()
