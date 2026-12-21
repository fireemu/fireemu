"""Compare the Firebase encoding default without persisting it in GCS metadata."""

import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from storage_gcs_cancel_id import request
from storage_max_object_bytes import launch_command
from storage_metadata_blank import FIREBASE, GCS, JSON
from storage_metadata_type_size import start, write


def encoding(response):
    code, _, body = response
    assert code == 200, (code, body)
    obj = json.loads(body)
    return "contentEncoding" in obj, obj.get("contentEncoding")


def exercise(hosts, index, row):
    host = hosts[row["Listener"]]
    route = row["Route"]
    name = f"encoding-{index}"
    document = {"omitted": {}, "empty": {"contentEncoding": ""}, "gzip": {"contentEncoding": "gzip"}}[row["Encoding"]]
    url = None
    if route == "fbResumable":
        started, url = start(host, name, {**row, "Header": "missing"}, document, index)
        assert started[0] == 200 and url, (row, started)
    if route == "fbMedia":
        created = request(host, "POST", f"{FIREBASE}?name={name}", b"after")
    else:
        created = write(host, name, route, document, url)
    results = [encoding(created)]
    for listener in hosts.values():
        results.append(encoding(request(listener, "GET", f"{FIREBASE}/{name}")))
        results.append(encoding(request(listener, "PATCH", f"{FIREBASE}/{name}", b"{}", JSON)))
        results.append(encoding(request(listener, "GET", f"{GCS}/{name}")))
    return results


def observe(binary, reference, profile, rows):
    with tempfile.TemporaryDirectory() as directory:
        config, ready = Path(directory) / "config.json", Path(directory) / "ready.json"
        config.write_text(json.dumps({"schemaVersion": 1, "profile": profile}))
        command = launch_command(binary, config, ready, reference, "storage,firestore")
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL) as child:
            try:
                deadline = time.monotonic() + 15
                while not ready.exists():
                    if child.poll() is not None or time.monotonic() >= deadline:
                        raise AssertionError(binary)
                    time.sleep(.02)
                env = json.loads(ready.read_text())["environment"]
                dedicated = env["FIREBASE_STORAGE_EMULATOR_HOST"]
                shared = dedicated if reference else env["FIRESTORE_EMULATOR_HOST"]
                assert reference or shared != dedicated
                return [exercise({"shared": shared, "dedicated": dedicated}, i, row) for i, row in enumerate(rows)]
            finally:
                child.stdin.close()
                try:
                    child.wait(8)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(8)


def main(native, rust):
    model = Path(__file__).resolve().parents[2] / "verification/pict/storage-default-encoding.tsv"
    with model.open(newline="") as stream:
        cases = list(csv.DictReader(stream, delimiter="\t"))
    differences = []
    for profile in ("strict", "emulator"):
        rows = [row for row in cases if row["Profile"] == profile]
        assert rows
        expected = observe(rust, True, profile, rows)
        actual = observe(native, False, profile, rows)
        differences.extend((row, a, b) for row, a, b in zip(rows, expected, actual) if a != b)
    assert not differences, (len(differences), differences[:3])
    print(f"{len(cases)} Storage encoding cases matched across both listeners")


if __name__ == "__main__":
    main(*sys.argv[1:])
