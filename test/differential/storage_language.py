"""Compare optional language and encoding on GCS writes and both metadata read paths."""

import csv
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import time

from storage_copy_generation import BASE, JSON
from storage_gcs_cancel_id import request
from storage_max_object_bytes import BUCKET, launch_command


def exercise(host, index, row):
    name = f"language-{index}"
    target = f"{BASE}/o/{name}"
    payload = random.Random(index).randbytes(17)
    upload = request(host, "POST", f"/upload{BASE}/o?uploadType=media&name={name}", payload)
    assert upload[0] == 200, upload
    fields = ("contentLanguage", "contentEncoding")

    def metadata(method, path, doc=None):
        data = json.dumps(doc).encode() if doc is not None else None
        status, _, body = request(host, method, path, data, JSON)
        assert status == 200, (row, method, path, body)
        resource = json.loads(body)
        return {key: resource[key] for key in fields if key in resource}

    if row["Initial"] != "absent":
        initial = ("en", "identity") if row["Initial"] == "text" else ("", "")
        metadata("PATCH", target, dict(zip(fields, initial)))
    patch = {}
    for key, axis, value in zip(fields, ("Language", "Encoding"), ("ja", "br")):
        if row[axis] != "omitted":
            patch[key] = {"text": value, "empty": "", "null": None, "number": 3}[row[axis]]
    written = metadata(row["Verb"], target, patch)
    gcs = metadata("GET", target)
    firebase = metadata("GET", f"/v0/b/{BUCKET}/o/{name}")
    retained = metadata("PATCH", target, {"metadata": {"other": "value"}})
    assert request(host, "GET", target + "?alt=media")[2] == payload
    return written, gcs, firebase, retained


def observe(binary, reference, profile, cases):
    with tempfile.TemporaryDirectory() as directory:
        config, ready = Path(directory) / "config.json", Path(directory) / "ready.json"
        config.write_text(json.dumps({"schemaVersion": 1, "profile": profile}))
        command = launch_command(binary, config, ready, reference)
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL) as child:
            try:
                deadline = time.monotonic() + 15
                while not ready.exists():
                    if child.poll() is not None or time.monotonic() >= deadline:
                        raise AssertionError(binary)
                    time.sleep(.02)
                host = json.loads(ready.read_text())["environment"]["FIREBASE_STORAGE_EMULATOR_HOST"]
                return [exercise(host, i, row) for i, row in enumerate(cases)]
            finally:
                child.stdin.close()
                try:
                    child.wait(8)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(8)


def main():
    native, rust = [Path(arg).resolve() for arg in sys.argv[1:]]
    table = Path(__file__).resolve().parents[2] / "verification/pict/storage-language.tsv"
    with table.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    differences = []
    for profile in ("emulator", "strict"):
        cases = [row for row in rows if row["Profile"] == profile]
        expected = observe(rust, True, profile, cases)
        actual = observe(native, False, profile, cases)
        differences.extend((row, a, b) for row, a, b in zip(cases, expected, actual) if a != b)
    assert not differences, (len(differences), differences[:3])
    print(f"{len(rows)} Storage language and encoding cases match")


if __name__ == "__main__":
    main()
