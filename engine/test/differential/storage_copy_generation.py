"""Compare GCS copy and rewrite generation selection and optional metadata through the public Storage listener."""

import csv
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import time

from storage_gcs_cancel_id import request
from storage_max_object_bytes import BUCKET, launch_command


BASE = f"/storage/v1/b/{BUCKET}"
JSON = {"Content-Type": "application/json"}


def exercise(host, index, case):
    source = f"source-{index}"
    destination = source if case["Destination"] == "same" else f"copy-{index}"

    def upload(payload):
        status, _, body = request(host, "POST", f"/upload{BASE}/o?uploadType=media&name={source}", payload)
        assert status == 200, (case, body)
        return json.loads(body)["generation"]

    def media(name, query=""):
        status, _, body = request(host, "GET", f"{BASE}/o/{name}?alt=media{query}")
        return status, body

    old, latest = upload(b"old"), upload(b"latest")
    assert old != latest
    if case["Source"] == "deleted":
        assert request(host, "DELETE", f"{BASE}/o/{source}")[0] == 204
    missing = str(random.Random(index).randrange(1 << 63, (1 << 64) - 1))
    assert missing not in (old, latest)
    value = {"omitted": None, "old": old, "latest": latest, "missing": missing, "empty": "", "negative": "-1",
             "overflow": str(1 << 64), "maximum": str((1 << 64) - 1), "plus": "%2B" + old,
             "repeated": f"{latest}&other=x&source%47eneration={old}", "lastEmpty": f"{old}&sourceGeneration=",
             "tail": "-1&" + "other=x&" * 32 + f"sourceGeneration={old}",
             "quoted": "%22%5C%09%0A%00", "text": "bad"}[case["Selector"]]
    query = "" if value is None else f"?sourceGeneration={value}"
    path = f"{BASE}/o/{source}/{case['Verb']}/b/{BUCKET}/o/{destination}{query}"
    status, _, body = request(host, "POST", path, b"{}", JSON)
    response = json.loads(body)
    if status == 200:
        resource = response.get("resource", response)
        generation = resource["generation"]
        shape = {k: response.get(k) for k in ("kind", "done", "objectSize", "totalBytesRewritten")}
        shape.update({k: resource.get(k) for k in ("name", "size", "owner", "timeDeleted")})
        shape["fresh"] = generation not in (old, latest)
    else:
        shape = response
    readback = (media(destination), media(source, f"&generation={old}"), media(source, f"&generation={latest}"))
    return status, shape, readback


def exercise_headers(host, index, case):
    source = f"headers-{index}"
    destination = f"result-{index}"
    payload = random.Random(index).randbytes(12)
    created = request(host, "POST", f"/upload{BASE}/o?uploadType=media&name={source}", payload)
    assert created[0] == 200, (case, created)
    if case["Source"] == "populated":
        initial = b'{"contentDisposition":"inline","cacheControl":"private"}'
        assert request(host, "PATCH", f"{BASE}/o/{source}", initial, JSON)[0] == 200
    elif case["Source"] == "empty":
        initial = b'{"contentDisposition":"","cacheControl":""}'
        path = f"{BASE}/o/{source}/copyTo/b/{BUCKET}/o/empty-{index}"
        assert request(host, "POST", path, initial, JSON)[0] == 200
        source = f"empty-{index}"

    def fields(resource):
        return {key: resource[key] for key in ("contentDisposition", "cacheControl") if key in resource}

    patch = {}
    for key, axis, text in (("contentDisposition", "Disposition", "attachment"), ("cacheControl", "Cache", "no-cache")):
        if case[axis] != "omitted":
            patch[key] = {"empty": "", "null": None, "text": text}[case[axis]]
    path = f"{BASE}/o/{source}/{case['Verb']}/b/{BUCKET}/o/{destination}"
    status, _, body = request(host, "POST", path, json.dumps(patch).encode(), JSON)
    assert status == 200, (case, body)
    result = json.loads(body)
    resource = result["resource"] if case["Verb"] == "rewriteTo" else result
    target = f"{BASE}/o/{destination}"
    status, _, body = request(host, "GET", target)
    assert status == 200, (case, body)
    stored = json.loads(body)
    assert stored["generation"] == resource["generation"]
    assert request(host, "GET", target + "?alt=media")[2] == payload
    return fields(resource), fields(stored)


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
                setup = request(host, "PATCH", BASE, b'{"versioning":{"enabled":true}}', JSON)
                assert setup[0] == 200, setup
                return [exercise_headers(host, i, case) if "Disposition" in case else exercise(host, i, case)
                        for i, case in enumerate(cases)]
            finally:
                child.stdin.close()
                try:
                    child.wait(8)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(8)


def main():
    native, rust = [Path(arg).resolve() for arg in sys.argv[1:]]
    table = Path(__file__).resolve().parents[2] / "verification/pict/storage-copy-generation.tsv"
    with table.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    with table.with_name("storage-copy-empty.tsv").open(newline="") as stream:
        headers = list(csv.DictReader(stream, delimiter="\t"))
    differences = []
    for profile in ("emulator", "strict"):
        cases = [row for row in rows + headers if row["Profile"] == profile]
        expected = observe(rust, True, profile, cases)
        actual = observe(native, False, profile, cases)
        assert len(expected) == len(actual) == len(cases)
        differences.extend((case, left, right) for case, left, right in zip(cases, expected, actual) if left != right)
    assert not differences, (len(differences), differences)
    print(f"{len(rows)} Storage generation selection and {len(headers)} header cases match")


if __name__ == "__main__":
    main()
