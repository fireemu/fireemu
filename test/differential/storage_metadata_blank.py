"""Compare object metadata admission and readback through the public Storage listener."""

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

GCS = f"/storage/v1/b/{BUCKET}/o"
FIREBASE = f"/v0/b/{BUCKET}/o"
JSON = {"Content-Type": "application/json"}


def exercise(host, index, case):
    name = f"blank-{index}"
    target = GCS + "/" + name
    present = case["State"] == "present"
    if present:
        created = request(host, "POST", f"/upload{GCS}?uploadType=media&name={name}", b"original")
        assert created[0] == 200, created
        initial = b'{"cacheControl":"no-cache","metadata":{"old":"value"}}'
        assert request(host, "PATCH", target, initial, JSON)[0] == 200
        before = json.loads(request(host, "GET", target)[2])

    generator = random.Random(index)
    inputs = {"space": b" ", "empty": b"", "object": b' \t{"cacheControl":"public"}\n', "tab": b"\t",
              "cr": b"\r", "lf": b"\n", "mixed": b" \r\n\t \n\t ", "atLimit": b" " * 65536,
              "aboveLimit": b" " * 65537, "random": bytes(generator.choices(b" \t\r\n", k=generator.randrange(1, 513)))}
    # Copy accepts an absent override, including an all-space body. It uses the optional parser shared with uploads.
    if present and case["Body"] in ("space", "tab", "object"):
        destination = f"{target}/copyTo/b/{BUCKET}/o/copy-{index}"
        copied, _, data = request(host, "POST", destination, inputs[case["Body"]], JSON)
        assert copied == 200, (case, data)
        assert json.loads(data)["cacheControl"] == ("public" if case["Body"] == "object" else "no-cache")

    path = FIREBASE + "/" + name if case["Route"] == "firebase" else target
    verb = "PUT" if case["Route"] == "put" else "PATCH"
    status, headers, body = request(host, verb, path, inputs[case["Body"]], JSON)
    read_status, _, data = request(host, "GET", target)
    if present:
        assert read_status == 200, (case, data)
        after = json.loads(data)
        assert request(host, "GET", target + "?alt=media")[2] == b"original"
        assert before["generation"] == after["generation"]
        if status == 200:
            assert int(after["metageneration"]) == int(before["metageneration"]) + 1
            default = None if verb == "PUT" else "no-cache"
            assert after.get("cacheControl") == ("public" if case["Body"] == "object" else default)
        else:
            assert before == after, (case, before, after)
    else:
        assert read_status == 404, (case, data)
    return status, (headers.get("Content-Type"), body) if status == 400 else None


def observe(binary, reference, profile, cases, run, config_extra=None):
    with tempfile.TemporaryDirectory() as directory:
        config, ready = Path(directory) / "config.json", Path(directory) / "ready.json"
        config.write_text(json.dumps({"schemaVersion": 1, "profile": profile, **(config_extra or {})}))
        with subprocess.Popen(launch_command(binary, config, ready, reference), stdin=subprocess.PIPE,
                              stdout=subprocess.DEVNULL) as child:
            try:
                deadline = time.monotonic() + 15
                while not ready.exists():
                    if child.poll() is not None or time.monotonic() >= deadline:
                        raise AssertionError(binary)
                    time.sleep(.02)
                host = json.loads(ready.read_text())["environment"]["FIREBASE_STORAGE_EMULATOR_HOST"]
                return [run(host, i, case) for i, case in enumerate(cases)]
            finally:
                child.stdin.close()
                try:
                    child.wait(8)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(8)


def compare(model, run):
    native, rust = [Path(arg).resolve() for arg in sys.argv[1:]]
    table = Path(__file__).resolve().parents[2] / "verification" / "pict" / f"{model}.tsv"
    with table.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    differences = []
    for profile in ("emulator", "strict"):
        cases = [row for row in rows if row["Profile"] == profile]
        expected = observe(rust, True, profile, cases, run)
        actual = observe(native, False, profile, cases, run)
        differences.extend((row, left, right) for row, left, right in zip(cases, expected, actual) if left != right)
    if differences:
        for difference in differences[:4]:
            print(difference, file=sys.stderr)
        sys.exit(f"{model}: {len(differences)} differences in {len(rows)} cases")
    print(f"{model}: {len(rows)} public Storage cases matched")


if __name__ == "__main__":
    compare("storage-metadata-blank", exercise)
