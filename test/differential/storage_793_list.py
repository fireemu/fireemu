"""Compare marker generations and prefixes across GCS listing pages."""

import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote

from storage_gcs_cancel_id import request
from storage_max_object_bytes import BUCKET, launch_command

BASE = f"/storage/v1/b/{BUCKET}"


def observe(binary, reference, profile, rows):
    with tempfile.TemporaryDirectory() as directory:
        config, ready = Path(directory) / "config.json", Path(directory) / "ready.json"
        config.write_text(json.dumps({"schemaVersion": 1, "profile": profile}))
        with subprocess.Popen(launch_command(binary, config, ready, reference), stdin=subprocess.PIPE, stdout=subprocess.DEVNULL) as child:
            try:
                deadline = time.monotonic() + 15
                while not ready.exists():
                    assert child.poll() is None and time.monotonic() < deadline
                    time.sleep(.02)
                host = json.loads(ready.read_text())["environment"]["FIREBASE_STORAGE_EMULATOR_HOST"]
                assert request(host, "PATCH", BASE, b'{"versioning":{"enabled":true}}', {"Content-Type": "application/json"})[0] == 200
                results = []
                for i, row in enumerate(rows):
                    prefix = f"case{i}/"
                    generations = {}
                    def upload(name):
                        status, _, body = request(host, "POST", f"/upload{BASE}/o?uploadType=media&name={quote(name, safe='')}", b"x")
                        assert status == 200, body
                        generations[json.loads(body)["generation"]] = len(generations)
                    for _ in range({"none": 0, "one": 1, "two": 2}[row["Markers"]]):
                        upload(prefix + "dir/")
                    upload(prefix + "dir/child")
                    upload(prefix + "z")
                    query = f"prefix={quote(prefix, safe='')}&delimiter=%2F&versions={'true' if row['Versions'] == 'yes' else 'false'}&includeTrailingDelimiter={'true' if row['Trailing'] == 'yes' else 'false'}&maxResults={1 if row['Page'] == 'one' else 1000}"
                    pages, token = [], None
                    for _ in range(10):
                        status, _, body = request(host, "GET", f"{BASE}/o?{query}" + (f"&pageToken={quote(token, safe='')}" if token else ""))
                        assert status == 200, body
                        page = json.loads(body)
                        pages.append((page.get("prefixes", []), [(o["name"], generations[o["generation"]]) for o in page.get("items", [])]))
                        token = page.get("nextPageToken")
                        if not token:
                            break
                    else:
                        raise AssertionError("listing did not terminate")
                    results.append(pages)
                return results
            finally:
                child.stdin.close()
                try:
                    child.wait(8)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(8)


def main():
    native, rust = [Path(arg).resolve() for arg in sys.argv[1:]]
    table = Path(__file__).resolve().parents[2] / "verification/pict/storage-793-list.tsv"
    with table.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    for profile in ("emulator", "strict"):
        selected = [row for row in rows if row["Profile"] == profile]
        expected, actual = observe(rust, True, profile, selected), observe(native, False, profile, selected)
        assert expected == actual, [(row, left, right) for row, left, right in zip(selected, expected, actual) if left != right]
    print(f"{len(rows)} GCS listing cases match")


if __name__ == "__main__":
    main()
