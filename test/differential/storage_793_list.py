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
                def upload(name):
                    status, _, body = request(host, "POST", f"/upload{BASE}/o?uploadType=media&name={quote(name, safe='')}", b"x")
                    assert status == 200, body
                    generations[json.loads(body)["generation"]] = len(generations)

                def read_page(query, token=None):
                    path = f"{BASE}/o?{query}"
                    if token:
                        path += f"&pageToken={quote(token, safe='')}"
                    status, _, body = request(host, "GET", path)
                    assert status == 200, body
                    page = json.loads(body)
                    token = page.get("nextPageToken")
                    cursor = token
                    if token and token.startswith("i:"):
                        _, generation, name = token.split(":", 2)
                        cursor = ("i", generations[generation], name)
                    items = [(obj["name"], generations[obj["generation"]]) for obj in page.get("items", [])]
                    return (page.get("prefixes", []), items, cursor), token

                results = []
                generations = {}
                for i, row in enumerate(rows):
                    prefix = f"case{i}/"
                    if row["Leading"] == "yes":
                        upload(prefix + "a")
                    for _ in range({"none": 0, "one": 1, "two": 2}[row["Markers"]]):
                        upload(prefix + "dir/")
                    upload(prefix + "dir/child")
                    upload(prefix + "z")
                    query = f"prefix={quote(prefix, safe='')}&delimiter=%2F&versions={'true' if row['Versions'] == 'yes' else 'false'}&includeTrailingDelimiter={'true' if row['Trailing'] == 'yes' else 'false'}&maxResults={1 if row['Page'] == 'one' else 1000}"
                    if row["Filter"] == "offset":
                        query += "&startOffset=" + quote(prefix + "dir/child", safe="")
                    elif row["Filter"] == "glob":
                        query += "&matchGlob=" + quote(prefix + "{a,dir/child,z}", safe="")
                    pages, token = [], None
                    for _ in range(10):
                        page, token = read_page(query, token)
                        pages.append(page)
                        if not token:
                            break
                    else:
                        raise AssertionError("listing did not terminate")
                    results.append(pages)
                if profile == "strict":
                    changes = (("ab/", "xy", "/"), ("ab/dir/", "xy", "/dir/"), ("ab/", "é", "/"),
                               ("aé/", "xy", "/"), ("é/", "字字", "/"), ("ab/", "xyz", "/"))
                    for i, (old, new, suffix) in enumerate(changes):
                        base = f"switch{i}/"
                        upload(base + "a")
                        upload(base + old)
                        upload(base + new + suffix + "child")
                        query = "versions=true&maxResults=1&prefix="
                        first, token = read_page(query + quote(base, safe=""))
                        assert token and token.startswith("i:") and token.endswith(":" + base + old), first
                        for trailing in ("true", "false"):
                            next_query = query + quote(base + new, safe="") + "&delimiter=%2F&includeTrailingDelimiter=" + trailing
                            second, _ = read_page(next_query, token)
                            results.append((first, second))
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
        assert len(expected) == len(actual)
        for i, (left, right) in enumerate(zip(expected, actual)):
            assert left == right, (profile, selected[i] if i < len(selected) else f"changed query {i - len(selected)}", left, right)
    print(f"{len(rows)} GCS listing cases and 12 cursor changes match")


if __name__ == "__main__":
    main()
