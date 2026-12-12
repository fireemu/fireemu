"""Compare GCS marker generations and Firebase page boundaries."""

import csv
import json
import random
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote, urlencode

from storage_gcs_cancel_id import request
from storage_max_object_bytes import BUCKET, launch_command

BASE = f"/storage/v1/b/{BUCKET}"


def list_query_cases(host, bucket, cases):
    pages = []
    for row in cases:
        firebase = row["API"] == "firebase"
        base = "/v0" if firebase else "/storage/v1"
        token = "bC9h" if firebase else "l%2Fb"
        query = {
            "plus": "maxResults=%2B1&prefix=l/",
            "size": "maxResults=x&maxResults=%2B1&prefix=l/",
            "token": f"prefix=l/&pageToken=*&pageToken={token}",
            "prefix": "prefix=dirs/&prefix=l/",
            "delimiter": "prefix=l/&delimiter=b&delimiter=/",
            "badUtf8": "prefix=%FF+/",
            "malformed": "prefix=%ZZ+/",
            "emptyToken": f"prefix=l/&pageToken={token}&pageToken=",
            "zero": "prefix=l/&maxResults=1&maxResults=%2B0&delimiter=/",
            "encodedKey": "prefix=l/&maxResults=3&%6DaxResults=1",
            "versions": "prefix=l/&versions=true&versions=false&pageToken=l%2Fb",
            "filters": "prefix=l/&startOffset=z&startOffset=l/b&endOffset=a&endOffset=l/d&matchGlob=none&matchGlob=l/*&includeTrailingDelimiter=true&includeTrailingDelimiter=false",
        }[row["Query"]]
        count = {"none": 0, "edge": 31, "beyond": 32}[row["Noise"]]
        noise = "".join(f"q{i}=&" for i in range(count))
        status, _, body = request(host, "GET", f"{base}/b/{bucket}/o?{noise}{query}")
        assert status in (200, 400), (row, status, body)
        result = json.loads(body)
        if not firebase and "items" in result:
            result["items"] = [item["name"] for item in result["items"]]
        pages.append((row, status, result))
    return pages


def firebase_pages(host, profile, cases, queries):
    bucket = BUCKET if profile == "strict" else "b1"
    for name in ("l/a", "l/b", "l/c", "l/d/x", "l/d/y", "dirs/d/x", "dirs/e/y", "%FF /a", "%ZZ /b"):
        path = f"/upload/storage/v1/b/{bucket}/o?uploadType=media&name={quote(name, safe='')}"
        status, _, body = request(host, "POST", path, b"x")
        assert status == 200, body
    sizes = {"default": None, "plus": "%2B1", "zero": "0", "one": "1", "plusZero": "%2B0",
             "overflow": "18446744073709551616", "cap": "1001", "rawPlus": "+1"}
    tokens = {"absent": None, "item": "l%2Fb", "prefix": "l%2Fd%2F", "folded": "l%2Fd%2Fx",
              "missing": "l%2Fbb", "base64": "bC9h", "short": "z", "invalid": "z*",
              "nonUtf8": "%2Fw%3D%3D", "padded": "bC9h=*", "plus": "Pz8+"}
    results = []
    for row in cases:
        prefix = {"mixed": "l", "prefixes": "dirs", "empty": "empty"}[row["Layout"]]
        query = f"prefix={prefix}%2F"
        if row["Delimiter"] == "slash":
            query += "&delimiter=%2F"
        if (size := sizes[row["Size"]]) is not None:
            query += f"&maxResults={size}"
        if (token := tokens[row["Token"]]) is not None:
            query += f"&pageToken={token}"
        status, _, body = request(host, "GET", f"/v0/b/{bucket}/o?{query}")
        assert status in (200, 400), (query, status, body)
        results.append((query, status, json.loads(body)))
    return results + list_query_cases(host, bucket, queries)


def glob_queries(rows):
    tokens = {"absent": None, "before": "a", "marker": "gc/d/", "inside": "gc/d/x", "missing": "gc/d/w", "after": "z"}
    offsets = {"none": None, "lower": "gc/a", "higher": "gc/e"}
    for row in rows:
        params = {"prefix": "gc/", "maxResults": 1}
        if row["Glob"] != "absent":
            params["matchGlob"] = "gc/**" if row["Glob"] == "active" else ""
        if row["Delimiter"] != "none":
            params["delimiter"] = "/"
        if row["Delimiter"] == "trailing":
            params["includeTrailingDelimiter"] = "true"
        if start := offsets[row["Offset"]]:
            params["startOffset"] = start
        yield urlencode(params), tokens[row["Token"]]
    rng = random.Random(793)
    for _ in range(12):
        token = "gc/d/" + rng.choice("abcdefghijklmnopqrstuvwxy")
        yield "prefix=gc/&delimiter=/&matchGlob=gc/**&maxResults=1", token


def observe(binary, reference, profile, rows, cases, queries, glob_cases):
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
                    for name in ("gc/a", "gc/d/", "gc/d/x", "gc/e", "gc/f"):
                        upload(name)
                    for query, token in glob_cases:
                        page, _ = read_page(query, token)
                        results.append((query, token, page))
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
                return results, firebase_pages(host, profile, cases, queries)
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
    with table.with_name("storage-list-cursor.tsv").open(newline="") as stream:
        cursors = list(csv.DictReader(stream, delimiter="\t"))
    with table.with_name("storage-list-query.tsv").open(newline="") as stream:
        queries = list(csv.DictReader(stream, delimiter="\t"))
    with table.with_name("storage_glob_cursor.tsv").open(newline="") as stream:
        glob_cases = list(glob_queries(csv.DictReader(stream, delimiter="\t")))
    for profile in ("emulator", "strict"):
        selected = [row for row in rows if row["Profile"] == profile]
        cases = [row for row in cursors if row["Profile"] == profile]
        profile_queries = [row for row in queries if row["Profile"] == profile]
        expected, rust_pages = observe(rust, True, profile, selected, cases, profile_queries, glob_cases)
        actual, native_pages = observe(native, False, profile, selected, cases, profile_queries, glob_cases)
        assert len(rust_pages) == len(native_pages) == len(cases) + len(profile_queries)
        for left, right in zip(rust_pages, native_pages):
            assert left == right, (profile, left, right)
        assert len(expected) == len(actual)
        for i, (left, right) in enumerate(zip(expected, actual)):
            assert left == right, (profile, selected[i] if i < len(selected) else f"changed query {i - len(selected)}", left, right)
    print(f"{len(rows)} GCS listing cases with {len(glob_cases)} glob cursor cases, 12 cursor changes and {len(cursors)} Firebase cases and {len(queries)} list queries match")


if __name__ == "__main__":
    main()
