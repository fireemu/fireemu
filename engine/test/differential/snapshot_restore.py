"""Regression checks for default snapshots and Firestore listing."""
from concurrent.futures import ThreadPoolExecutor
import csv
import http.client
import json
from pathlib import Path
import sys
from urllib.parse import urlencode, urlsplit

from pubsub_project_reset import DEFAULT, OWNED, run

TABLE = Path(__file__).resolve().parents[2] / "verification/pict/snapshot-restore.tsv"


def check(desc, case, suffix):
    control = urlsplit(desc["controlUrl"]).netloc
    fs = desc["environment"]["FIRESTORE_EMULATOR_HOST"]
    ps = desc["environment"]["PUBSUB_EMULATOR_HOST"]

    def call(host, method, path, data=None, expected=200):
        conn = http.client.HTTPConnection(host, timeout=12)
        token = desc["controlToken"] if host == control else "owner"
        headers = {"Content-Type": "application/json"}
        if host != ps:
            headers["Authorization"] = "Bearer " + token
        try:
            conn.request(method, "/v1/" + path, None if data is None else json.dumps(data), headers)
            response = conn.getresponse()
            raw = response.read()
            assert response.status in ((expected,) if isinstance(expected, int) else expected), (case, path, response.status, raw)
            return json.loads(raw) if raw else {}
        finally:
            conn.close()

    docs = f"projects/{DEFAULT}/databases/(default)/documents"
    named = docs.replace(DEFAULT, OWNED) + "/c/x"
    topic = f"projects/{OWNED}/topics/topic-a"
    sub = f"projects/{DEFAULT}/subscriptions/sub-a"
    call(control, "POST", "sessions", {"name": "owned", "project": OWNED})
    call(fs, "PATCH", named, {"fields": {}})
    call(ps, "PUT", topic, {})
    call(ps, "PUT", sub, {"topic": topic})
    snap = "sessions/default/snapshots"
    call(control, "POST", snap, {"name": "base"})
    call(control, "DELETE", "sessions/owned")
    call(fs, "GET", named, expected=404)
    if case["Recreate"] == "Before":
        call(ps, "PUT", topic, {})
    call(control, "POST", snap + "/base:restore", {})
    call(fs, "GET", named, expected=404)
    call(ps, "PUT", topic, {})
    assert call(ps, "GET", sub)["topic"] == "_deleted-topic_"
    call(ps, "POST", topic + ":publish", {"messages": [{"data": "YQ=="}]})
    assert not call(ps, "POST", sub + ":pull", {"maxMessages": 1, "returnImmediately": True}).get("receivedMessages")

    ids = ["__id9__", "__id10__", "__id-2__", "__id-11__", "alpha"]
    for key in ids:
        call(fs, "PATCH", docs + "/n/" + key, {"fields": {}})
    listing = docs + "/n?showMissing=" + case["Missing"]
    full = call(fs, "GET", listing)["documents"]
    pages = []
    path = listing + "&pageSize=1"
    for _ in ids:
        page = call(fs, "GET", path)
        pages.extend(page.get("documents", []))
        if not page.get("nextPageToken"):
            break
        path = listing + "&pageSize=1&" + urlencode({"pageToken": page["nextPageToken"]})
    assert pages == full and len(full) == len(ids) and not page.get("nextPageToken"), (pages, full)

    # Pin a tree before a descendant is created, then read the old list.
    # No range was locked at write time, so only commit revalidation can catch this.
    pinned = call(fs, "POST", docs + ":beginTransaction", {})["transaction"]
    selector = "?" + urlencode({"transaction": pinned})
    call(fs, "GET", docs + "/n/alpha" + selector)
    call(fs, "PATCH", docs + "/outer/a/nested/p/sub/x", {"fields": {}})
    old = call(fs, "GET", docs + "/outer/a/nested" + selector + "&showMissing=" + case["Missing"])
    assert not old.get("documents"), old
    write = {"update": {"name": docs + "/other/x", "fields": {}}}
    expected = 409 if case["Missing"] == "true" else 200
    result = call(fs, "POST", docs + ":commit", {"transaction": pinned, "writes": [write]}, expected)
    if expected == 409:
        assert result["error"]["status"] == "ABORTED"

    txs = [call(fs, "POST", docs + ":beginTransaction", {})["transaction"] for _ in range(2)]
    for tx in txs:
        query = urlencode({"transaction": tx, "showMissing": case["Missing"]})
        assert not call(fs, "GET", docs + "/c?" + query).get("documents")

    def commit(i):
        update = {"name": docs + f"/c/p{i}/sub/x", "fields": {}}
        result = call(fs, "POST", docs + ":commit", {"transaction": txs[i], "writes": [{"update": update}]}, (200, 409))
        return result["error"]["status"] if "error" in result else "OK"

    # The first commit can wait on the other transaction's range lock.
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = sorted(pool.map(commit, range(2)))
    assert results == (["ABORTED", "OK"] if case["Missing"] == "true" else ["OK", "OK"]), results


if __name__ == "__main__":
    with TABLE.open() as table:
        for row in csv.DictReader(table, delimiter="\t"):
            run(Path(sys.argv[1]).resolve(), False, row, "", check)
            print("PASS", row)
