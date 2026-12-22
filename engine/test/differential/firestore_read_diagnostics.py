"""Compare Firestore read refusals and their precedence on both public profiles."""
import argparse
import csv
import json
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from firestore_create_collection_id import DOCS, STAMP, request, server
from firestore_webchannel_document import DATABASE, daemon, request as raw_request


def perform(host, row):
    db = row["Database"]
    root = DOCS if db == "default" else DOCS.replace("(default)", db)
    stamp = {
        "omitted": None,
        "now": STAMP,
        "future": "2999-01-01T00:00:00Z",
        "after": "2026-02-01T08:00:00.000001Z",
        "submicro": "2026-02-01T08:00:00.000000001Z",
        "before": "2026-02-01T07:59:59.999999Z",
    }[row["Time"]]
    method, variant = row["Method"], row["Request"]
    transaction = {
        "badTransaction": "AQ==",
        "emptyTransaction": "",
        "badBase64": "!",
        "badMacTransaction": "A" * 43 + "=",
        "badOrderAndTransaction": "AQ==",
    }.get(variant)
    if method in {"get", "list"}:
        suffix = {"get": "/items/.." if variant == "invalidPath" else "/items/one", "list": "/items"}[method]
        params = {
            "negativePage": {"pageSize": -1},
            "showMissingOrder": {"showMissing": "true", "orderBy": "v"},
            "malformedToken": {"pageToken": "garbage"},
            "invalidOrder": {"orderBy": "v garbage"},
            "badOrderAndTransaction": {"orderBy": "v garbage"},
        }.get(variant, {})
        if stamp:
            params["readTime"] = stamp
        if transaction is not None:
            params["transaction"] = transaction
        return request(host, "GET", root + suffix + ("?" + urlencode(params) if params else ""))

    query = {"from": [{"collectionId": "bad/id" if variant == "invalidCollection" else "items"}]}
    if method == "runQuery":
        payload = {} if variant == "missingQuery" else {"structuredQuery": "x" if variant == "malformedQuery" else query}
    elif method == "runAggregationQuery":
        aggregations = [] if variant == "emptyAggregations" else [{"count": {"upTo": "0"}, "alias": "total"}]
        payload = {"structuredAggregationQuery": {"structuredQuery": query, "aggregations": aggregations}}
    else:
        doc_root = DOCS if variant == "foreignDocument" else root
        payload = {"documents": [doc_root[len("/v1/"):] + "/items/one"]}
    if stamp:
        payload["readTime"] = stamp
    if variant == "newTransaction":
        payload["newTransaction"] = {"readOnly": {}}
    if transaction is not None:
        payload["transaction"] = transaction
    return request(host, "POST", root + ":" + method, payload)


def collect(binary, reference, cases):
    results = {}
    for profile in ("emulator", "strict"):
        with server(binary, profile, reference) as host:
            for i, row in enumerate(cases):
                if row["Profile"] == profile:
                    results[i] = perform(host, row)
    return results


def partition_pages(binary, profile, reference):
    with daemon(binary, profile, reference) as ready:
        host = ready["environment"]["FIRESTORE_EMULATOR_HOST"]
        root = "/v1/" + DATABASE + "/documents"
        samples = ["item1197", "item613", "é900"]
        writes = [{"update": {"name": f"{DATABASE}/documents/items/{name}", "fields": {}}} for name in samples]
        query = {
            "structuredQuery": {"from": [{"collectionId": "items", "allDescendants": True}],
                                "orderBy": [{"field": {"fieldPath": "__name__"}}]},
            "partitionCount": "3",
        }
        future = "2999-01-01T00:00:00Z"
        pre_epoch = "1969-12-31T23:59:59.999999999Z"
        control = urlsplit(ready["controlUrl"]).netloc

        def partition(**params):
            return request(host, "POST", root + ":partitionQuery", dict(query, **params))

        def advance(seconds):
            status, _, body = raw_request(control, "POST", "/v1/sessions/default/clock:advance",
                                          json.dumps({"seconds": seconds}), ready["controlToken"])
            assert status == 200, body

        empty_before_epoch = partition(readTime=pre_epoch)
        empty_latest = partition()
        status, body = request(host, "POST", root + ":commit", {"writes": writes})
        assert status == 200, body
        commit_time = body["commitTime"]
        populated_before_epoch = partition(readTime=pre_epoch)
        exact = request(host, "GET", root + "/items/item613?" + urlencode({"readTime": commit_time}))
        listed = request(host, "GET", root + "/items?" + urlencode({"readTime": commit_time}))

        advance(1)
        status, future_first = partition(readTime=future, pageSize=1)
        assert status == 200 and "nextPageToken" in future_first, future_first
        status, body = request(host, "DELETE", root + "/items/item613")
        assert status == 200, body
        future_continued = partition(readTime=future, pageToken=future_first["nextPageToken"])
        previous = request(host, "POST", root + ":batchGet", {
            "documents": [writes[1]["update"]["name"]], "readTime": commit_time,
        })
        status, old_first = partition(readTime=commit_time, pageSize=1)
        assert status == 200 and "nextPageToken" in old_first, old_first
        old_continued = partition(readTime=commit_time, pageToken=old_first["nextPageToken"])
        status, body = request(host, "POST", root + ":commit", {"writes": [writes[1]]})
        assert status == 200, body
        status, first = partition(pageSize=1)
        assert status == 200 and "nextPageToken" in first, first
        advance(3601)
        status, body = request(host, "DELETE", root + "/items/item613")
        assert status == 200, body
        latest = partition()
        future_latest = partition(readTime=future)
        continued = partition(pageToken=first["nextPageToken"])
        historical = partition(readTime="2026-02-01T08:00:01.000010001Z")
        ordinary = request(host, "GET", root + "/items/item613?readTime=" + STAMP)

        status, body = request(host, "POST", root + ":commit", {"writes": [writes[1]]})
        assert status == 200, body
        advance(1)
        status, latest_first = partition(pageSize=1)
        assert status == 200 and "nextPageToken" in latest_first, latest_first
        status, body = request(host, "DELETE", root + "/items/item613")
        assert status == 200, body

        return {
            "empty before epoch": empty_before_epoch,
            "exact commit": exact,
            "list at commit": listed,
            "previous batch": previous,
            "old continued": old_continued,
            "empty latest": empty_latest,
            "populated before epoch": populated_before_epoch,
            "commit after empty partition": commit_time,
            "first": first["partitions"],
            "continued": continued,
            "future continued": future_continued,
            "latest continued": partition(pageToken=latest_first["nextPageToken"]),
            "historical": historical,
            "latest": latest,
            "future": future_latest,
            "ordinary": ordinary,
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    args = parser.parse_args()
    table = Path(__file__).resolve().parents[2] / "verification/pict/firestore-read-diagnostics.tsv"
    with table.open(newline="") as stream:
        cases = list(csv.DictReader(stream, delimiter="\t"))
    rust = collect(args.reference.resolve(), True, cases)
    native = collect(args.native.resolve(), False, cases)
    assert len(rust) == len(native) == len(cases) > 0
    delta = [i for i in range(len(cases)) if rust[i] != native[i]]
    for i in delta:
        print(i, *cases[i].values(), rust[i], native[i])
    partition_differences = []
    for profile in ("emulator", "strict"):
        expected = partition_pages(args.reference.resolve(), profile, True)
        actual = partition_pages(args.native.resolve(), profile, False)
        assert expected["continued"][0] == expected["historical"][0] == expected["latest"][0] == 200, expected
        for key in ("empty before epoch", "empty latest", "populated before epoch"):
            assert expected[key] == (200, {}), expected
        assert expected["latest continued"] == expected["future continued"] == expected["continued"], expected
        assert expected["future"] == expected["latest"], expected
        assert expected["exact commit"][0] == expected["list at commit"][0] == 200, expected
        assert expected["previous batch"][0] == 200 and "found" in expected["previous batch"][1][0], expected
        assert expected["old continued"] == expected["continued"], expected
        assert expected["continued"][1]["partitions"] != expected["latest"][1]["partitions"], expected
        assert expected["ordinary"][0] == 400, expected
        partition_differences += [(profile, key, expected[key], actual[key]) for key in expected if expected[key] != actual[key]]
    for difference in partition_differences:
        print(*difference)
    assert not delta and not partition_differences, (delta, partition_differences)
    print(f"{len(cases)} Firestore read responses match")
    print("PartitionQuery pagination and historical reads match in both profiles")


if __name__ == "__main__":
    main()
