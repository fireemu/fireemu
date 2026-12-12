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
    if method in {"get", "list"}:
        suffix = {"get": "/items/.." if variant == "invalidPath" else "/items/one", "list": "/items"}[method]
        params = {
            "negativePage": {"pageSize": -1},
            "showMissingOrder": {"showMissing": "true", "orderBy": "v"},
            "malformedToken": {"pageToken": "garbage"},
            "invalidOrder": {"orderBy": "v garbage"},
        }.get(variant, {})
        if stamp:
            params["readTime"] = stamp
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
        status, body = request(host, "POST", root + ":commit", {"writes": writes})
        assert status == 200, body

        query = {
            "structuredQuery": {"from": [{"collectionId": "items", "allDescendants": True}],
                                "orderBy": [{"field": {"fieldPath": "__name__"}}]},
            "partitionCount": "3",
        }
        status, first = request(host, "POST", root + ":partitionQuery", dict(query, pageSize=1))
        assert status == 200 and "nextPageToken" in first, first

        control = urlsplit(ready["controlUrl"]).netloc
        status, _, body = raw_request(control, "POST", "/v1/sessions/default/clock:advance",
                                      json.dumps({"seconds": 3601}), ready["controlToken"])
        assert status == 200, body
        status, body = request(host, "DELETE", root + "/items/item613")
        assert status == 200, body

        return {
            "first": first["partitions"],
            "continued": request(host, "POST", root + ":partitionQuery", dict(query, pageToken=first["nextPageToken"])),
            "historical": request(host, "POST", root + ":partitionQuery", dict(query, readTime="2026-02-01T08:00:00.000000001Z")),
            "latest": request(host, "POST", root + ":partitionQuery", query),
            "future": request(host, "POST", root + ":partitionQuery", dict(query, readTime="2999-01-01T00:00:00Z")),
            "ordinary": request(host, "GET", root + "/items/item613?readTime=" + STAMP),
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
        assert expected["future"] == expected["latest"], expected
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
