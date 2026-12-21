"""Compare REST PartitionQuery validation, index selection and page refusals with Rust."""
import argparse
import csv
import json
from pathlib import Path
import random

from firestore_create_collection_id import DOCS, request, server

TABLE = Path(__file__).resolve().parents[2] / "verification/pict/firestore-partition-unary.tsv"
OPS = {
    "nullName": "IS_NULL", "nan": "IS_NAN", "notNull": "IS_NOT_NULL", "notNan": "IS_NOT_NAN", "number": 3,
    "lower": "is_null", "badName": "BAD", "boolean": True, "unknown": 1, "overflow": 2147483648, "nullOp": None,
}
ORDERS = {"key": "__name__", "same": "n", "other": "t"}
OPTIONS = {
    "default": {}, "zeroCount": {"partitionCount": 0}, "negativeSize": {"pageSize": -1},
    "badCount": {"partitionCount": True}, "badToken": {"pageToken": "bad"}, "limit": {},
}


def payload(scope, kind, order, option):
    query = {"from": [{"collectionId": "items", "allDescendants": scope != "collection"}]}
    field = {"fieldPath": "n"}
    if kind == "field":
        query["where"] = {"fieldFilter": {"field": field, "op": "EQUAL", "value": {"integerValue": "1"}}}
    elif kind != "none":
        unary = {"op": OPS.get(kind, "IS_NULL")}
        if kind != "missingField":
            unary["field"] = {"fieldPath": "a..b"} if kind == "invalidPath" else field
        query["where"] = {"unaryFilter": unary}
    if order != "implicit":
        query["orderBy"] = [{"field": {"fieldPath": ORDERS[order]}}]
    if option == "limit":
        query["limit"] = 1
    return {"structuredQuery": query, "partitionCount": "2", **OPTIONS[option]}


def cases(rows, profile):
    for size in (-2147483649, -2147483648, 2147483647, 2147483648):
        for value in (size, str(size)):
            yield "group", {**payload("group", "none", "key", "default"), "partitionCount": "1", "pageSize": value}
    for row in rows:
        if row["Profile"] == profile:
            scope = row["Scope"]
            yield scope, payload(scope, row["Filter"], row["Order"], row["Request"])
    rng = random.Random(793)
    for op in (2, 3, 4, 5, "IS_NULL", "IS_NOT_NULL", "IS_NAN", "IS_NOT_NAN", "BAD"):
        for order in ("implicit", "key", "other"):
            body = payload("group", "nullName", order, "default")
            unary = body["structuredQuery"]["where"]["unaryFilter"]
            unary["op"] = op
            unary["field"]["fieldPath"] = "data.n" + str(rng.randrange(1000))
            yield "group", body
    for value in (None, {}, False, {"op": "BAD", "field": {"fieldPath": 7}}, {"op": "is_null", "field": {"field_path": "n"}}):
        body = payload("group", "nullName", "implicit", "default")
        body["structuredQuery"]["where"]["unaryFilter"] = value
        yield "group", body
    for extra in ({"pageSize": True}, {"pageToken": 3}, {"partitionCount": None}, {"partitionCount": -1},
                  {"partitionCount": "-9223372036854775808"}, {"partitionCount": "9223372036854775807"},
                  {"pageSize": 2147483648}, {"pageSize": 0}, {"partitionCount": 1, "pageSize": 1}):
        yield "group", {**payload("group", "nullName", "implicit", "default"), **extra}
    for extra in ({"partitionCount": 2.0}, {"partitionCount": "+2"}, {"pageToken": None}, {"page_size": "-1"},
                  {"page_token": "bad"}, {"parent": "ignored"}, {"parent": None}, {"unknown": 1}):
        yield "group", {**payload("group", "none", "key", "default"), **extra}
    for op, value in (("BAD", {"integerValue": "1"}), ("EQUAL", {"integerValue": "x"}), ("EQUAL", {"booleanValue": 3})):
        body = payload("group", "field", "implicit", "default")
        body["structuredQuery"]["where"]["fieldFilter"].update(op=op, value=value)
        yield "group", body
    for key, order, count in (("startAt", "implicit", 1), ("startAt", "key", 1), ("endAt", "key", 2)):
        body = payload("group", "nullName", order, "default")
        body["structuredQuery"][key] = {"values": [{"integerValue": "1"}] * count}
        yield "group", body
    body = payload("group", "notNull", "implicit", "default")
    query = body["structuredQuery"]
    query["where"] = {"compositeFilter": {"op": "AND", "filters": [query["where"]] * 2}}
    yield "group", body
    yield "group", {"structured_query": query, "partition_count": 1}
    yield "group", {"structuredQuery": False}
    yield "group", False
    yield "group", []
    yield "group", {}
    yield "group", payload("group", "none", "key", "default")


def collect(binary, reference, profile, inputs):
    with server(binary, profile, reference) as host:
        return [request(host, "POST", DOCS + ("/a/b" if scope == "ancestor" else "") + ":partitionQuery", body)
                for scope, body in inputs]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    args = parser.parse_args()
    with TABLE.open(newline="") as source:
        rows = list(csv.DictReader(source, delimiter="\t"))
    total = mismatches = 0
    for profile in ("strict", "emulator"):
        inputs = list(cases(rows, profile))
        total += len(inputs)
        want = collect(args.reference.resolve(), True, profile, inputs)
        regression = want[inputs.index(("group", payload("group", "nullName", "implicit", "default")))]
        if profile == "strict":
            status, reply = regression
            assert status == 400 and reply["error"]["status"] == "FAILED_PRECONDITION", regression
            assert "COLLECTION_GROUP_ASC index for collection items and field n." in reply["error"]["message"], regression
            assert "?create_exemption=" in reply["error"]["message"], regression
        else:
            assert regression == (200, {}), regression
        assert want[-1] == (200, {}), want[-1]
        actual = collect(args.native.resolve(), False, profile, inputs)
        for case, expected, received in zip(inputs, want, actual):
            if expected != received:
                print(json.dumps((profile, case, expected, received)))
                mismatches += 1
    assert not mismatches, f"{mismatches} of {total} partition queries differ"
    print(f"{total} PartitionQuery responses match, including {len(rows)} PICT cases")


if __name__ == "__main__":
    main()
