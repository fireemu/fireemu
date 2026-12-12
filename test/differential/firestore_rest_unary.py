"""Compare the complete REST response to unary StructuredQuery filters."""
import argparse
import csv
import json
from pathlib import Path
import random

from firestore_create_collection_id import DOCS, request, server

TABLE = Path(__file__).resolve().parents[2] / "verification/pict/firestore-rest-unary.tsv"
OPERATORS = {
    "name": "IS_NULL", "number": 3, "lower": "is_null", "badName": "BAD", "numericText": "3",
    "boolean": True, "fraction": 2.5, "object": {"x": 1}, "array": [], "zero": 0, "unknown": 6,
    "overflow": 2147483648, "null": None,
}
FIELDS = {
    "path": {"fieldPath": "n"}, "null": None, "scalar": False, "missingPath": {},
    "wrongPath": {"fieldPath": 7}, "empty": {"fieldPath": ""}, "invalid": {"fieldPath": "a..b"},
    "alias": {"field_path": "n"},
}


def cases(rows, profile):
    for row in rows:
        if row["Profile"] != profile:
            continue
        unary = {}
        if row["Operator"] != "absent":
            unary["op"] = OPERATORS[row["Operator"]]
        if row["Field"] != "absent":
            unary["field"] = FIELDS[row["Field"]]
        yield row["Shape"], {"unaryFilter": unary}

    rng = random.Random(793)
    for op in (2, 3, 4, 5, -2147483649, -2147483648, -1, 1, 2147483647, "OPERATOR_UNSPECIFIED",
               "Is_NoT_NaN", "IS_NOT_NULL", "IS_NAN", "IS_NULL", "é" * 513,
               *[rng.randrange(-(1 << 32), 1 << 32) for _ in range(12)]):
        yield "query", {"unaryFilter": {"field": FIELDS["path"], "op": op}}
    for value in (None, [], 1, "text", {}, {"op": "BAD", "extra": 7, "field": FIELDS["wrongPath"]},
                  {"op": 1, "field": {"fieldPath": "n" * 1501}}):
        yield "query", {"unaryFilter": value}
    yield "query", {"unary_filter": {"field": FIELDS["alias"], "op": "is_null"}}
    yield "query", {"unary_filter": {"field": FIELDS["alias"], "op": "BAD"}}
    yield "query", {"compositeFilter": {"op": "AND", "filters": [
        {"unaryFilter": {"op": True, "field": False}} for _ in range(10)]}}
    yield "query", {"unaryFilter": {"field": FIELDS["path"], "op": "IS_NULL"}}


def exercise(host, shape, where):
    if shape == "composite":
        where = {"compositeFilter": {"op": "AND", "filters": [where]}}
    body = {"structuredQuery": {"from": [{"collectionId": "items"}], "where": where}}
    if shape == "aggregate":
        body = {"structuredAggregationQuery": {**body, "aggregations": [{"alias": "total", "count": {}}]}}
    method = "runAggregationQuery" if shape == "aggregate" else "runQuery"
    return request(host, "POST", DOCS + ":" + method, body)


def check_regression(profile, op, reply):
    if profile == "strict":
        path = "structured_query.where.unary_filter.op"
        kind = "type.googleapis.com/google.firestore.v1.StructuredQuery.UnaryFilter.Operator"
        message = f"Invalid value at '{path}' ({kind}), {json.dumps(op)}"
        detail = {"@type": "type.googleapis.com/google.rpc.BadRequest",
                  "fieldViolations": [{"field": path, "description": message}]}
        error = {"message": message, "details": [detail]}
    else:
        error = {"message": "unknown unary filter operator" if op == "BAD" else "unaryFilter.op must be a string or enum number"}
    assert reply == (400, [{"error": {"code": 400, "status": "INVALID_ARGUMENT", **error}}]), (profile, op, reply)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    args = parser.parse_args()
    with TABLE.open(newline="") as source:
        rows = list(csv.DictReader(source, delimiter="\t"))
    mismatches = 0
    total = 0
    for profile in ("strict", "emulator"):
        requests = list(cases(rows, profile))
        total += len(requests)
        with server(args.reference.resolve(), profile, True) as oracle:
            expected = [exercise(oracle, *case) for case in requests]
        for op in ("BAD", True):
            case = ("query", {"unaryFilter": {"op": op, "field": FIELDS["path"]}})
            check_regression(profile, op, expected[requests.index(case)])
        assert expected[-1][0] == 200, expected[-1]
        with server(args.native.resolve(), profile, False) as target:
            for case, want in zip(requests, expected):
                have = exercise(target, *case)
                if want != have:
                    mismatches += 1
                    print(json.dumps((profile, case, want, have)))
    assert not mismatches, f"{mismatches} of {total} unary REST responses differ"
    print(f"{total} unary REST responses match, including {len(rows)} PICT cases")


if __name__ == "__main__":
    main()
