"""Compare typed Firestore aggregate results over the public REST listeners."""
import argparse
import csv
from pathlib import Path

from firestore_create_collection_id import DOCS, RESOURCE, request, server


MAX = 2**63 - 1
MIN = -(2**63)
VALUES = {
    "Cancel": (1e16, -1e16, 1.0),
    "Tail": (1.0, 1e16, -1e16),
    "Reverse": (-1e16, 1e16, 1.0),
    "PositiveCancel": (MAX, 1, -MAX),
    "NegativeCancel": (MIN, -1, MAX),
    "FinalTie": (MAX, 1025),
    "FinalOverflow": (MAX, 1),
    "MixedPrefix": (MAX, 1025, 0.5),
    "NonNumeric": ("ignore",),
    "Empty": (),
    "InRange": (MIN, MAX, 7),
}


def encode(value):
    if isinstance(value, int):
        return {"integerValue": str(value)}
    if isinstance(value, float):
        return {"doubleValue": value}
    return {"stringValue": value}


def run(binary, profile, reference, rows):
    outputs = []
    with server(binary, profile, reference) as host:
        for number, row in enumerate(rows):
            collection = f"sumcases{number}"
            values = VALUES[row["Values"]]
            group = row.get("Scope") == "group"
            paths = [f"parent/{part}/{collection}/k" for part in ("0", "a", "a-")] if group else [
                f"{collection}/{index}" for index in range(len(values))]
            if values:
                writes = [{"update": {"name": f"{RESOURCE}/{paths[index]}",
                                      "fields": {"x": encode(value)}}}
                          for index, value in enumerate(values)]
                status, response = request(host, "POST", DOCS + ":commit", {"writes": writes})
                assert status == 200, (profile, row, status, response)
            body = {
                "structuredAggregationQuery": {
                    "structuredQuery": {
                        "from": [{"collectionId": collection}],
                        "orderBy": [{"field": {"fieldPath": "x"}, "direction": row["Order"]}],
                        "limit": row.get("Take", 4),
                    },
                    "aggregations": [
                        {"alias": "s", "sum": {"field": {"fieldPath": "x"}}},
                        {"alias": "a", "avg": {"field": {"fieldPath": "x"}}},
                    ],
                },
            }
            if "Window" in row:
                query = body["structuredAggregationQuery"]["structuredQuery"]
                if group:
                    query["from"][0]["allDescendants"] = True
                if row["Order"] == "last":
                    query["orderBy"] = [{"field": {"fieldPath": key}, "direction": "ASCENDING"} for key in ("x", "__name__")]
                elif row["Order"] == "implicit":
                    del query["orderBy"]
                elif row["Order"] == "name":
                    query["orderBy"] = [{"field": {"fieldPath": "__name__"}, "direction": "DESCENDING"}]
                if row["Window"] != "limit":
                    del query["limit"]
                if row["Window"] in ("offset", "zero"):
                    query["offset"] = int(row["Window"] == "offset")
            if "Cursor" in row:
                query[row["Cursor"]] = {"values": [encode(1)] * int(row["Arity"]), "before": True}
            status, response = request(host, "POST", DOCS + ":runAggregationQuery", body)
            if "Cursor" in row:
                assert status in (200, 400), (row, status, response)
                outputs.append((status, response if status == 400 else response[0]["result"]["aggregateFields"]))
                continue
            if row["Order"] == "name":
                assert status == 400, (profile, row, status, response)
                outputs.append(response)
                continue
            assert status == 200, (profile, row, status, response)
            outputs.append(response[0]["result"]["aggregateFields"])
    return outputs


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    args = parser.parse_args()
    table = Path(__file__).resolve().parents[2] / "verification/pict/firestore-exact-sum.tsv"
    with table.open(newline="") as source:
        rows = list(csv.DictReader(source, delimiter="\t"))
    with table.with_name("firestore-aggregate-path.tsv").open(newline="") as source:
        rows.extend(csv.DictReader(source, delimiter="\t"))
    rows.append(dict(Profile="strict", Values="FinalOverflow", Order="ASCENDING", Window="limit", Take=1))
    with table.with_name("firestore-aggregate-cursor.tsv").open(newline="") as source:
        rows.extend(dict(row, Values="Cancel", Window="all") for row in csv.DictReader(source, delimiter="\t"))
    differences = []
    for profile in ("strict", "emulator"):
        selected = [row for row in rows if row["Profile"] == profile]
        expected = run(args.reference.resolve(), profile, True, selected)
        actual = run(args.native.resolve(), profile, False, selected)
        for row, rust, native in zip(selected, expected, actual):
            if rust != native:
                differences.append((row, rust, native))
    for row, rust, native in differences:
        print(f"{row}: Rust {rust}, native {native}")
    assert not differences, f"{len(differences)} of {len(rows)} aggregate responses differ"
    print(f"{len(rows)} public aggregate responses match")


if __name__ == "__main__":
    main()
