"""Compare typed Firestore aggregate results over the public REST listeners."""
import argparse
import csv
from pathlib import Path

from firestore_create_collection_id import DOCS, RESOURCE, request, server


MAX = 2**63 - 1
MIN = -(2**63)
VALUES = {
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
            if values:
                writes = [{"update": {"name": f"{RESOURCE}/{collection}/{index}",
                                      "fields": {"x": encode(value)}}}
                          for index, value in enumerate(values)]
                status, response = request(host, "POST", DOCS + ":commit", {"writes": writes})
                assert status == 200, (profile, row, status, response)
            body = {
                "structuredAggregationQuery": {
                    "structuredQuery": {
                        "from": [{"collectionId": collection}],
                        "orderBy": [{"field": {"fieldPath": "x"}, "direction": row["Order"]}],
                        "limit": 4,
                    },
                    "aggregations": [
                        {"alias": "s", "sum": {"field": {"fieldPath": "x"}}},
                        {"alias": "a", "avg": {"field": {"fieldPath": "x"}}},
                    ],
                },
            }
            status, response = request(host, "POST", DOCS + ":runAggregationQuery", body)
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
