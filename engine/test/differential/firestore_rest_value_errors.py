"""Compare Firestore value diagnostics against the Rust HTTP surface."""
import csv
import pathlib
import sys

from firestore_create_collection_id import DOCS, PROJECT, RESOURCE, request, server

INTEGER = {"integerValue": "1"}
KEEP = {"fields": {"keep": INTEGER}}
FOREIGN = {"referenceValue": f"projects/{PROJECT}/databases/other/documents/items/one"}


def array(item):
    return {"arrayValue": {"values": [item]}}


def mapping(item):
    return {"mapValue": {"fields": {"a": item}}}


def nested_map(depth, value=INTEGER):
    for _ in range(depth):
        value = mapping(value)
    return value


VECTOR = {"mapValue": {"fields": {
    "__type__": {"stringValue": "__vector__"}, "value": array({"doubleValue": 1.5}),
}}}


def sample(label):
    return {
        "integer": lambda: INTEGER,
        "unknown": lambda: {"fooValue": 1},
        "timestamp-range": lambda: {"timestampValue": "0000-01-01T00:00:00Z"},
        "timestamp-zone": lambda: {"timestampValue": "not a time"},
        "bytes": lambda: {"bytesValue": "!!!"},
        "geo-boundary": lambda: {"geoPointValue": {"latitude": 90, "longitude": -180}},
        "latitude": lambda: {"geoPointValue": {"latitude": 91, "longitude": 0}},
        "longitude": lambda: {"geoPointValue": {"latitude": 0, "longitude": 181}},
        "marker-reference": lambda: {"referenceValue": "projects/documents/databases/documents/documents/one"},
        "short-reference": lambda: {"referenceValue": RESOURCE + "/x"},
        "empty-reference": lambda: {"referenceValue": RESOURCE + "//"},
        "odd-reference": lambda: {"referenceValue": RESOURCE + "/x/y/z"},
        "foreign-reference": lambda: FOREIGN,
        "reference-before-conversion": lambda: {"mapValue": {"fields": {
            "a": {"referenceValue": RESOURCE + "/x"}, "z": {"fooValue": 1},
        }}},
        "nested-array": lambda: array(array(INTEGER)),
        "array-through-map": lambda: array(mapping(array(INTEGER))),
        "depth-19": lambda: nested_map(19),
        "depth-20": lambda: nested_map(20),
        "depth-21": lambda: nested_map(21),
        "vector-19": lambda: nested_map(19, VECTOR),
        "vector-20": lambda: nested_map(20, VECTOR),
        "vector-21": lambda: nested_map(21, VECTOR),
        "vector-then-unknown": lambda: nested_map(20, VECTOR),
        "double-then-unknown": lambda: {"doubleValue": {}},
        "bad-double-text": lambda: {"doubleValue": "bad\"number"},
        "null-then-unknown": lambda: {"nullValue": {}},
        "bad-null-text": lambda: {"nullValue": "null_value"},
        "bad-null-number": lambda: {"nullValue": 1},
        "null-name": lambda: {"nullValue": "NULL_VALUE"},
        "null-number": lambda: {"nullValue": 0},
        "array-extra": lambda: {"arrayValue": {"values": [INTEGER], "extra": True}},
        "map-extra": lambda: {"mapValue": {"fields": {"x": INTEGER}, "extra": True}},
        "array-extra-only": lambda: {"arrayValue": {"other": None}},
        "map-extra-only": lambda: {"mapValue": {"other": None}},
        "vector-extra": lambda: nested_map(20, {"mapValue": {"fields": {
            "__type__": {"stringValue": "__vector__"},
            "value": {"arrayValue": {"values": [{"doubleValue": 1.5}], "extra": True}},
        }}}),
        "timestamp-then-unknown": lambda: {"timestampValue": "0000-01-01T00:00:00Z"},
        "zone-then-unknown": lambda: {"timestampValue": "invalid"},
        "map-none": lambda: {"mapValue": {}},
        "map-null": lambda: {"mapValue": {"fields": None}},
        "map-empty": lambda: {"mapValue": {"fields": {}}},
        "array-none": lambda: {"arrayValue": {}},
        "array-null": lambda: {"arrayValue": {"values": None}},
        "array-empty": lambda: {"arrayValue": {"values": []}},
        "oversized": lambda: {"stringValue": "x" * 1048600},
    }[label]()


def collect(binary, reference, profile, cases):
    results = []
    with server(binary, profile, reference) as host:
        for i, row in enumerate(cases):
            label, route = row["Value"], row["Route"]
            value = sample(label)
            if route == "query":
                field = "__name__" if label == "foreign-reference" else "a"
                body = {"structuredQuery": {"from": [{"collectionId": "items"}], "where": {
                    "fieldFilter": {"field": {"fieldPath": field}, "op": "EQUAL", "value": value},
                }}}
                results.append(request(host, "POST", DOCS + ":runQuery", body))
                continue
            suffix = f"/items/doc{i}"
            assert request(host, "PATCH", DOCS + suffix, KEEP)[0] == 200
            fields = {"a": value}
            if label.endswith("-then-unknown"):
                fields["b"] = {"bogusValue": 1}
            body = {"writes": [{"update": {"name": RESOURCE + suffix, "fields": fields}}]}
            if label == "vector-extra":
                first = f"/items/first{i}"
                assert request(host, "PATCH", DOCS + first, KEEP)[0] == 200
                body["writes"].insert(0, {"update": {"name": RESOURCE + first, "fields": {"x": INTEGER}}})
            result = request(host, "POST", DOCS + ":commit", body)
            if label == "vector-extra":
                code, before = request(host, "GET", DOCS + first)
                assert code == 200 and before["fields"] == KEEP["fields"], (row, result, before)
            code, stored = request(host, "GET", DOCS + suffix)
            assert code == 200, (row, stored)
            accepted = label in ("integer", "array-through-map", "depth-19", "depth-20", "foreign-reference", "geo-boundary")
            accepted |= label in ("vector-19", "vector-20", "null-name", "null-number")
            if label in ("array-none", "array-null", "array-empty", "map-none", "map-null", "map-empty"):
                accepted = True
                fields = {"a": {label.split("-")[0] + "Value": {}}}
            if label in ("null-name", "null-number"):
                fields = {"a": {"nullValue": None}}
            assert stored["fields"] == (fields if accepted else KEEP["fields"]), (row, stored)
            assert result[0] == (200 if accepted else 400), (row, result)
            results.append(result if not accepted else (200, stored["fields"]))
    return results


def main():
    native, rust = [pathlib.Path(arg).resolve() for arg in sys.argv[1:]]
    table = pathlib.Path(__file__).resolve().parents[2] / "verification/pict/firestore-rest-value-errors.tsv"
    with table.open(newline="") as stream:
        cases = list(csv.DictReader(stream, delimiter="\t"))
    differences = []
    for profile in ("emulator", "strict"):
        rows = [row for row in cases if row["Profile"] == profile]
        expected = collect(rust, True, profile, rows)
        actual = collect(native, False, profile, rows)
        differences.extend((row, want, got) for row, want, got in zip(rows, expected, actual) if want != got)
    assert not differences, differences
    print(f"{len(cases)} Firestore REST value cases match")


if __name__ == "__main__":
    main()
