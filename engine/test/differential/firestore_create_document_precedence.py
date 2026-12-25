"""Compare the first JSON value diagnostic and document admission through CreateDocument."""
import csv
import pathlib
import sys

from firestore_create_collection_id import DOCS, request, server


def document(order, depth):
    integer = {"integerValue": "wrong"}
    bytes_value = {"bytesValue": "%%%"}
    values = {
        "valid": ({"integerValue": "1"}, {"bytesValue": "YQ=="}),
        "reserved-integer": ({"integerValue": "1"}, integer),
        "bytes-integer": (bytes_value, integer),
        "integer-bytes": (integer, bytes_value),
        "valid-bytes-integer": ({"bytesValue": "YQ=="}, integer),
        "incomplete-padding": ({"bytesValue": "YQ="}, integer),
        "bytes-kind": ({"bytesValue": False}, integer),
    }[order]
    first = "__name__" if order == "reserved-integer" else "alpha"
    if depth == "map":
        fields = {"m": {"mapValue": {"fields": {"omega": values[1], first: values[0]}}}}
    elif depth == "array":
        fields = {"m": {"arrayValue": {"values": list(values)}}}
        if order == "reserved-integer":
            fields[first] = {"integerValue": "1"}
    else:
        fields = {"omega": values[1], first: values[0]}
    return {"fields": fields}


def collect(binary, reference, profile, cases):
    with server(binary, profile, reference) as host:
        observations = []
        for i, row in enumerate(cases):
            path = f"{DOCS}/items"
            name = f"doc{i}"
            result = request(host, "POST", path + "?documentId=" + name, document(row["Order"], row["Depth"]))
            state = request(host, "GET", path + "/" + name)
            want = 200 if row["Order"] == "valid" else 400
            assert result[0] == want, (row, result)
            assert state[0] == (200 if want == 200 else 404), (row, state)
            observations.append((result, state))
        return observations


def main():
    native, reference = [pathlib.Path(arg).resolve() for arg in sys.argv[1:]]
    table = pathlib.Path(__file__).resolve().parents[2] / "verification/pict/firestore-create-document-precedence.tsv"
    with table.open(newline="") as stream:
        cases = list(csv.DictReader(stream, delimiter="\t"))
    differences = []
    for profile in ("emulator", "strict"):
        selected = [case for case in cases if case["Profile"] == profile]
        expected = collect(reference, True, profile, selected)
        actual = collect(native, False, profile, selected)
        differences.extend((row, want, got) for row, want, got in zip(selected, expected, actual) if want != got)
    assert not differences, differences
    print(f"{len(cases)} CreateDocument diagnostic and readback cases match")


if __name__ == "__main__":
    main()
