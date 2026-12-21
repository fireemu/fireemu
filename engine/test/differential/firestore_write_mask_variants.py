"""Compare Firestore REST update masks and field transform variants."""
import argparse
import csv
import pathlib

from firestore_create_collection_id import DOCS, RESOURCE, request, server
from firestore_rest_write_shapes import INVALID_PAYLOAD, UNSPECIFIED_SERVER_VALUE, server_value, standalone


def integers(*numbers):
    return {"values": [{"integerValue": str(number)} for number in numbers]}


ORIGINAL = {
    "tags": {"arrayValue": integers(1, 2, 2, 3)},
    "keep": {"stringValue": "original"},
    "drop": {"stringValue": "remove with a mask"},
    "v": {"integerValue": "1"},
}
CHANGED = {"v": {"integerValue": "2"}}
ENUM = {
    "bool-enum": (False, "setToServerValue must be a string or enum number"),
    "zero-enum": (0, UNSPECIFIED_SERVER_VALUE),
    "double-zero-enum": (0.0, "unknown setToServerValue"),
}


def case(row, suffix):
    """Return the write, any expected error message, and the exact stored fields."""
    shape = row["Shape"]
    layout = row["Layout"]
    update = {"update": {"name": RESOURCE + suffix, "fields": CHANGED}}
    if shape == "partial-mask":
        update["update"]["fields"] = {**CHANGED, "keep": {"stringValue": "outside the mask"}}
        update["updateMask"] = {"fieldPaths": ["v", "drop"]}
        return update, None, {**CHANGED, "tags": ORIGINAL["tags"], "keep": ORIGINAL["keep"]}
    if shape in ("nonobject-mask", "unknown-mask-key"):
        mask = [] if shape == "nonobject-mask" else {"fieldPaths": ["v"], "unknown": True}
        write = update if layout == "update" else standalone(suffix, [server_value("REQUEST_TIME")])
        write["updateMask"] = mask
        return write, INVALID_PAYLOAD, ORIGINAL

    if shape == "array-union":
        transform = {"fieldPath": "tags", "appendMissingElements": integers(2, 4, 4), "removeAllFromArray": None}
        fields = {**ORIGINAL, "tags": {"arrayValue": integers(1, 2, 2, 3, 4)}}
        error = None
    elif shape == "array-remove":
        transform = {"fieldPath": "tags", "appendMissingElements": None, "removeAllFromArray": integers(2, 5)}
        fields = {**ORIGINAL, "tags": {"arrayValue": integers(1, 3)}}
        error = None
    else:
        value, error = ENUM[shape]
        transform = server_value(value)
        fields = ORIGINAL

    if layout == "standalone":
        return standalone(suffix, [transform]), error, fields
    update["updateMask"] = {"fieldPaths": ["v"]}
    update["updateTransforms"] = [transform]
    return update, error, {**fields, **CHANGED} if error is None else fields


def check(binary, reference, rows):
    differences = []
    for profile in ("emulator", "strict"):
        with server(binary, profile, reference) as host:
            cases = [row for row in rows if row["Profile"] == profile]
            for number, row in enumerate(cases):
                suffix = f"/items/mask-variant-{number}"
                setup = request(host, "PATCH", DOCS + suffix, {"fields": ORIGINAL})
                assert setup[0] == 200, (binary, row, setup)
                write, error, expected_fields = case(row, suffix)
                route = row["Route"]
                response = request(host, "POST", f"{DOCS}:{route}", {"writes": [write]})
                if response[0] == 200:
                    response = (200, len(response[1]["writeResults"]), response[1].get("status"))
                if error is None:
                    expected = (200, 1, [{}] if route == "batchWrite" else None)
                else:
                    expected = (400, {"error": {"code": 400, "status": "INVALID_ARGUMENT", "message": error}})
                code, readback = request(host, "GET", DOCS + suffix)
                stored = (code, readback.get("fields") if code == 200 else readback)
                if (response, stored) != (expected, (200, expected_fields)):
                    differences.append((str(binary), row, (expected, expected_fields), (response, stored)))
    return differences


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=pathlib.Path)
    parser.add_argument("reference", type=pathlib.Path, nargs="?")
    parser.add_argument("--native-only", action="store_true", help="check recorded expectations for mutation testing")
    args = parser.parse_args()
    if args.native_only and args.reference is not None:
        parser.error("--native-only cannot be combined with a reference binary")
    if not args.native_only and args.reference is None:
        parser.error("provide a reference binary or pass --native-only")

    table = pathlib.Path(__file__).resolve().parents[2] / "verification/pict/fs-write-mask-variants.tsv"
    with table.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    assert rows, table
    differences = [] if args.native_only else check(args.reference.resolve(), True, rows)
    differences.extend(check(args.native.resolve(), False, rows))
    assert not differences, differences
    mode = "native" if args.native_only else "Rust and native"
    print(f"{len(rows)} Firestore REST write mask and transform cases match ({mode})")


if __name__ == "__main__":
    main()
