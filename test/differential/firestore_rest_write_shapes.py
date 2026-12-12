"""Check Firestore REST write diagnostics and their effects on neighboring writes."""
import argparse
import csv
import pathlib

from firestore_create_collection_id import DOCS, RESOURCE, STAMP, request, server


ORIGINAL = {"v": {"integerValue": "1"}}
CHANGED = {"v": {"integerValue": "2"}}
INVALID_PAYLOAD = "Payload isn't valid for request."
UNSPECIFIED_SERVER_VALUE = "invalid query: set_to_server_value must be REQUEST_TIME"
TRANSFORMED = {"v": {"integerValue": "5"}}
ACCEPTED = {"null-condition", "null-precondition", "null-operation", "null-operation-valid-mask", "null-field-transform"}
ROW_ERRORS = {
    "nonnumeric-increment": "Input must be a number.",
    "transform-on-delete": "a delete must not specify a update transform.",
    "transform-on-verify": "transforms on a verify",
}
ERRORS = {
    "empty": "empty write operation",
    "metadata": "empty write operation",
    "null-operation-unknown-mask": INVALID_PAYLOAD,
    "conflicting-operations": INVALID_PAYLOAD,
    "conflict-before-value": INVALID_PAYLOAD,
    "empty-before-conflict": INVALID_PAYLOAD,
    "root-before-conflict": INVALID_PAYLOAD,
    "conflicting-precondition": INVALID_PAYLOAD,
    "empty-precondition": "invalid query: precondition without condition_type",
    "invalid-transform-path": "invalid field path: character at byte 3 must be backtick-quoted",
    "missing-field-transform": "fieldTransform without a transform",
    "conflicting-field-transforms": INVALID_PAYLOAD,
    "unspecified-server-number": UNSPECIFIED_SERVER_VALUE,
    "unspecified-server-name": UNSPECIFIED_SERVER_VALUE,
    "unset-server-before-conflict": INVALID_PAYLOAD,
    "unknown-server-before-conflict": "unknown setToServerValue",
    "wrong-server-value-type": "setToServerValue must be a string or enum number",
    "bad-path-before-server-value": "invalid field path: character at byte 1 must be backtick-quoted",
    **ROW_ERRORS,
}


def update(suffix):
    return {"update": {"name": RESOURCE + suffix, "fields": CHANGED}}


def server_value(value, field="v"):
    return {"fieldPath": field, "setToServerValue": value}


def writes_for(row, target, neighbor):
    conflict = {**update(target), "delete": RESOURCE + target}
    shape = row["Shape"]
    if shape == "conflict-before-value":
        invalid = {"name": RESOURCE + neighbor, "fields": {"v": {"unknownValue": 1}}}
        return [conflict, {"update": invalid}]
    if shape == "empty-before-conflict":
        return [{"currentDocument": {"exists": True}}, conflict]
    if shape == "root-before-conflict":
        invalid = {"name": RESOURCE + neighbor, "fields": {"": {"integerValue": "1"}}}
        return [{"update": invalid}, conflict]
    if shape == "unset-server-before-conflict" or shape == "unknown-server-before-conflict":
        value = 0 if shape == "unset-server-before-conflict" else 2
        return [{**update(neighbor), "updateTransforms": [server_value(value)]}, conflict]
    timestamp = [server_value("REQUEST_TIME")]
    increment = {**update(target), "updateTransforms": [{"fieldPath": "v", "increment": {"stringValue": "1"}}]}
    if shape == "row-errors":
        return [increment, {"verify": RESOURCE + neighbor, "updateTransforms": timestamp}]
    conditions = {"exists": True, "updateTime": STAMP}
    if row["Position"] == "first":
        conditions = dict(reversed(tuple(conditions.items())))
    write = {
        "empty": {},
        "metadata": {"currentDocument": {"exists": True}},
        "conflicting-operations": conflict,
        "null-operation": {**update(target), "delete": None},
        "null-operation-valid-mask": {**update(target), "delete": None, "updateMask": {"fieldPaths": ["v"]}},
        "null-operation-unknown-mask": {**update(target), "delete": None,
                                        "updateMask": {"fieldPaths": ["v"], "unknown": True}},
        "null-precondition": {**update(target), "currentDocument": None},
        "null-condition": {**update(target), "currentDocument": {"exists": True, "updateTime": None}},
        "empty-precondition": {**update(target), "currentDocument": {}},
        "conflicting-precondition": {**update(target), "currentDocument": conditions},
        "invalid-transform-path": {**update(target), "updateTransforms": [
            {"fieldPath": "max-missing", "maximum": {"integerValue": "3"}},
        ]},
        "nonnumeric-increment": increment,
        "transform-on-delete": {"delete": RESOURCE + target, "updateTransforms": timestamp},
        "transform-on-verify": {"verify": RESOURCE + target, "updateTransforms": timestamp},
        "missing-field-transform": {"transform": {"document": RESOURCE + target, "fieldTransforms": [
            {"fieldPath": "v"},
        ]}},
        "conflicting-field-transforms": {**update(target), "updateTransforms": [
            {"fieldPath": "v", "maximum": {"integerValue": "3"}, "minimum": {"integerValue": "1"}},
        ]},
        "null-field-transform": {**update(target), "updateTransforms": [
            {"fieldPath": "v", "increment": {"integerValue": "3"}, "maximum": None},
        ]},
        "unspecified-server-number": {**update(target), "updateTransforms": [server_value(0)]},
        "unspecified-server-name": {**update(target), "updateTransforms": [server_value("SERVER_VALUE_UNSPECIFIED")]},
        "wrong-server-value-type": {**update(target), "updateTransforms": [server_value(True)]},
        "bad-path-before-server-value": {**update(target), "updateTransforms": [server_value(0, "a-b")]},
    }[shape]
    return {
        "only": [write],
        "first": [write, update(neighbor)],
        "last": [update(neighbor), write],
    }[row["Position"]]


def collect(binary, reference, profile, rows):
    results = []
    with server(binary, profile, reference) as host:
        for number, row in enumerate(rows):
            target = f"/items/target{number}"
            neighbor = f"/items/neighbor{number}"
            for suffix in (target, neighbor):
                assert request(host, "PATCH", DOCS + suffix, {"fields": ORIGINAL})[0] == 200
            writes = writes_for(row, target, neighbor)
            response = request(host, "POST", f"{DOCS}:{row['Route']}", {"writes": writes})
            code, body = response
            if code == 200:
                assert len(body["writeResults"]) == len(writes), (row, response)
                response = (code, body.get("status"))
            fields = []
            for suffix in (target, neighbor):
                code, document = request(host, "GET", DOCS + suffix)
                assert code == 200, (row, response, document)
                fields.append(document["fields"])
            results.append((response, fields))
    return results


def expected_result(row):
    shape, position, route = row["Shape"], row["Position"], row["Route"]
    only = position == "only"
    if shape in ACCEPTED:
        status = ([{}] if only else [{}, {}]) if route == "batchWrite" else None
        target = TRANSFORMED if shape == "null-field-transform" else CHANGED
        return (200, status), [target, ORIGINAL if only else CHANGED]
    if shape == "row-errors":
        return (200, [{"code": 3, "message": ROW_ERRORS[key]} for key in
                      ("nonnumeric-increment", "transform-on-verify")]), [ORIGINAL, ORIGINAL]
    if route == "batchWrite" and shape in ROW_ERRORS:
        error = {"code": 3, "message": ROW_ERRORS[shape]}
        statuses = [error] if only else [error, {}] if position == "first" else [{}, error]
        return (200, statuses), [ORIGINAL, ORIGINAL if only else CHANGED]
    return ((400, {"error": {"code": 400, "status": "INVALID_ARGUMENT", "message": ERRORS[shape]}}),
            [ORIGINAL, ORIGINAL])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("native", type=pathlib.Path)
    parser.add_argument("reference", type=pathlib.Path)
    args = parser.parse_args()
    table = pathlib.Path(__file__).resolve().parents[2] / "verification/pict/firestore-rest-write-shapes.tsv"
    with table.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    differences = []
    for profile in ("emulator", "strict"):
        cases = [row for row in rows if row["Profile"] == profile]
        expected = collect(args.reference.resolve(), True, profile, cases)
        actual = collect(args.native.resolve(), False, profile, cases)
        for row, want, got in zip(cases, expected, actual):
            assert want == expected_result(row), (row, want)
            if want != got:
                differences.append((row, want, got))
    assert not differences, differences
    print(f"{len(rows)} Firestore REST write shapes match")


if __name__ == "__main__":
    main()
