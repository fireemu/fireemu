"""Check Firestore REST write diagnostics and their effects on neighboring writes."""
import argparse
import csv
import pathlib

from firestore_create_collection_id import DOCS, RESOURCE, STAMP, request, server


ORIGINAL = {"v": {"integerValue": "1"}}
CHANGED = {"v": {"integerValue": "2"}}
INVALID_PAYLOAD = "Payload isn't valid for request."
ACCEPTED = {"null-condition", "null-precondition", "null-operation"}
ERRORS = {
    "empty": "empty write operation",
    "metadata": "empty write operation",
    "conflicting-operations": INVALID_PAYLOAD,
    "conflict-before-value": INVALID_PAYLOAD,
    "empty-before-conflict": INVALID_PAYLOAD,
    "conflicting-precondition": INVALID_PAYLOAD,
    "empty-precondition": "invalid query: precondition without condition_type",
}


def update(suffix):
    return {"update": {"name": RESOURCE + suffix, "fields": CHANGED}}


def writes_for(row, target, neighbor):
    conflict = {**update(target), "delete": RESOURCE + target}
    shape = row["Shape"]
    if shape == "conflict-before-value":
        invalid = {"name": RESOURCE + neighbor, "fields": {"v": {"unknownValue": 1}}}
        return [conflict, {"update": invalid}]
    if shape == "empty-before-conflict":
        return [{"currentDocument": {"exists": True}}, conflict]
    conditions = {"exists": True, "updateTime": STAMP}
    if row["Position"] == "first":
        conditions = dict(reversed(tuple(conditions.items())))
    write = {
        "empty": {},
        "metadata": {"currentDocument": {"exists": True}},
        "conflicting-operations": conflict,
        "null-operation": {**update(target), "delete": None},
        "null-precondition": {**update(target), "currentDocument": None},
        "null-condition": {**update(target), "currentDocument": {"exists": True, "updateTime": None}},
        "empty-precondition": {**update(target), "currentDocument": {}},
        "conflicting-precondition": {**update(target), "currentDocument": conditions},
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
            if row["Shape"] in ACCEPTED:
                only = row["Position"] == "only"
                status = ([{}] if only else [{}, {}]) if row["Route"] == "batchWrite" else None
                assert want == ((200, status), [CHANGED, ORIGINAL if only else CHANGED]), (row, want)
            else:
                assert want == ((400, {"error": {"code": 400, "status": "INVALID_ARGUMENT",
                                                "message": ERRORS[row["Shape"]]}}),
                                [ORIGINAL, ORIGINAL]), (row, want)
            if want != got:
                differences.append((row, want, got))
    assert not differences, differences
    print(f"{len(rows)} Firestore REST write shapes match")


if __name__ == "__main__":
    main()
