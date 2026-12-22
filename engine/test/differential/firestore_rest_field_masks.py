"""Compare Firestore REST mask diagnostics, projections, and refused writes against Rust."""
import argparse
import csv
import json
from pathlib import Path
import random
from urllib.parse import urlencode

from firestore_create_collection_id import DOCS, RESOURCE, request, server


def integer(value):
    return {"integerValue": str(value)}


def map_value(fields):
    return {"mapValue": {"fields": fields}}


INITIAL = {"v": integer(1), "keep": integer(2), "a.b": map_value({"c": integer(3), "d": integer(4)})}
UPDATE = {"v": integer(5), "drop": integer(6), "a.b": map_value({"c": integer(7)})}
PATHS = {
    "None": None,
    "Simple": "v",
    "QuotedDot": "`a.b`.c",
    "EmptySegment": "a..b",
    "EmptyPath": "",
    "Special": "a-b",
    "Reserved": "a.__bad__",
    "Quote": "`unterminated",
    "Escape": r"`bad\q`",
    "Control": "`a\u0080b`",
    "Below": "`" + "é" * 749 + "a`",
    "Limit": "a." + "b" * 1498,
    "OverSegment": "a" * 1501,
    "OverTotal": "a." + "b" * 1499,
}
MASK_OPERATION = "invalid query: update_mask is only valid with an update operation"


def project(document):
    return document.get("fields", {})


def summary(result, endpoint):
    status, body = result
    if status != 200:
        error = body[0]["error"] if endpoint == "BatchGet" else body["error"]
        return status, error["status"], error["message"]
    if endpoint in ("Get", "Patch"):
        return status, project(body)
    if endpoint == "List":
        return status, [project(doc) for doc in body.get("documents", [])]
    if endpoint == "BatchGet":
        return status, [project(row["found"]) for row in body if "found" in row]
    return status, len(body.get("writeResults", []))


def invoke(host, endpoint, relative, paths, fields):
    resource = RESOURCE + relative
    url = DOCS + relative
    body = {"fields": fields}
    mask = {"fieldPaths": paths} if paths is not None else {}
    if endpoint in ("Commit", "BatchWrite"):
        write = {"update": {"name": resource, **body}}
        if paths is not None:
            write["updateMask"] = mask
        return request(host, "POST", DOCS + ":" + endpoint[0].lower() + endpoint[1:], {"writes": [write]})
    if endpoint == "BatchGet":
        body = {"documents": [resource]}
        if paths is not None:
            body["mask"] = mask
        return request(host, "POST", DOCS + ":batchGet", body)
    if endpoint == "List":
        url = url.rsplit("/", 1)[0]
    if paths is not None:
        key = "updateMask.fieldPaths" if endpoint == "Patch" else "mask.fieldPaths"
        url += "?" + urlencode({key: paths}, doseq=True)
    return request(host, "PATCH", url, body) if endpoint == "Patch" else request(host, "GET", url)


def exercise(binary, profile, reference, rows):
    observations = {}
    with server(binary, profile, reference) as host:
        for i, row in enumerate(rows):
            endpoint, case = row["Endpoint"], row["Path"]
            relative = f"/mask{i}/doc"
            assert invoke(host, "Patch", relative, None, INITIAL)[0] == 200
            path = PATHS[case]
            result = invoke(host, endpoint, relative, None if path is None else [path], UPDATE)
            answer = summary(result, endpoint)
            observations[endpoint, case, i] = answer
            accepted = case in ("None", "Simple", "QuotedDot", "Below")
            after = summary(invoke(host, "Get", relative, None, {}), "Get")
            observations[endpoint, case, i, "readback"] = after
            if not reference:
                continue
            assert answer[0] == (200 if accepted else 400), (row, answer)
            applied = endpoint in ("Patch", "Commit", "BatchWrite") and accepted
            expected = INITIAL
            if applied:
                expected = {
                    "None": UPDATE,
                    "Simple": dict(INITIAL, v=integer(5)),
                    "QuotedDot": dict(INITIAL, **{"a.b": map_value({"c": integer(7), "d": integer(4)})}),
                    "Below": INITIAL,
                }[case]
            assert after == (200, expected), (row, after)
            if accepted and not applied:
                projection = {"None": INITIAL, "Simple": {"v": integer(1)},
                              "QuotedDot": {"a.b": map_value({"c": integer(3)})}, "Below": {}}[case]
                assert answer[1] == (projection if endpoint == "Get" else [projection]), (row, answer)

        relative = "/mixed/kept"
        absent = "/mixed/absent"
        assert invoke(host, "Patch", relative, None, INITIAL)[0] == 200
        new_doc = {"update": {"name": RESOURCE + absent, "fields": UPDATE}}
        for operation, mask in [
            ("update", {"fieldPaths": ["a..b"]}),
            ("delete", {"fieldPaths": ["v"]}),
            ("delete", {"fieldPaths": ["a..b"]}),
            ("verify", {}),
        ]:
            target = {"name": RESOURCE + relative, "fields": UPDATE} if operation == "update" else RESOURCE + relative
            result = request(host, "POST", DOCS + ":commit", {
                "writes": [new_doc, {operation: target, "updateMask": mask}]})
            observations["mixed", operation, json.dumps(mask)] = summary(result, "Commit")
            if reference and operation != "update":
                assert summary(result, "Commit") == (400, "INVALID_ARGUMENT", MASK_OPERATION), result
            observations["mixed", operation, json.dumps(mask), "kept"] = summary(invoke(host, "Get", relative, None, {}), "Get")
            observations["mixed", operation, json.dumps(mask), "absent"] = invoke(host, "Get", absent, None, {})[0]
            assert observations["mixed", operation, json.dumps(mask), "kept"] == (200, INITIAL)
            assert observations["mixed", operation, json.dumps(mask), "absent"] == 404
        result = request(host, "POST", DOCS + ":commit", {
            "writes": [new_doc, {"delete": RESOURCE + relative, "updateMask": None}]})
        observations["mixed success"] = summary(result, "Commit")
        observations["mixed success", "kept"] = invoke(host, "Get", relative, None, {})[0]
        observations["mixed success", "created"] = summary(invoke(host, "Get", absent, None, {}), "Get")
        if reference:
            assert observations["mixed success"] == (200, 2)
            assert observations["mixed success", "kept"] == 404
            assert observations["mixed success", "created"] == (200, UPDATE)

        for length in (4096, 4097):
            path = "a" * (length - 2) + ".."
            result = invoke(host, "Commit", absent, [path], UPDATE)
            observations["empty segment echo boundary", length] = summary(result, "Commit")
        for endpoint in ("List", "Get"):
            result = invoke(host, endpoint, absent, [PATHS["Limit"], "a..b"], UPDATE)
            observations["competing mask paths", endpoint] = summary(result, endpoint)
        started, transaction = request(host, "POST", DOCS + ":beginTransaction", {})
        assert started == 200, transaction
        write = {"update": {"name": RESOURCE + absent, "fields": INITIAL}}
        token = {"transaction": transaction["transaction"]}
        refused = request(host, "POST", DOCS + ":commit", {
            **token, "writes": [dict(write, updateMask={"fieldPaths": ["a..b"]})]})
        readback = summary(invoke(host, "Get", absent, None, {}), "Get")
        retry = request(host, "POST", DOCS + ":commit", {**token, "writes": [write]})
        observations["transaction refusal"] = summary(refused, "Commit")
        observations["before transaction retry"] = readback
        observations["transaction retry"] = summary(retry, "Commit")
        observations["after transaction retry"] = summary(invoke(host, "Get", absent, None, {}), "Get")
        if reference:
            assert observations["transaction refusal"][0] == 400
            assert readback == (200, UPDATE)
            assert observations["transaction retry"] == (200, 1)
            assert observations["after transaction retry"] == (200, INITIAL)

        fields = ["", "__name__", "__id__", "a.b", "a\u0080b", "f" * 1500, "f" * 1501]
        for i, name in enumerate(fields):
            body = {name: integer(1)}
            relative = f"/stored/field{i}"
            observations["stored field", i] = summary(invoke(host, "Commit", relative, None, body), "Commit")
            readback = invoke(host, "Get", relative, None, {})
            observations["stored field", i, "readback"] = project(readback[1]) if readback[0] == 200 else readback[0]
            if reference:
                expected = body if name == "a.b" or len(name) == 1500 else 404
                assert observations["stored field", i, "readback"] == expected
        malformed_mask = {"update": {"name": RESOURCE + absent, "fields": UPDATE},
                          "updateMask": {"fieldPaths": ["a..b"]}}
        for label, bad_value in (
            ("root key", {"": integer(1)}),
            ("typed value", {"v": {"integerValue": "bad"}}),
        ):
            writes = [malformed_mask, {"update": {"name": RESOURCE + relative, "fields": bad_value}}]
            for endpoint in ("Commit", "BatchWrite"):
                result = request(host, "POST", DOCS + ":" + endpoint[0].lower() + endpoint[1:], {"writes": writes})
                observations["competing row", label, endpoint] = summary(result, endpoint)
        rng = random.Random(51)
        # Compose a grammar failure after a valid segment and compare the byte-exact refusal.
        bad_suffixes = ["", ".b", "abc-", "__x__", "`end", r"`slash\q`", "`x\x01`"]
        for i in range(24):
            prefix = rng.choice(("a", "long_name", "`é`", "`with.dot`"))
            paths = [prefix + "." + rng.choice(bad_suffixes), "second..bad"]
            endpoint = rng.choice(("Commit", "Get", "Patch", "BatchGet", "BatchWrite"))
            observations["random grammar", i] = summary(invoke(host, endpoint, absent, paths, UPDATE), endpoint)
    return observations


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    args = parser.parse_args()
    table = Path(__file__).resolve().parents[2] / "verification/pict/firestore-rest-field-masks.tsv"
    with table.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    failed = False
    for profile in ("strict", "emulator"):
        selected = [row for row in rows if row["Profile"] == profile]
        expected = exercise(args.reference.resolve(), profile, True, selected)
        actual = exercise(args.native.resolve(), profile, False, selected)
        differences = [(key, expected[key], actual[key]) for key in expected if expected[key] != actual[key]]
        print(f"{profile}: {len(selected)} PICT rows, {len(actual)} public observations, {len(differences)} differences")
        for difference in differences[:16]:
            print(f"  {difference!r}")
        failed |= bool(differences)
    assert not failed


if __name__ == "__main__":
    main()
