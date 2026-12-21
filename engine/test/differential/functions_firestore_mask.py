"""Compare canonical update masks delivered to both kinds of Firestore function."""
import base64
import csv
import json
from pathlib import Path
import sys
import tempfile

from firestore_create_collection_id import request
from firestore_grpc_kindless_list import fields, one
from functions_retry_idle import PROJECT, ROOT, SESSION, call, sample

FIXTURE = """
const {appendFileSync} = require("node:fs");
for (const wire of ["plain", "wrapper", "written"]) {
    const fn = event => appendFileSync(state + "/" + wire, JSON.stringify([event.datacontenttype,
        Buffer.isBuffer(event.data) ? event.data.toString("base64") : event.data.updateMask?.fieldPaths]) + "\\n");
    fn.__endpoint = {platform: "gcfv2", eventTrigger: {
        eventType: "google.cloud.firestore.document.v1." + (wire === "written" ? "written" : "updated"),
        eventFilterPathPatterns: {document: "items/{id}"},
        eventFilters: {database: "(default)"}
    }};
    if (wire === "wrapper") fn.run = () => {};
    exports[wire] = fn;
}
"""

STANDALONE = r"""
const {appendFileSync} = require("node:fs");
for (const [name, format] of [["bare", {}], ["text", {protobuf:false}], ["binary", {protobuf:true}]]) {
    const fn = event => appendFileSync(state + "/" + name, JSON.stringify([event.datacontenttype, Buffer.isBuffer(event.data)]) + "\n");
    fn.__femuTrigger = {generation: 2, trigger: {type: "firestore", document: "items/{id}",
        eventType: "google.cloud.firestore.document.v1.written", ...format}};
    exports[name] = fn;
}
"""


def standalone(info, root, rows):
    host = info["environment"]["FIRESTORE_EMULATOR_HOST"]
    url = f"/v1/projects/{PROJECT}/databases/(default)/documents/items/one"
    assert request(host, "PATCH", url, {"fields": {"x": {"integerValue": "2"}}})[0] == 200
    control = info["controlUrl"].split("/v1", 1)[0].rstrip("/")
    code, _, idle = call(control, SESSION + ":awaitIdle", info["controlToken"], method="POST",
                         payload={"compact": True, "timeoutSeconds": 6})
    assert code == 200 and idle["idle"], idle
    for name in ("bare", "text", "binary"):
        expected = ["application/protobuf", True] if name == "binary" else ["application/json", False]
        actual = json.loads((root / name).read_text())
        assert actual == expected, (name, actual)


KEYS = {"simple": "z0", "dot": "a.b", "tick": "a`b", "slash": "a\\b", "digit": "0x",
        "unicode": "雪", "space": "a b"}


def observe(info, root, rows):
    host = info["environment"]["FIRESTORE_EMULATOR_HOST"]
    control = info["controlUrl"].split("/v1", 1)[0].rstrip("/")
    results = []
    for i, row in enumerate(rows):
        url = f"/v1/projects/{PROJECT}/databases/(default)/documents/items/doc{i}"
        for version in (0, 1):
            if "Small" in row:
                data = {"a": version, "z.z": version}
            elif "Width" in row:
                data = {f"k{n:04}": version for n in range(row["Width"])}
            else:
                data = {"A": version, "m": version, "constant": 77}
                if row["Change"] != ("remove" if version else "add"):
                    data[KEYS[row["Key"]]] = version
            body = {"fields": {key: {"integerValue": str(value)} for key, value in data.items()}}
            if row.get("Key") == "simple":
                stamp = {"timestampValue": "2026-01-02T03:04:05.123456Z"}
                body["fields"]["types"] = {"mapValue": {"fields": {
                    "list": {"arrayValue": {"values": [{"nullValue": None}, stamp]}}}}}
            if "Single" in row:
                body["fields"] = {"a.b": {"integerValue": str(version)}}
            if "Rename" in row:
                body["fields"] = {("b" if version else "a"): {"integerValue": "1"}}
            if "Move" in row:
                body["fields"] = {"geo": {"geoPointValue": {row["Move"]: float(version)}}}
            if "Point" in row:
                zero = -0.0 if version else 0.0
                coords = {"latitude": 1.0, "longitude": 2.0, row["Point"]: zero}
                point = {"geoPointValue": coords}
                body["fields"] = {"m": {"integerValue": str(version)}, "coordinate": point,
                                  "nested": {"mapValue": {"fields": {"p": point}}},
                                  "array": {"arrayValue": {"values": [point]}}, "signed": {"doubleValue": zero}}
            code, response = request(host, "PATCH", url, body)
            assert code == 200, (row, response)
        code, _, idle = call(control, SESSION + ":awaitIdle", info["controlToken"], method="POST",
                             payload={"compact": True, "timeoutSeconds": 6})
        assert code == 200 and idle["idle"], idle
        pair = []
        for wire in ("plain", "wrapper", "written"):
            lines = (root / wire).read_text().splitlines()
            if wire == "written":
                assert len(lines) == (i + 1) * 2, (row, len(lines))
                lines = [line for line in lines if one(base64.b64decode(json.loads(line)[1]), 3)]
            assert len(lines) == i + 1, (wire, row, len(lines))
            content_type, item = json.loads(lines[-1])
            binary = row["Profile"] == "strict" or wire == "written"
            expected_type = "application/protobuf" if binary else "application/json"
            assert (content_type, isinstance(item, str)) == (expected_type, binary), (row, wire, content_type)
            if isinstance(item, str):
                encoded = base64.b64decode(item)
                if row.get("Key") == "simple":
                    for side in (1, 2):
                        entries = [v for n, v in fields(one(encoded, side)) if n == 2]
                        typed = next(one(v, 2) for v in entries if one(v, 1) == b"types")
                        array = one(one(one(one(typed, 6), 1), 2), 9)
                        null, timestamp = [v for n, v in fields(array) if n == 1]
                        assert one(null, 11) == 0 and one(one(timestamp, 10), 2) == 123456000
                item = [v.decode() for n, v in fields(one(encoded, 3)) if n == 1]
            pair.append(item)
        assert pair[0] == pair[1] == pair[2], (row, pair)
        results.append(pair[0])
    return results


def main(native, reference, sdk):
    with (ROOT / "verification/pict/functions-firestore-mask.tsv").open() as stream:
        table = list(csv.DictReader(stream, delimiter="\t"))
    errors = []
    for profile in ("emulator", "strict"):
        rows = [row for row in table if row["Profile"] == profile] + [{"Width": n, "Profile": profile} for n in (255, 256, 257)]
        rows.append({"Profile": profile, "Small": True})
        rows.extend({"Profile": profile, "Point": axis, "Small": True} for axis in ("latitude", "longitude"))
        rows += [{"Profile": profile, "Move": axis, "Count": 1, "Small": True} for axis in ("latitude", "longitude")]
        rows += [{"Profile": profile, "Single": True, "Count": 1, "Small": True},
                 {"Profile": profile, "Rename": True, "Count": 2, "Small": True}]
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            sample(native, False, sdk, root / "custom", profile, [], STANDALONE, standalone, products="functions,firestore")
            expected, actual = (sample(cli, ref, sdk, root / name, profile, rows, FIXTURE, observe,
                                       products="functions,firestore")
                                for cli, ref, name in ((reference, True, "rust"), (native, False, "native")))
        assert len(rows) == len(expected) == len(actual)
        for row, left, right in zip(rows, expected, actual):
            assert len(left) == row.get("Width", row.get("Count", 2 if "Small" in row else 3)), row
            if left != right:
                errors.append((row, left[:3], right[:3], len(left), len(right)))
    assert not errors, (len(errors), errors[:2], errors[-1])
    print(f"{len(table) + 20} Firestore update masks match in JSON and protobuf")


if __name__ == "__main__":
    main(*(Path(arg).resolve() for arg in sys.argv[1:]))
