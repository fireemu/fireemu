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
for (const wire of ["json", "proto"]) {
    const fn = event => appendFileSync(state + "/" + wire, JSON.stringify(
        Buffer.isBuffer(event.data) ? event.data.toString("base64") : event.data.updateMask.fieldPaths) + "\\n");
    fn.__endpoint = {platform: "gcfv2", eventTrigger: {
        eventType: "google.cloud.firestore.document.v1.updated",
        eventFilterPathPatterns: {document: "items/{id}"},
        eventFilters: {database: "(default)"}
    }};
    if (wire === "proto") fn.run = () => {};
    exports[wire] = fn;
}
"""

KEYS = {"simple": "z0", "dot": "a.b", "tick": "a`b", "slash": "a\\b", "digit": "0x",
        "unicode": "雪", "space": "a b"}


def observe(info, root, rows):
    host = info["environment"]["FIRESTORE_EMULATOR_HOST"]
    control = info["controlUrl"].split("/v1", 1)[0].rstrip("/")
    results = []
    for i, row in enumerate(rows):
        url = f"/v1/projects/{PROJECT}/databases/(default)/documents/items/doc{i}"
        for version in (0, 1):
            if "Width" in row:
                data = {f"k{n:04}": version for n in range(row["Width"])}
            else:
                data = {"A": version, "m": version, "constant": 77}
                if row["Change"] != ("remove" if version else "add"):
                    data[KEYS[row["Key"]]] = version
            body = {"fields": {key: {"integerValue": str(value)} for key, value in data.items()}}
            code, response = request(host, "PATCH", url, body)
            assert code == 200, (row, response)
        code, _, idle = call(control, SESSION + ":awaitIdle", info["controlToken"], method="POST",
                             payload={"compact": True, "timeoutSeconds": 6})
        assert code == 200 and idle["idle"], idle
        pair = []
        for wire in ("json", "proto"):
            lines = (root / wire).read_text().splitlines()
            assert len(lines) == i + 1, (wire, row, len(lines))
            item = json.loads(lines[-1])
            if isinstance(item, str):
                item = [v.decode() for n, v in fields(one(base64.b64decode(item), 3)) if n == 1]
            pair.append(item)
        assert pair[0] == pair[1], (row, pair)
        results.append(pair[0])
    return results


def main(native, reference, sdk):
    with (ROOT / "verification/pict/functions-firestore-mask.tsv").open() as stream:
        table = list(csv.DictReader(stream, delimiter="\t"))
    errors = []
    for profile in ("emulator", "strict"):
        rows = [row for row in table if row["Profile"] == profile] + [{"Width": n} for n in (255, 256, 257)]
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            expected, actual = (sample(cli, ref, sdk, root / name, profile, rows, FIXTURE, observe,
                                       products="functions,firestore")
                                for cli, ref, name in ((reference, True, "rust"), (native, False, "native")))
        assert len(rows) == len(expected) == len(actual)
        for row, left, right in zip(rows, expected, actual):
            assert len(left) == row.get("Width", 3), row
            if left != right:
                errors.append((row, left[:3], right[:3], len(left), len(right)))
    assert not errors, (len(errors), errors[:2], errors[-1])
    print(f"{len(table) + 6} Firestore update masks match in JSON and protobuf")


if __name__ == "__main__":
    main(*(Path(arg).resolve() for arg in sys.argv[1:]))
