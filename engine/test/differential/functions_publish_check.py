"""Compare Functions control publish admission and diagnostics before any delivery."""

import csv
from pathlib import Path
import sys
import tempfile

from functions_json_publish import FIXTURE
from functions_retry_idle import ROOT, SESSION, call, sample


def cases():
    for body in ({}, {"data": "YWJj"}, {"messages": None}, {"messages": {}},
                 {"messages": []}, {"messages": [{}, 1]}, {"messages": [{}] * 1001}):
        yield "basic", body
    for size in (127, 128, 255, 256):
        yield "t" * size, {"messages": [{}]}
    yield "t" * 256, {"messages": [{"data": 3}]}
    values = {
        "Data": ("data", {"null": None, "valid": "YWJj", "empty": "", "short": "YQ",
                          "excess": "A===", "middle": "Y=Q=", "spaces": "YW J", "badtype": 1,
                          "pad": "YQ==", "url": "___-"}),
        "Order": ("orderingKey", {"null": None, "ascii": "a" * 1024, "unicode": "é" * 512,
                                  "long": "é" * 512 + "a", "number": 1}),
        "Attrs": ("attributes", {"null": None, "strings": {"key": "value"}, "array": [], "nested": {"k": 2}}),
    }
    with (ROOT / "verification/pict/functions-publish-check.tsv").open() as table:
        for row in csv.DictReader(table, delimiter="\t"):
            message = {key: data[row[k]] for k, (key, data) in values.items() if row[k] != "missing"}
            yield "basic", {"messages": [message] if row["Position"] == "first" else [{}, message]}


def observe(info, root, rows):
    control = info["controlUrl"].split("/v1", 1)[0].rstrip("/")
    results = []
    for topic, body in rows:
        code, _, reply = call(control, SESSION + "/pubsub/topics/" + topic + ":publish",
                              info["controlToken"], method="POST", payload=body)
        if code == 200:
            ids = reply["messageIds"]
            assert len(set(ids)) == len(ids) and all(i.isdecimal() for i in ids)
            reply = len(ids)
        results.append((code, reply))
    return results


def main():
    native, reference, sdk = (Path(arg).resolve() for arg in sys.argv[1:])
    rows = list(cases())
    differences = []
    for profile in ("strict", "emulator"):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            expected = sample(reference, True, sdk, root / "rust", profile, rows, FIXTURE, observe)
            actual = sample(native, False, sdk, root / "native", profile, rows, FIXTURE, observe)
        differences += [(profile, i, a, b) for i, (a, b) in enumerate(zip(expected, actual)) if a != b]
    assert not differences, (len(differences), differences[:8])
    print(f"{2 * len(rows)} control publish admission cases match")


if __name__ == "__main__":
    main()
