"""Compare RTDB coverage reports and the embedded viewer with fireemu 0.79.3."""

import argparse
import csv
import http.client
import json
from pathlib import Path
import random
import re

from rtdb_filtered_events import OWNER, PROJECT, running


def exercise(address):
    records = []

    def send(method, path, body=None, owner=False, ns=PROJECT):
        conn = http.client.HTTPConnection(address, timeout=5)
        try:
            conn.request(method, f"/{path}?ns={ns}", body.encode() if body is not None else None,
                         OWNER if owner else {})
            response = conn.getresponse()
            data = response.read().decode()
            if path.startswith(".inspect/coverage") and response.status == 200:
                if path.endswith(".json"):
                    assert isinstance(json.loads(json.loads(data)), dict)
                else:
                    assert 'id="coverage-data"' in data and "</script></html>" in data
                ids = {}
                data = re.sub(r'hash@[0-9]+', lambda m: f"hash@{ids.setdefault(m[0], len(ids))}", data)
            records.append((method, path, ns, response.status, response.getheader("Content-Type"),
                            response.getheader("Cache-Control"), response.getheader("Access-Control-Allow-Origin"), data))
            return response.status
        finally:
            conn.close()

    def report(ns=PROJECT, html=False):
        path = ".inspect/coverage" + ("" if html else ".json")
        if send("GET", path, ns=ns) == 401:
            assert send("GET", path, owner=True, ns=ns) == 200
        else:
            assert records[-1][3] == 200

    def load(source, ns=PROJECT):
        assert send("PUT", ".settings/rules.json", source, True, ns) == 200, records[-1]

    report()
    report(html=True)
    send("POST", ".inspect/coverage")
    send("POST", ".inspect/coverage.json")
    load('{"rules":{}}')
    report()
    source = '{"rules":{".read":true,".write":false}}'
    table = Path(__file__).resolve().parents[2] / "verification/pict/rtdb_coverage.tsv"
    with table.open() as rows:
        for i, row in enumerate(csv.DictReader(rows, delimiter="\t")):
            ns = f"{PROJECT}-{i}"
            load(source, ns)
            write = row["Action"] == "write"
            for _ in range(2):
                send("PUT" if write else "GET", "sample.json", "1" if write else None, row["Actor"] == "owner", ns)
            if row["Reload"] == "invalid":
                send("PUT", ".settings/rules.json", "{", True, ns)
            elif row["Reload"] != "none":
                load(source + (" " if row["Reload"] == "changed" else ""), ns)
            report(ns, row["Format"] == "html")
    report()
    load("/*\u2028\u2029*/" + json.dumps({"rules": {
        ".read": 'true && (false || data.child("é😀").exists())',
        ".write": "false && data.child('missing').val().contains('x')",
        "allowed": {".read": "true || false || false", ".write": True,
                    ".validate": "newData.isString() && newData.val().length > 0"},
        "runtimeError": {".read": "data.child('missing').val().contains('x')"},
        "escape": {".read": "'</script>&' != ''"},
    }}, ensure_ascii=False, indent=2).replace("\n", "\r\n"))
    report()
    for name in ("", "allowed", "runtimeError"):
        send("GET", name + ".json")
    for value in ('"observed"', '0'):
        send("PUT", "allowed.json", value)
    report()
    report(html=True)
    load('{"rules":{"$id":{".read":"$id != null"}}}')
    for i in range(66):
        send("GET", f"{i}.json")
    report()
    load(json.dumps({"rules": {
        "é😀": {".read": "  '😀'.length > 0 && (\ntrue)"},
        "__proto__": {".read": True}, "constructor": {".read": False},
        "prototype": {".read": "true || data.child('unvisited').exists()"},
        ".indexOn": ["a", "b"],
    }}, ensure_ascii=False))
    report(html=True)

    # Exercise both sides of the per-expression string budget and a repeated retained value.
    load('{"rules":{".write":true,".validate":"newData.val() != null"}}')
    for value in ("x" * 65535, "y", "z", "y"):
        send("PUT", ".json", json.dumps(value))
    report()

    rng = random.Random(793)
    terms = ["true", "false", "data.exists()", "auth == null", "data.val() == null",
             "(1 + 2 + 3 == 6)", "('abc'.length == 3)", "data['child']('x').exists()"]
    expressions = {}
    for i in range(12):
        expr = rng.choice([" && ", " || "]).join(rng.choices(terms, k=4))
        expressions[f"row{i}"] = {".read": expr}
    load(json.dumps({"rules": expressions}))
    for name in expressions:
        send("GET", name + ".json")
    report()
    report(html=True)
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("native", type=Path)
    parser.add_argument("--portctl", type=Path)
    args = parser.parse_args()
    for profile in ("strict", "emulator"):
        with running(args.reference.resolve(), True, profile, args.portctl) as address:
            expected = exercise(address)
        with running(args.native.resolve(), False, profile, args.portctl) as address:
            actual = exercise(address)
        assert len(expected) == len(actual)
        for i, (want, got) in enumerate(zip(expected, actual)):
            if want != got:
                pos = next((j for j, (a, b) in enumerate(zip(want[-1], got[-1])) if a != b),
                           min(len(want[-1]), len(got[-1])))
                raise AssertionError((profile, i, want[:-1], got[:-1], pos,
                                      want[-1][max(0, pos-60):pos+120], got[-1][max(0, pos-60):pos+120]))
        print(f"{profile}: {len(actual)} RTDB responses match")


if __name__ == "__main__":
    main()
