"""Compare formatting of the same ordered JSON trees, with both angle bracket policies."""
import csv
import json
import os
import random
import subprocess

leaves = dict(text="é雪🦊<>/", control='\0\n\r\t\b\f\x1f"\\', integer=-9223372036854775808,
              decimal=0.125, empty={}, boolean=True, null=None)
cases = [[], {}, *leaves.values(), [False, [], {}, 0, 1.25e-12]]
with open("verification/pict/provenance.tsv") as table:
    for row in csv.DictReader(table, delimiter="\t"):
        value = leaves[row["leaf"]]
        for i in range(int(row["depth"])):
            kind = row["container"]
            if kind == "object" or (kind == "mixed" and i % 2):
                value = {"<>": value, "雪": []}
            else:
                value = [None, value, {}]
        cases.append(value)
rng = random.Random(8439)
for _ in range(512):
    value = rng.choice(list(leaves.values()))
    for _ in range(rng.randrange(1, 9)):
        value = [value, rng.randrange(-10000, 10000)] if rng.randrange(2) else {"a": value, "b": False}
    cases.append(value)

# serde_json::Value uses sorted maps. Supply the same member order to the C tree formatter.
if len(cases) != 543:
    raise SystemExit("Incomplete pretty case inventory")
stream = "".join(json.dumps(v, sort_keys=True) + "\n" for v in cases).encode()
oracle_bin = os.environ.get("FEMU_CONFORMANCE_ORACLE", "build/conformance-oracle/release/conformance-oracle")
oracle = subprocess.check_output([oracle_bin, "pretty"], input=stream)
actual = subprocess.check_output(["build/conformance/pretty_driver"], input=stream).splitlines()
expected = []
for line in oracle.splitlines():
    text = json.loads(line)
    expected.extend([text, text.replace("<", "\\u003c").replace(">", "\\u003e")])
if len(actual) != 2 * len(cases) or len(expected) != len(actual):
    raise SystemExit("Incomplete pretty output")
errors = [i for i, (a, b) in enumerate(zip(actual, expected)) if bytes.fromhex(a.decode()) != b.encode()]
print(f"JSON pretty: {len(actual)} cases, {len(errors)} differences")
if errors:
    raise SystemExit(f"First differing row: {errors[0]}")
