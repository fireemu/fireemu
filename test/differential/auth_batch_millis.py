"""Compare request-wide decoding of Auth import timestamps with the Rust emulator."""

import argparse
import csv
import json
from pathlib import Path
import tempfile

from cli_auth_exact_sidecar import profile
from cli_auth_file_roundtrip import ROOT, request, request_json_text, running

# These are JSON tokens. Serializing them as Python numbers would lose the original kind.
RAW = {"NegativeZero": "-0", "Exponent": "0e0", "Nested": "[-0,18446744073709551615]"}
VALUES = {
    "QuotedZero": "-0", "LargeUnsigned": 2 ** 63, "MaxUnsigned": 2 ** 64 - 1,
    "RawMax": 2 ** 63 - 1, "RawMin": -(2 ** 63),
    **{name: "__raw_number__" for name in RAW},
    "Null": None, "Zero": 0, "Min": str(-(2 ** 63)), "Max": str(2 ** 63 - 1),
    "Overflow": str(2 ** 63), "Underflow": str(-(2 ** 63) - 1), "Bad": "yesterday",
    "Float": 1.5, "Bool": True, "List": [0], "Object": {}, "Signed": "+0000123",
}


ENVELOPES = (
    "", " ", "null", "true", "0", "-0", '"users"', "[0]", "{}", " {} ", '{"other":1}',
    '{"users":"x"}', '{"users":[]}', "{", "{}x", '{"users":[{"createdAt":1e1000}]}',
    '{"users":[{"localId":"anchor","email":"new@example.test"}],"allowOverwrite":true}x',
)


def envelopes(address):
    old = "old@example.test"
    seed = {"users": [{"localId": "anchor", "email": old}]}
    assert request(address, ":batchCreate", seed)[0] == 200
    results = []
    for raw in ENVELOPES:
        status, body = request_json_text(address, ":batchCreate", raw)
        lookup, result = request(address, ":lookup", {"localId": ["anchor"]})
        assert status == 400 and lookup == 200 and result["users"][0]["email"] == old, raw
        results.append((status, body))
    return results


def trial(address, index, case):
    uid = f"row-{index}"
    previous = f"old-{uid}@example.test"
    status, result = request(address, ":batchCreate", {"users": [{"localId": uid, "email": previous}]})
    assert status == 200 and not result.get("error"), result
    field = case["Time"]
    target = {"localId": uid, "email": f"new-{uid}@example.test"}
    if field == "Both":
        target.update(createdAt=VALUES[case["Value"]], lastLoginAt="invalid")
    else:
        target[field] = VALUES[case["Value"]]
    if case["Context"] == "RowShape":
        target["mfaInfo"] = [None]
    if case["Context"] == "InvalidBytes":
        target["salt"] = "!"
    users = [{"localId": f"left-{uid}"}, {"localId": f"right-{uid}"}]
    users.insert(("First", "Middle", "Last").index(case["Position"]), target)
    body = {"users": users, "allowOverwrite": True}
    if case["Context"] == "InvalidOption":
        body["hashAlgorithm"] = "unsupported-option"
    text = json.dumps(body)
    if case["Value"] in RAW:
        assert text.count('"__raw_number__"') == 1
        text = text.replace('"__raw_number__"', RAW[case["Value"]])
    status, response = request_json_text(address, ":batchCreate", text)
    lookup, result = request(address, ":lookup", {"localId": [u["localId"] for u in users]})
    assert lookup == 200 and status in (200, 400), (case, status, lookup)
    found = {item["localId"]: item.get("email") for item in result["users"]}
    if status == 400:
        assert found == {uid: previous}, (case, found)
    else:
        assert len(found) == 3
    return status, response, found


def run(engine, reference, config, cases, portctl):
    with running(engine, reference, config, ["--storage-port", "0"], portctl) as address:
        return envelopes(address) + [trial(address, i, case) for i, case in enumerate(cases)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--native", type=Path, default=ROOT / "build/femu_cli")
    parser.add_argument("--portctl", type=Path)
    args = parser.parse_args()
    with (ROOT / "verification/pict/auth-batch-millis.tsv").open() as table:
        rows = list(csv.DictReader(table, delimiter="\t"))
    mismatches = []
    with tempfile.TemporaryDirectory() as tmp:
        config = Path(tmp) / "config.json"
        for mode in ("Emulator", "Strict", "Exact"):
            profile(config, mode)
            cases = [row for row in rows if row["Profile"] == mode]
            rust = run(args.reference.resolve(), True, config, cases, args.portctl)
            native = run(args.native.resolve(), False, config, cases, args.portctl)
            cases = list(ENVELOPES) + cases
            assert len(cases) == len(rust) == len(native)
            for case, expected, result in zip(cases, rust, native):
                if expected != result:
                    mismatches.append((case, expected, result))
    assert not mismatches, (len(mismatches), mismatches[:4])
    print(f"{len(rows)} Auth batch timestamps and {3 * len(ENVELOPES)} request bodies matched")


if __name__ == "__main__":
    main()
