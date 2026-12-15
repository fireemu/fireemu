"""Check the exact customAttributes string visible through the account management API."""

import argparse
import csv
import json
from pathlib import Path
import tempfile

from cli_auth_exact_sidecar import profile
from cli_auth_file_roundtrip import AuthClient, ROOT, running

VALUES = {
    "Existing": '{ "b": 1,  "a" : [ 2 ] }',
    "Braces": "{}",
    "Spaced": ' { "z": 2, "a" : 1 } ',
    "Empty": " { } ",
    "Escapes": r' {"x":"\b\f\u0020"} ',
    "Duplicate": '{"a":1,"a":2}',
    "Exponent": '{"a" : -0.0, "v" : 2.50e+3}',
    "Unicode": r'{"jp":"\u6771京"}',
    "Newlines": '{\n  "k": [1,\t2]\n}\n',
    "Limit": '{"k":"' + "x" * 992 + '"}',
    "Over": '{"k":"' + "x" * 993 + '"}',
    "EmptyName": '{"":1}',
    "NonObject": '1',
    "Null": None,
    "Missing": None,
    "Number": 3,
    "Reserved": '{"sub":"example"}',
    "Broken": "{",
    "Blank": "",
    "IdeographicSpace": "\u3000",
    "NoBreakSpace": "\u00a0",
    "AllSpaces": "\t\n\v\f\r \x85\xa0\u1680" + "".join(map(chr, range(0x2000, 0x200b))) + "\u2028\u2029\u202f\u205f\u3000",
    "ZeroWidthSpace": "\u200b",
    "PrefixedObject": "\u3000{x:1}",
    "VerticalTab": "\v",
    "QuotedLimit": '{x:"' + "a" * 992 + '"}',
    "QuotedOver": '{x:"' + "a" * 993 + '"}',
    "QuotedRawLimit": '{x:"' + "a" * 994 + '"}',
    "RawDEL": '{a:"\x7f"}',
    "RawC1": '{a:"\u0080"}',
    "OverflowEOF": '{"a":1e400',
    "OverflowTrailing": '1e400 x',
    "Sorted": '{"a":1,"b":2}',
}


def observe(client, case, uid):
    text = VALUES[case["Value"]]
    row = {"localId": uid}
    if case["Route"] == "Batch" and case["Value"] != "Missing":
        row["customAttributes"] = text
    responses = [client.request(":batchCreate", {"users": [row]})]

    def read():
        status, body = client.request(":lookup", {"localId": [uid]})
        users = body.get("users", [])
        return status, [(item.get("localId"), "customAttributes" in item, item.get("customAttributes")) for item in users]

    def update(fields):
        status, body = client.request(":update", {"localId": uid, **fields})
        return status, body.get("customAttributes"), body.get("error")

    if case["Route"] == "Update":
        responses.append(update({} if case["Value"] == "Missing" else {"customAttributes": text}))
    responses.append(read())
    fields = {
        "Replace": {"customAttributes": ' { "next":true } '},
        "Display": {"displayName": "Changed"},
        "Invalid": {"customAttributes": "[1,2]" if case["Value"] == "Existing" else "[]"},
    }.get(case["Next"])
    if fields is not None:
        responses.extend([update(fields), read()])
    return responses


def exercise(folder, binary, reference, rows, scenario=observe):
    folder.mkdir()
    results = {}
    for mode in sorted({case["Profile"] for case in rows}):
        config = folder / "config.json"
        profile(config, mode)
        with running(binary, reference, config, [], None) as address, AuthClient(address) as client:
            for index, case in enumerate(rows):
                if case["Profile"] == mode:
                    results[index] = scenario(client, case, f"attr-{index}")
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    parser.add_argument("--required-cases", action="store_true")
    args = parser.parse_args()
    table = "auth-attributes-text" + (".seed" if args.required_cases else "") + ".tsv"
    with (ROOT / "verification/pict" / table).open() as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    boundaries = ("RawDEL", "RawC1", "OverflowEOF", "OverflowTrailing")
    first = len(rows)
    rows.extend(dict(Profile="Emulator", Route="Update", Value=value, Next="Read") for value in boundaries)
    with tempfile.TemporaryDirectory(prefix="auth-attribute-text-") as tmp:
        rust = exercise(Path(tmp) / "rust", args.reference.resolve(), True, rows)
        native = exercise(Path(tmp) / "native", args.native.resolve(), False, rows)
    pins = json.loads((ROOT / "test/conformance/own_grammars_known.json").read_text())
    for i in range(first, first + 2):
        normalized = VALUES[rows[i]["Value"]].replace("{a:", '{"a":')
        assert native[i][1:] == [(200, None, None), (200, [(f"attr-{i}", True, normalized)])]
    for i in range(first + 2, len(rows)):
        pin = pins["auth/rust/" + VALUES[rows[i]["Value"]]]
        assert pin["reason"].strip() and pin["native"] != pin["reference"]
        for result, side in ((native, "native"), (rust, "reference")):
            status, _, error = result[i][1]
            message = "INVALID_CLAIMS : " + pin[side]["message"]
            assert status == 400 and error["message"] == message
            assert result[i][2] == (200, [(f"attr-{i}", False, None)])
            for item in error["errors"]:
                assert item["message"] == message
                item["message"] = ""
            error["message"] = ""
    mismatches = [i for i in range(len(rows)) if rust[i] != native[i]]
    for i in mismatches:
        print((rows[i], rust[i], native[i]))
    assert not mismatches, f"{len(mismatches)} of {len(rows)} account attribute cases differ"
    print(f"{len(rows)} account attribute text cases, 2 known diagnostics, 0 unexplained")


if __name__ == "__main__":
    main()
