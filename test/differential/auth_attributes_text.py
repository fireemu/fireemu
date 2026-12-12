"""Check the exact customAttributes string visible through the account management API."""

import argparse
import csv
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
    with tempfile.TemporaryDirectory(prefix="auth-attribute-text-") as tmp:
        rust = exercise(Path(tmp) / "rust", args.reference.resolve(), True, rows)
        native = exercise(Path(tmp) / "native", args.native.resolve(), False, rows)
    mismatches = [i for i in range(len(rows)) if rust[i] != native[i]]
    for i in mismatches:
        print((rows[i], rust[i], native[i]))
    assert not mismatches, f"{len(mismatches)} of {len(rows)} account attribute cases differ"
    print(f"{len(rows)} account attribute text cases match")


if __name__ == "__main__":
    main()
