"""Compare scalar and list selectors for administrative lookups of synthetic Auth accounts."""

import argparse
import csv
from pathlib import Path
import tempfile

from cli_auth_exact_sidecar import profile
from cli_auth_file_roundtrip import ROOT, request, running
from cli_auth_multi_user import seed
from cli_auth_phone_accounts import accounts


def exercise(root, mode, cases, engine, portctl):
    root.mkdir()
    config, source = root / "config.json", root / "source"
    profile(config, mode)
    rows = accounts({"Primary": "Distinct", "Factor": "Absent"})
    seed(source, rows)
    answers = []
    with running(*engine, config, ["--import", str(source)], portctl) as address:
        for case in cases:
            field = case["Field"]
            if case["Match"] == "Hit":
                value = rows[0][field]
                expected = [rows[0]["localId"]]
            else:
                value = {"email": "missing@example.test", "localId": "absent", "phoneNumber": "+15559999999"}[field]
                expected = []
            selector = {"String": value, "Array": [value], "Repeated": [value, value]}[case["Shape"]]
            status, body = request(address, ":lookup", {field: selector})
            ids = [row["localId"] for row in body.get("users", [])]
            assert status == 200 and ids == expected, (case, status, ids)
            answers.append(body)
        status, body = request(address, ":lookup", {
            "localId": rows[1]["localId"], "email": [rows[0]["email"], rows[1]["email"]], "phoneNumber": rows[2]["phoneNumber"]})
        assert status == 200 and [row["localId"] for row in body["users"]] == [rows[i]["localId"] for i in (1, 0, 2)]
        answers.append(body)
    return answers


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--portctl", type=Path)
    args = parser.parse_args()
    with (ROOT / "verification/pict/auth-lookup-string-selectors.tsv").open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    with tempfile.TemporaryDirectory() as tmp:
        for mode in ("Emulator", "Strict", "Exact"):
            rows = [case for case in cases if case["Profile"] == mode]
            a, b = [exercise(Path(tmp) / f"{mode}-{rust}", mode, rows, (binary.resolve(), rust), args.portctl)
                    for binary, rust in ((args.reference, True), (args.native, False))]
            assert a == b, mode
    print(f"{len(cases)} string selector cases and three mixed lookups matched")


if __name__ == "__main__":
    main()
