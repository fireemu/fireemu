"""Compare primary and enrolled phone numbers through Auth file restore and lookup."""

import argparse
import csv
from pathlib import Path
import tempfile

from cli_auth_exact_sidecar import profile
from cli_auth_file_roundtrip import ROOT, artifact, request, running
from cli_auth_mfa_artifact import ACCOUNTS_PATH, PHONE, USER
from cli_auth_multi_user import refuse, restore, seed

NUMBERS = ["+1234567", "+15550000002", "+123456789012345"]
IDS = ["zulu", "alpha", "middle"]


def accounts(case):
    rows = []
    for i, uid in enumerate(IDS):
        row = USER | {"localId": uid, "email": f"{uid}@example.test"}
        if case["Primary"] != "Absent":
            row["phoneNumber"] = NUMBERS[i if case["Primary"] == "Distinct" else 0]
        if i == 1:
            row["providerUserInfo"] = [{"providerId": "phone", "rawId": NUMBERS[2], "phoneNumber": NUMBERS[2]}]
        if case["Factor"] != "Absent":
            number = PHONE["phoneInfo"] if case["Factor"] == "Different" else NUMBERS[0]
            row["mfaInfo"] = [PHONE | {"phoneInfo": number}]
        rows.append(row)
    return rows


def exercise(root, case, engine, portctl):
    root.mkdir()
    config, source, output = root / "config.json", root / "source", root / "output"
    profile(config, case["Profile"])
    rows = accounts(case)
    seed(source, rows)
    original = artifact(source)
    views = []
    with running(*engine, config, ["--import", str(source), "--export-on-exit", str(output)], portctl) as address:
        for number in NUMBERS + [PHONE["phoneInfo"]]:
            status, result = request(address, ":lookup", {"phoneNumber": [number]})
            expected = sorted(row["localId"] for row in rows if row.get("phoneNumber") == number)[:1]
            assert status == 200 and [r["localId"] for r in result.get("users", [])] == expected, (case, result)
            views.append(result)
        status, result = request(address, ":lookup", {"localId": IDS})
        assert status == 200 and len(result["users"]) == len(rows)
        views.append(result)
    saved = artifact(output)[ACCOUNTS_PATH.as_posix()]
    assert artifact(source) == original
    return views, saved


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--portctl", type=Path)
    args = parser.parse_args()
    engines = [(args.reference.resolve(), True), (args.native.resolve(), False)]
    with (ROOT / "verification/pict/cli-auth-phone-accounts.tsv").open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        for i, case in enumerate(cases):
            results = [exercise(root / f"{i}-{j}", case, engine, args.portctl) for j, engine in enumerate(engines)]
            assert results[0] == results[1], case
            for j, engine in enumerate(engines):
                restore(root / f"restore-{i}-{j}", case, root / f"{i}-{1-j}/output", *engine, args.portctl)
        shared = {"Profile": "Strict", "Primary": "Shared", "Factor": "Different"}
        rows = accounts(shared)
        for j, engine in enumerate(engines):
            folder = root / f"delete-{j}"
            folder.mkdir()
            config, source = folder / "config.json", folder / "source"
            profile(config, "Strict")
            seed(source, rows)
            with running(*engine, config, ["--import", str(source)], args.portctl) as address:
                for uid, expected in [("zulu", ["alpha"]), ("alpha", ["middle"]), ("middle", [])]:
                    assert request(address, ":delete", {"localId": uid})[0] == 200
                    status, result = request(address, ":lookup", {"phoneNumber": NUMBERS[:1]})
                    assert status == 200 and [r["localId"] for r in result.get("users", [])] == expected
            for i, invalid in enumerate([{"phoneNumber": v} for v in ["123", "+123456", "+1234567890123456", "", None, 1]]
                                        + [{"providerUserInfo": [{"providerId": "phone", "rawId": None}]},
                                           {"providerUserInfo": [{"providerId": "phone", "phoneNumber": "a\nb"}]}]):
                refuse(root / f"bad-{i}-{j}", [rows[0], rows[1] | invalid, rows[2]], *engine, args.portctl)
    print(f"{len(cases)} Auth phone artifact cases, owner deletions and invalid middle rows matched")


if __name__ == "__main__":
    main()
