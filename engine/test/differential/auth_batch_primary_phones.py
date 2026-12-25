"""Compare administrative batch imports of primary phone numbers with restored account files."""

import argparse
import csv
from pathlib import Path
import tempfile

from cli_auth_exact_sidecar import profile
from cli_auth_file_roundtrip import AuthClient, ROOT, artifact, running
from cli_auth_mfa_artifact import ACCOUNTS_PATH, PHONE, USER
from cli_auth_multi_user import seed

SHARED, OLD, FREE = "+15550000101", "+15550000202", "+15550000303"


def scenario(root, case, engine, portctl):
    root.mkdir()
    config, source, output = root / "config.json", root / "source", root / "output"
    profile(config, case["Profile"])
    seed(source, [USER | {"localId": "zulu", "email": "zulu@example.test", "phoneNumber": SHARED},
                  USER | {"localId": "beta", "email": "beta@example.test", "phoneNumber": OLD, "mfaInfo": [PHONE]}])
    target = "alpha" if case["Target"] == "New" else "beta"
    phone = {"Shared": SHARED, "Free": FREE, "Factor": PHONE["phoneInfo"], "Invalid": "bad"}[case["Phone"]]
    batch = {"allowOverwrite": case["Target"] == "ExistingOverwrite",
             "users": [{"localId": target, "phoneNumber": phone}, {"localId": "middle", "phoneNumber": SHARED}]}
    with running(*engine, config, ["--import", str(source), "--export-on-exit", str(output)], portctl) as address, AuthClient(address) as client:
        status, body = client.request(":batchCreate", batch)
        assert status == 200, (case, body)
        rejected = case["Phone"] == "Invalid" or (case["Profile"] == "Emulator" and case["Target"] == "ExistingKeep")
        assert [r["index"] for r in body.get("error", [])] == ([0] if rejected else []), (case, body)
        phones = [client.request(":lookup", {"phoneNumber": [number]}) for number in (SHARED, OLD, FREE, PHONE["phoneInfo"])]
        users = client.request(":lookup", {"localId": ["alpha", "beta", "middle", "zulu"]})
        assert users[0] == 200 and all(status == 200 for status, _ in phones)
        expected_owners = sorted(["zulu", "middle"] + ([target] if not rejected and phone == SHARED else []))
        assert [row["localId"] for row in phones[0][1]["users"]] == expected_owners[:1]
    return body, phones, users, artifact(output)[ACCOUNTS_PATH.as_posix()]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--portctl", type=Path)
    args = parser.parse_args()
    with (ROOT / "verification/pict/auth-batch-primary-phones.tsv").open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    with tempfile.TemporaryDirectory() as tmp:
        for i, case in enumerate(cases):
            a, b = [scenario(Path(tmp) / f"{i}-{ref}", case, (binary.resolve(), ref), args.portctl)
                    for binary, ref in ((args.reference, True), (args.native, False))]
            assert a == b, case
    print(f"{len(cases)} primary phone batch imports matched")


if __name__ == "__main__":
    main()
