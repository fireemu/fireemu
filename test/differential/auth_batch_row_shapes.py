"""Compare the precedence and effects of Auth import row shape errors with Rust."""

import argparse
import csv
from pathlib import Path
import tempfile

from cli_auth_exact_sidecar import profile
from cli_auth_file_roundtrip import AuthClient, ROOT, running


def field(key, shape, valid):
    if shape == "Omitted":
        return {}
    values = {"Null": None, "Empty": [], "Object": {}, "Scalar": False, "Valid": [valid],
              "NullEntry": [None], "StringEntry": ["bad"], "First": [[], valid], "Last": [valid, 7]}
    return {key: values[shape]}


def trial(engine, reference, config, rows, portctl):
    users, existing, ids = [{"localId": "first"}], [], ["first", "last"]
    for index, case in enumerate(rows, 1):
        uid = f"user-{index}"
        ids.append(uid)
        if case["Account"] == "Overwrite":
            existing.append({"localId": uid, "email": f"old-{uid}@example.test"})
        user = {"emailVerified": True}
        if case["Context"] != "MissingId":
            user["localId"] = uid
        if case["Context"] != "MissingEmail":
            user["email"] = "bad" if case["Context"] == "InvalidEmail" else f"new-{uid}@example.test"
        user.update(field("mfaInfo", case["Mfa"], {"mfaEnrollmentId": "f", "phoneInfo": "+16505550101"}))
        user.update(field("providerUserInfo", case["Provider"], {"providerId": "phone"}))
        users.append(user)
    users.append({"localId": "last"})
    with running(engine, reference, config, ["--storage-port", "0"], portctl) as address, AuthClient(address) as client:
        status, body = client.request(":batchCreate", {"users": existing})
        assert status == 200 and not body.get("error"), body
        status, response = client.request(":batchCreate", {"users": users, "allowOverwrite": True})
        assert status == 200, response
        status, result = client.request(":lookup", {"localId": ids})
        assert status == 200, result
        found = {item["localId"]: item.get("email") for item in result["users"]}
        assert {"first", "last"} <= found.keys()
        for error in response.get("error", []):
            index = error["index"]
            uid = f"user-{index}"
            if rows[index - 1]["Account"] == "Overwrite":
                assert found[uid] == f"old-{uid}@example.test"
            else:
                assert uid not in found
        return response, found


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--native", type=Path, default=ROOT / "build/femu_cli")
    parser.add_argument("--portctl", type=Path)
    args = parser.parse_args()
    with (ROOT / "verification/pict/auth-batch-row-shapes.tsv").open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    with tempfile.TemporaryDirectory() as tmp:
        config = Path(tmp) / "config.json"
        for mode in ("Emulator", "Strict", "Exact"):
            profile(config, mode)
            rows = [row for row in cases if row["Profile"] == mode]
            rust = trial(args.reference.resolve(), True, config, rows, args.portctl)
            native = trial(args.native.resolve(), False, config, rows, args.portctl)
            assert rust == native, (mode, rust, native)
    print(f"{len(cases)} Auth batch row shape cases matched")


if __name__ == "__main__":
    main()
