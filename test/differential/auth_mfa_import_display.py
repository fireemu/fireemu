"""Compare per-row MFA import diagnostics and public lookup with Rust."""

import argparse
import csv
from pathlib import Path
import random
import tempfile
import uuid

from auth_mfa_totp_import import factor_views
from cli_auth_exact_sidecar import profile
from cli_auth_file_roundtrip import AuthClient, ROOT, running

FIELDS = ("mfaEnrollmentId", "displayName", "enrolledAt", "phoneInfo")
GROUPS = {"All": FIELDS, "FromName": FIELDS[1:], "FromTime": FIELDS[2:]}
TEXT = dict(zip(FIELDS, ("factor", "Office ☎", "2020-01-02T03:04:05.123Z", "+16505550101")))
VALUES = {"Null": None, "Empty": "", "Number": 7, "Bool": False, "Array": [], "Object": {}}


def cases():
    names = {"Tab": "desk\tA", "NullChar": "a\x00z", "LastC0": "z\x1f", "Space": " ",
             "Tilde": "~", "Delete": "\x7f", "FirstC1": "\x80", "NextLine": "a\x85b",
             "LastC1": "x\x9f", "NoBreak": "\xa0", "Multi": "é☀📞"}
    with (ROOT / "verification/pict/auth-mfa-batch-controls.tsv").open() as table:
        for row in csv.DictReader(table, delimiter="\t"):
            factor = TEXT | {"displayName": names[row["Name"]]}
            if row["Factor"] == "Totp":
                del factor["phoneInfo"]
                factor["totpInfo"] = {"sharedSecretKey": "A" * 16}
            elif row["Context"] == "BadPhone":
                factor["phoneInfo"] = "bad"
            yield row["Profile"], row["Context"], row["Account"], factor

    for value in (*range(0x21), *range(0x7e, 0xa1)):
        yield "Emulator", "Valid", "Fresh", TEXT | {"displayName": chr(value)}

    with (ROOT / "verification/pict/auth-mfa-import-display.tsv").open() as table:
        rows = list(csv.DictReader(table, delimiter="\t"))
    for row in rows:
        factor = {"mfaEnrollmentId": "factor"}
        if row["Factor"] == "Totp":
            factor["totpInfo"] = {"sharedSecretKey": "A" * 16}
        elif row["Factor"] != "Unsupported":
            factor["phoneInfo"] = TEXT["phoneInfo"] if row["Factor"] == "Phone" else "bad"
        field, value = row["Field"], row["Value"]
        for key in GROUPS.get(field, (field,)):
            if value == "Omitted":
                factor.pop(key, None)
            else:
                factor[key] = TEXT[key] if value == "Text" else VALUES[value]
        yield row["Profile"], row["Context"], row["Account"], factor

    rng = random.Random(793)
    for mode in ("Strict", "Emulator", "Exact"):
        for _ in range(24):
            factor = {key: rng.choice([TEXT[key], "", None, True, {}, [], rng.random()]) for key in FIELDS}
            yield mode, rng.choice(("Valid", "Second")), rng.choice(("Fresh", "Overwrite")), factor


def exercise(engine, reference, config, mode, rows, portctl):
    profile(config, mode)
    users, old, generated = [{"localId": "before"}], [], set()
    for index, (_, context, account, factor) in enumerate(rows, 1):
        uid = f"row-{index}"
        if account == "Overwrite":
            old.append({"localId": uid, "email": f"old-{uid}@example.test", "emailVerified": True,
                        "mfaInfo": [TEXT | {"mfaEnrollmentId": "previous"}]})
        factors = [factor]
        if context == "Second":
            factors.insert(0, {"phoneInfo": "+16505550102", "mfaEnrollmentId": "first"})
        elif context in ("First", "Duplicate"):
            factors.append(TEXT | {"mfaEnrollmentId": "factor" if context == "Duplicate" else "second"})
        elif context in ("Fifth", "Sixth"):
            length = 5 if context == "Fifth" else 6
            factors = [TEXT | {"mfaEnrollmentId": f"other-{n}"} for n in range(length - 1)] + factors
        if not factor.get("mfaEnrollmentId"):
            generated.add(uid)
        user = {"localId": uid, "emailVerified": context != "Unverified", "mfaInfo": factors}
        if context != "MissingEmail":
            user["email"] = f"new-{uid}@example.test"
        users.append(user)
    users.append({"localId": "after"})

    with running(engine, reference, config, ["--storage-port", "0"], portctl) as address, AuthClient(address) as client:
        status, response = client.request(":batchCreate", {"users": old})
        assert status == 200 and not response.get("error"), response
        status, response = client.request(":batchCreate", {"users": users, "allowOverwrite": True})
        assert status == 200, response
        status, result = client.request(":lookup", {"localId": [u["localId"] for u in users]})
        assert status == 200, result
        factors = factor_views(result)
        emails = {u["localId"]: u.get("email") for u in result["users"]}
        assert {"before", "after"} <= emails.keys()
        for error in response.get("error", []):
            uid = users[error["index"]]["localId"]
            if rows[error["index"] - 1][2] == "Overwrite":
                assert emails[uid] == f"old-{uid}@example.test" and factors[uid][0]["mfaEnrollmentId"] == "previous"
            else:
                assert uid not in emails
        if mode != "Emulator":
            for uid in generated:
                for item in factors.get(uid, []):
                    if item["mfaEnrollmentId"] not in ("first", "previous"):
                        assert uuid.UUID(item["mfaEnrollmentId"]).version == 4
                        item["mfaEnrollmentId"] = "<generated>"
        return response.get("error", []), emails, factors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--native", type=Path, default=ROOT / "build/femu_cli")
    parser.add_argument("--portctl", type=Path)
    args = parser.parse_args()
    all_rows = list(cases())
    with tempfile.TemporaryDirectory() as tmp:
        config = Path(tmp) / "config.json"
        for mode in ("Strict", "Emulator", "Exact"):
            rows = [row for row in all_rows if row[0] == mode]
            expected = exercise(args.reference.resolve(), True, config, mode, rows, args.portctl)
            actual = exercise(args.native.resolve(), False, config, mode, rows, args.portctl)
            for label, rust, native in zip(("errors", "emails", "factors"), expected, actual):
                assert rust == native, (mode, label, rust, native)
    print(f"{len(all_rows)} MFA import cases matched")


if __name__ == "__main__":
    main()
