"""Compare omitted account fields and explicit nulls across the Auth CLI file lifecycle."""

import argparse
import csv
import json
from pathlib import Path
import subprocess
import tempfile

from cli_auth_activity_times import snapshot
from cli_auth_exact_sidecar import profile
from cli_auth_file_roundtrip import ACCOUNT, ROOT, launch, request, running
from cli_auth_mfa_artifact import ACCOUNTS_PATH, PHONE, seed

VALUES = {"Epoch": "0", "Decimal": "1700000000123", "Plus": "+000000000000000000001234",
          "Negative": "-1001", "Min": str(-(2 ** 63)), "Max": str(2 ** 63 - 1),
          "Underflow": str(-(2 ** 63) - 1), "Overflow": str(2 ** 63),
          "Empty": "", "Null": None, "Number": 42}
NULLS = {"DisplayNull": "displayName", "PhotoNull": "photoUrl", "EmailNull": "email",
         "VerifiedNull": "emailVerified", "DisabledNull": "disabled"}


def write_source(source, case):
    seed(source, [])
    row = {"localId": ACCOUNT["localId"]} if case["Member"] == "Omitted" else ACCOUNT.copy()
    if case["Member"] in NULLS:
        row[NULLS[case["Member"]]] = None
    for name, key in (("Created", "createdAt"), ("Since", "validSince")):
        if case[name] != "Absent":
            row[key] = VALUES[case[name]]
    if case["Factor"] != "Absent":
        factor = PHONE.copy()
        if case["Factor"] == "Inherit":
            del factor["enrolledAt"]
        row["mfaInfo"] = [factor]
    path = source / ACCOUNTS_PATH
    data = json.loads(path.read_text())
    data["users"] = [row]
    path.write_text(json.dumps(data))


def lookup(address):
    status, body = request(address, ":lookup", {"localId": [ACCOUNT["localId"]]})
    assert status == 200 and len(body["users"]) == 1
    return body["users"][0]


def observe(root, engine, case):
    root.mkdir()
    config, source, output = root / "config.json", root / "source", root / "published"
    profile(config, case["Profile"])
    write_source(source, case)
    seed(output, [])
    before, prior = snapshot(source), snapshot(output)
    flags = ["--import", str(source), "--export-on-exit", str(output)]
    invalid = (case["Created"] in ("Empty", "Null", "Underflow")
               or case["Since"] in ("Null", "Number", "Overflow") or case["Member"] in NULLS)
    if invalid:
        ready = root / "ready.json"
        result = subprocess.run(launch(*engine, config, ready, flags, None), cwd=root, input=b"",
                                capture_output=True, timeout=10)
        if result.returncode != 1 or ready.exists():
            raise AssertionError((case, result.returncode))
        # A later failure to publish the output must not pass as a rejected input.
        if engine[1]:
            assert b"--import" in result.stderr and b"accounts.json" in result.stderr, (case, result.stderr)
        else:
            assert b"cannot import Auth accounts:" in result.stderr, (case, result.stderr)
        assert snapshot(source) == before and snapshot(output) == prior
        return "refused"
    with running(*engine, config, flags, None) as address:
        initial = lookup(address)
        assert snapshot(output) == prior
    assert snapshot(source) == before
    saved = json.loads((output / ACCOUNTS_PATH).read_text())
    with running(*engine, config, ["--import", str(output)], None) as address:
        restored = lookup(address)
    return initial, saved, restored


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--required-cases", action="store_true")
    args = parser.parse_args()
    table = "cli-auth-file-defaults" + (".seed" if args.required_cases else "") + ".tsv"
    with (ROOT / "verification/pict" / table).open() as stream:
        cases = list(csv.DictReader(stream, delimiter="\t"))
    differences = []
    with tempfile.TemporaryDirectory(prefix="auth-file-defaults-") as tmp:
        for n, case in enumerate(cases):
            rust = observe(Path(tmp) / f"rust-{n}", (args.reference.resolve(), True), case)
            try:
                native = observe(Path(tmp) / f"native-{n}", (args.native.resolve(), False), case)
            except RuntimeError as error:
                native = str(error)[:180]
            if rust != native:
                differences.append((case, rust, native))
    for item in differences:
        print(item)
    assert not differences, f"{len(differences)} of {len(cases)} Auth file cases differ"
    print(f"{len(cases)} Auth account default, null and enrollment file cases match")


if __name__ == "__main__":
    main()
