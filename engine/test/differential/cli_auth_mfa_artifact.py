"""Compare ordinary Auth MFA enrollments through the Rust and C CLI file lifecycle."""

import argparse
import base64
import csv
import json
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile

from auth_mfa_totp_import import PUBLIC_FACTOR_FIELDS
from cli_auth_exact_sidecar import profile
from cli_auth_file_roundtrip import ACCOUNT, ROOT, artifact, launch, request, running

ACCOUNTS_PATH = Path("auth_export/accounts.json")
# This fixed test vector belongs only to throwaway fixtures.
SYNTHETIC_SECRET = "JBSWY3DPEHPK3PXP" * 2
PHONE = {"mfaEnrollmentId": "phone", "phoneInfo": "+15555550110",
         "displayName": "", "enrolledAt": "2026-01-02T03:04:05.123456Z"}
TOTP = {"totpInfo": {"sharedSecretKey": SYNTHETIC_SECRET.lower()}, "mfaEnrollmentId": ""}
USER = ACCOUNT | {"createdAt": "1700000000123", "validSince": "1700000000"}


def seed(folder, factors, user=USER):
    (folder / ACCOUNTS_PATH.parent).mkdir(parents=True)
    (folder / "firebase-export-metadata.json").write_text(json.dumps({
        "version": "15.28.2", "auth": {"version": "15.28.2", "path": "auth_export"}}))
    (folder / "auth_export/config.json").write_text("{}")
    (folder / ACCOUNTS_PATH).write_text(json.dumps({
        "kind": "identitytoolkit#DownloadAccountResponse", "users": [user | {"mfaInfo": factors}]}))


def read_factors(address):
    status, response = request(address, ":lookup", {"localId": [USER["localId"]]})
    assert status == 200 and len(response.get("users", [])) == 1, "lookup failed"
    factors = response["users"][0]["mfaInfo"]
    assert all(factor.keys() <= PUBLIC_FACTOR_FIELDS and factor.get("totpInfo", {}) == {}
               for factor in factors), "non-public factor field"
    return factors


def initial(root, case, engine, portctl):
    root.mkdir()
    config, output = root / "fireemu.json", root / "published"
    profile(config, case["Profile"])
    flags = ["--export-on-exit", str(output)]
    secret = SYNTHETIC_SECRET
    if case["Source"] == "File":
        length = 64 if case["Profile"] == "Exact" else 16
        secret = base64.b32encode(bytes(range(length))).decode()
    # In CLI artifacts Rust ignores embedded as well as trailing Base32 padding.
    encoded = f"{secret[:4]}={secret[4:]}=" if case["Source"] == "File" else secret
    totp = TOTP | {"totpInfo": {"sharedSecretKey": encoded.lower()}}
    factors = {"Phone": [PHONE], "Totp": [totp], "Mixed": [totp, PHONE]}[case["Factors"]]
    if case["Source"] == "File":
        source = root / "input"
        factors = [item | {"phoneInfo": "+1*******0110", "unobfuscatedPhoneInfo": PHONE["phoneInfo"]}
                   if "phoneInfo" in item else item for item in factors]
        seed(source, factors)
        flags += ["--import", str(source)]
    with running(*engine, config, flags, portctl) as address:
        if case["Source"] == "REST":
            status, response = request(address, ":batchCreate", {"users": [ACCOUNT | {"mfaInfo": factors}]})
            assert status == 200 and "error" not in response, case
        lookup = read_factors(address)
    assert stat.S_IMODE((output / ACCOUNTS_PATH).stat().st_mode) == 0o600, case
    saved = artifact(output)
    written = saved[ACCOUNTS_PATH.as_posix()]["users"][0]["mfaInfo"]
    assert len(written) == len(factors), case
    for factor in written:
        if "totpInfo" in factor:
            assert factor["totpInfo"].get("sharedSecretKey") == secret, case
        else:
            assert factor["phoneInfo"] == factor["unobfuscatedPhoneInfo"] == PHONE["phoneInfo"], case
    return output, lookup, saved


def restore(root, case, source, engine, portctl):
    root.mkdir()
    local = root / "source"
    shutil.copytree(source, local)
    config = root / "fireemu.json"
    profile(config, case["Profile"])
    expected = artifact(source)
    with running(*engine, config, ["--import", str(local), "--export-on-exit"], portctl) as address:
        lookup = read_factors(address)
        assert artifact(local) == expected, case
    assert artifact(local) == expected, case
    return lookup


def refuse(root, engine, portctl, label, factors, mode="Strict", user=USER):
    root.mkdir()
    config, source, output = root / "fireemu.json", root / "input", root / "absent"
    profile(config, mode)
    seed(source, factors, user)
    before = artifact(source)
    ready = root / "ready.json"
    command = launch(*engine, config, ready, ["--import", str(source), "--export-on-exit", str(output)], portctl)
    run = subprocess.run(command, cwd=root, input=b"", capture_output=True, timeout=10)
    if run.returncode == 0 or ready.exists():
        raise AssertionError(label)
    assert not output.exists() and artifact(source) == before, label
    return run.returncode, run.stderr.decode()


def diagnostics(root, engines, portctl):
    with (ROOT / "verification/pict/cli-auth-mfa-diagnostic.tsv").open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    for index, case in enumerate(cases):
        user = USER | {"localId": f"sample-{index}"}
        if case["Activity"] == "Invalid":
            user["lastLoginAt"] = "invalid"
        factor = {"mfaEnrollmentId": "sample"}
        if case["Error"] == "Time":
            factor["phoneInfo"] = PHONE["phoneInfo"]
        if case["Error"] != "Missing":
            factor["enrolledAt"] = "invalid"
        factors = [PHONE, factor] if case["Position"] == "Second" else [factor]
        results = []
        for slot, engine in enumerate(engines):
            code, stderr = refuse(root / f"diagnostic-{index}-{slot}", engine, portctl,
                                  case, factors, case["Profile"], user)
            marker = f"account {user['localId']}: "
            reasons = [line.partition(marker)[2] for line in stderr.splitlines() if marker in line]
            assert len(reasons) == 1 and reasons[0], (case, stderr)
            results.append((code, reasons[0]))
        assert results[0] == results[1], (case, results)
    return len(cases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--portctl", type=Path)
    args = parser.parse_args()
    engines = ((args.reference.resolve(), True), (args.native.resolve(), False))
    with (ROOT / "verification/pict/cli-auth-mfa-artifact.tsv").open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    invalid = {"duplicate": [PHONE, TOTP | {"mfaEnrollmentId": "phone"}],
               "short": [TOTP | {"totpInfo": {"sharedSecretKey": "AAAA"}}],
               "long": [TOTP | {"totpInfo": {"sharedSecretKey": "A" * 104}}],
               "bad time": [PHONE | {"enrolledAt": "invalid"}],
               "unknown key": [PHONE | {"unrecognized": True}],
               "null field": [PHONE | {"displayName": None}]}
    with tempfile.TemporaryDirectory(prefix="cli-mfa-artifact-") as temp:
        root = Path(temp)
        count = diagnostics(root, engines, args.portctl)
        for i, case in enumerate(cases):
            trials = [initial(root / f"initial-{i}-{slot}", case, engine, args.portctl)
                      for slot, engine in enumerate(engines)]
            assert trials[0][1:] == trials[1][1:], case
            lookups = [restore(root / f"restore-{i}-{slot}", case, trials[1 - slot][0], engine, args.portctl)
                       for slot, engine in enumerate(engines)]
            assert lookups[0] == lookups[1], case
        for slot, engine in enumerate(engines):
            restricted = root / f"rest-strict-{slot}"
            restricted.mkdir()
            config = restricted / "fireemu.json"
            profile(config, "Strict")
            with running(*engine, config, [], args.portctl) as address:
                status, response = request(address, ":batchCreate", {"users": [ACCOUNT | {"mfaInfo": [TOTP]}]})
                assert status == 200 and response.get("error") == [
                    {"index": 0, "message": "Importing TOTP MFA is not supported."}], "strict REST TOTP"
            for i, (label, factors) in enumerate(invalid.items()):
                refuse(root / f"invalid-{slot}-{i}", engine, args.portctl, label, factors)
    print(f"Auth MFA file round trips matched in all {len(cases)} rows and {len(invalid)} invalid cases, plus {count} diagnostics")


if __name__ == "__main__":
    main()
