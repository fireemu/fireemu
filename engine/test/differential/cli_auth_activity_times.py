"""Compare Auth activity timestamps through CLI file restore, lookup, and publication."""

import argparse
import csv
import json
from pathlib import Path
import subprocess
import tempfile

from cli_auth_exact_sidecar import profile
from cli_auth_file_roundtrip import ROOT, launch, request, running
from cli_auth_mfa_artifact import ACCOUNTS_PATH, USER, seed

LOGIN = {"Decimal": "1740960000123", "Signed": "+000000000000000000000000000123",
         "Min": "-9223372036854775808", "Max": "9223372036854775807",
         "Malformed": " 123", "Overflow": "9223372036854775808", "Null": None}
REFRESH = {"Whole": "2026-02-01T08:00:00Z", "Nanoseconds": "2026-02-01T08:00:00.123456789Z",
           "Offset": "1970-01-01t00:00:00.123456789+00:01",
           "LowerOutside": "0000-01-01T00:00:00.123456789+00:01",
           "UpperOutside": "9999-12-31T23:59:59.123456789-00:01",
           "Malformed": "2026-02-30T08:00:00Z", "WrongType": 1234, "Null": None}
BAD_LOGIN = {"Malformed", "Overflow", "Null"}
BAD_REFRESH = {"Malformed", "WrongType", "Null"}
TIME_FIELDS = {"lastLoginAt", "lastRefreshAt"}


def make_artifact(path, fields):
    seed(path, [])
    accounts = path / ACCOUNTS_PATH
    document = json.loads(accounts.read_text())
    document["users"] = [USER | fields]
    accounts.write_text(json.dumps(document))


def snapshot(path):
    return {file.relative_to(path): file.read_bytes() for file in path.rglob("*") if file.is_file()}


def lookup(address):
    status, result = request(address, ":lookup", {"localId": [USER["localId"]]})
    assert status == 200 and len(result["users"]) == 1, "ordinary account lookup failed"
    return {key: value for key, value in result["users"][0].items() if key in TIME_FIELDS}


def roundtrip(root, engine, case, portctl):
    root.mkdir()
    config, source, output = root / "fireemu.json", root / "input", root / "published"
    profile(config, case["Profile"])
    login, refresh = case["Login"], case["Refresh"]
    fields = {}
    if login != "Absent":
        fields["lastLoginAt"] = LOGIN[login]
    if refresh != "Absent":
        fields["lastRefreshAt"] = REFRESH[refresh]
    make_artifact(source, fields)
    make_artifact(output, {})
    before, published = snapshot(source), snapshot(output)
    flags = ["--import", str(source), "--export-on-exit", str(output)]
    if login in BAD_LOGIN or refresh in BAD_REFRESH:
        ready = root / "ready.json"
        command = launch(*engine, config, ready, flags, portctl)
        result = subprocess.run(command, cwd=root, input=b"", capture_output=True, timeout=10)
        if result.returncode == 0 or ready.exists():
            raise AssertionError(case)
        assert snapshot(source) == before and snapshot(output) == published, case
        return "refused"

    with running(*engine, config, flags, portctl) as address:
        initial = lookup(address)
        assert snapshot(output) == published, case
    assert snapshot(source) == before, case
    exported = json.loads((output / ACCOUNTS_PATH).read_text())["users"][0]
    with running(*engine, config, ["--import", str(output)], portctl) as address:
        restored = lookup(address)
    return initial, exported, restored


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--portctl", type=Path)
    parser.add_argument("--required-cases", action="store_true", help="Run the mandatory PICT cases")
    args = parser.parse_args()
    engines = ((args.reference.resolve(), True), (args.native.resolve(), False))
    suffix = ".seed.tsv" if args.required_cases else ".tsv"
    with (ROOT / "verification/pict" / f"cli-auth-activity-times{suffix}").open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    with tempfile.TemporaryDirectory(prefix="cli-auth-activity-times-") as temp:
        root = Path(temp)
        for index, case in enumerate(cases, 1):
            reference, native = [roundtrip(root / f"case-{index}-{slot}", engine, case, args.portctl)
                                 for slot, engine in enumerate(engines)]
            assert reference == native, (case, reference, native)
    print(f"Auth activity timestamps matched in {len(cases)} file/lookup/file rows")


if __name__ == "__main__":
    main()
