"""Compare phone enrollment order and exported dates at the UTC year boundaries."""

import csv
import json
from pathlib import Path
import sys
import tempfile

from cli_auth_exact_sidecar import profile
from cli_auth_file_roundtrip import ROOT, running
from cli_auth_mfa_artifact import ACCOUNTS_PATH, PHONE, read_factors, seed

DATES = {
    "Below": "0000-01-01T00:00:00+01:00",
    "Above": "9999-12-31T23:59:59-01:00",
    "First": "0000-01-01T01:00:00+01:00",
    "Last": "9999-12-31T23:59:59.999999999Z",
    "Fraction": "0000-01-01T00:59:59.999999999+01:00",
    "Reverse": "9999-12-31T23:30:01.123456-00:30",
    "Normal": "2026-01-02T03:04:05.123456Z",
}


def observe(root, engine, case):
    root.mkdir()
    source, export, config = root / "input", root / "output", root / "config.json"
    profile(config, case["Profile"])
    edge = PHONE | {"mfaEnrollmentId": "boundary", "phoneInfo": "+15555550111", "enrolledAt": DATES[case["Time"]]}
    factors = [edge, PHONE] if case["Order"] == "Before" else [PHONE, edge]
    seed(source, [f | {"unobfuscatedPhoneInfo": f["phoneInfo"]} for f in factors])
    with running(*engine, config, ["--import", str(source), "--export-on-exit", str(export)], None) as address:
        public = read_factors(address)
    saved = json.loads((export / ACCOUNTS_PATH).read_text())["users"][0]["mfaInfo"]
    return [(f["mfaEnrollmentId"], f["enrolledAt"]) for f in public], [f["enrolledAt"] for f in saved]


def main(native, reference):
    with (ROOT / "verification/pict/cli-mfa-year.tsv").open() as stream:
        cases = list(csv.DictReader(stream, delimiter="\t"))
    differences = []
    with tempfile.TemporaryDirectory() as folder:
        for index, case in enumerate(cases):
            expected = observe(Path(folder) / f"rust-{index}", (Path(reference).resolve(), True), case)
            try:
                actual = observe(Path(folder) / f"native-{index}", (Path(native).resolve(), False), case)
            except (AssertionError, RuntimeError, FileNotFoundError) as error:
                actual = type(error).__name__
            if actual != expected:
                differences.append((case, expected, actual))
    for item in differences[:3]:
        print(item)
    assert not differences, f"{len(differences)} of {len(cases)} enrollment dates differ"
    print(f"{len(cases)} enrollment date views and exports match")


if __name__ == "__main__":
    main(*sys.argv[1:])
