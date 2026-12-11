"""Compare CLI Auth MFA control character boundaries and preserve existing files on refusal."""

import argparse
import csv
from pathlib import Path
import subprocess
import tempfile

from cli_auth_exact_sidecar import profile
from cli_auth_file_roundtrip import ROOT, launch, running
from cli_auth_mfa_artifact import PHONE, read_factors, seed

FIELDS = {"Id": "mfaEnrollmentId", "Name": "displayName", "Phone": "phoneInfo",
          "ClearPhone": "unobfuscatedPhoneInfo"}
BOUNDARIES = {"Nul": (0x00, False), "C0End": (0x1F, False), "AfterC0": (0x20, True),
              "BeforeDel": (0x7E, True), "Del": (0x7F, False), "C1Start": (0x80, False),
              "C1End": (0x9F, False), "AfterC1": (0xA0, True)}


def snapshots(folder):
    return {file.relative_to(folder): file.read_bytes() for file in folder.rglob("*") if file.is_file()}


def trial(root, engine, case, portctl):
    root.mkdir()
    config, source, output = root / "fireemu.json", root / "input", root / "published"
    profile(config, case["Profile"])
    field = FIELDS[case["Field"]]
    code, permitted = BOUNDARIES[case["Boundary"]]
    second = PHONE | {"mfaEnrollmentId": "second", "displayName": "Second factor",
                      "phoneInfo": "+15555550111", "unobfuscatedPhoneInfo": "+15555550112"}
    second[field] += chr(code)
    seed(source, [PHONE, second])
    seed(output, [PHONE | {"mfaEnrollmentId": "previous"}])
    original = snapshots(source)
    published = snapshots(output)
    flags = ["--import", str(source), "--export-on-exit", str(output)]
    ready = root / "ready.json"
    if permitted:
        with running(*engine, config, flags, portctl) as address:
            factors = read_factors(address)
            assert len(factors) == 2, case
            lookup_field = field if field != "unobfuscatedPhoneInfo" else "phoneInfo"
            expected = (second["unobfuscatedPhoneInfo"] if lookup_field == "phoneInfo" else second[field])
            assert any(f[lookup_field] == expected for f in factors), case
        return snapshots(source) == original and snapshots(output) != published
    command = launch(*engine, config, ready, flags, portctl)
    result = subprocess.run(command, cwd=root, input=b"", capture_output=True, timeout=10)
    preserved = snapshots(source) == original and snapshots(output) == published
    if result.returncode != 0 and not ready.exists() and preserved:
        with running(*engine, config, ["--import", str(output)], portctl) as address:
            return [f["mfaEnrollmentId"] for f in read_factors(address)] == ["previous"]
    return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--portctl", type=Path)
    args = parser.parse_args()
    engines = ((args.reference.resolve(), True), (args.native.resolve(), False))
    with (ROOT / "verification/pict/cli-auth-mfa-control.tsv").open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    failures = []
    with tempfile.TemporaryDirectory(prefix="cli-mfa-controls-") as temp:
        root = Path(temp)
        for i, case in enumerate(cases, 1):
            for slot, engine in enumerate(engines):
                valid = trial(root / f"case-{i}-{slot}", engine, case, args.portctl)
                if not valid:
                    failures.append((case, "Rust" if engine[1] else "C"))
    for case, name in failures:
        print(f"{name} differed from the expected outcome for {case}")
    print(f"Auth MFA control characters matched in {len(cases)} boundary rows with {len(failures)} differences")
    return bool(failures)


if __name__ == "__main__":
    raise SystemExit(main())
