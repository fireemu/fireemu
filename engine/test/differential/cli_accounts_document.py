"""Compare the accepted outer shapes of accounts.json and their canonical exports."""

import argparse
import csv
import json
from pathlib import Path
import subprocess
import tempfile

from cli_auth_activity_times import snapshot
from cli_auth_exact_sidecar import profile
from cli_auth_file_roundtrip import ACCOUNT, ROOT, launch, running
from cli_auth_mfa_artifact import ACCOUNTS_PATH, seed


def observe(root, engine, case):
    root.mkdir()
    config, source, output = root / "config.json", root / "source", root / "published"
    profile(config, case["Profile"])
    seed(source, [])
    seed(output, [])
    name = case["Users"]
    doc = {}
    if case["Kind"] != "Absent":
        doc["kind"] = {"Standard": "identitytoolkit#DownloadAccountResponse", "Null": None, "Other": "other"}[case["Kind"]]
    if case["Extra"] == "Yes":
        doc["metadata"] = {"users": [ACCOUNT]}
    if name == "ArrayRoot":
        doc = [doc]
    elif name not in {"Missing", "Malformed"}:
        doc["users"] = {"Empty": [], "Record": [ACCOUNT], "Object": {}, "Scalar": 3,
                        "Null": None, "InvalidRecord": [ACCOUNT, False]}[name]
    (source / ACCOUNTS_PATH).write_text("{" if name == "Malformed" else json.dumps(doc))
    before, prior = snapshot(source), snapshot(output)
    flags = ["--import", str(source), "--export-on-exit", str(output)]
    if name not in {"Missing", "Empty", "Record"}:
        ready = root / "ready.json"
        result = subprocess.run(launch(*engine, config, ready, flags, None), cwd=root, input=b"",
                                capture_output=True, timeout=10)
        if result.returncode != 1 or ready.exists():
            raise AssertionError((case, result.returncode))
        reason = b"--import" if engine[1] else b"cannot import Auth accounts:"
        assert reason in result.stderr, (case, result.stderr)
        assert snapshot(source) == before and snapshot(output) == prior
        return None
    with running(*engine, config, flags, None):
        assert snapshot(output) == prior
    assert snapshot(source) == before
    saved = json.loads((output / ACCOUNTS_PATH).read_text())
    assert len(saved["users"]) == int(name == "Record"), case
    return saved


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    parser.add_argument("--required-cases", action="store_true")
    args = parser.parse_args()
    table = "auth-accounts-document" + (".seed" if args.required_cases else "") + ".tsv"
    with (ROOT / "verification/pict" / table).open() as stream:
        cases = list(csv.DictReader(stream, delimiter="\t"))
    differences = []
    with tempfile.TemporaryDirectory(prefix="auth-accounts-document-") as tmp:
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
    assert not differences, f"{len(differences)} of {len(cases)} Auth document cases differ"
    print(f"{len(cases)} account document cases match")


if __name__ == "__main__":
    main()
