"""Compare Storage body budget and spool configuration metadata."""

import argparse
import csv
import json
from pathlib import Path
import subprocess
import tempfile


BUDGET = "bufferedBodyBudgetBytes"
SPILL = "spillObjectBytes"
KEYS = {"storage." + BUDGET, "storage." + SPILL}


def command(binary, file):
    return subprocess.run([binary, "config", "show", "--only", "storage", "--json", "--config", file],
                          capture_output=True, text=True, timeout=5)


def show(binary, file):
    result = command(binary, file)
    assert result.returncode == 0, result.stderr
    rows = [row for row in json.loads(result.stdout) if row["key"] in KEYS]
    assert [row["key"] for row in rows] == sorted(KEYS), (binary, rows)
    return {row["key"]: row for row in rows}


def configuration(case, root):
    profile = "strict" if case["Profile"] == "exact" else case["Profile"]
    exact = profile == "strict" and case["Profile"] == "exact"
    storage = {}
    if case["Storage"] in ("budget", "both", "boundary"):
        storage[BUDGET] = 2**31 - 1 if case["Storage"] == "boundary" else 24 * 1024**2
    if case["Storage"] in ("spill", "both", "boundary"):
        bound = 2**63 - 1 if case["Input"] == "toml" else 2**64 - 1
        storage[SPILL] = bound if case["Storage"] == "boundary" else 8 * 1024**2

    if case["Input"] == "toml":
        config = root / "fireemu.toml"
        content = f'schemaVersion = 1\nprofile = "{profile}"\nproductionExact = {str(exact).lower()}\n'
        if storage:
            content += "[storage]\n" + "".join(f"{key} = {value}\n" for key, value in storage.items())
        config.write_text(content)
        return config, storage

    config = root / "fireemu.json"
    value = {"schemaVersion": 1, "profile": profile, "productionExact": exact}
    if storage:
        value["storage"] = storage
    if case["Input"] == "firebase":
        (root / "firebase.json").write_text(json.dumps({"emulators": {"storage": {"port": 9299}}}))
        value["firebaseJson"] = "firebase.json"
    config.write_text(json.dumps(value))
    return config, storage


def validate_boundaries(native, reference, root):
    bad = (
        (BUDGET, None), (BUDGET, 0), (BUDGET, 2**31), (BUDGET, "16"),
        (SPILL, None), (SPILL, 0), (SPILL, 2**64), (SPILL, True),
    )
    file = root / "invalid.json"
    for key, value in bad:
        file.write_text(json.dumps({"schemaVersion": 1, "storage": {key: value}}))
        rust, c = command(reference, file), command(native, file)
        assert rust.returncode != 0 and c.returncode != 0, (key, value, rust, c)
        message = next(line for line in rust.stderr.splitlines() if "storage." + key in line)
        core = message[message.index("storage." + key):]
        assert core in c.stderr and not c.stdout, (key, value, rust.stderr, c.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    args = parser.parse_args()
    native, reference = args.native.resolve(), args.reference.resolve()
    table = Path(__file__).resolve().parents[2] / "verification/pict/config-show-storage-spill.tsv"
    with table.open(newline="") as fixture:
        cases = list(csv.DictReader(fixture, delimiter="\t"))
    with tempfile.TemporaryDirectory(prefix="femu-spill-config-") as scratch:
        root = Path(scratch)
        for case in cases:
            file, storage = configuration(case, root)
            expected, actual = show(reference, file), show(native, file)
            assert actual == expected, (case, expected, actual)
            for key, default in ((BUDGET, 1024**3), (SPILL, None)):
                row = actual["storage." + key]
                assert row["value"] == storage.get(key, default), (case, row)
                if key in storage:
                    assert row["source"] == "explicit" and row["file"] == str(file)
                else:
                    assert row["source"] == ("unset" if default is None else "default")
        validate_boundaries(native, reference, root)
    print(f"{len(cases)} configuration cases and 8 invalid boundaries agree")


if __name__ == "__main__":
    main()
