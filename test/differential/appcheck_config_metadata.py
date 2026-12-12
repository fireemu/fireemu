"""Compare identity, ordering and length checks in the App Check configuration view."""
import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def configuration(row):
    name = row["Field"]
    width = 63 if name == "projectId" else 256
    char = {"plain": "a", "nul": "\0", "c0": "\x01", "del": "\x7f", "c1": "\x85", "unicode": "炎", "empty": ""}[row["Text"]]
    size = {"short": 6, "exact": width, "over": width + 1}[row["Size"]]
    text = "p" + char + "x" * (size - 1 - len(char.encode())) if char else ""
    first = {"projectId": "project", "projectNumber": "123", "appId": "first"}
    first[name] = text
    apps = [first]
    if row["Pair"] != "single":
        second = first.copy()
        if row["Pair"] == "sibling":
            second[name] = text[:-1] + "y"
            if name == "projectId":
                second.update(projectNumber="456", appId="second")
        elif row["Pair"] == "numberConflict":
            second["projectNumber"] = "456"
            second["appId"] = "second"
        apps.append(second)
    return {"schemaVersion": 1, "profile": row["Profile"], "appCheck": {"apps": apps}}


def show(binary, path, native=False, errors=None):
    result = subprocess.run([binary, "config", "show", "--config", path, "--json"], capture_output=True, timeout=10)
    if result.returncode:
        assert result.returncode > 0 and not result.stdout and result.stderr, result
        if native:
            assert b"appCheck.apps (" in result.stderr, result.stderr
        if errors is not None:
            errors.append((result.returncode, result.stderr))
        return None
    rows = [row for row in json.loads(result.stdout) if row["key"] == "appCheck.apps"]
    assert len(rows) == 1
    return rows[0]


def main():
    native, reference = [Path(arg).resolve() for arg in sys.argv[1:]]
    table = Path(__file__).resolve().parents[2] / "verification/pict/appcheck-config-metadata.tsv"
    with table.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    differences = []
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "config.json"
        for row in rows:
            config = configuration(row)
            path.write_text(json.dumps(config))
            expected_errors, actual_errors = [], []
            expected = show(reference, path, errors=expected_errors)
            valid = row["Pair"] in ("single", "sibling") and row["Text"] != "empty" and row["Size"] != "over"
            assert (expected is not None) == valid, (row, expected)
            if valid:
                apps = [dict(a, enabled=True, debugTokenSha256=[]) for a in config["appCheck"]["apps"]]
                assert expected["value"] == apps, (row, expected)
            if show(native, path, native=True, errors=actual_errors) != expected or actual_errors != expected_errors:
                differences.append(row)
    assert not differences, (len(differences), differences)
    print(f"{len(rows)} App Check configuration metadata cases match")


if __name__ == "__main__":
    main()
