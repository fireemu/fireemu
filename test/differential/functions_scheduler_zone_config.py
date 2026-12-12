"""Compare scheduler.defaultTimeZone validation and schedule discovery with the Rust CLI."""

import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from functions_schedule_zone import compare


TABLE = Path(__file__).resolve().parents[2] / "verification/pict/functions-scheduler-zone-config.tsv"
KEY = "scheduler.defaultTimeZone"


def show(cli, config):
    result = subprocess.run([cli, "config", "show", "--json", "--config", config], capture_output=True, text=True)
    if result.returncode:
        assert result.returncode == 1 and not result.stdout and KEY in result.stderr, result
        return result.stderr
    assert not result.stderr, result.stderr
    return next(row for row in json.loads(result.stdout) if row["key"] == KEY)


def validation(root, native, reference):
    valid = ["UTC", "Etc/GMT+5", "America/Argentina/ComodRivadavia", "Europe/Paris", "Japan"]
    invalid = ["", "Factory", "utc", "Mars/Base", "UTC\0ignored", 'A"B', "a" * 63, "a" * 64,
               "a" * 512, None, 1, False, [], {}]
    for zone in valid + invalid:
        config = root / "settings.json"
        config.write_text(json.dumps({"schemaVersion": 1, "scheduler": {"defaultTimeZone": zone}}))
        expected = show(reference, config)
        if zone in valid:
            assert expected["value"] == zone and expected["source"] == "explicit", expected
        else:
            assert isinstance(expected, str), expected
        actual = show(native, config)
        assert actual == expected, (zone, actual, expected)
    for zone in ("Asia/Tokyo", "Mars/Base"):
        config = root / "settings.toml"
        config.write_text(f'schemaVersion = 1\n[scheduler]\ndefaultTimeZone = "{zone}"\n')
        assert show(native, config) == show(reference, config), zone


def main():
    native, reference, sdk = (Path(arg).resolve() for arg in sys.argv[1:])
    with tempfile.TemporaryDirectory(prefix="scheduler-settings-") as directory:
        validation(Path(directory), native, reference)
    with TABLE.open(newline="") as stream:
        table = list(csv.DictReader(stream, delimiter="\t"))
    groups = {}
    for row in table:
        key = row["Profile"], row["Source"], row["Default"]
        groups.setdefault(key, []).append(row)
    for (profile, source, default), rows in groups.items():
        with tempfile.TemporaryDirectory(prefix="scheduler-zone-") as directory:
            compare(Path(directory), profile, source, rows, native, reference, sdk, default)
    print(f"Scheduler zone validation and {len(table)} schedule inventory cases matched")


if __name__ == "__main__":
    main()
