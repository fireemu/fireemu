"""Compare scheduler settings and schedule discovery with the Rust CLI."""

import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from functions_schedule_zone import compare


TABLE = Path(__file__).resolve().parents[2] / "verification/pict/functions-scheduler-zone-config.tsv"
KEY = "scheduler.defaultTimeZone"


def show(cli, config, keys=(KEY,)):
    result = subprocess.run([cli, "config", "show", "--json", "--config", config], capture_output=True, text=True)
    if result.returncode:
        assert result.returncode == 1 and not result.stdout and any(key in result.stderr for key in keys), result
        return result.stderr
    assert not result.stderr, result.stderr
    return {row["key"]: row for row in json.loads(result.stdout) if row["key"] in keys}


def modes(root, native, reference):
    keys = ("scheduler.catchUp", "scheduler.clock", "scheduler.maxCatchUpRuns")

    def check(settings, fmt="json"):
        config = root / f"settings.{fmt}"
        if fmt == "json":
            config.write_text(json.dumps({"schemaVersion": 1, "scheduler": settings}))
        else:
            fields = "".join(f"{key} = {json.dumps(value)}\n" for key, value in settings.items())
            config.write_text("schemaVersion = 1\n[scheduler]\n" + fields)
        expected = show(reference, config, keys)
        actual = show(native, config, keys)
        assert actual == expected, (config.read_text(), actual, expected)
        if isinstance(expected, dict):
            assert expected.keys() == set(keys), expected

    with TABLE.with_name("functions-scheduler-modes.tsv").open(newline="") as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            settings = {}
            for field, key in (("CatchUp", "catchUp"), ("Clock", "clock"), ("Cap", "maxCatchUpRuns")):
                if row[field] != "omitted":
                    settings[key] = {"boolean": False, "invalid": 0}.get(row[field], row[field])
            check(settings, row["Format"])
    for key, valid in (("catchUp", "all"), ("clock", "virtual")):
        for invalid in (None, 1, [], {}, "", valid.upper(), valid + "\0suffix"):
            check({key: invalid})
    check({"clock": "wall\0suffix"})


def validation(root, native, reference):
    valid = ["UTC", "Etc/GMT+5", "America/Argentina/ComodRivadavia", "Europe/Paris", "Japan"]
    invalid = ["", "Factory", "utc", "Mars/Base", "UTC\0ignored", 'A"B', "a" * 63, "a" * 64,
               "a" * 512, None, 1, False, [], {}]
    for zone in valid + invalid:
        config = root / "settings.json"
        config.write_text(json.dumps({"schemaVersion": 1, "scheduler": {"defaultTimeZone": zone}}))
        expected = show(reference, config)
        if zone in valid:
            assert expected[KEY]["value"] == zone and expected[KEY]["source"] == "explicit", expected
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
        modes(Path(directory), native, reference)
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
