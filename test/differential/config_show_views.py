"""Compare filtered App Check settings and verify filtering of all emitted rows."""
import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def show(cli, config, flags):
    result = subprocess.run([cli, "config", "show", "--config", config, "--json", *flags],
                            check=True, capture_output=True)
    return json.loads(result.stdout)


def app(rows):
    return [row for row in rows if row["key"].startswith("appCheck.")]


def ignored(rows):
    return [row for row in rows if row["source"] == "accepted, no effect"]


def keep(row, explicit):
    source = row["source"]
    if source == "accepted, no effect":
        return row["value"] is not None
    if explicit:
        return source.startswith("explicit") or source == ".firebaserc"
    return source not in {"default", "default (schema)", "unset"}


def main(native, rust):
    table = Path(__file__).resolve().parents[2] / "verification/pict/config-show-views.tsv"
    with table.open() as stream:
        cases = list(csv.DictReader(stream, delimiter="\t"))
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "settings.json"
        for case in cases:
            profile = case["Profile"]
            config = {"schemaVersion": 1, "profile": "strict" if profile == "exact" else profile}
            if profile == "exact":
                config["productionExact"] = True
            if case["Apps"] != "absent":
                config["appCheck"] = {"enabled": True}
            if case["Apps"] == "registered":
                config["appCheck"]["apps"] = [{"appId": "1:123:web:a", "projectId": "demo-a", "projectNumber": "123"}]
            config.update({"unset": {}, "auth": {"auth": {"enabled": True}}, "trace": {"trace": {"enabled": False}},
                           "nested": {"firestore": {"pipeline": {"enabled": True}}}}[case["Ignored"]])
            path.write_text(json.dumps(config))
            flags = {"both": ["--explicit", "--changed"], "reversed": ["--changed", "--explicit"]}.get(
                case["Filter"], ["--" + case["Filter"]])
            expected = show(rust, path, flags)
            actual = show(native, path, flags)
            assert app(expected) == app(actual), case
            assert ignored(expected) == ignored(actual), case
            full = show(native, path, [])
            assert ignored(show(rust, path, [])) == ignored(full), case
            assert actual == [r for r in full if keep(r, "--explicit" in flags)], case
        for cli in (native, rust):
            error = subprocess.run([cli, "config", "show", "--config", path, "--json", "--unknown"], capture_output=True)
            assert error.returncode != 0 and not error.stdout
    print(f"{len(cases)} App Check configuration views match")


if __name__ == "__main__":
    main(*sys.argv[1:])
