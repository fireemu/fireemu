"""Check complete ordered configuration reports against the reference CLI."""

import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def report(cli, path, flags):
    args = [cli, "config", "show", "--config", path, *flags]
    output = subprocess.check_output(args, text=True)
    assert "SYNTHETIC-OMIT" not in output
    return output


def main(native, rust):
    table = Path(__file__).resolve().parents[2] / "verification/pict/config-show-schema.tsv"
    total = 0
    with tempfile.TemporaryDirectory() as tmp, table.open() as stream:
        path = Path(tmp) / "config.json"
        for case in csv.DictReader(stream, delimiter="\t"):
            profile = case["Profile"]
            config = {"schemaVersion": 1, "profile": "strict" if profile == "exact" else profile}
            if profile == "exact":
                config["productionExact"] = True
            if case["Settings"] == "appcheck":
                config["appCheck"] = {"enabled": True}
            if case["Settings"] == "mixed":
                config.update({"events": {"maxAttempts": 7}, "daemon": {"hostingPort": 5412},
                               "auth": {"logActionCodes": False}, "scheduler": {"maxCatchUpRuns": 8}})
                config["auth"]["providers"] = {"oidc": [
                    {"name": "oidc.first", "issuer": "https://issuer.test", "clientId": "first"},
                    {"name": "oidc.explicit", "issuer": "https://issuer.test", "clientId": "explicit",
                     "responseType": {"idToken": True}, "clientSecret": None},
                    {"name": "oidc.second", "issuer": "https://issuer.test", "clientId": "second",
                     "enabled": True, "displayName": "Example", "responseType": {"code": True},
                     "clientSecret": "SYNTHETIC-OMIT"},
                ]}
            path.write_text(json.dumps(config))
            flags = [] if case["Filter"] == "all" else ["--" + case["Filter"]]
            actual, expected = [json.loads(report(cli, path, flags + ["--json"])) for cli in (native, rust)]
            assert len(actual) == len(expected), (case, len(actual), len(expected))
            for row, reference in zip(actual, expected):
                assert row == reference, (case, row["key"], reference["key"], set(k for k in row.keys() | reference.keys() if row.get(k) != reference.get(k)))
            assert report(native, path, flags) == report(rust, path, flags), case
            total += len(actual)
    print(f"{total} ordered configuration rows match in JSON and text")


if __name__ == "__main__":
    main(*sys.argv[1:])
