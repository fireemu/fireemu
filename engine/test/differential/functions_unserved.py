"""Check whether ignored exports prevent startup and compare the complete warning list."""

import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from config_show_functions import RUNNER, http_function, start_runner


def manifest(scopes):
    return {"functions": [http_function("visible")],
            "ignored": [{"name": f"skip{i}", "scope": scope, "reason": f"reason{i}",
                         "triggerType": "test", "region": "europe-west1"} for i, scope in enumerate(scopes)]}


def main(native, rust):
    table = Path(__file__).resolve().parents[2] / "verification/pict/functions-unserved.tsv"
    with tempfile.TemporaryDirectory() as tmp, table.open() as stream:
        directory = Path(tmp)
        source = directory / "codebase"
        source.mkdir()
        (source / "runner.py").write_text(RUNNER)
        (source / "package.json").write_text('{"name":"discovery-fixture"}')
        path = directory / "settings.json"
        cases = list(csv.DictReader(stream, delimiter="\t"))
        for case in cases:
            options = {"source": "codebase", "runner": [sys.executable, "runner.py"]}
            if case["Policy"] != "omitted":
                options["unservedTriggers"] = case["Policy"]
            scopes = {"empty": [], "mixed": ["planned", "unsupported", "deferred"]}.get(case["Scope"], [case["Scope"]])
            selected = manifest(scopes)
            discovery = selected
            if case["Source"] == "file":
                options["manifest"] = "chosen.json"
                (directory / "chosen.json").write_text(json.dumps(selected))
                discovery = manifest([] if scopes else ["notPlanned"])
            (source / "discovery.json").write_text(json.dumps(discovery))
            path.write_text(json.dumps({"schemaVersion": 1, "functions": options, "appCheck": {"enabled": False}}))
            refused = case["Policy"] != "report" and any(scope != "unsupported" for scope in scopes)
            results = []
            for cli, reference in ((rust, True), (native, False)):
                result = start_runner(cli, directory, reference, refusal="the functions codebase exports" if refused else None)
                lines = (directory / "startup.log").read_text().splitlines()
                if refused:
                    reason = "the functions codebase exports"
                    results.append([line[line.index(reason):] for line in lines if reason in line])
                else:
                    assert result[1] == ["visible"]
                    results.append([line for line in lines if line.startswith(("warning: functions[", "warning: functions:"))])
            assert results[0] == results[1], (case, results)
            assert len(results[0]) == (1 if refused else len(scopes) + bool(scopes)), (case, results)
        for value in ("invalid", None, False):
            path.write_text(json.dumps({"schemaVersion": 1, "functions": {"unservedTriggers": value}}))
            errors = [subprocess.run([cli, "config", "show", "--config", path, "--json"], capture_output=True)
                      for cli in (rust, native)]
            assert all(r.returncode and not r.stdout for r in errors), value
            assert errors[0].stderr == errors[1].stderr, value
    print(f"{len(cases)} unserved trigger decisions and three diagnostic cases match")


if __name__ == "__main__":
    main(*(Path(arg).resolve() for arg in sys.argv[1:]))
