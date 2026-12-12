"""Compare unserved product discovery using both native Node workers."""

import csv
import json
from pathlib import Path
import sys
import tempfile

from config_show_functions import start_runner


def fixture(product, shape):
    field = "__trigger" if shape.startswith("legacy") else "__endpoint"
    key = "blockingTrigger" if "blocking" in shape.lower() else "eventTrigger"
    trigger = {"eventType": f"google.firebase.{product}.v1.unserved"}
    if key == "eventTrigger":
        if field == "__trigger":
            trigger["resource"] = "projects/demo"
        else:
            trigger["eventFilters"] = {"resource": "projects/demo"}
    metadata = {key: trigger}
    if field == "__endpoint":
        metadata["platform"] = "gcfv1" if shape == "v1" else "gcfv2"
    return """
exports.visible = () => {};
exports.visible.__endpoint = {platform: "gcfv2", httpsTrigger: {}};
exports.probe = () => {};
""" + f"exports.probe.{field} = {json.dumps(metadata)};\n"


def main(native, rust):
    table = Path(__file__).resolve().parents[2] / "verification/pict/functions-products.tsv"
    with tempfile.TemporaryDirectory() as tmp, table.open() as stream:
        directory = Path(tmp)
        source = directory / "codebase"
        source.mkdir()
        (source / "package.json").write_text('{"name":"products","main":"index.cjs"}')
        cases = list(csv.DictReader(stream, delimiter="\t"))
        for case in cases:
            options = {"source": "codebase"}
            if case["Policy"] != "omitted":
                options["unservedTriggers"] = case["Policy"]
            (source / "index.cjs").write_text(fixture(case["Product"], case["Shape"]))
            (directory / "settings.json").write_text(json.dumps({"schemaVersion": 1, "functions": options, "appCheck": {"enabled": False}}))
            refused = case["Policy"] != "report" and case["Product"] != "other"
            reason = "the functions codebase exports"
            results = []
            for cli, reference in ((rust, True), (native, False)):
                result = start_runner(cli, directory, reference, refusal=reason if refused else None, node_worker=True)
                lines = (directory / "startup.log").read_text().splitlines()
                if refused:
                    results.append([line[line.index(reason):] for line in lines if reason in line])
                else:
                    assert result[1] == ["visible"], (case, result)
                    results.append([line for line in lines if line.startswith(("warning: functions[", "warning: functions:"))])
            assert results[0] == results[1] and len(results[0]) == (1 if refused else 2), (case, results)
    print(f"{len(cases)} Node worker product classifications match")


if __name__ == "__main__":
    main(*(Path(arg).resolve() for arg in sys.argv[1:]))
