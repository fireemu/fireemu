"""Compare the Functions source row and the original value shadowed by Firebase settings."""
import csv
import json
import subprocess
from pathlib import Path
import sys
import tempfile

from cli_toml_number import outcome


def main(native, rust):
    table = Path(__file__).resolve().parents[2] / "verification/pict/cli-source-display.tsv"
    values = {"normal": "local", "empty": "", "newline": "one\ntwo", "nul": "x\0y",
              "limit": "a" * 1023, "over": "b" * 1024, "wrong": 12}
    with tempfile.TemporaryDirectory() as tmp, table.open() as stream:
        for count, row in enumerate(csv.DictReader(stream, delimiter="\t"), start=1):
            path = Path(tmp) / ("settings." + row["Format"])
            key = row["Value"]
            settings = {"schemaVersion": 1}
            if row["Overlay"] != "none":
                settings["firebaseJson"] = "firebase.json"
                data = {"functions": {"source": "preferred"}} if row["Overlay"] == "override" else {}
                (path.parent / "firebase.json").write_text(json.dumps(data))
            if key != "absent":
                settings["functions"] = {"source": values[key]}
            if row["Format"] == "json":
                path.write_text(json.dumps(settings))
            else:
                path.write_text("".join(f"{k} = {json.dumps(v)}\n" for k, v in settings.items() if k != "functions")
                                + ("" if key == "absent" else "functions.source = " + json.dumps(values[key]) + "\n"))
            expected, actual = (outcome(cli, path, "functions.source") for cli in (rust, native))
            assert expected[0] == int(key == "wrong"), (row, expected)
            assert expected == actual, (row, expected, actual)
        for suffix, document in (("json", '{"schemaVersion":1,"functions":{}}'), ("toml", "schemaVersion = 1\n[functions]\n")):
            path = Path(tmp) / ("settings." + suffix)
            path.write_text(document)
            expected = outcome(rust, path, "functions.source")
            assert expected[0] == 0 and expected == outcome(native, path, "functions.source")
            count += 1
        for text, message in (("", "must not be empty"), ("a\nb", "must be a path without control characters")):
            path = Path(tmp) / "runtime.json"
            path.write_text(json.dumps({"schemaVersion": 1, "functions": {"source": text}}))
            result = subprocess.run([native, "up", "--only", "hosting", "--config", path],
                                    capture_output=True, text=True, timeout=10)
            assert result.returncode and f"functions.source {message}" in result.stderr, result
    print(f"{count} Functions source and overlay comparisons match")


if __name__ == "__main__":
    main(*sys.argv[1:])
