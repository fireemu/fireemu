"""Check the Functions process model selected by explicit and default settings."""

import csv
import json
from pathlib import Path
import sys
import tempfile

from cli_toml_number import outcome


def compare(native, rust):
    table = Path(__file__).resolve().parents[2] / "verification/pict/functions-isolation-config.tsv"
    with tempfile.TemporaryDirectory() as tmp, table.open() as stream:
        path = Path(tmp) / "settings.json"
        for count, row in enumerate(csv.DictReader(stream, delimiter="\t"), 1):
            config = {"schemaVersion": 1, "functions": {}}
            if row["Profile"] == "exact":
                config.update(profile="strict", productionExact=True)
            else:
                config["profile"] = row["Profile"]
            mode = row["Isolation"]
            if mode != "absent":
                config["functions"]["isolation"] = {"empty": "", "number": 1, "null": None}.get(mode, mode)
            if row["Runner"] == "custom":
                config["functions"]["runner"] = ["node", "custom.js"]
            path.write_text(json.dumps(config))
            expected, actual = (outcome(cli, path, "functions.isolation") for cli in (rust, native))
            assert expected == actual, (row, expected, actual)
    print(f"{count} Functions isolation configurations match")


if __name__ == "__main__":
    compare(*sys.argv[1:])
