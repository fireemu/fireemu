#!/usr/bin/env python3
"""Compare Functions source provenance with Rust's public config show."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile


def source_row(binary, directory):
    result = subprocess.run([str(binary), "config", "show", "--config", "settings.json", "--json"],
                            cwd=directory, capture_output=True, text=True, timeout=10, check=True)
    rows = json.loads(result.stdout)
    return next(row for row in rows if row["key"] == "functions.source")


def main():
    c_binary, rust_binary = (Path(argument).resolve() for argument in sys.argv[1:])
    for canonical in (False, True):
        for overlay in (None, "empty", "source"):
            with tempfile.TemporaryDirectory(prefix="femu-functions-source-") as scratch:
                directory = Path(scratch)
                settings = {"schemaVersion": 1}
                if canonical:
                    settings["functions"] = {"source": "local-codebase"}
                if overlay is not None:
                    settings["firebaseJson"] = "nested/firebase.json"
                    (directory / "nested").mkdir()
                    firebase = {"functions": {"source": "firebase-codebase"}} if overlay == "source" else {}
                    (directory / settings["firebaseJson"]).write_text(json.dumps(firebase))
                (directory / "settings.json").write_text(json.dumps(settings))
                rust = source_row(rust_binary, directory)
                c = source_row(c_binary, directory)
                print(json.dumps({"canonical": canonical, "overlay": overlay, "rust": rust, "c": c}), flush=True)
                assert c == rust


if __name__ == "__main__":
    main()
