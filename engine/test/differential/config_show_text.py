"""Compare CLI text rows, including App Check notes and file origins."""

import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def render(cli, path, flags):
    result = subprocess.run([cli, "config", "show", "--config", path, *flags], text=True,
                            check=True, capture_output=True)
    rows = {}
    for line in result.stdout.splitlines():
        if not line.startswith("  "):
            key = line.split(" = ", 1)[0]
            assert key not in rows, key
            rows[key] = []
        rows[key].append(line)
    return rows


def main(native, rust):
    table = Path(__file__).resolve().parents[2] / "verification/pict/config-show-text.tsv"
    with table.open() as stream:
        cases = list(csv.DictReader(stream, delimiter="\t"))
    total = 0
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "settings.json"
        for case in cases:
            config = {"schemaVersion": 1, "profile": "emulator" if case["Profile"] == "emulator" else "strict"}
            if case["Profile"] == "exact":
                config["productionExact"] = True
            if case["Origin"] in {"direct", "shadow"}:
                config.update({"appCheck": {"enabled": True}, "daemon": {"seed": 42, "storagePort": 9431},
                               "auth": {"enabled": False}})
            if case["Origin"] in {"overlay", "shadow"}:
                config["firebaseJson"] = "firebase.json"
                (path.parent / "firebase.json").write_text('{"emulators":{"storage":{"port":9432}}}')
            path.write_text(json.dumps(config))
            flags = [] if case["Filter"] == "all" else ["--" + case["Filter"]]
            if case["Scope"] != "default":
                scope = "firestore,storage,auth,functions,appcheck" if case["Scope"] == "all" else case["Scope"]
                flags.extend(["--only", scope])
            expected = render(rust, path, flags)
            actual = render(native, path, flags)
            keys = {k for k in expected if k.startswith("appCheck.") or k in {"daemon.storagePort", "daemon.seed", "auth.enabled"}}
            assert keys <= actual.keys(), (case, keys - actual.keys())
            for key in actual:
                assert actual[key] == expected.get(key), (case, key, actual[key], expected.get(key))
            total += len(actual)
    print(f"{len(cases)} text views match across {total} rendered configuration rows")


if __name__ == "__main__":
    main(*sys.argv[1:])
