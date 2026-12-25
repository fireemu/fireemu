"""Compare queue retry defaults from discovered and explicitly supplied Functions manifests."""

import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from functions_admin_list import inventory


def sample(binary, reference, source, root):
    root.mkdir()
    (status, body), = inventory(binary, source, root, reference, enqueue=False)
    assert status == 200, status
    return {item["name"]: item["trigger"]["maxAttempts"] for item in body["functions"]}


def main(native, rust, sdk):
    table = Path(__file__).resolve().parents[2] / "verification/pict/functions-retry-defaults.tsv"
    with table.open() as stream:
        cases = list(csv.DictReader(stream, delimiter="\t"))
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        source = root / "functions"
        source.mkdir()
        (source / "node_modules").symlink_to(Path(sdk).resolve(), target_is_directory=True)
        (source / "package.json").write_text('{"name":"retry-defaults","main":"index.cjs"}')
        (source / "index.cjs").write_text("""
const {onTaskDispatched} = require("firebase-functions/v2/tasks");
exports.plain = onTaskDispatched({}, () => {});
exports.partial = onTaskDispatched({retryConfig: {minBackoffSeconds: 5}}, () => {});
exports.zero = onTaskDispatched({retryConfig: {maxAttempts: 0}}, () => {});
exports.four = onTaskDispatched({retryConfig: {maxAttempts: 4}}, () => {});
""")
        functions = []
        for name, attempts in (("plain", None), ("partial", None), ("zero", 0), ("four", 4)):
            trigger = {"type": "tasks"}
            if name != "plain":
                trigger["retryConfig"] = {"maxAttempts": attempts}
            functions.append({"name": name, "generation": 2, "trigger": trigger})
        (source / "manifest.json").write_text(json.dumps({"functions": functions}))
        path = source / "settings.json"
        for index, case in enumerate(cases):
            options = {"source": "."}
            if case["Manifest"] == "file":
                options["manifest"] = "manifest.json"
            if case["Defaults"] != "omitted":
                options["taskRetryDefaults"] = case["Defaults"]
            path.write_text(json.dumps({"schemaVersion": 1, "functions": options, "appCheck": {"enabled": False},
                                        "profile": "emulator" if case["Profile"] == "emulator" else "strict",
                                        "productionExact": case["Profile"] == "exact"}))
            expected = sample(rust, True, source, root / f"rust-{index}")
            actual = sample(native, False, source, root / f"native-{index}")
            assert len(expected) == 4 and expected == actual, (case, expected, actual)
        for profile, value in (("emulator", "production"), ("strict", "invalid"), ("strict", False), ("strict", None)):
            path.write_text(json.dumps({"schemaVersion": 1, "profile": profile, "functions": {"taskRetryDefaults": value}}))
            failures = [subprocess.run([cli, "config", "show", "--config", path, "--json"], capture_output=True)
                        for cli in (rust, native)]
            assert all(r.returncode and not r.stdout for r in failures), (profile, value)
            assert failures[0].stderr == failures[1].stderr, (profile, value, [r.stderr for r in failures])
    print(f"{len(cases) * 4} task queue limits and four rejection diagnostics match")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), sys.argv[3])
