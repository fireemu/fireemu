#!/usr/bin/env python3
"""Compare configured manifest CPU admission and effective UI concurrency."""

import csv
import json
from pathlib import Path
import sys
import tempfile

from functions_admin_list import inventory


PLATFORMS = {
    "Unset": {},
    "Fractional": {"cpu": "0.5"},
    "Whole": {"cpu": "1"},
    "Gen1Default": {"cpu": "gcf_gen1"},
    "Gen1Below": {"cpu": "gcf_gen1", "availableMemoryMb": 2047},
    "Gen1Boundary": {"cpu": "gcf_gen1", "availableMemoryMb": 2048},
}
CONFIGURED_VALUES = {"Default": None, "One": 1, "Two": 2}


def sample(binary, reference, root, profile, modules, platform, configured):
    source, output = root / "codebase", root / "output"
    source.mkdir(parents=True)
    output.mkdir()
    (source / "node_modules").symlink_to(modules, target_is_directory=True)
    (source / "settings.json").write_text(json.dumps({
        "schemaVersion": 1, "profile": profile, "appCheck": {"enabled": False},
        "functions": {"source": ".", "manifest": "manifest.json"},
    }))
    (source / "package.json").write_text('{"name":"manifest-cpu-fixture","main":"index.cjs"}')
    (source / "index.cjs").write_text("""
const {onRequest} = require("firebase-functions/v2/https");
exports.hello = onRequest((req, res) => res.send("ok"));
""")
    function = {"name": "hello", "generation": 2, "trigger": {"type": "http", "callable": False}}
    if platform:
        function["platformOptions"] = platform
    if configured is not None:
        function["concurrency"] = configured
    (source / "manifest.json").write_text(json.dumps({"functions": [function]}))
    try:
        result, = inventory(binary, source, output, reference, enqueue=False)
    except AssertionError:
        diagnostic = (output / "daemon.log").read_text()
        if "must be 1 when platformOptions.cpu is less than 1" not in diagnostic:
            raise
        return {"started": False, "reason": "concurrency requires at least one CPU"}
    assert result[0] == 200, result
    deployed, = result[1]["functions"]
    return {"started": True, "effective": deployed["concurrency"], "configured": deployed["configuredConcurrency"]}


def main():
    native, reference, modules = (Path(arg).resolve() for arg in sys.argv[1:])
    table = Path(__file__).resolve().parents[2] / "verification/pict/functions-manifest-cpu.tsv"
    with table.open() as stream:
        cases = list(csv.DictReader(stream, delimiter="\t"))
    failures = []
    for case in cases:
        profile, cpu, setting = case["Profile"], case["Cpu"], case["Concurrency"]
        platform, value = PLATFORMS[cpu], CONFIGURED_VALUES[setting]
        small = cpu in ("Fractional", "Gen1Default", "Gen1Below")
        expected = ({"started": False, "reason": "concurrency requires at least one CPU"}
                    if small and value == 2 else
                    {"started": True, "configured": value, "effective": value or (1 if small else 80)})
        with tempfile.TemporaryDirectory(prefix="femu-manifest-cpu-") as scratch:
            root = Path(scratch)
            rust = sample(reference, True, root / "rust", profile, modules, platform, value)
            c = sample(native, False, root / "c", profile, modules, platform, value)
            assert rust == expected, (case, rust, expected)
            print(json.dumps({"case": case, "rust": rust, "c": c}), flush=True)
            if c != rust:
                failures.append(case)
    assert not failures, failures


if __name__ == "__main__":
    main()
