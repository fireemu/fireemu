#!/usr/bin/env python3
"""Track manifest reclassification of a real SDK callable with App Check disabled."""

import argparse
import json
from pathlib import Path
import shutil
import tempfile

from config_show_functions import start_runner


RECLASSIFICATIONS = {"onRequest", "tasks"}


def function_definition(scenario):
    trigger = {"type": "tasks"} if scenario == "tasks" else {"type": "http", "callable": scenario == "callable"}
    return {"name": "greet", "generation": 2, "trigger": trigger}


def exercise(binary, runner, modules, directory, profile, scenario, *, reference):
    app = directory / "codebase"
    app.mkdir()
    (app / "node_modules").symlink_to(modules, target_is_directory=True)
    (app / "package.json").write_text('{"name":"manifest-callable-fixture","main":"index.cjs"}')
    (app / "index.cjs").write_text('''
const fs = require("node:fs");
const {onCall} = require("firebase-functions/v2/https");
fs.writeFileSync("observed.json", JSON.stringify(process.argv.slice(2)));
exports.greet = onCall(() => ({greeting: "local fixture"}));
'''.lstrip())
    settings = {"schemaVersion": 1, "profile": profile, "appCheck": {"enabled": False},
                "functions": {"source": "codebase", "runner": [shutil.which("node"), str(runner)]}}
    if scenario != "discovery":
        settings["functions"]["manifest"] = "manifest.json"
        (directory / "manifest.json").write_text(json.dumps({
            "functions": [function_definition(scenario)],
        }))
    (directory / "settings.json").write_text(json.dumps(settings))
    refusal = None
    if scenario in RECLASSIFICATIONS and not reference:
        refusal = 'the configured functions manifest changes the HTTP classification of "greet"'
    result = start_runner(binary, directory, reference, refusal=refusal)
    assert (app / "observed.json").is_file(), "SDK codebase was loaded before the startup verdict"
    inventory = result[1] if result is not None else None
    assert inventory == (["greet"] if refusal is None else None)
    return {"started": result is not None, "inventory": inventory, "refusal": refusal}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    parser.add_argument("sdk_node_modules", type=Path)
    args = parser.parse_args()
    native, reference, modules = (item.resolve() for item in (args.native, args.reference, args.sdk_node_modules))
    assert shutil.which("node"), "Node.js is required"
    assert (modules / "firebase-functions/package.json").is_file(), modules
    native_runner = Path(__file__).resolve().parents[2] / "tools/runner-node/femu_runner.mjs"
    reference_runner = reference.parents[2] / "tools/runner-node/index.mjs"
    assert native_runner.is_file() and reference_runner.is_file()

    for profile in ("strict", "emulator"):
        for scenario in ("discovery", "callable", "onRequest", "tasks"):
            with tempfile.TemporaryDirectory(prefix="femu-manifest-callable-") as scratch:
                directory = Path(scratch)
                rust_dir, c_dir = directory / "rust", directory / "c"
                rust_dir.mkdir()
                c_dir.mkdir()
                rust = exercise(reference, reference_runner, modules, rust_dir, profile, scenario, reference=True)
                c = exercise(native, native_runner, modules, c_dir, profile, scenario, reference=False)
                known_difference = scenario in RECLASSIFICATIONS
                assert (c != rust) == known_difference, (profile, scenario, rust, c)
                print(json.dumps({"profile": profile, "appCheck": False, "scenario": scenario,
                                  "knownDifference": known_difference, "rust": rust, "c": c}), flush=True)


if __name__ == "__main__":
    main()
