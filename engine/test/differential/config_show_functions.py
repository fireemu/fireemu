#!/usr/bin/env python3
"""Compare Functions configuration and worker startup with the Rust daemon."""

import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from urllib.request import Request, urlopen


def config_row(binary, directory, key):
    result = subprocess.run([str(binary), "config", "show", "--config", "settings.json", "--json"],
                            cwd=directory, capture_output=True, text=True, timeout=10, check=True)
    rows = json.loads(result.stdout)
    return next(row for row in rows if row["key"] == key)


RUNNER = """\
import json
from pathlib import Path
import sys

Path("observed.json").write_text(json.dumps(sys.argv[1:]))
payload = json.dumps({"type": "hello", "runner": "fixture", "httpPort": 0,
                      "appCheck": {"firebaseFunctionsVersion": "0.0.0-fixture",
                                   "instrumentation": "ok", "debugFeatures": "verified",
                                   "debugMode": False,
                                   "authHeaders": ["x-callable-context-auth", "x-original-auth"]},
                      "manifest": json.loads(Path("discovery.json").read_text())}).encode()
sys.stdout.buffer.write(str(len(payload)).encode() + b"\\n" + payload)
sys.stdout.buffer.flush()
while header := sys.stdin.buffer.readline():
    frame = sys.stdin.buffer.read(int(header))
    if not frame or json.loads(frame).get("type") == "shutdown":
        break
"""


def start_runner(binary, directory, is_rust, *, appcheck=False, refusal=None, node_worker=False):
    output = directory / "ready.json"
    output.unlink(missing_ok=True)
    log = directory / "startup.log"
    command = [str(binary), "up", "--config", "settings.json", "--only", "functions,appcheck" if appcheck else "functions",
               "--http-port", "0", "--firestore-port", "0", "--functions-port", "0",
               "--tasks-port", "0", "--ready-file", str(output), "--owner-stdin"]
    if is_rust:
        command += ["--eventarc-port", "0", "--ui-port", "0", "--log-verbosity", "quiet"]
    elif node_worker:
        command += ["--runner-script", Path(__file__).resolve().parents[2] / "tools/runner-node/femu_runner.mjs"]
    with log.open("wb") as diagnostic:
        child = subprocess.Popen(command, cwd=directory, stdin=subprocess.PIPE,
                                 stdout=diagnostic, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 12
            while not output.is_file() and child.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)
            if refusal is not None:
                if child.poll() in (None, 0) or output.is_file():
                    raise AssertionError(log.read_text())
                assert refusal in log.read_text(), log.read_text()
                return None
            assert output.is_file(), log.read_text()
            ready = json.loads(output.read_text())
            url = ready["controlUrl"].split("/v1/", 1)[0].rstrip("/")
            request = Request(url + "/v1/sessions/default/functions",
                              headers={"Authorization": "Bearer " + ready["controlToken"]})
            with urlopen(request, timeout=5) as response:
                inventory = json.load(response)
            argv = None if node_worker else json.loads((directory / "codebase" / "observed.json").read_text())
            names = inventory["functions"]
            assert all(isinstance(entry, str) for entry in names)
            return argv, sorted(names)
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


def http_function(name):
    return {"name": name, "generation": 2, "trigger": {"type": "http", "callable": False}}


def test_manifest(c_binary, rust_binary):
    table = Path(__file__).resolve().parents[2] / "verification/pict/functions-manifest.tsv"
    with table.open() as rows:
        cases = list(csv.DictReader(rows, delimiter="\t"))
    for case in cases:
        profile, appcheck, scenario = case["Profile"], case["AppCheck"] == "on", case["Manifest"]
        with tempfile.TemporaryDirectory(prefix="femu-functions-manifest-") as scratch:
            directory = Path(scratch)
            source = directory / "codebase"
            source.mkdir()
            (source / "runner.py").write_text(RUNNER)
            (source / "package.json").write_text('{"name":"runner-fixture"}')
            discovered = [http_function("visible"), http_function("hidden")]
            configured = [http_function("visible")]
            expected = ["visible"]
            refusal = None
            if scenario == "Discovery":
                expected = ["hidden", "visible"]
            elif scenario == "Missing":
                refusal = "functions manifest configured.json"
            elif scenario == "BlockingRemoved":
                discovered.append({"name": "guard", "generation": 1, "trigger": {
                    "type": "blockingAuth", "eventType": "beforeCreate"}})
                refusal = "Blocking Auth"
            elif scenario == "UnexportedHttp":
                configured = [http_function("unexported")]
                expected = ["unexported"]
                if appcheck:
                    refusal = "unexported"
            settings = {"schemaVersion": 1, "profile": profile, "appCheck": {"enabled": appcheck},
                        "functions": {"source": "codebase", "runner": [sys.executable, "runner.py"]}}
            if scenario != "Discovery":
                settings["functions"]["manifest"] = "configured.json"
            if scenario not in ("Discovery", "Missing"):
                (directory / "configured.json").write_text(json.dumps({"functions": configured}))
            (source / "discovery.json").write_text(json.dumps({"functions": discovered}))
            (directory / "settings.json").write_text(json.dumps(settings))
            rust = start_runner(rust_binary, directory, True, appcheck=appcheck, refusal=refusal)
            actual = start_runner(c_binary, directory, False, appcheck=appcheck, refusal=refusal)
            assert actual == rust
            if refusal is None:
                assert actual[1] == expected
            print(json.dumps({**case, "refusal": refusal, "inventory": actual and actual[1]}), flush=True)


def test_runner(c_binary, rust_binary):
    for profile in ("strict", "emulator"):
        with tempfile.TemporaryDirectory(prefix="femu-functions-runner-") as scratch:
            directory = Path(scratch)
            source = directory / "codebase"
            source.mkdir()
            (source / "runner.py").write_text(RUNNER)
            (source / "package.json").write_text('{"name":"runner-fixture"}')
            (source / "discovery.json").write_text(json.dumps({"functions": [http_function("visible"),
                                                                               http_function("hidden")]}))
            command = [sys.executable, "runner.py", "two words", ""]
            settings = {"schemaVersion": 1, "profile": profile, "appCheck": {"enabled": False},
                        "functions": {"source": "codebase", "runner": command}}
            (directory / "settings.json").write_text(json.dumps(settings))
            ref = config_row(rust_binary, directory, "functions.runner")
            assert ref["value"] == command
            expected = start_runner(rust_binary, directory, True)
            (source / "observed.json").unlink()
            assert expected[0] == ["two words", "", "--source", str(source.resolve()), "--codebase", "default"]
            assert expected[1] == ["hidden", "visible"]
            assert config_row(c_binary, directory, "functions.runner") == ref
            assert start_runner(c_binary, directory, False) == expected
            print(json.dumps({"profile": profile, "runner": ref, "observedArgv": expected}), flush=True)

            settings["functions"]["manifest"] = "configured-manifest.json"
            (directory / "settings.json").write_text(json.dumps(settings))
            (directory / settings["functions"]["manifest"]).write_text(json.dumps({"functions": [{
                "name": "visible", "generation": 2, "region": "europe-west1",
                "trigger": {"type": "http", "callable": False},
            }]}))
            (directory / "ready.json").unlink(missing_ok=True)
            (source / "observed.json").unlink()
            manifest_row = config_row(rust_binary, directory, "functions.manifest")
            expected = start_runner(rust_binary, directory, True)
            assert expected[1] == ["visible"], expected
            (directory / "ready.json").unlink(missing_ok=True)
            (source / "observed.json").unlink()
            assert config_row(c_binary, directory, "functions.manifest") == manifest_row
            assert start_runner(c_binary, directory, False) == expected
            print(json.dumps({"profile": profile, "manifest": manifest_row, "inventory": expected[1]}), flush=True)


def main():
    c_binary, rust_binary = (Path(argument).resolve() for argument in sys.argv[1:])
    test_runner(c_binary, rust_binary)
    test_manifest(c_binary, rust_binary)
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
                for key in ("functions.runner", "functions.manifest"):
                    assert config_row(c_binary, directory, key) == config_row(rust_binary, directory, key)
                rust = config_row(rust_binary, directory, "functions.source")
                c = config_row(c_binary, directory, "functions.source")
                print(json.dumps({"canonical": canonical, "overlay": overlay, "rust": rust, "c": c}), flush=True)
                assert c == rust


if __name__ == "__main__":
    main()
