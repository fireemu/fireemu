#!/usr/bin/env python3
"""Compare Functions configuration and worker startup with the Rust daemon."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time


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
payload = b'{"type":"hello","runner":"fixture","httpPort":0,"manifest":{"functions":[]}}'
sys.stdout.buffer.write(str(len(payload)).encode() + b"\\n" + payload)
sys.stdout.buffer.flush()
while sys.stdin.buffer.read(4096):
    pass
"""


def start_runner(binary, directory, is_rust):
    output = directory / "ready.json"
    log = directory / "startup.log"
    command = [str(binary), "up", "--config", "settings.json", "--only", "functions",
               "--http-port", "0", "--firestore-port", "0", "--functions-port", "0",
               "--tasks-port", "0", "--ready-file", str(output), "--owner-stdin"]
    if is_rust:
        command += ["--eventarc-port", "0", "--ui-port", "0", "--log-verbosity", "quiet"]
    with log.open("wb") as diagnostic:
        child = subprocess.Popen(command, cwd=directory, stdin=subprocess.PIPE,
                                 stdout=diagnostic, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 12
            while not output.is_file() and child.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)
            assert output.is_file(), log.read_text()
            return json.loads((directory / "codebase" / "observed.json").read_text())
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


def test_runner(c_binary, rust_binary):
    for profile in ("strict", "emulator"):
        with tempfile.TemporaryDirectory(prefix="femu-functions-runner-") as scratch:
            directory = Path(scratch)
            source = directory / "codebase"
            source.mkdir()
            (source / "runner.py").write_text(RUNNER)
            (source / "package.json").write_text('{"name":"runner-fixture"}')
            command = [sys.executable, "runner.py", "two words", ""]
            settings = {"schemaVersion": 1, "profile": profile, "appCheck": {"enabled": False},
                        "functions": {"source": "codebase", "runner": command}}
            (directory / "settings.json").write_text(json.dumps(settings))
            ref = config_row(rust_binary, directory, "functions.runner")
            assert ref["value"] == command
            expected = start_runner(rust_binary, directory, True)
            (source / "observed.json").unlink()
            assert expected == ["two words", "", "--source", str(source.resolve()), "--codebase", "default"]
            assert config_row(c_binary, directory, "functions.runner") == ref
            assert start_runner(c_binary, directory, False) == expected
            print(json.dumps({"profile": profile, "runner": ref, "observedArgv": expected}), flush=True)


def main():
    c_binary, rust_binary = (Path(argument).resolve() for argument in sys.argv[1:])
    test_runner(c_binary, rust_binary)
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
                assert config_row(c_binary, directory, "functions.runner") == config_row(
                    rust_binary, directory, "functions.runner")
                rust = config_row(rust_binary, directory, "functions.source")
                c = config_row(c_binary, directory, "functions.source")
                print(json.dumps({"canonical": canonical, "overlay": overlay, "rust": rust, "c": c}), flush=True)
                assert c == rust


if __name__ == "__main__":
    main()
