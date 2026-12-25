"""CLIの設定と起動前診断を検査する。"""

import json
import os
from pathlib import Path
import subprocess
import time
import sys
import tempfile

from differential.config_show_functions import RUNNER, http_function
from test_cli_config_boundaries import check

if __name__ == "__main__":
    os.environ.pop("FIREBASE_CONFIG", None)
    cli = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        check(cli, root, 0, "exec", "--profile=strict", "--project=demo-test", "--only=auth", "--", "true")
        for command in ("exec", "up"):
            tail = ["--", "true"] if command == "exec" else []
            for name in ("project", "only", "config", "firebase-json", "import", "export-on-exit",
                         "http-port", "firestore-port", "auth-port", "storage-port", "functions-port",
                         "database-port", "pubsub-port", "hub-port", "ui-port"):
                flag = "--" + name
                assert flag.encode() in check(cli, root, 2, command, flag + "=", *tail).stderr
            check(cli, root, 0, command, "--project=demo-test", "--only=auth", "--http-port=9099", "--plan", *tail)
            dest = root / command
            dest.mkdir()
            args = [command, "--only=auth", "--http-port=0", "--hub-port=0", "--logging-port=0",
                    "--export-on-exit=-archive", "--project=demo-test"]
            if command == "exec":
                check(cli, dest, 0, *args, *tail)
            else:
                with subprocess.Popen([cli, *args, "--owner-stdin", "--ready-file=ready.json"],
                                      cwd=dest, stdin=subprocess.PIPE) as proc:
                    try:
                        deadline = time.monotonic() + 10
                        while not (dest / "ready.json").exists():
                            assert proc.poll() is None and time.monotonic() < deadline
                            time.sleep(.02)
                        proc.stdin.close()
                        assert proc.wait(10) == 0
                    finally:
                        if proc.poll() is None:
                            proc.kill()
            assert any((dest / "-archive").iterdir())
        plan = ["--plan", "--json", "--only", "auth", "--", "true"]
        for profile in ("strict", "emulator"):
            for flags in (["--profile", profile], ["--profile=" + profile]):
                result = check(cli, root, 0, "exec", *flags, *plan)
                assert json.loads(result.stdout)["profile"] == profile
        for flags in (["--profile", "invalid"], ["--profile="], ["--profile"]):
            assert b"--profile" in check(cli, root, 2, "exec", *flags, "--", "true").stderr
        fb = root / "firebase.json"
        for section in ("emulators", "firestore", "functions", "database", "hosting", "storage", "auth", "dataconnect", "extensions"):
            # `--config` accepts a firebase.json under any name. With a key of a fireemu configuration it is none.
            for file in (fb, root / "deploy.json"):
                file.write_text(json.dumps({section: {}}))
                # A storage section needs its rules.
                expected = 1 if section == "storage" else 0
                plans = [check(cli, root, expected, "exec", option, file, *plan) for option in ("--config", "--firebase-json")]
                assert (plans[0].stdout, plans[0].stderr) == (plans[1].stdout, plans[1].stderr), section
                assert expected or json.loads(plans[0].stdout)["configuration"]["firebaseJson"] == str(file), section
            file.write_text(json.dumps({section: {}, "profile": "strict"}))
            error = check(cli, root, 1, "exec", "--config", file, *plan).stderr
            assert b"--firebase-json instead" in error, (section, error)
        for value in (True, False, "false"):
            fb.write_text(json.dumps({"functions": [{"source": "functions", "disallowLegacyRuntimeConfig": value}]}))
            result = check(cli, root, 1 if isinstance(value, str) else 0, "exec", "--firebase-json", fb, *plan)
            if isinstance(value, str):
                assert b"must be a boolean" in result.stderr
            else:
                run = check(cli, root, 0, "exec", "--firebase-json", fb, "--only", "auth", "--http-port", "0",
                            "--hub-port", "0", "--logging-port", "0", "--", "true")
                assert b"disallowLegacyRuntimeConfig" in run.stderr and b"ignored" in run.stderr
        fb.write_text('{"functions":{"source":"functions","gen":true}}')
        assert b"unknown key functions.gen ignored" in check(cli, root, 0, "exec", "--firebase-json", fb, *plan).stderr
        fb.write_text('{"emulators":{},"hosting":{"source":"."}}')
        for option in ("--config", "--firebase-json"):
            assert b"Web Frameworks hosting" in check(cli, root, 0, "exec", option, fb, "--plan", "--", "true").stderr
        fb.write_text('{"functions":{"source":"functions"}}')
        error = check(cli, root, 1, "exec", "--firebase-json", fb, "--", "true").stderr
        assert b"--only" in error and b"ready.json" not in error
        source = root / "codebase"
        source.mkdir()
        (source / "runner.py").write_text('import os, pathlib\npathlib.Path("worker.json").write_text(os.environ["FIREBASE_CONFIG"])\n' + RUNNER)
        (source / "package.json").write_text('{"name":"fixture"}')
        (source / "discovery.json").write_text(json.dumps({"functions": [http_function("probe")]}))
        config = root / "settings.json"
        for profile in ("strict", "emulator"):
            for suffix in (None, "appspot.com", "firebasestorage.app"):
                settings = {"schemaVersion": 1, "profile": "strict" if profile == "emulator" else "emulator"}
                if suffix:
                    settings["storage"] = {"defaultBucket": suffix}
                settings["functions"] = {"source": "codebase", "runner": [sys.executable, "runner.py"]}
                worker = source / "worker.json"
                worker.unlink(missing_ok=True)
                config.write_text(json.dumps(settings))
                result = check(cli, root, 0, "exec", "--config", config, "--profile", profile,
                               "--only", "functions", "--functions-port", "0", "--http-port", "0", "--hub-port", "0", "--logging-port", "0",
                               "--log-verbosity", "quiet", "--", "printenv", "FIREBASE_CONFIG")
                env = json.loads(result.stdout)
                assert env["storageBucket"] == env["projectId"] + "." + (suffix or "appspot.com")
                assert json.loads(worker.read_text())["storageBucket"] == env["storageBucket"]
