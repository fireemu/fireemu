"""Compare exec parsing, plans, child routing and shutdown against fireemu 0.79.3."""
import csv
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

TABLE = Path(__file__).resolve().parents[2] / "verification/pict/cli-exec.tsv"
AUTH = ["--only", "auth", "--auth-port", "0"]
STALE = {"FIRESTORE_EMULATOR_HOST": "old.invalid:42"}
DENY = ["--deny-inherited-emulator-env"]
ALLOW = ["--allow-inherited-emulator-env", "FIRESTORE_EMULATOR_HOST"]


def clean_env():
    return {k: v for k, v in os.environ.items() if k != "FIREBASE_CONFIG" and "EMULATOR" not in k and not k.startswith("FIREEMU_")}


def observe(binary, directory, args, extra, expected):
    env = clean_env()
    result = subprocess.run([binary, *args], env={**env, **extra}, cwd=directory, stdin=subprocess.DEVNULL,
                            capture_output=True, text=True, timeout=45)
    assert result.returncode == expected, (binary, args, result.returncode, result.stderr)
    if "--plan" in args and "--json" in args:
        return json.loads(result.stdout)
    if expected == 2 or (expected == 1 and DENY[0] in args):
        return result.stderr
    if "FIRESTORE_EMULATOR_HOST" in extra and ALLOW[0] not in args and "--plan" not in args and DENY[0] not in args:
        assert "FIRESTORE_EMULATOR_HOST=old.invalid:42 is inherited" in result.stderr, result.stderr
    return result.stdout


def stop_case(binary, directory, sig, repeat=False):
    marker = Path(directory) / "started"
    marker.unlink(missing_ok=True)
    code = "import signal, time, pathlib; signal.signal(signal.SIGINT, signal.SIG_DFL); "
    if repeat:
        code += "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
    code += "pathlib.Path('started').touch(); time.sleep(30)"
    flags = [] if sig else ["--owner-stdin"]
    with subprocess.Popen([str(Path(binary).resolve()), "exec", *AUTH, "--log-verbosity", "quiet",
                           *flags, "--", sys.executable, "-c", code], cwd=directory, env=clean_env(),
                          stdin=subprocess.PIPE) as proc:
        try:
            deadline = time.monotonic() + 15
            while not marker.exists():
                if proc.poll() is not None or time.monotonic() >= deadline:
                    raise AssertionError(binary)
                time.sleep(0.01)
            if sig:
                proc.send_signal(sig)
            else:
                proc.stdin.close()
            if repeat:
                time.sleep(0.65)
                proc.send_signal(signal.SIGHUP)
            expected = 129 if repeat else 143 if sig else 130
            if proc.wait(timeout=5) != expected:
                raise AssertionError((binary, sig, proc.returncode))
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=15)


def functions_plan(binary):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        source = root / "src"
        source.mkdir()
        runner = source / "worker"
        runner.write_text("#!/bin/sh\nexit 1\n")
        runner.chmod(0o700)
        config = root / "settings.json"
        args = ["exec", "--plan", "--json", "--config", str(config)]
        programs = dict(empty="", missing="./missing", command="worker", relative="./worker", absent="missing", directory="./")
        with TABLE.with_name("functions_runner.tsv").open() as table:
            for row in csv.DictReader(table, delimiter="\t"):
                kind = row["Program"]
                local = row["Search"] == "local"
                flags = ["--functions", "src"] if row["Source"] == "flag" else []
                config.write_text(json.dumps({"schemaVersion": 1, "functions": {
                    "source": "." if flags else "src", "runner": [programs[kind]]}}))
                valid = kind == "relative" or (kind == "command" and local)
                plan = observe(binary, directory, [*args, *flags, "true"], {"PATH": "." if local else "/missing"}, int(not valid))
                assert bool(plan["functions"][0]["error"]) != valid, row
        config.write_text('{"schemaVersion":1}')
        (root / "firebase.json").write_text('{"functions":{"source":"src"}}')
        (source / "index.js").touch()
        env = {"PATH": "/missing", "VOLTA_HOME": "/missing", "FIREEMU_RUNNER_NODE": str(config)}
        failed = observe(binary, directory, [*args, "true"], {**env, "FIREEMU_NODE": str(runner)}, 1)
        assert failed["functions"][0]["source"] == "src" and "Node.js" in failed["errors"][0]
        node = root / "tools/image/node/20/bin/node"
        node.parent.mkdir(parents=True)
        node.write_text('#!/bin/sh\nif [ "$1" = --version ]; then echo v20.0.0; else echo false; fi\n')
        node.chmod(0o700)
        (root / "node").symlink_to(runner)
        plan = observe(binary, directory, [*args, "true"], {**env, "PATH": directory, "VOLTA_HOME": directory}, 0)
        assert plan["functions"][0]["runner"]["interpreter"] == str(node)
        # An executable at a system location may itself fail the worker probes.
        expected = None
        for path in ("/opt/homebrew/bin/node", "/usr/local/bin/node", "/usr/bin/node"):
            if Path(path).is_file() and os.access(path, os.X_OK):
                probe = subprocess.run([binary, *args, "true"], cwd=directory, capture_output=True, timeout=45,
                                       env={**clean_env(), **env, "FIREEMU_NODE": path})
                if probe.returncode == 0:
                    expected = path
                    break
        plan = observe(binary, directory, [*args, "true"], env, int(expected is None))
        assert plan["functions"][0]["runner"]["interpreter"] == expected


def main(native, rust, plans_only=False):
    functions_plan(Path(native).resolve())
    with tempfile.TemporaryDirectory() as directory:
        def compare(args, expected=0, env=None):
            outputs = [observe(str(Path(binary).resolve()), directory, args, env or {}, expected)
                       for binary in (rust, native)]
            # These reference plans have no configured enforcement modes.
            if "--plan" in args and (expected == 0 or "--json" in args):
                suffix = ("; appCheck.services: auth=off, firestore=off, storage=off, database=off (REST/SSE only); "
                          "limited-use token replay protection is not implemented")
                if isinstance(outputs[0], dict):
                    for service in outputs[0]["services"]:
                        if service["name"] == "appcheck" and service["start"]:
                            service["note"] += suffix
                else:
                    listener = "shares the Auth or control listener"
                    outputs[0] = outputs[0].replace(listener, listener + suffix)
            assert outputs[0] == outputs[1], (args, outputs)
            return outputs[0]

        for args in ([], ["--"], ["one", "two"], ["one", "--", "two"], ["--json", "true"],
                     ["--export-on-exit", "--", "true"], ["--auth-port", "invalid", "true"],
                     ["--allow-inherited-emulator-env", "UNKNOWN", "true"]):
            compare(["exec", *args], 2)
        compare(["exec", "--plan", "echo hello"])
        compare(["emulators:exec", "--plan", "--json", *AUTH, "--", "echo", "--help"], env=STALE)
        compare(["exec", "--plan", "--json", *AUTH, *DENY, "true"], 1, STALE)
        compare(["exec", *AUTH, *DENY, "true"], 1, STALE)
        compare(["exec", "--plan", "--json", "--only", "appcheck", "--", "echo", "--help"])
        compare(["exec", "--plan", "--json", *AUTH, *DENY, *ALLOW, "true"], env=STALE)
        compare(["exec", "--plan", "--json", *AUTH, "true"],
                env={"STORAGE_EMULATOR_HOST": "http://user:example@localhost:9199"})
        config = Path(directory) / "test.json"
        config.write_text(json.dumps({"schemaVersion": 1, "profile": "emulator", "daemon": {"httpPort": 1234}}))
        compare(["exec", "--config", str(config), "--plan", "--json", "true"])
        config.write_text(json.dumps({"schemaVersion": 1, "daemon": {"hubPort": 0}}))
        local = str(Path(native).resolve())
        hub = {"FIREBASE_EMULATOR_HUB": "old.invalid:4400"}
        disabled = ["exec", "--config", str(config), "--plan", "--json", *AUTH, *DENY, "true"]
        assert "FIREBASE_EMULATOR_HUB" in str(observe(local, directory, disabled, hub, 1)["errors"])
        firebase = Path(directory) / "hub.json"
        firebase.write_text(json.dumps({"emulators": {"hub": {"port": 4444}}}))
        enabled = observe(local, directory, [*disabled[:-1], "--firebase-json", str(firebase), "true"], hub, 0)
        assert "127.0.0.1:4444" in str(enabled["services"])
        missing = ["exec", "--plan", "--json", "--functions", "/nonexistent", "--", "true"]
        for binary in (local, str(Path(rust).resolve())):
            failed = observe(binary, directory, missing, {}, 1)
            assert failed["functions"][0]["error"] in failed["errors"]
        manifest = Path(directory) / "package.json"
        manifest.write_text("{}")
        entry = Path(directory) / "index.js"
        entry.write_text("")
        codebase = ["exec", "--plan", "--json", "--functions", ".", "--", "true"]
        unavailable = observe(local, directory, codebase, {"FIREEMU_NODE": "/nonexistent", "FIREEMU_RUNNER_NODE": str(config)}, 1)
        assert "Node.js" in unavailable["errors"][0]
        assert "unsupported runtime" not in unavailable["errors"][0]
        entry.unlink()
        manifest.unlink()
        plan = ["exec", "--plan", "--json", *AUTH, "--import", "snapshot", "true"]
        compare(plan, 1)
        compare(["exec", "--plan", *AUTH, "--import", "./snapshot", "true"], 1)
        compare(["exec", "--plan", "--json", *AUTH, "--import", "snapshot", "--export-on-exit", "--", "true"])
        snapshot = Path(directory) / "snapshot"
        snapshot.mkdir()
        compare(plan)
        (Path(directory) / "link").symlink_to(snapshot, target_is_directory=True)
        for path in ("link", "link/", "link///"):
            rejected = observe(local, directory, [*plan[:-2], path, "true"], {}, 1)
            assert "symlink" in json.dumps(rejected), rejected
        (snapshot / "data").touch()
        compare(plan, 1)
        manifest = snapshot / "firebase-export-metadata.json"
        manifest.write_text("{}")
        compare(plan, 1)
        manifest.write_text('{"version":"15.28.2","auth":{"path":"../outside"}}')
        compare(plan, 1)
        manifest.write_text('{"version":"15.28.2"}')
        # The native importer currently supports only the exact Auth export schema.
        observe(local, directory, plan, {}, 1)
        manifest.write_text('{"version":"15.28.2","auth":{"path":"auth_export","version":"15.28.2"}}')
        compare(plan)
        for option in (["--clock-start", "2020-01-01T00:00:00Z"], ["--seed", "true"], ["--inspect-functions"]):
            compare(["up", "--plan", "--json", *option])
            compare(["exec", "--plan", "--json", *option, "--", "true"])
        for args in (["up", "--seed-ready-file", "seed.json"], ["exec", "--seed-ready-file", "seed.json", "--", "true"]):
            compare(args, 2)
        if plans_only:
            return
        with subprocess.Popen([local, "exec", *AUTH, "--owner-stdin", "--", sys.executable,
                               "-c", "import os, sys; sys.exit(23 if os.read(0, 1) == b'' else 24)"],
                              cwd=directory, env=clean_env(), stdin=subprocess.PIPE) as proc:
            try:
                proc.stdin.write(b"owner data")
                proc.stdin.flush()
                if proc.wait(timeout=10) != 23:
                    raise AssertionError(proc.returncode)
            finally:
                proc.stdin.close()
        with TABLE.open() as rows:
            for row in csv.DictReader(rows, delimiter="\t"):
                script, status = {"success": ("echo ok", 0), "failure": ("exit 23", 23),
                                  "signal": ("kill -TERM $$", 143)}[row["Exit"]]
                command = [script] if row["Form"] == "shell" else ["--", "/bin/sh", "-c", script]
                compare([row["Alias"], "--log-verbosity", "quiet", *AUTH, *command], status)
        config_args = ["exec", *AUTH, "--project", "demo-exec", "--log-verbosity", "quiet",
                       "--", "printenv", "FIREBASE_CONFIG"]
        assert json.loads(compare(config_args))["projectId"] == "demo-exec"
        config.write_text(json.dumps({"schemaVersion": 1, "profile": "strict", "storage": {"defaultBucket": "firebasestorage.app"}}))
        strict = compare(["exec", "--config", str(config), *config_args[1:]])
        assert json.loads(strict)["storageBucket"] == "demo-exec.firebasestorage.app"
        for value in ("", "existing.json"):
            assert compare(config_args, env={"FIREBASE_CONFIG": value}) == value + "\n"
        for binary in (rust, native):
            for sig in (signal.SIGHUP, signal.SIGQUIT, None):
                stop_case(binary, directory, sig)
            stop_case(binary, directory, signal.SIGTERM, repeat=True)
        probe = """import os, sys
e = os.environ
assert e['FIRESTORE_EMULATOR_HOST'] == e['FIREBASE_FIRESTORE_EMULATOR_ADDRESS']
for key in ['FIRESTORE_EMULATOR_HOST', 'FIREBASE_AUTH_EMULATOR_HOST']:
    host, port = e[key].split(':')
    assert host == '127.0.0.1' and int(port) > 0
assert e['FIREEMU_CONTROL_TOKEN'] and e['FIREEMU_CONTROL_URL'].endswith('/v1/')
print(e['GCLOUD_PROJECT'], e['GOOGLE_CLOUD_PROJECT'], sys.argv[1])"""
        compare(["exec", "--log-verbosity", "quiet", "--only", "firestore,auth", "--firestore-port", "0", "--auth-port", "0",
                 "--project", "demo-exec", *DENY, "--", sys.executable, "-c", probe, "--help"], env=STALE)
        for policy in ([], DENY + ALLOW):
            args = ["exec", *AUTH, *policy, 'echo "$FIRESTORE_EMULATOR_HOST"']
            if policy:
                assert compare(["exec", "--log-verbosity", "quiet", *AUTH, *policy, 'echo "$FIRESTORE_EMULATOR_HOST"'], env=STALE) == "old.invalid:42\n"
            else:
                for binary in (rust, native):
                    out = observe(str(Path(binary).resolve()), directory, args, STALE, 0)
                    assert out.splitlines()[-1] == "old.invalid:42", (binary, out)
        for binary in (rust, native):
            with tempfile.TemporaryDirectory() as root:
                dest = Path(root) / "export"
                observe(str(Path(binary).resolve()), root, ["exec", *AUTH, "--export-on-exit", str(dest),
                                                           "--", "true"], {}, 0)
                assert (dest / "firebase-export-metadata.json").is_file()


if __name__ == "__main__":
    binaries = [arg for arg in sys.argv[1:] if arg != "--plans-only"]
    main(*(binaries or ["build/femu_cli", Path.home() / "work/firebase-emulator/target/debug/fireemu"]),
         plans_only="--plans-only" in sys.argv[1:])
