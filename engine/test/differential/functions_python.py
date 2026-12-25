"""Compare Python plans against the 0.79.3 daemon."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
REFERENCE = Path(os.environ.get("FIREEMU_REFERENCE") or sys.exit("Set FIREEMU_REFERENCE to the reference executable"))


def plan(binary, directory):
    result = subprocess.run([binary, "exec", "--plan", "--json", "--", "true"], cwd=directory,
                            capture_output=True, text=True, timeout=40,
                            env=dict(os.environ, FIREEMU_RUNNER_PYTHON=str(ROOT / "tools/runner-python/runner.py")))
    entry, = json.loads(result.stdout)["functions"]
    if entry["language"] == "node":
        return result.returncode, entry["language"]
    if not entry["error"]:
        command = entry["runner"]["command"]
        launched = subprocess.run([*command, "--source", entry["source"], "--codebase", entry["codebase"]],
                                  cwd=entry["source"], capture_output=True, text=True, timeout=5, check=True)
        assert json.loads(launched.stdout) == command[1:] + ["--source", str(directory / "functions"), "--codebase", "default"]
    return result.returncode, entry, result.stderr


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp).resolve()
    source = root / "functions"
    for runtime in ("python39", "python316", "dart3", "nodejsx", "python312"):
        (root / "firebase.json").write_text(json.dumps({"functions": {"source": "functions", "runtime": runtime}}))
        outcomes = []
        for binary in (REFERENCE, ROOT / "build/femu_cli"):
            if runtime == "dart3":
                skipped = subprocess.run([binary, "exec", "--only", "firestore", "--plan", "--json", "--", "true"],
                                         cwd=root, capture_output=True, text=True, timeout=10)
                assert skipped.returncode == 0 and not json.loads(skipped.stdout)["functions"], skipped
            result = subprocess.run([binary, "exec", "--plan", "--json", "--", "true"], cwd=root,
                                    capture_output=True, text=True, timeout=10)
            if runtime == "python312":
                entry, = json.loads(result.stdout)["functions"]
                assert entry["source"] is None and entry["error"], entry
            else:
                assert result.returncode and runtime in result.stderr, result
            outcomes.append(result.returncode)
        assert outcomes[0] == outcomes[1], outcomes
    source.mkdir()
    python = source / "venv/bin/python"
    python.parent.mkdir(parents=True)
    for runtime, package, probe in [
        (None, True, None), ("nodejs20", False, None), (None, False, None),
        ("python312", True, None), ("python312", True, "echo 3.11; exit 1"),
        ("python312", False, "echo 3.12; echo missing >&2; exit 1"),
        ("python312", False, "echo 3.12; echo 1.0; echo 2.0"),
        (None, False, "echo 3.13; echo 1.1"),
    ]:
        config = {"source": "functions"}
        if runtime:
            config["runtime"] = runtime
        (root / "firebase.json").write_text(json.dumps({"functions": config}))
        (source / "requirements.txt").touch()
        manifest = source / "package.json"
        if package:
            manifest.write_text("{}")
        else:
            manifest.unlink(missing_ok=True)
        if probe:
            python.write_text(f"""#!/bin/sh
if [ "$1" = "-I" ]; then
    [ "$2" = "-B" ] && [ "$3" = "-c" ] && [ -d "$CLOUDSDK_CONFIG" ] || exit 2
    {probe}
    exit 0
fi
exec "{sys.executable}" -I -B -c 'import json, sys; print(json.dumps(sys.argv[1:]))' "$@"
""")
            python.chmod(0o700)
        expected = plan(REFERENCE, root)
        actual = plan(ROOT / "build/femu_cli", root)
        assert actual == expected, (actual, expected)
print("Python Functions plans passed")


def check_snapshots():
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(ROOT / "tools/runner-python"))
    from fireemu_runner.reload import capture

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        source = root / "app"
        source.mkdir()
        shared = root / "shared"
        shared.mkdir()
        (shared / "value").write_text("before")
        (source / "first").symlink_to(shared)
        (source / "second").symlink_to("../shared")
        (source / "venv").mkdir()
        copy = root / "snapshot"
        copy.mkdir()
        stamp = capture(source, copy)[0]
        assert (copy / "venv").resolve() == (source / "venv").resolve()
        (source / "venv/cache").touch()
        (source / "__pycache__").mkdir()
        (source / "__pycache__/dangling").symlink_to("missing")
        (source / "cache.pyo").touch()
        assert capture(source)[0] == stamp
        (source / "ignored").mkdir()
        (source / "ignored/dangling").symlink_to("missing")
        assert capture(source, patterns=["./ignored"])[0] == stamp
        (source / "ignored/dangling").unlink()
        (source / "ignored/data.json").write_text("42")
        snapshot = root / "runtime"
        snapshot.mkdir()
        capture(source, snapshot, ["./ignored"])
        assert (snapshot / "ignored/data.json").read_text() == "42"
        (source / "ignored/data.json").unlink()
        (source / "ignored").rmdir()
        (shared / "value").write_text("after")
        assert capture(source)[0] != stamp
        for alias in ("first", "second"):
            assert not (copy / alias).is_symlink()
            assert (copy / alias / "value").read_text() == "before"
        for target in ("missing", ".", "../fifo"):
            if target == "../fifo":
                os.mkfifo(root / "fifo")
            link = source / "link"
            link.symlink_to(target)
            try:
                capture(source)
            except (ValueError, OSError):
                pass
            else:
                raise AssertionError(target)
            link.unlink()


DRIVER = r"""
import json, os, sys, threading, time
from pathlib import Path
sys.path.insert(0, os.environ["RUNNER_ROOT"])
from fireemu_runner.framing import FrameWriter, read_frame
from fireemu_runner.reload import supervise
if os.environ.pop("FIREEMU_PYTHON_WATCH", None):
    sys.exit(supervise(sys.argv[1:]))
revision = (Path(sys.argv[sys.argv.index("--source") + 1]) / "revision").read_text()
Path(__file__).with_suffix("." + revision).write_text(str(os.getpid()))
if revision == "invalid":
    sys.exit(1)
writer = FrameWriter(sys.stdout.buffer)
if revision.startswith("broken"):
    from fireemu_runner.diagnostics import discovery_failure
    try:
        compile("pass\nif :", str(Path.cwd() / "main.py"), "exec")
    except SyntaxError as error:
        writer.write({"type": "python:failure", "message": discovery_failure(error, Path.cwd(), "hello")})
    sys.exit(1)
names = ["changed"] if revision == "changed" else ["a", "b"]
if "--function" in sys.argv:
    names = [sys.argv[sys.argv.index("--function") + 1]]
specs = [{"name": name, "entryPoint": name, "region": "us-central1", "generation": 2,
          "trigger": {"type": "http", "callable": False}} for name in names]
writer.write({"type": "hello", "runner": "python", "version": "3.12", "codebase": "default",
              "clock": {"version": 1, "date": True, "timers": False}, "httpPort": 5001,
              "manifest": {"functions": specs, "ignored": []}})
clock = json.loads(os.environ.get("FIREEMU_CLOCK_JSON", "{}"))
threads = []
def answer(invocation):
    if invocation in ("slow", "sibling"):
        release = Path(os.environ["RELEASE"])
        if invocation == "sibling":
            release = release.with_name("sibling-release")
            release.with_name("sibling-started").touch()
        deadline = time.monotonic() + 10
        while not release.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
    writer.write({"type": "result", "invocationId": invocation, "ok": True, "pid": os.getpid(),
                  "value": Path("revision").read_text(), "revision": clock.get("revision"), "env": os.getenv("TEST")})
while True:
    msg = read_frame(sys.stdin.buffer)
    if not msg or msg["type"] == "shutdown":
        if "RELEASE" in os.environ:
            Path(os.environ["RELEASE"]).with_name(f"shutdown-{os.getpid()}").touch()
        break
    if msg["type"] == "clock:set":
        failure = Path(__file__).with_suffix(".failure")
        if failure.exists() and msg["invocationId"].startswith("clk-sync-") and names[0] == "a":
            mode = failure.read_text()
            failure.unlink()
            if mode == "eof":
                sys.exit(1)
            if mode == "timeout":
                time.sleep(12)
            writer.write({"type": "result", "invocationId": msg["invocationId"], "ok": False})
            continue
        if "RELEASE" in os.environ and revision == "one":
            time.sleep(0.05)
            Path(os.environ["RELEASE"]).with_name(f"clock-{os.getpid()}").touch()
        clock.update(msg)
        writer.write({"type": "result", "invocationId": msg["invocationId"], "ok": True})
    else:
        if msg["invocationId"] in ("active", "finished", "exit"):
            writer.write({"type": "worker:request", "requestId": msg["invocationId"]})
            if msg["invocationId"] == "finished":
                writer.write({"type": "worker:finished", "requestId": "finished"})
        thread = threading.Thread(target=answer, args=(msg["invocationId"],))
        thread.start()
        threads.append(thread)
for thread in threads:
    thread.join()
"""


def check_reload(isolated):
    import select
    from fireemu_runner.framing import FrameWriter, read_payload

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        source = root / "functions"
        (source / "venv").mkdir(parents=True)
        revision = source / "revision"
        revision.write_text("one")
        (source / "data.json").write_text("42")
        (source / ".env.local").write_text("TEST=first")
        driver = root / "worker.py"
        driver.write_text(DRIVER)
        env = dict(os.environ, FIREEMU_PYTHON_SANDBOX=str(root), FIREEMU_PYTHON_WATCH="1", FIREEMU_PYTHON_ISOLATE=str(int(isolated)),
                   RUNNER_ROOT=str(ROOT / "tools/runner-python"), RELEASE=str(root / "release"))
        child = subprocess.Popen([sys.executable, "-B", driver, "--source", source], env=env,
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
        send = FrameWriter(child.stdin).write

        def receive(kind):
            while True:
                assert select.select([child.stdout], [], [], 7)[0], ("timeout", kind)
                msg = json.loads(read_payload(child.stdout))
                if kind == "worker:state" or msg["type"] != "worker:state":
                    assert msg["type"] == kind, msg
                    return msg

        def refresh(value):
            snapshot = root / receive("python:refresh")["snapshot"]
            assert (snapshot / "data.json").read_text() == (source / "data.json").read_text()
            assert (snapshot / ".env.local").read_text() == "TEST=first"
            send({"type": "python:environment", "variables": {"TEST": value}, "secrets": {}, "ignore": ["data.json", "*.local"]})
            return snapshot

        def invoke(name="a", invocation="fast"):
            send({"type": "invoke", "invocationId": invocation, "trigger": "pubsub", "event": {}, "function": name})

        try:
            refresh("first")
            if isolated:
                receive("isolation:discovery")
                send({"type": "isolation:plan", "functions": [
                    {"name": n, "entryPoint": n, "signature": "http"} for n in ("a", "b")]})
            receive("hello")
            send({"type": "python:accept"})
            assert receive("python:activated")["ok"]
            invoke()
            first = receive("result")
            assert first["value"] == "one" and first["env"] == "first"
            invoke("b")
            sibling = receive("result")["pid"]
            assert (sibling != first["pid"]) == isolated
            if isolated:
                invoke("b", "sibling")
                deadline = time.monotonic() + 3
                while not (root / "sibling-started").exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                assert (root / "sibling-started").exists()
                for reason in ("active", "finished", "exit"):
                    invoke(invocation=reason)
                    assert receive("result")["pid"] == first["pid"]
                    if reason == "exit":
                        os.kill(first["pid"], 15)
                    else:
                        send({"type": "worker:recycle", "function": "a", "requestId": reason})
                    state = receive("worker:state")
                    assert state["name"] == "a" and not state["alive"]
                    replacement = receive("worker:state")
                    assert replacement["name"] == "a" and replacement["alive"]
                    send({"type": "worker:recycle", "function": "a", "requestId": reason})
                    invoke()
                    restarted = receive("result")
                    assert restarted["pid"] == replacement["pid"] != first["pid"]
                    first = restarted
                    invoke("b")
                    assert receive("result")["pid"] == sibling
                (root / "sibling-release").touch()
                completed = receive("result")
                assert completed["invocationId"] == "sibling" and completed["pid"] == sibling
            (source / "data.json").write_text("43")
            revision.write_text("invalid")
            invalid = refresh("invalid")
            deadline = time.monotonic() + 3
            while invalid.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            assert not invalid.exists()
            invoke()
            assert receive("result")["pid"] == first["pid"]
            if not isolated:
                revision.write_text("changed")
                refresh("changed")
                receive("hello")
                send({"type": "python:reject"})
                invoke()
                assert receive("result")["pid"] == first["pid"]
                revision.write_text("dying")
                refresh("dying")
                receive("hello")
                dying = int((root / "worker.dying").read_text())
                os.kill(dying, 15)
                deadline = time.monotonic() + 3
                while time.monotonic() < deadline:
                    try:
                        os.kill(dying, 0)
                    except ProcessLookupError:
                        break
                    time.sleep(0.01)
                send({"type": "python:accept"})
                assert receive("python:activated")["ok"] is False
                invoke()
                assert receive("result")["pid"] == first["pid"]
            send({"type": "clock:set", "invocationId": "clk-7", "instantNanos": "100", "elapsedNanos": "1",
                  "revision": "7", "following": False})
            ack = receive("clock:ack")
            assert ack["invocationId"] == "clk-7" and ack["ok"]
            for pid in {first["pid"], sibling}:
                assert (root / f"clock-{pid}").exists()
            invoke(invocation="slow")
            revision.write_text("two")
            receive("python:refresh")
            (source / ".secret.local").write_text("KEY=new")
            (source / ".env.local").write_text("TEST=new")
            send({"type": "python:environment", "variables": {}, "secrets": {}, "ignore": ["data.json", "*.local"]})
            snapshot = root / receive("python:refresh")["snapshot"]
            assert (snapshot / ".env.local").read_text() == "TEST=new"
            assert (snapshot / ".secret.local").read_text() == "KEY=new"
            send({"type": "python:environment", "variables": {"TEST": "second"}, "secrets": {}, "ignore": ["data.json", "*.local"]})
            receive("hello")
            send({"type": "python:accept"})
            assert receive("python:activated")["ok"]
            invoke()
            new = receive("result")
            assert new["value"] == "two" and new["revision"] == "7" and new["env"] == "second", new
            shutdown = root / ("shutdown-" + str(first["pid"]))
            assert not shutdown.exists()
            send({"type": "python:drain", "generation": 1})
            deadline = time.monotonic() + 3
            while not shutdown.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            assert shutdown.exists()
            (root / "release").touch()
            old = receive("result")
            assert old["invocationId"] == "slow" and old["pid"] == first["pid"] and old["value"] == "one"
            if isolated:
                for mode in ("negative", "eof"):
                    (root / "worker.failure").write_text(mode)
                    send({"type": "clock:set", "invocationId": mode, "revision": "8", "following": False,
                          "instantNanos": "200", "elapsedNanos": "2"})
                    ack = receive("clock:ack")
                    assert ack["invocationId"] == mode and ack["ok"] is False
                    assert not receive("worker:state")["alive"]
                    assert receive("worker:state")["alive"]
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=4)
            except subprocess.TimeoutExpired:
                child.terminate()
                child.wait(timeout=4)
        if child.returncode != 0:
            raise AssertionError("Daemon exited unsuccessfully")


def check_daemon_reload(args, root, env):
    def alive(pid):
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False

    def wait_for(condition):
        deadline = time.monotonic() + 20
        while not condition():
            if daemon.poll() is not None or time.monotonic() >= deadline:
                raise AssertionError(log.read_text())
            time.sleep(0.05)

    def pid(label):
        path = root / ("worker." + label)
        wait_for(lambda: path.exists() and path.read_text().isdigit())
        return int(path.read_text())

    settings = root / "settings.json"
    config = json.loads(settings.read_text())
    config["functions"]["clock"]["timers"] = "real"
    settings.write_text(json.dumps(config))
    (root / "worker.one").unlink(missing_ok=True)
    log = root / "daemon.log"
    with log.open("w") as output:
        daemon = subprocess.Popen([*args, "--owner-stdin"], cwd=root, env=env, stdin=subprocess.PIPE,
                                  stdout=output, stderr=subprocess.STDOUT)
        try:
            wait_for((root / "ready.json").exists)
            first = pid("one")
            revision = root / "functions/revision"
            if args[0] != REFERENCE:
                for label in ("broken1", "broken2"):
                    revision.write_text(label)
                    failed = pid(label)
                    wait_for(lambda: not alive(failed))
                wait_for(lambda: "main.py:2" in log.read_text())
                lines = [line for line in log.read_text().splitlines() if "main.py:2" in line]
                assert len(lines) == 1 and all(word in lines[0] for word in
                    ("functions[default]", "hello", "SyntaxError", "previous generation continues serving")), lines
            revision.write_text("changed")
            rejected = pid("changed")
            wait_for(lambda: not alive(rejected))
            assert alive(first), log.read_text()
            if args[0] != REFERENCE:
                wait_for(lambda: "trigger manifest changed" in log.read_text())
                revision.write_text("broken3")
                wait_for(lambda: log.read_text().count("main.py:2") == 2)
            revision.write_text("two")
            accepted = pid("two")
            wait_for(lambda: not alive(first))
            assert alive(accepted), log.read_text()
            if args[0] != REFERENCE:
                revision.write_text("broken4")
                wait_for(lambda: log.read_text().count("main.py:2") == 3)
                revision.write_text("two")
                wait_for(lambda: not alive(accepted))
                accepted = pid("two")
                from functions_auth_pending import request
                descriptor = json.loads((root / "ready.json").read_text())
                control = descriptor["controlUrl"].split("/v1", 1)[0].rstrip("/") + "/v1/sessions/default/clock:advance"
                for mode in ("eof", "negative", "timeout"):
                    (root / "worker.failure").write_text(mode)
                    status, body = request(control, {"seconds": 1}, descriptor["controlToken"])
                    assert status == 503 and "CLOCK_NOT_SETTLED" in body["error"]["message"], (mode, status, body)
                    assert not (root / "worker.failure").exists()
                    if mode != "timeout":
                        wait_for(lambda: pid("two") != accepted)
                        accepted = pid("two")
                        wait_for(lambda: request(control, {"seconds": 1}, descriptor["controlToken"])[0] == 200)
        finally:
            daemon.stdin.close()
            try:
                daemon.wait(timeout=5)
            except subprocess.TimeoutExpired:
                daemon.terminate()
                daemon.wait(timeout=5)


def check_timer_refusal_and_reload(binary):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        source = root / "functions"
        python = source / "venv/bin/python"
        python.parent.mkdir(parents=True)
        (source / "requirements.txt").touch()
        (source / "revision").write_text("one")
        driver = root / "worker.py"
        driver.write_text(DRIVER.replace('os.environ["RUNNER_ROOT"]', repr(str(ROOT / "tools/runner-python"))))
        python.write_text(f'''#!/bin/sh
if [ "$1" = "-I" ]; then
    printf '3.12\\n1.0\\n2.0\\n'
    exit 0
fi
exec "{sys.executable}" -B "$@"
''')
        python.chmod(0o700)
        settings = {"schemaVersion": 1, "profile": "strict",
                    "functions": {"source": "functions", "clock": {"date": "virtual", "timers": "virtual"}},
                    "daemon": {"clock": "frozen", "clockStart": "2026-02-01T08:00:00Z"}}
        (root / "settings.json").write_text(json.dumps(settings))
        args = [binary, "up", "--only", "functions", "--project", "demo-python", "--config", "settings.json",
                "--http-port", "0", "--firestore-port", "0", "--functions-port", "0", "--tasks-port", "0",
                "--ui-port", "auto", "--ready-file", root / "ready.json"]
        if binary == REFERENCE:
            args += ["--eventarc-port", "0", "--hub-port", "auto", "--logging-port", "0"]
        env = dict(os.environ, FIREEMU_RUNNER_PYTHON=str(driver))
        result = subprocess.run(args, cwd=root, capture_output=True, text=True, timeout=25, env=env)
        assert result.returncode and "does not support the requested virtual clock" in result.stderr, result
        if (root / 'ready.json').exists():
            raise AssertionError("Unexpected ready file")
        check_daemon_reload(args, root, env)


check_snapshots()
check_reload(False)
check_reload(True)
print("Python snapshot and reload checks passed")
for binary in (REFERENCE, ROOT / "build/femu_cli"):
    check_timer_refusal_and_reload(binary)
