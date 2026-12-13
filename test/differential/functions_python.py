"""Compare Python plans against the 0.79.3 daemon."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
REFERENCE = Path(os.getenv("FIREEMU_REFERENCE", "/Users/tk/work/fireemu-fstar/docs.local/handoff/codex-takeover/ref-0793/reference/target/debug/fireemu"))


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


def check_reload():
    import select
    import time

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        source = root / "functions"
        source.mkdir()
        (source / "venv").mkdir()
        revision = source / "revision"
        revision.write_text("one")
        driver = root / "worker.py"
        driver.write_text(f"""
import os, sys
from pathlib import Path
sys.path.insert(0, {str(ROOT / 'tools/runner-python')!r})
from fireemu_runner.reload import supervise, ready
if 'FIREEMU_PYTHON_READY_FD' not in os.environ:
    sys.exit(supervise(sys.argv[1:]))
assert Path.cwd() == Path(os.environ['FIREEMU_SNAPSHOT_SOURCE'])
if Path('revision').read_text() == 'invalid':
    sys.exit(1)
ready()
print('ready', flush=True)
for line in sys.stdin:
    print(Path('revision').read_text(), os.getpid(), flush=True)
""")
        child = subprocess.Popen([sys.executable, "-B", driver, "--source", source], text=True,
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE)

        def receive():
            assert select.select([child.stdout], [], [], 6)[0], "worker timeout"
            return child.stdout.readline().strip()

        def request():
            print("get", file=child.stdin, flush=True)
            return receive()

        try:
            assert receive() == "ready"
            first = request()
            assert first.startswith("one ")
            revision.write_text("invalid")
            time.sleep(1.2)
            assert request() == first
            revision.write_text("two")
            assert receive() == "ready"
            assert request().startswith("two ")
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=4)
            except subprocess.TimeoutExpired:
                child.terminate()
                child.wait(timeout=4)
        assert child.returncode == 0


check_snapshots()
check_reload()
print("Python snapshot and reload checks passed")
