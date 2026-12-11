#!/usr/bin/env python3
"""Exercise the shared fixed-port lock without opening ports."""

import csv
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
RUNNER = HERE / "run-check.sh"
TIMEOUT = 8
FAKE_SUITE = r"""#!/usr/bin/env python3
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

root = Path(os.environ["TEST_PATH"])
mode = "resource" if sys.argv[1:2] == ["resource"] else os.environ["TEST_MODE"]

if mode == "hold":
    event = root / "entered"
    event.write_text(str(os.getpid()))
    if os.environ["TEST_RESOURCE"] == "Lease":
        from conformance_lock import worker_lease
        with worker_lease() as fd:
            subprocess.Popen([sys.executable, __file__, "resource", str(fd)], pass_fds=(fd,),
                             start_new_session=True)
    while not (root / "release").exists():
        time.sleep(.01)
    (root / "suite-done").touch()
    sys.exit(int(os.environ["TEST_RESULT"]))

if sys.argv[1:2] == ["resource"]:
    (root / "resource").write_text(str(os.getpid()))
    while not (root / "resource-release").exists():
        time.sleep(.01)
    (root / "resource-done").touch()
    sys.exit(0)

assert os.environ["FIREEMU_BIN"].endswith("/femu-exec")
(root / "second").touch()
print("suite output: " + " ".join(sys.argv[1:]))
"""


FAKE_DAEMON = r"""#!/usr/bin/env python3
import json
import os
from pathlib import Path
import signal
import sys
import time

root = Path(os.environ["TEST_PATH"])
assert "--owner-stdin" in sys.argv
leases = Path(os.environ["FEMU_CONFORMANCE_ACTIVE_LOCK"] + ".leases").stat()
for descriptor in range(3, 32):
    try:
        info = os.fstat(descriptor)
    except OSError:
        continue
    if (info.st_dev, info.st_ino) == (leases.st_dev, leases.st_ino):
        break
else:
    raise AssertionError("the daemon did not receive its lease")

ready = Path(sys.argv[sys.argv.index("--ready-file") + 1])
ready.write_text(json.dumps({"controlUrl": "http://127.0.0.1:1"}))
(root / "daemon").write_text(str(os.getpid()))
sys.stdin.buffer.read()
(root / "owner-eof").touch()
while not (root / "resource-release").exists():
    time.sleep(.01)
(root / "resource-done").touch()
"""

ADAPTER_SUITE = r'''
import json
import os
from pathlib import Path
import subprocess
import sys
import time

root = Path(os.environ["TEST_PATH"])
adapter = subprocess.Popen([os.environ["FIREEMU_BIN"], "exec", "--only", "auth", "--",
                            sys.executable, "-c", """
import os
from pathlib import Path
import time
root = Path(os.environ["TEST_PATH"])
(root / "adapter-child").touch()
while not (root / "resource-release").exists():
    time.sleep(.01)
(root / "adapter-child-done").touch()
"""], start_new_session=True)
(root / "adapter").write_text(str(adapter.pid))
(root / "suite").write_text(str(os.getpid()))
(root / "generation").write_text(os.environ["FEMU_CONFORMANCE_GENERATION"])
adapter.wait()
'''


def wait_file(path):
    deadline = time.monotonic() + TIMEOUT
    while not path.exists():
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out waiting for {path}")
        time.sleep(.01)


def run(args, env):
    return subprocess.run(["sh", str(RUNNER), *args], env=env, capture_output=True,
                          text=True, timeout=TIMEOUT)


def launch(env, bin_path, entry):
    args = ["probe:check"] if entry == "Script" else ["--", str(bin_path), "run", "probe:check"]
    return subprocess.Popen(["sh", str(RUNNER), *args], env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def setup(temp):
    temp = Path(temp)
    bin_path = temp / "pnpm"
    bin_path.write_text(FAKE_SUITE)
    bin_path.chmod(0o755)
    (temp / "reference/conformance").mkdir(parents=True)
    return temp, bin_path


def environment(base, path):
    return os.environ | {
        "PATH": f"{base}:{os.environ['PATH']}",
        "PYTHONPATH": str(HERE),
        "TEST_PATH": str(path),
        "TEST_MODE": "second",
        "FEMU_REFERENCE_DIR": str(base / "reference"),
        "FEMU_CONFORMANCE_LOCK": str(path / "lock"),
        "FEMU_CONFORMANCE_WAIT_SECONDS": str(TIMEOUT),
        "FIREEMU_BIN": str(HERE / "femu-exec"),
    }


def test_migration(base, bin_path):
    path = base / "migration"
    path.mkdir()
    old = path / "lock"
    old.mkdir()
    env = environment(base, path)
    start = time.monotonic()
    result = run(["probe:check"], env)
    assert time.monotonic() - start < 2, result
    assert "legacy" in result.stderr and result.returncode != 0 and old.is_dir()
    assert not (path / "second").exists()
    (old / "pid").write_text(str(os.getpid()) + "\n")
    assert run(["--migrate-lock"], env).returncode != 0 and old.is_dir()
    (old / "pid").unlink()
    assert run(["--migrate-lock"], env).returncode == 0 and old.is_file()
    assert len(list(path.glob("lock.legacy.*"))) == 1
    before = old.stat().st_ino
    result = run(["probe:check"], env)
    assert result.returncode == 0 and "suite output: run probe:check" in result.stdout, result
    assert old.stat().st_ino == before
    assert run(["--migrate-lock"], env).returncode == 0 and old.stat().st_ino == before


def test_case(base, bin_path, index, row):
    path = base / f"row-{index}"
    path.mkdir()
    env = environment(base, path)
    finished = {"Success": 0, "Error": 7, "Term": 143, "Kill": -9}[row["Exit"]]
    hold = env | {"TEST_MODE": "hold", "TEST_RESULT": str(finished), "TEST_RESOURCE": row["Resource"]}
    first = launch(hold, bin_path, row["Entry"])
    second = None
    try:
        wait_file(path / "entered")
        if row["Resource"] == "Lease":
            wait_file(path / "resource")
        second = launch(env, bin_path, row["Entry"])
        time.sleep(.08)
        assert not (path / "second").exists()
        if row["Exit"] == "Term":
            first.terminate()
        elif row["Exit"] == "Kill":
            first.kill()
            # The suite inherits the kernel lock until it exits too.
            time.sleep(.08)
            assert not (path / "second").exists()
        (path / "release").touch()
        first.wait(TIMEOUT)
        if row["Resource"] == "Lease":
            time.sleep(.08)
            assert not (path / "second").exists()
            (path / "resource-release").touch()
            wait_file(path / "resource-done")
        assert first.returncode == finished, first.communicate()
        out, err = second.communicate(timeout=TIMEOUT)
        assert second.returncode == 0 and (path / "second").exists(), (out, err)
    finally:
        (path / "release").touch()
        (path / "resource-release").touch()
        for process in (first, second):
            if process is not None and process.poll() is None:
                process.terminate()
                process.communicate(timeout=TIMEOUT)


def test_adapter(base, bin_path):
    path = base / "adapter-process"
    path.mkdir()
    daemon = path / "femu-cli"
    daemon.write_text(FAKE_DAEMON)
    daemon.chmod(0o755)
    env = environment(base, path) | {"FEMU_CLI": str(daemon)}
    first = subprocess.Popen(["sh", str(RUNNER), "--", sys.executable, "-c", ADAPTER_SUITE],
                             env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    second = None
    try:
        wait_file(path / "daemon")
        wait_file(path / "adapter")
        wait_file(path / "suite")
        wait_file(path / "generation")
        wait_file(path / "adapter-child")
        first.kill()
        first.wait(TIMEOUT)
        os.kill(int((path / "suite").read_text()), signal.SIGKILL)
        os.kill(int((path / "adapter").read_text()), signal.SIGKILL)
        wait_file(path / "owner-eof")
        second = launch(env, bin_path, "Script")
        time.sleep(.08)
        assert not (path / "second").exists()
        (path / "resource-release").touch()
        wait_file(path / "resource-done")
        wait_file(path / "adapter-child-done")
        assert second.wait(TIMEOUT) == 0
        stale = env | {"FEMU_CONFORMANCE_ACTIVE_LOCK": str(path / "lock"),
                       "FEMU_CONFORMANCE_GENERATION": (path / "generation").read_text()}
        refusal = subprocess.run([str(HERE / "femu-exec"), "--version"], env=stale,
                                 capture_output=True, text=True, timeout=TIMEOUT)
        assert refusal.returncode != 0 and "generation has ended" in refusal.stderr, refusal
    finally:
        (path / "resource-release").touch()
        for process in (first, second):
            if process is not None and process.poll() is None:
                process.terminate()
                process.wait(TIMEOUT)


def main():
    with tempfile.TemporaryDirectory(prefix="femu-conformance-lock-") as temp:
        base, bin_path = setup(temp)
        test_migration(base, bin_path)
        with (ROOT / "verification/pict/conformance-lock.tsv").open() as table:
            rows = list(csv.DictReader(table, delimiter="\t"))
        for index, row in enumerate(rows):
            test_case(base, bin_path, index, row)
        test_adapter(base, bin_path)
        print(f"{len(rows)} isolated launcher cases and the detached daemon case passed; no suite overlap")


if __name__ == "__main__":
    main()
