"""A leak check that prints its success and then hangs must fail, and nothing of it may stay behind."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
# Prints what a good run prints. With "hang" it then waits for a child that has left for a session of its own.
FAKE = """#!/bin/sh
echo 'Selected suites passed (1 of 1).'
echo 'Process 1: 0 leaks for 0 total leaked bytes.'
[ "$FAKE_MODE" = hang ] || exit 0
python3 -c 'import os, time; os.setsid(); open(os.environ["FAKE_PID"], "w").write(str(os.getpid())); time.sleep(300)' &
wait
"""

with tempfile.TemporaryDirectory() as directory:
    home = Path(directory)
    (home / "scripts").mkdir()
    (home / "test/suites").mkdir(parents=True)
    (home / "test/suites/01-fake.suite").write_text("fake\n")
    (home / "scripts/check-test-suites.sh").write_text("exit 0\n")
    (home / "leaks").write_text(FAKE)
    (home / "leaks").chmod(0o755)
    # A recheck without the leak check would run this binary alone and accept it.
    (home / "binary").write_text("#!/bin/sh\necho 'Selected suites passed (1 of 1).'\n")
    (home / "binary").chmod(0o755)
    for mode, recheck, want in (("pass", "0", 0), ("hang", "0", 1), ("hang", "1", 1)):
        env = {**os.environ, "PATH": f"{home}:{os.environ['PATH']}", "FAKE_MODE": mode, "FAKE_PID": str(home / "pid"),
               "FEMU_LEAKS_LIMIT": "2", "FEMU_SUITES_RECHECK": recheck}
        run = subprocess.run([sys.executable, "-B", ROOT / "scripts/run-suites.py", home / "binary", "--leaks"],
                             cwd=home, env=env, capture_output=True, text=True, timeout=60)
        if run.returncode != want or (want and "01-fake did not end within 2 s" not in run.stderr):
            sys.exit(f"{mode}, recheck {recheck}: exit {run.returncode}\n{run.stdout}{run.stderr}")
        if mode == "hang":
            state = subprocess.run(["ps", "-o", "stat=", "-p", (home / "pid").read_text()], capture_output=True, text=True)
            if state.stdout.strip()[:1] not in ("", "Z"):
                sys.exit(f"{mode}: the child is still there: {state.stdout}")
print("run-suites: a hung leak check fails and leaves nothing behind")
