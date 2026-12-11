#!/usr/bin/env python3
"""Check the parallel suite runner with synthetic logs and exit statuses."""

import csv
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time


FIXTURE = """#!/bin/sh
set -eu
if [ "${FEMU_TEST_LIST_SUITES:-}" = 1 ]; then
    printf '%s\n' fixture_ok fixture_case
    exit 0
fi
if [ "$FEMU_TEST_SUITE_FILE" = test/suites/00-passing.suite ]; then
    echo PASSING_GROUP_SENTINEL
    echo 'Selected suites passed (1 of 2).'
    exit 0
fi

if [ "$FIXTURE_WAIT" = Cancel ]; then
    printf '%s\n' "$$" > fixture-live-child.tmp
    mv fixture-live-child.tmp fixture-live-child
    exec sleep 20
fi

attempt=INITIAL
if [ -f fixture-started ]; then
    attempt=RETRY
    if [ "$FIXTURE_RETRY" = Pass ]; then
        echo RETRY_PASSING_SENTINEL
        echo 'Selected suites passed (1 of 2).'
        exit 0
    fi
fi
touch fixture-started
if [ "$attempt" = RETRY ] || [ "$FIXTURE_INITIAL" != Pass ]; then
    printf '%s_READ_STACK\n' "$attempt"
    printf '%s_FREE_STACK\n' "$attempt" >&2
    i=0
    while [ "$i" -lt 45 ]; do
        printf '%s_DIAGNOSTIC_LINE_%02d\n' "$attempt" "$i" >&2
        i=$((i + 1))
    done
fi
if [ "$FIXTURE_INITIAL" = Missing ] ||
   { [ "$attempt" = RETRY ] && [ "$FIXTURE_INITIAL" != Exit ] && [ "$FIXTURE_INITIAL" != Exit127 ]; }; then
    exit 0
fi
echo 'Selected suites passed (1 of 2).'
case "$FIXTURE_INITIAL" in
    Exit) exit 7 ;;
    Exit127) exit 127 ;;
esac
"""

LEAKS = """#!/bin/sh
shift 2
"$@" || :
if [ "$FIXTURE_INITIAL" = Leak ] && [ "$FEMU_TEST_SUITE_FILE" = test/suites/01-case.suite ]; then
    echo 'Process 100: 1 leaks for 42 total leaked bytes.'
else
    echo 'Process 100: 0 leaks for 0 total leaked bytes.'
fi
"""


# The native no-argument join discards Bash's cached per-PID statuses. Force that
# condition before any explicit per-PID wait in the collector.
FORGET_WAIT_STATUS = """wait() {
    command wait
    if [ "$#" -gt 0 ]; then command wait "$@"; return $?; fi
    if [ "$FIXTURE_WAIT" = MissingStatus ]; then rm -f "$out/01-case.status"; fi
}
"""


def interrupt(command, root, env):
    with subprocess.Popen(command, cwd=root, env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True) as process:
        live = root / "fixture-live-child"
        deadline = time.monotonic() + 5
        while not live.exists() and process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        process.terminate()
        stdout, stderr = process.communicate(timeout=5)
        child = int(live.read_text())
        try:
            os.kill(child, 0)
        except ProcessLookupError:
            return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)
        raise AssertionError(f"fixture child {child} survived cancellation")


def execute(workspace, runner, mode, initial, retry, wait_state):
    with tempfile.TemporaryDirectory(prefix="femu-suite-diagnostics-") as path:
        root = Path(path)
        for directory in ("scripts", "bin", "test/suites", "tmp"):
            (root / directory).mkdir(parents=True)
        script = runner.read_text()
        if wait_state in {"Reaped", "MissingStatus"}:
            script = script.replace("set -eu\n", "set -eu\n" + FORGET_WAIT_STATUS, 1)
        (root / "scripts/run-suites.sh").write_text(script)
        shutil.copyfile(workspace / "scripts/check-test-suites.sh", root / "scripts/check-test-suites.sh")
        for file, contents in (
            ("test/suites/00-passing.suite", "fixture_ok\n"),
            ("test/suites/01-case.suite", "fixture_case\n"),
            ("bin/fixture", FIXTURE),
            ("bin/leaks", LEAKS),
            ("bin/date", "#!/bin/sh\necho 100\n"),
        ):
            (root / file).write_text(contents)
            (root / file).chmod(0o700)
        env = {
            **os.environ,
            "PATH": str(root / "bin") + os.pathsep + os.environ["PATH"],
            "TMPDIR": str(root / "tmp"),
            "FEMU_SUITES_RECHECK": "0" if retry == "Off" else "1",
            "FIXTURE_RETRY": retry,
            "FIXTURE_INITIAL": initial,
            "FIXTURE_WAIT": wait_state,
        }
        command = ["sh", "scripts/run-suites.sh", "bin/fixture"]
        if mode == "Leaks":
            command.append("--leaks")
        if wait_state == "Cancel":
            result = interrupt(command, root, env)
        else:
            result = subprocess.run(command, cwd=root, env=env, capture_output=True, text=True, timeout=15)
        leftovers = list((root / "tmp").iterdir())
        if leftovers:
            raise AssertionError(f"runner left temporary files: {leftovers}")
        return result


def validate(current, mode, initial, retry):
    failed_initially = initial != "Pass" and (mode != "Leaks" or initial not in {"Exit", "Exit127"})
    fails = failed_initially and retry != "Pass"
    assert current.returncode == int(fails), (mode, initial, retry, current.stderr)
    assert not ("PASSING_GROUP_SENTINEL" in current.stderr or "RETRY_PASSING_SENTINEL" in current.stderr)
    for phase, expect_log in (("INITIAL", failed_initially), ("RETRY", failed_initially and retry == "Fail")):
        for sentinel in ("READ_STACK", "FREE_STACK", "DIAGNOSTIC_LINE_00", "DIAGNOSTIC_LINE_44"):
            assert (f"{phase}_{sentinel}" in current.stderr) == expect_log, (mode, initial, retry, phase, sentinel)


def summary_lines(result):
    return [line for line in result.stderr.splitlines() if line.startswith("run-suites:")]


def main():
    workspace = Path(__file__).resolve().parent.parent
    runner = workspace / "scripts/run-suites.sh"
    reference = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else None
    with (workspace / "verification/pict/run-suites-diagnostics.tsv").open() as table:
        for row in csv.DictReader(table, delimiter="\t"):
            mode, initial, retry, wait_state = row["Mode"], row["Initial"], row["Retry"], row["Wait"]
            current = execute(workspace, runner, mode, initial, retry, wait_state)
            validate(current, mode, initial, retry)
            if mode == "Normal" and initial == "Exit127":
                assert "== 01-case (exit 127)" in current.stderr
                assert "not a child" not in current.stderr
            if reference is not None and wait_state == "Retained":
                previous = execute(workspace, reference, mode, initial, retry, wait_state)
                assert (current.returncode, current.stdout) == (previous.returncode, previous.stdout)
                assert summary_lines(current) == summary_lines(previous)
                if initial == "Pass":
                    assert current.stderr == previous.stderr
            print(f"{mode} {initial} {retry} {wait_state}: passed")
    missing = execute(workspace, runner, "Leaks", "Pass", "Off", "MissingStatus")
    assert missing.returncode == 1 and "no recorded exit status" in missing.stderr
    cancelled = execute(workspace, runner, "Normal", "Pass", "Off", "Cancel")
    assert cancelled.returncode == 143 and "run-suites:" not in cancelled.stdout
    print("Missing status and cancellation: passed")


if __name__ == "__main__":
    main()
