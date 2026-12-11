#!/usr/bin/env python3
"""Check the parallel suite runner with synthetic logs and exit statuses."""

import csv
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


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
if [ "$attempt" = RETRY ] || [ "$FIXTURE_INITIAL" = Missing ]; then
    exit 0
fi
echo 'Selected suites passed (1 of 2).'
if [ "$FIXTURE_INITIAL" = Exit ]; then
    exit 7
fi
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


def execute(workspace, runner, mode, initial, retry):
    with tempfile.TemporaryDirectory(prefix="femu-suite-diagnostics-") as path:
        root = Path(path)
        for directory in ("scripts", "bin", "test/suites", "tmp"):
            (root / directory).mkdir(parents=True)
        shutil.copyfile(runner, root / "scripts/run-suites.sh")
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
        }
        command = ["sh", "scripts/run-suites.sh", "bin/fixture"]
        if mode == "Leaks":
            command.append("--leaks")
        result = subprocess.run(command, cwd=root, env=env, capture_output=True, text=True, timeout=15)
        leftovers = list((root / "tmp").iterdir())
        if leftovers:
            raise AssertionError(f"runner left temporary files: {leftovers}")
        return result


def validate(current, mode, initial, retry):
    failed_initially = initial != "Pass" and (mode, initial) != ("Leaks", "Exit")
    fails = failed_initially and retry != "Pass"
    assert current.returncode == int(fails)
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
            mode, initial, retry = row["Mode"], row["Initial"], row["Retry"]
            current = execute(workspace, runner, mode, initial, retry)
            validate(current, mode, initial, retry)
            if reference is not None:
                previous = execute(workspace, reference, mode, initial, retry)
                assert (current.returncode, current.stdout) == (previous.returncode, previous.stdout)
                assert summary_lines(current) == summary_lines(previous)
                if initial == "Pass":
                    assert current.stderr == previous.stderr
            print(f"{mode} {initial} {retry}: passed")


if __name__ == "__main__":
    main()
