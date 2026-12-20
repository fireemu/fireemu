#!/usr/bin/env python3
"""Check the parallel suite runner with synthetic logs and exit statuses."""

import csv
import os
import re
import signal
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


def execute(workspace, runner, mode, initial, retry, wait_state, width="0"):
    with tempfile.TemporaryDirectory(prefix="femu-suite-diagnostics-") as path:
        root = Path(path)
        for directory in ("scripts", "bin", "test/suites", "tmp"):
            (root / directory).mkdir(parents=True)
        helper = runner.with_suffix(".py")
        if helper.is_file():
            shutil.copyfile(helper, root / "scripts/run-suites.py")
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
            "FEMU_SUITES_JOBS": width,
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


def validate_pool(workspace, runner, width, interrupt=None, split_group=False):
    with tempfile.TemporaryDirectory(prefix="femu-suite-pool-") as path:
        root = Path(path)
        for directory in ("scripts", "test/suites", "tmp"):
            (root / directory).mkdir(parents=True)
        for asset in (runner, runner.with_suffix(".py"), workspace / "scripts/check-test-suites.sh"):
            if asset.exists():
                shutil.copyfile(asset, root / "scripts" / asset.name)
        for group in range(4):
            (root / f"test/suites/{group}.suite").write_text(f"fixture_{group}\n")
        fixture = root / "test-bin"
        fixture.write_text("""#!/bin/sh
if [ "${FEMU_TEST_LIST_SUITES:-}" = 1 ]; then
    printf 'fixture_%s\n' 0 1 2 3
    exit
fi
group=${FEMU_TEST_SUITE_FILE##*/}
printf '+%s\n' "$group" >> events
if [ "${FIXTURE_INTERRUPT:-}" = 1 ]; then
    if [ "${FIXTURE_SPLIT_GROUP:-}" = 1 ]; then
        python3 -c 'import os, time; os.setpgid(0, 0); open("child-group", "w").close(); time.sleep(30)' &
    else
        sleep 30 &
    fi
    child=$!
    trap 'wait "$child" || :; echo stopped >> events; exit 0' INT TERM
    echo "$$ $child" > ready
    wait "$child"
else
    sleep 0.10
fi
printf -- '-%s\n' "$group" >> events
echo 'Selected suites passed (1 of 4).'
""")
        fixture.chmod(0o700)
        command = ["sh", "scripts/run-suites.sh", "./test-bin"]
        env = {**os.environ, "TMPDIR": str(root / "tmp"), "FEMU_SUITES_JOBS": str(width)}
        if interrupt is None:
            result = subprocess.run(command, cwd=root, env=env, capture_output=True, timeout=8)
            assert result.returncode == 0, result.stderr
            active = peak = 0
            for event in (root / "events").read_text().splitlines():
                active += 1 if event.startswith("+") else -1
                peak = max(peak, active)
            assert active == 0 and peak == (width or 4), (width, peak)
        else:
            env["FIXTURE_INTERRUPT"] = "1"
            env["FIXTURE_SPLIT_GROUP"] = "1" if split_group else "0"
            with subprocess.Popen(command, cwd=root, env=env, start_new_session=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
                ready = root / "ready"
                deadline = time.monotonic() + 4
                def child_ready():
                    return (ready.exists() and ready.read_text().endswith("\n")
                            and (not split_group or (root / "child-group").exists()))
                while not child_ready() and time.monotonic() < deadline:
                    time.sleep(0.01)
                try:
                    assert child_ready()
                    process.send_signal(interrupt)
                    output = process.communicate(timeout=5)
                    assert process.returncode == 128 + interrupt, (process.returncode, output)
                    assert (root / "events").read_text().splitlines() == ["+0.suite", "stopped"]
                finally:
                    if ready.exists():
                        for pid in map(int, ready.read_text().split()):
                            try:
                                os.kill(pid, signal.SIGKILL)
                            except ProcessLookupError:
                                pass
                    if process.poll() is None:
                        process.kill()
        assert not list((root / "tmp").iterdir())

def main():
    workspace = Path(__file__).resolve().parent.parent
    runner = workspace / "scripts/run-suites.sh"
    reference = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else None
    for width in (1, 2, 0):
        validate_pool(workspace, runner, width)
    for signum in (signal.SIGTERM, signal.SIGINT):
        validate_pool(workspace, runner, 1, signum)
        validate_pool(workspace, runner, 1, signum, split_group=True)
    with (workspace / "verification/pict/run-suites-diagnostics.tsv").open() as table:
        for row in csv.DictReader(table, delimiter="\t"):
            mode, initial, retry, wait_state = row["Mode"], row["Initial"], row["Retry"], row["Wait"]
            width = row["Width"]
            current = execute(workspace, runner, mode, initial, retry, "Retained", width)
            validate(current, mode, initial, retry)
            if mode == "Normal" and initial == "Exit127":
                assert "== 01-case (exit 127)" in current.stderr
                assert "not a child" not in current.stderr
            if reference is not None:
                previous = execute(workspace, reference, mode, initial, retry, wait_state)
                assert current.returncode == previous.returncode
                assert re.sub(r"\([0-9]+s\)", "(0s)", current.stdout) == previous.stdout
                normalize = lambda output: re.sub(r"\([0-9]+\)(?= MallocStackLogging:)", "(PID)", output)
                assert normalize(current.stderr) == normalize(previous.stderr)
            print(f"{mode} {initial} {retry} {wait_state} width={width}: passed")
    if reference is not None:
        missing = execute(workspace, reference, "Leaks", "Pass", "Off", "MissingStatus")
        assert missing.returncode == 1 and "no recorded exit status" in missing.stderr
    cancelled = execute(workspace, runner, "Normal", "Pass", "Off", "Cancel")
    assert cancelled.returncode == 143 and "run-suites:" not in cancelled.stdout
    print("Cancellation: passed")


if __name__ == "__main__":
    main()
