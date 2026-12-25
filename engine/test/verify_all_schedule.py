"""Exercise the verification driver with deterministic substitutes for its external tools."""
import csv
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PROOFS = ["pict", "tla", "smt", "fstar", "pal", "cbmc"]
PROGRAM = "test-cbmc-program"
CHAIN = ["test", "test-asan", "test-leaks", "fuzz-replay"]
OUTPUTS = {"tree": "FEMU_RTDB_GOLDEN_OUT", "query": "FEMU_RTDB_QUERY_GOLDEN_OUT",
           "json": "FEMU_RTDB_JSON_GOLDEN_OUT", "regex": "FEMU_RTDB_REGEX_GOLDEN_OUT"}
MAKE = """#!/bin/sh
set -eu
if [ "$1" = -q ]; then
  [ "$2" = build/femu_cli ] || exit 3
  case "$Cli" in current) exit 0;; stale) exit 1;; *) exit 2;; esac
fi
echo "$1" >> called
meet() {
  touch "$1.started"
  n=0
  while [ ! -e "$2.started" ]; do
    n=$((n+1))
    if [ "$n" -gt 100 ]; then echo "$1" > stalled; exit 5; fi
    sleep 0.02
  done
}
case "$1" in
  test) meet test test-cbmc-program ;;
  test-cbmc-program)
    meet test-cbmc-program test
    if [ "$Fail" = test ]; then
      # Finish last even when the build chain aborts at its first step.
      sleep 0.25
      touch program-joined
    fi
    if [ "$Program" = fail ]; then echo "program diagnostic" >&2; exit 7; fi
    exit 0 ;;
esac
if [ "$ExpectOverlap" = yes ]; then
  case "$1" in
    test-asan) other=diff-test ;;
    diff-test) other=test-asan ;;
    *) other= ;;
  esac
  if [ -n "$other" ]; then
    test -e test.done || exit 4
    meet "$1" "$other"
  fi
fi
if [ "$1" = diff-test ]; then
  if [ "$ExpectOverlap" = no ] && [ ! -f fuzz-replay.done ]; then touch stalled; fi
  if [ "$Fail" = test-asan ]; then
    # Keep the oracle alive after the failing foreground command has returned.
    sleep 0.25
    touch joined
  fi
  if [ "$Diff" = fail ]; then exit 1; fi
fi
[ "$1" != "$Fail" ] || exit 1
touch "$1.done"
"""


def run(case, via_make=False):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        scripts = root / "scripts"
        scripts.mkdir()
        shutil.copyfile(ROOT / "scripts/verify-all.sh", scripts / "verify-all.sh")
        for layer in PROOFS:
            (scripts / f"verify-{layer}.sh").write_text(
                'test "$Fail" != proof\n' if layer == "pal" else "exit 0\n")
        make = root / "make"
        make.write_text(MAKE)
        make.chmod(0o755)
        env = dict(os.environ, **case)
        env.pop("FEMU_VERIFY_OVERLAP_DIFF", None)
        env["PATH"] = f"{directory}:{env['PATH']}"
        if case["Mode"] == "overlap":
            env["FEMU_VERIFY_OVERLAP_DIFF"] = "1"
        for name in OUTPUTS.values():
            env.pop(name, None)
        if case["Golden"] != "none":
            env[OUTPUTS[case["Golden"]]] = "" if case["Golden"] == "json" else "golden.tsv"
        overlap = case["Mode"] == "overlap" and case["Cli"] == "current" and case["Golden"] == "none"
        env["ExpectOverlap"] = "yes" if overlap else "no"
        command = ["sh", "scripts/verify-all.sh"]
        if via_make:
            # Only the outer make is real. A serial prerequisite would run outside the driver.
            shutil.copyfile(ROOT / "Makefile", root / "Makefile")
            command = [shutil.which("make"), "verify-all"]
        result = subprocess.run(command, cwd=root, env=env,
                                capture_output=True, text=True, timeout=15)
        assert (root / "called").exists(), (case, result)
        failure = case["Fail"]
        expected = CHAIN[:CHAIN.index(failure)+1] if failure in CHAIN else CHAIN.copy()
        diff = failure not in CHAIN or (overlap and failure != "test")
        if diff:
            expected.append("diff-test")
        called = (root / "called").read_text().splitlines()
        assert not (root / "stalled").exists(), (case, "no overlap", called)
        assert called.count(PROGRAM) == 1, (case, called)
        called.remove(PROGRAM)
        if failure == "test":
            assert (root / "program-joined").exists(), (case, "program check left running")
        if overlap and failure == "test-asan":
            assert (root / "joined").exists(), (case, "oracle left running")
        assert sorted(called) == sorted(expected), (case, called, expected)
        assert [x for x in called if x != "diff-test"] == [x for x in expected if x != "diff-test"]
        if not overlap:
            assert called == expected, (case, called)
        statuses = dict(line.split()[:2] for line in result.stdout.splitlines()
                        if line.startswith((*CHAIN, "diff-test", "verify-")) and not line.startswith("verify-all"))
        assert list(statuses) == [f"verify-{p}" for p in PROOFS] + [PROGRAM, *CHAIN, "diff-test"], (case, result)
        for layer in PROOFS:
            wanted = "FAILED" if layer == "pal" and failure == "proof" else "ok"
            assert statuses[f"verify-{layer}"] == wanted, (case, layer, result)
        program_failed = case["Program"] == "fail"
        assert statuses[PROGRAM] == ("FAILED" if program_failed else "ok"), (case, result)
        assert result.stdout.count("program diagnostic") == int(program_failed), (case, result)
        for layer in CHAIN + ["diff-test"]:
            failed = layer == failure or (layer == "diff-test" and case["Diff"] == "fail")
            wanted = "SKIPPED" if layer not in expected else "FAILED" if failed else "ok"
            assert statuses[layer] == wanted, (case, layer, result)
        failed = failure != "none" or case["Diff"] == "fail" or program_failed
        assert result.returncode == int(failed), (case, result)
        assert not list((root / "build").iterdir())


def run_milestone(failure):
    """The report and the Linux build replace the bare diff-test, overlap, and start only after the sanitizer chain."""
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        scripts = root / "scripts"
        scripts.mkdir()
        shutil.copyfile(ROOT / "scripts/verify-all.sh", scripts / "verify-all.sh")
        for layer in PROOFS:
            (scripts / f"verify-{layer}.sh").write_text("exit 0\n")
        (scripts / "with-port-lock.sh").write_text('FEMU_PORT_LOCK_HELD=1 exec "$@"\n')
        meet = 'n=0\nuntil [ -e {}.started ]; do n=$((n+1)); [ "$n" -le 100 ] || exit 5; sleep 0.02; done\n'
        (scripts / "run-full-report.sh").write_text(
            'echo report >> called\n[ "$FEMU_PORT_LOCK_HELD" = 1 ] || exit 6\ntouch report.started\n'
            + meet.format("linux") + '[ "$Fail" != report ]\n')
        make = root / "make"
        make.write_text('#!/bin/sh\necho "$1" >> called\ncase "$1" in verify-linux-gcc) touch linux.started\n'
                        + meet.format("report") + ';; esac\n[ "$1" != "$Fail" ]\n')
        make.chmod(0o755)
        reference = root / "reference"
        reference.write_text("#!/bin/sh\n")
        reference.chmod(0o755)
        env = dict(os.environ, Fail=failure, PATH=f"{directory}:{os.environ['PATH']}",
                   FEMU_REFERENCE_REPO=directory, FEMU_FIREEMU_REFERENCE=str(reference), FEMU_VERIFY_OVERLAP_DIFF="1")
        command = ["sh", "scripts/verify-all.sh", "--milestone"]
        result = subprocess.run(command, cwd=root, env=env, capture_output=True, text=True, timeout=30)
        called = (root / "called").read_text().splitlines()
        called.remove(PROGRAM)
        last = ["report", "verify-linux-gcc"]
        expected = CHAIN[:CHAIN.index(failure) + 1] if failure in CHAIN else CHAIN + last
        assert called[:len(CHAIN)] + sorted(called[len(CHAIN):]) == expected, (failure, called)
        statuses = dict(line.split()[:2] for line in result.stdout.splitlines()
                        if line.startswith((*CHAIN, "diff-test", "report", "linux-gcc")))
        wanted = {}
        for layer in CHAIN + ["report", "linux-gcc"]:
            target = "verify-linux-gcc" if layer == "linux-gcc" else layer
            wanted[layer] = "SKIPPED" if target not in expected else "FAILED" if target == failure else "ok"
        statuses.pop(PROGRAM, None)
        assert statuses == wanted, (failure, statuses, result)
        assert result.returncode == int(failure != "none"), (failure, result)
        del env["FEMU_FIREEMU_REFERENCE"]
        assert subprocess.run(command, cwd=root, env=env, capture_output=True).returncode == 1


if __name__ == "__main__":
    with (ROOT / "verification/pict/verify-all-schedule.tsv").open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    for case in cases:
        run(case)
    run(cases[0], via_make=True)
    for failure in ("none", "test-asan", "report", "verify-linux-gcc"):
        run_milestone(failure)
    print(f"All {len(cases)} verification schedules and 4 milestone schedules passed.")
