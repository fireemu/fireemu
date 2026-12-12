"""Exercise the verification driver with deterministic substitutes for its external tools."""
import csv
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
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
if [ "$ExpectOverlap" = yes ]; then
  case "$1" in
    test-asan) other=diff-test ;;
    diff-test) other=test-asan ;;
    *) other= ;;
  esac
  if [ -n "$other" ]; then
    test -e test.done || exit 4
    touch "$1.started"
    n=0
    while [ ! -e "$other.started" ]; do
      n=$((n+1))
      if [ "$n" -gt 100 ]; then echo "$1" > stalled; exit 5; fi
      sleep 0.02
    done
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


def run(case):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        scripts = root / "scripts"
        scripts.mkdir()
        shutil.copyfile(ROOT / "scripts/verify-all.sh", scripts / "verify-all.sh")
        for layer in ["pict", "smt", "tla", "cbmc", "fstar", "pal"]:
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
        result = subprocess.run(["sh", "scripts/verify-all.sh"], cwd=root, env=env,
                                capture_output=True, text=True, timeout=15)
        failure = case["Fail"]
        expected = CHAIN[:CHAIN.index(failure)+1] if failure in CHAIN else CHAIN.copy()
        diff = failure not in CHAIN or (overlap and failure != "test")
        if diff:
            expected.append("diff-test")
        called = (root / "called").read_text().splitlines()
        assert not (root / "stalled").exists(), (case, "no overlap", called)
        if overlap and failure == "test-asan":
            assert (root / "joined").exists(), (case, "oracle left running")
        assert sorted(called) == sorted(expected), (case, called, expected)
        assert [x for x in called if x != "diff-test"] == [x for x in expected if x != "diff-test"]
        if not overlap:
            assert called == expected, (case, called)
        statuses = dict(line.split()[:2] for line in result.stdout.splitlines()
                        if line.startswith((*CHAIN, "diff-test", "verify-")) and not line.startswith("verify-all"))
        assert len(statuses) == 11, (case, result)
        for layer in CHAIN + ["diff-test"]:
            failed = layer == failure or (layer == "diff-test" and case["Diff"] == "fail")
            wanted = "SKIPPED" if layer not in expected else "FAILED" if failed else "ok"
            assert statuses[layer] == wanted, (case, layer, result)
        assert result.returncode == int(failure != "none" or case["Diff"] == "fail"), (case, result)
        assert not list((root / "build").iterdir())


if __name__ == "__main__":
    with (ROOT / "verification/pict/verify-all-schedule.tsv").open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    for case in cases:
        run(case)
    print(f"All {len(cases)} verification schedules passed.")
