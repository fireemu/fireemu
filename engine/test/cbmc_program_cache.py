"""Exercise program-only reuse through the public runner and the real SSA scanners."""

import csv
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
TOOLS = Path("verification/cbmc/tools")
TABLE = ROOT / "verification/pict/cbmc-program-cache.tsv"
CACHE = Path("build/cbmc-prog-cache")
REGISTRY = Path("scripts/verify-cbmc.sh")
LONG = "-DOPTION=" + "a" * 280
JOBS = [
    f'harness z.c proof_z 0 "{LONG}" "--unwind 4"',
    'harness m.c proof_m 0 "" "--unwind 2"',
    'harness a.c proof_a 0 "" ""',
]
BENIGN = "(1) x == table[i * 8l]\n"
SUSPICIOUS = "(2) p == invalid_object!0#0..key..ptr\n"
DIRECT = "(3) x == rec[[1]]..member[i]\n"


def install(root, jobs=JOBS):
    (root / TOOLS).mkdir(parents=True)
    for name in ["run_prog.sh", "scan.py", "scan2.py", "prog_cache.py"]:
        shutil.copyfile(ROOT / TOOLS / name, root / TOOLS / name)
    (root / "scripts").mkdir()
    shutil.copyfile(ROOT / "scripts/cbmc-cache-seed.py", root / "scripts/cbmc-cache-seed.py")
    (root / REGISTRY).write_text("# femu-registry-begin\n" + "\n".join(jobs) + "\n# femu-registry-end\n")
    for job in jobs:
        src = job.split()[1]
        (root / src).write_text('#include "dependent.h"\n')
        (root / (src + ".h")).write_text(BENIGN)
    # A deterministic CBMC stand-in observes the same header in preprocessing and program mode.
    binary = root / "cbmc"
    binary.write_text("""#!/bin/bash
printf '%s\\n' "$*" >> trace
for arg; do
    case "$arg" in
        --preprocess)
            cat "$src" "$src.h"
            test ! -e bad-preprocess || exit 6
            exit 0 ;;
        --program-only)
            cat "$src.h"
            test ! -e edit-input || echo change >> "$src.h"
            test ! -e bad-program || exit 7
            exit 0 ;;
    esac
    src=$arg
done
exit 13
""")
    binary.chmod(0o700)


def environment(root, mode, jobs="1", **settings):
    return dict(os.environ, PATH=f"{root}:{os.environ['PATH']}", CBMC_PROG_JOBS=jobs,
                FEMU_CBMC_PROG_CACHE="0" if mode == "Default" else "1",
                FEMU_VERIFY_NOCACHE="1" if mode == "Bypass" else "0", **settings)


def run(root, mode="Cached", status=0, **settings):
    env = environment(root, mode, **settings)
    (root / "trace").write_text("")
    result = subprocess.run(["bash", TOOLS / "run_prog.sh", root / "output"], cwd=root, env=env,
                            text=True, capture_output=True)
    assert result.returncode == status, (result, mode, status)
    calls = (root / "trace").read_text().splitlines()
    programs = [line for line in calls if line.endswith("--program-only")]
    if mode != "Cached":
        assert calls == programs, calls
    else:
        for program in programs:
            assert program.replace("--program-only", "--preprocess") in calls, calls
    return result, programs


def reports(root):
    return tuple((root / "output" / name).read_bytes() for name in ["jobs.txt", "jobs.log", "scan.tsv", "scan2.tsv"])


def check_matrix(root):
    with TABLE.open() as table:
        for number, (mode, receipt, change) in enumerate(csv.reader(table, delimiter="\t")):
            if number == 0:
                continue
            case = root / str(number)
            install(case, JOBS[1:2])
            if receipt != "Missing":
                assert len(run(case)[1]) == 1
                stamp, = (case / CACHE).glob("*.ok")
                if receipt == "Damaged":
                    stamp.write_bytes(stamp.read_bytes()[:-1])
            settings = {}
            if change == "Header":
                (case / "m.c.h").write_text(BENIGN * 2)
            if change == "Args":
                registry = case / REGISTRY
                registry.write_text(registry.read_text().replace("--unwind 2", "--unwind 3"))
            if change == "Environment":
                settings["CPATH"] = str(case)
            _, programs = run(case, mode, **settings)
            hit = (mode, receipt, change) == ("Cached", "Valid", "Same")
            assert len(programs) == int(not hit), (number, programs)
            assert (b"\t2\t" in reports(case)[2]) == (change == "Header")
            assert bool(list((case / CACHE).glob("*.ok"))) == (mode == "Cached" or receipt != "Missing")


def check_mixed(root):
    install(root)
    _, original = run(root, "Default")
    expected = reports(root)
    assert len(original) == 3 and LONG in original[0] and "--unwind 2" in original[1]
    assert expected[2].count(b"\tok\t") == 3
    assert run(root)[1] == original
    assert reports(root) == expected
    assert run(root)[1] == []
    assert reports(root) == expected
    (root / "output/prog/proof_z.ssa").write_text(SUSPICIOUS)
    (root / "output/prog/unregistered.ssa").write_text(DIRECT)
    (root / "m.c").write_text("changed\n")
    assert run(root)[1] == original[1:2]
    assert reports(root) == expected
    for name in ["cbmc", TOOLS / "scan.py", TOOLS / "scan2.py", TOOLS / "run_prog.sh",
                 TOOLS / "prog_cache.py", "scripts/cbmc-cache-seed.py"]:
        with (root / name).open("a") as stream:
            stream.write("\n")
        assert run(root)[1] == original, name
        assert reports(root) == expected


def check_failures(root):
    install(root, JOBS[1:2])
    for problem in ["bad-program", "bad-preprocess", "edit-input", "scan.py", "scan2.py"]:
        if problem.endswith(".py"):
            script = root / TOOLS / problem
            script.write_text("raise SystemExit(3)\n")
            result, _ = run(root, status=2)
            assert f"run_prog: {problem} failed" in result.stderr, result
            shutil.copyfile(ROOT / TOOLS / problem, script)
        else:
            (root / problem).touch()
            result, programs = run(root, status=1 if problem == "bad-program" else 0)
            assert len(programs) == 1, result
            (root / problem).unlink()
        assert not list((root / CACHE).glob("*.ok")), problem
    assert len(run(root)[1]) == 1
    (root / "bad-preprocess").touch()
    assert len(run(root)[1]) == 1


def check_findings(root):
    install(root)
    run(root)
    for line, counter in [(SUSPICIOUS, "scan.py SUS: 1"), (DIRECT, "scan2.py: 1")]:
        (root / "m.c.h").write_text(line)
        for _ in range(2):
            result, programs = run(root, status=1)
            assert len(programs) == 1 and counter in result.stdout, result
            assert "proof_m.ssa\t" in result.stdout
        cached = reports(root)
        run(root, "Default", status=1)
        assert reports(root) == cached


def check_output_lock(root):
    table = ROOT / "verification/pict/cbmc-program-output.tsv"
    for number, (owner, contender, outcome) in enumerate(csv.reader(table.read_text().splitlines()[1:], delimiter="\t")):
        case = root / str(number)
        install(case, JOBS[1:2])
        scanner = case / TOOLS / "scan2.py"
        scanner.write_text("""from pathlib import Path
import sys, time
if not Path("release").exists():
    print("scanning", file=sys.stderr, flush=True)
    while not Path("release").exists():
        time.sleep(.02)
    if Path("fail").exists():
        sys.exit(4)
""" + scanner.read_text())
        failed = outcome == "ScannerFailure"
        if failed:
            (case / "fail").touch()
        out = case / "output"
        (out / "prog").mkdir(parents=True)
        (out / "prog/obsolete.ssa").write_text(SUSPICIOUS)
        previous = out / "prog/proof_m.ssa"
        previous.write_text("old program")
        shared = case / "shared"
        shared.mkdir()
        (shared / "prog").symlink_to(out / "prog")
        other = case / "other/prog/proof_m.ssa"
        other.parent.mkdir(parents=True)
        os.link(previous, other)
        with subprocess.Popen(["bash", TOOLS / "run_prog.sh", out], cwd=case, env=environment(case, owner),
                              text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as first:
            try:
                assert select.select([first.stderr], [], [], 15)[0]
                assert first.stderr.readline() == "scanning\n"
                (case / "m.c.h").write_text(DIRECT)
                (case / "bad-program").touch()
                (case / "alias").symlink_to(out)
                for alias in [case / "alias", shared]:
                    second = subprocess.run(["bash", TOOLS / "run_prog.sh", alias], cwd=case,
                                            env=environment(case, contender), text=True, capture_output=True, timeout=15)
                    assert second.returncode == 2 and "output directory is busy" in second.stderr, second
                independent = subprocess.run(["bash", TOOLS / "run_prog.sh", case / "other"], cwd=case,
                                             env=environment(case, contender), text=True, capture_output=True, timeout=15)
                assert independent.returncode == 1 and "rc=7" in independent.stdout, independent
                assert previous.read_text() == "old program"
                assert other.read_text() == DIRECT
                (case / "m.c.h").write_text(BENIGN)
                (case / "bad-program").unlink()
            finally:
                (case / "release").touch()
                _, errors = first.communicate(timeout=15)
        assert first.returncode == (2 if failed else 0), errors
        assert previous.read_text() == BENIGN and other.read_text() == DIRECT
        assert not list((out / "prog").glob(".run.*"))
        assert bool(list((case / CACHE).glob("*.ok"))) == (owner == "Cached" and not failed)
        assert len(run(case, contender, jobs="0")[1]) == 1


def load_cache():
    sys.path.insert(0, str(ROOT))
    try:
        from verification.cbmc.tools import prog_cache
        return prog_cache
    finally:
        sys.path.pop(0)


def test_input_key():
    prog_cache = load_cache()
    command = ["timeout", "600", "cbmc", "-DTEST", "--function", "proof_m", "m.c", "--program-only"]
    with patch.object(prog_cache.subprocess, "run") as invoke:
        assert prog_cache.input_key(None, command) is None
        invoke.assert_not_called()
        invoke.return_value = subprocess.CompletedProcess([], 0, b"input", b"")
        key = prog_cache.input_key("tool", command)
        invoke.assert_called_once_with([*command[:-1], "--preprocess"], capture_output=True)
        assert key and len(key) == 64
        assert key == prog_cache.input_key("tool", command)
        assert key != prog_cache.input_key("changed", command)
        assert key != prog_cache.input_key("tool", [*command[:3], "-DOTHER", *command[4:]])
        for status, data in [(0, b"  "), (6, b"input")]:
            invoke.return_value = subprocess.CompletedProcess([], status, data, b"diagnostic")
            assert prog_cache.input_key("tool", command) is None


def test_receipts(tmp_path):
    prog_cache = load_cache()

    key = "a" * 64
    other = "b" * 64
    stamp = tmp_path / (key + ".ok")
    name = b"proof_m.ssa"
    clean = name + b"\tok\tIDX\t*8\t1\t'table'\n"
    cache = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert prog_cache.read_receipt(cache, key, name) is None
        for size, rows in [(b"  1", b""), (b"123", clean), (b"99", clean * 2)]:
            prog_cache.publish(cache, key, size, rows)
            assert prog_cache.read_receipt(cache, key, name) == (size, rows)
        copy = tmp_path / (other + ".ok")
        shutil.copyfile(stamp, copy)
        assert prog_cache.read_receipt(cache, other, name) is None
        stamp.unlink()
        stamp.symlink_to(copy)
        assert prog_cache.read_receipt(cache, key, name) is None
        for size, rows in [(b"0", clean), (b"-1", clean), (b"", b""), (b"1", clean[:-1]),
                           (b"1", clean.replace(b"ok", b"SUS")), (b"1", clean.replace(name, b"other.ssa")),
                           (b"1", clean + clean.replace(name, b"other.ssa"))]:
            prog_cache.publish(cache, key, size, rows)
            assert prog_cache.read_receipt(cache, key, name) is None
        stamp.write_bytes(prog_cache.digest(key.encode() + b"1").encode() + b"\n1")
        assert prog_cache.read_receipt(cache, key, name) is None
    finally:
        os.close(cache)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        base = Path(directory)
        test_input_key()
        test_receipts(base)
        check_output_lock(base / "shared")
        check_mixed(base / "mixed")
        check_matrix(base / "matrix")
        check_failures(base / "failure")
        check_findings(base / "findings")
