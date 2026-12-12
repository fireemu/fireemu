"""Check CBMC SSA findings and scanner failures without invoking the solver."""
from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile

TOOLS = Path(__file__).resolve().parents[1] / "verification/cbmc/tools"


def check_assignments(root):
    path = root / "lookup.ssa"
    path.write_text(
        "(4632) a!0@1#1..ptr == invalid_object!0#0..key..ptr\n"
        "(4633) a!0@1#1..len == invalid_object$1!0#0..key..len\n"
        "(4634) key == (known ? pair..key..ptr : invalid_object!0#0..key..ptr)\n"
        "(4635) a == source!0@1#2[[1]]..key..ptr\n"
        "(4636) b == entry!0@1#1[[0]]..id[k * 16l + j]\n"
    )
    output = subprocess.check_output([sys.executable, "-I", TOOLS / "scan.py", path], text=True)
    findings = [row.split("\t") for row in output.splitlines() if "\tSUS\t" in row]
    assert sorted((row[2], row[3]) for row in findings) == [
        ("IDX", "*16"), ("KEY", "len"), ("KEY", "ptr")
    ], output


def check_failure(root, script):
    directory = root / "verification/cbmc/tools"
    directory.mkdir(parents=True)
    shutil.copyfile(TOOLS / "run_prog.sh", directory / "run_prog.sh")
    for name in ["scan.py", "scan2.py"]:
        (directory / name).write_text("raise SystemExit(3)\n" if name == script else "")
    (root / "scripts").mkdir()
    (root / "scripts/verify-cbmc.sh").write_text(
        '# femu-registry-begin\nharness example.c proof_example 0 "" "--unwind 2"\n# femu-registry-end\n'
    )
    fake = root / "cbmc"
    fake.write_text("#!/bin/sh\necho 'fixture SSA'\n")
    fake.chmod(0o700)
    run = subprocess.run(["bash", directory / "run_prog.sh", root / "output"], cwd=root,
                         env=dict(os.environ, PATH=str(root) + os.pathsep + os.environ["PATH"]),
                         capture_output=True, text=True)
    assert run.returncode != 0 and script in run.stderr, run


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as scratch:
        base = Path(scratch)
        check_assignments(base)
        for name in ["scan.py", "scan2.py"]:
            check_failure(base / name, name)
