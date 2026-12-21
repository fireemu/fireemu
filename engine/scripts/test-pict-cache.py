"""Drive the PICT receipt regression fixture through its generated PICT table."""

import csv
import os
from pathlib import Path
import resource
import runpy
import shutil
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch


ROOT = Path(__file__).resolve().parent.parent
PICT = ROOT / "verification/pict"


def invoke(root, mode="Default", override=False, launcher="verify-pict.sh"):
    environment = os.environ.copy()
    for name in ("FEMU_PICT_CACHE", "PICT_CHECK_EXE", "PICT_EXE"):
        environment.pop(name, None)
    if mode != "Default":
        environment["FEMU_PICT_CACHE"] = "1"
    if override:
        environment["PICT_EXE"] = shutil.which("pict")
    args = {"Bypass": ["--no-cache"], "Update": ["--update"]}.get(mode, [])
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.monotonic()
    result = subprocess.run(["sh", f"scripts/{launcher}", *args], cwd=root, env=environment,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    elapsed = time.monotonic() - start
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    print(f"{launcher:16} {mode:8} wall={elapsed:.3f}s user={after.ru_utime - before.ru_utime:.3f}s "
          f"sys={after.ru_stime - before.ru_stime:.3f}s exit={result.returncode}")
    return result


def scenario(case, legacy):
    mode, receipt, inputs = (case[name] for name in ("Mode", "Receipt", "Inputs"))
    print(f"{mode}/{receipt}/{inputs}")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        fixtures = root / "verification/pict"
        fixtures.mkdir(parents=True)
        scripts = root / "scripts"
        scripts.mkdir()
        for script in ("verify-pict.sh", "pict-cache.py"):
            shutil.copyfile(ROOT / "scripts" / script, scripts / script)
        if legacy:
            shutil.copyfile(legacy, scripts / "legacy.sh")
        for name in ("a", "b"):
            for suffix in ("pict", "seed.tsv", "tsv"):
                if name == "b" and suffix == "seed.tsv":
                    continue
                source = PICT / f"pict-cache.{suffix}"
                target = fixtures / f"{name}.{suffix}"
                if name == "b" and suffix == "tsv":
                    with target.open("wb") as stdout:
                        subprocess.run(["pict", f"verification/pict/{name}.pict"], cwd=root, stdout=stdout,
                                       check=True)
                else:
                    shutil.copyfile(source, target)

        cache = root / "build/pict-verified-v1"
        initial = invoke(root, launcher="legacy.sh" if legacy else "verify-pict.sh")
        assert initial.returncode == 0, initial
        if receipt != "Missing":
            cold = invoke(root, "Cached")
            assert cold.returncode == 0 and cold.stdout == initial.stdout, cold
            assert sorted(file.name for file in cache.iterdir()) == ["a.json", "b.json"]

        def stamps():
            return {file.name: file.stat().st_ino for file in cache.glob("*.json")}

        if receipt == "Damaged":
            (cache / "a.json").write_text("damaged")
        if inputs == "Changed":
            model = fixtures / "a.pict"
            model.write_bytes(model.read_bytes() + b"\n# A changed model comment.\n")
        if inputs == "Invalid":
            table = fixtures / "a.tsv"
            table.write_bytes(table.read_bytes() + b"unexpected row\n")

        before = stamps()
        actual = invoke(root, mode)
        after = stamps()
        if inputs == "Invalid" and mode != "Update":
            reference = invoke(root, launcher="legacy.sh" if legacy else "verify-pict.sh")
            # diff's temporary file names and timestamps vary across invocations.
            stable = lambda data: [line for line in data.splitlines() if not line.startswith((b"--- ", b"+++ "))]
            assert actual.returncode == reference.returncode == 1, actual
            assert stable(actual.stdout) == stable(reference.stdout), actual
            assert actual.stderr == reference.stderr, actual
            assert before == after, (before, after)
        else:
            assert actual.returncode == 0 and actual.stdout == initial.stdout, actual
            if mode != "Cached":
                assert before == after, (before, after)
            elif receipt == "Missing":
                assert set(after) == {"a.json", "b.json"}, after
            elif inputs == "Changed" or receipt == "Damaged":
                assert before["a.json"] != after["a.json"], (before, after)
                assert before["b.json"] == after["b.json"], (before, after)
            else:
                assert before == after, (before, after)

        if mode == "Cached" and inputs == "Same":
            before = stamps()
            bypassed = invoke(root, "Cached", override=True)
            assert bypassed.returncode == 0 and bypassed.stdout == initial.stdout, bypassed
            assert stamps() == before


def check_input_drift():
    launcher = runpy.run_path(str(ROOT / "scripts/pict-cache.py"))
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        model = root / "model.pict"
        model.write_text("A: 1, 2")
        output = model.with_suffix(".tsv")
        output.write_text("A\n1\n2\n")

        def change_model(checked, generated):
            checked.write_text("A: 1, 2, 3")
            generated.write_bytes(output.read_bytes())
            return subprocess.CompletedProcess([], 0, b"passed", b"")

        with patch.dict(launcher["run"].__globals__, {"CACHE": root, "check": change_model}):
            assert launcher["run"]([model], [], {}, {}) == 0
        assert not (root / "model.json").exists()


if __name__ == "__main__":
    check_input_drift()
    with (PICT / "pict-cache.tsv").open() as source:
        for row in csv.DictReader(source, delimiter="\t"):
            scenario(row, Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else None)
