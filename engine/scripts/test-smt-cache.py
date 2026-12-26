#!/usr/bin/env python3
"""Exercise SMT caching and native solver replacement in isolated fixtures."""

import csv
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PROOFS = {name: int(count) for name, count in re.findall(
    r'^\s*schedule_smt "verification/smt/(\w+)\.smt2" (\d+)$',
    (ROOT / "scripts/verify-smt.sh").read_text(), re.MULTILINE)}
TARGET = "verify_functions_equiv"
SUMMARY = f"smt-summary: {PROOFS[TARGET]}/{PROOFS[TARGET]} unsat\n".encode()
CACHE = Path("build/smt-cache")


def tree(root):
    scripts = root / "scripts"
    scripts.mkdir(parents=True)
    for name in ("verify-smt.sh", "verify-lib.sh"):
        shutil.copyfile(ROOT / "scripts" / name, scripts / name)
    proof_dir = root / "verification/smt"
    proof_dir.mkdir(parents=True)
    for name, count in PROOFS.items():
        proof_dir.joinpath(f"{name}.smt2").write_text(
            "(set-logic QF_BV)\n(assert false)\n" + "(check-sat)\n" * count)
    return root


def run(root, z3, donor=None, force=False, extra_env=None):
    env = dict(os.environ)
    env.pop("FEMU_VERIFY_NOCACHE", None)
    env.pop("FEMU_SMT_SEED_FROM", None)
    env.update(Z3_EXE=str(z3), FEMU_VERIFY_JOBS="1")
    if donor:
        env["FEMU_SMT_SEED_FROM"] = str(donor)
    if extra_env:
        env.update(extra_env)
    cmd = ["sh", "scripts/verify-smt.sh"] + (["--no-cache"] if force else [])
    return subprocess.run(cmd, cwd=root, env=env, text=True, capture_output=True, check=False)


def states(result):
    return dict(re.findall(r"^\[smt \d+\] (\S+)\s+(OK|CACHED|FAILED) ", result.stdout, re.MULTILINE))


def marker(root):
    entries = list((root / CACHE).glob(f"{TARGET}@*.ok"))
    assert len(entries) == 1, entries
    return entries[0]


def matrix(root, row, z3, stand_in):
    donor = tree(root / "donor")
    initial = run(donor, z3)
    assert initial.returncode == 0 and set(states(initial).values()) == {"OK"}, initial.stdout
    receipt = marker(donor)
    assert receipt.read_bytes() == SUMMARY
    if row["Receipt"] == "Missing":
        receipt.unlink()
    elif row["Receipt"] == "Malformed":
        receipt.write_bytes(SUMMARY + b"sat\n")
    elif row["Receipt"] == "Symlink":
        lookalike = root / "lookalike.ok"
        lookalike.write_bytes(SUMMARY)
        receipt.unlink()
        receipt.symlink_to(lookalike)
    before = {p.name: (p.is_symlink(), p.read_bytes()) for p in (donor / CACHE).glob("*.ok")}

    receiver = tree(root / "receiver")
    tool = z3
    if row["Key"] == "Proof":
        proof = receiver / "verification/smt" / f"{TARGET}.smt2"
        proof.write_text(proof.read_text() + "; This changes the proof input key.\n")
    elif row["Key"] == "Tool":
        tool = stand_in
    force = row["Run"] == "Forced"
    result = run(receiver, tool, donor, force)
    assert result.returncode == 0, (row, result.stdout, result.stderr)
    expected = {name: "OK" if force or row["Key"] == "Tool" else "CACHED"
                for name in PROOFS}
    if row["Receipt"] != "Valid" or row["Key"] == "Proof":
        expected[TARGET] = "OK"
    assert states(result) == expected, (row, states(result), expected)
    assert marker(receiver).read_bytes() == SUMMARY
    assert {p.name: (p.is_symlink(), p.read_bytes()) for p in (donor / CACHE).glob("*.ok")} == before


def negative(root, z3):
    donor = tree(root / "donor")
    result = run(donor, z3)
    assert result.returncode == 0, result.stdout
    receiver = tree(root / "receiver")
    proof = receiver / "verification/smt" / f"{TARGET}.smt2"
    proof.write_text("(set-logic QF_BV)\n(assert true)\n(check-sat)\n")
    result = run(receiver, z3, donor)
    assert result.returncode == 1 and states(result)[TARGET] == "FAILED", (result.stdout, result.stderr)
    assert result.stdout.splitlines().count("sat") == 1
    assert not list((receiver / CACHE).glob(f"{TARGET}@*.ok"))
    assert list(states(result).values()).count("CACHED") == len(PROOFS) - 1


def stand_in_solver(root, z3):
    version = subprocess.check_output([z3, "--version"], text=True).strip()
    source, output = root / "solver.c", root / "stand-in-solver"
    source.write_text(r'''#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    if (strcmp(argv[1], "--version") == 0) {
        puts(VERSION);
        return 0;
    }
    FILE *proof = fopen(argv[1], "r");
    if (!proof) return 1;
    char line[120];
    while (fgets(line, sizeof(line), proof)) {
        if (strstr(line, "(check-sat)")) puts("unsat");
    }
    return fclose(proof) != 0;
}
''')
    compiler = shlex.split(os.environ.get("CC", "cc"))
    subprocess.run([*compiler, "-DVERSION=" + json.dumps(version), str(source), "-o", str(output)], check=True)
    return output


def replacement(root, z3, stand_in):
    receiver = tree(root / "receiver")
    proof = receiver / "verification/smt" / f"{TARGET}.smt2"
    proof.write_text("(set-logic QF_BV)\n(assert true)\n" + "(check-sat)\n" * PROOFS[TARGET])
    current = root / "chosen-z3"
    incoming = root / "incoming-z3"
    shutil.copy2(z3, current)
    shutil.copy2(stand_in, incoming)
    real_uname = shutil.which("uname")
    bin_dir = root / "bin"
    bin_dir.mkdir()
    uname = bin_dir / "uname"
    uname.write_text(f"#!/bin/sh\nset -eu\n"
                     f"mv {shlex.quote(str(incoming))} {shlex.quote(str(current))}\n"
                     f"exec {shlex.quote(real_uname)} \"$@\"\n")
    uname.chmod(0o700)
    result = run(receiver, current, extra_env={"PATH": str(bin_dir) + os.pathsep + os.environ["PATH"]})
    assert not incoming.exists(), "replacement hook did not run"
    assert result.returncode == 1 and states(result)[TARGET] == "FAILED", (result.stdout, result.stderr)
    assert result.stdout.splitlines().count("sat") == PROOFS[TARGET]
    assert not list((receiver / CACHE).glob(f"{TARGET}@*.ok"))


def wrapper(root, z3):
    donor = tree(root / "donor")
    tool = root / "z3-wrapper"
    tool.write_text(f"#!/bin/sh\nexec {shlex.quote(str(z3))} \"$@\"\n")
    tool.chmod(0o700)
    for _ in range(2):
        result = run(donor, tool)
        assert result.returncode == 0 and set(states(result).values()) == {"OK"}, (result.stdout, result.stderr)
        assert not list((donor / CACHE).glob("*.ok"))


def main():
    path = os.environ.get("Z3_EXE") or shutil.which("z3")
    if path is None:
        raise RuntimeError("Z3 is required")
    z3 = Path(path).resolve()
    model = ROOT / "verification/pict/verified-smt-seed.tsv"
    with model.open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    with tempfile.TemporaryDirectory(prefix="smt-seed-fixture-") as temp:
        root = Path(temp)
        stand_in = stand_in_solver(root, z3)
        replacement(root / "replacement", z3, stand_in)
        wrapper(root / "wrapper", z3)
        for i, case in enumerate(cases):
            matrix(root / f"case-{i}", case, z3, stand_in)
        negative(root / "negative", z3)
    print(f"SMT cache fixture passed {len(cases)} rows, solver replacement, wrapper, and SAT controls")


if __name__ == "__main__":
    main()
