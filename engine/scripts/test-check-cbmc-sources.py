#!/usr/bin/env python3
"""check-cbmc-sources refuses a harness or a loop bound that names a removed function, or a stale C type."""

import importlib.util
from pathlib import Path
import re
import subprocess
import tempfile

spec = importlib.util.spec_from_file_location("checker", Path(__file__).with_name("check-cbmc-sources.py"))
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)

REAL = "verification/cbmc/verify_storage_copy_generation.c"
rows = subprocess.check_output(["sh", "scripts/verify-cbmc.sh", "--list-inputs"], cwd=checker.ROOT, text=True)
FLAGS = next(flags for source, flags in checker.inputs(rows.splitlines())[0] if source == REAL)

with tempfile.TemporaryDirectory(prefix="femu-cbmc-sources-") as path:
    harness = Path(path) / "harness.c"

    def problem(text):
        harness.write_text(text)
        return checker.check(str(harness), FLAGS)

    text = (checker.ROOT / REAL).read_text()
    called = re.search(r"^ +(?![*/]).*?\b(femu_\w+\()", text, re.M)[1]
    assert problem(text) is None
    stale = problem(text.replace(called, "femu_gone("))
    assert stale and stale.endswith("calls functions that do not exist: femu_gone"), stale

    own = "int nondet_int(void);\nvoid proof(void) { __CPROVER_assume(nondet_int() > 0); nondet_uint(); }\n"
    assert problem(own) is None
    assert problem("void proof(void) { __CPROVER_havoc_object(__CPROVER_allocate(nondet_size(), 0)); }") is None
    assert problem("struct item { int refs; }; int proof(struct item x) { return x.refcount; }")
    assert problem("int api(int, int); int proof(void) { return api(1); }")
    assert "gone_one, gone_two" in problem("void proof(void) { gone_two(); gone_one(); gone_two(); }\n")
    assert "missing.h" in problem('#include "missing.h"\n')
    harness.write_text("#if 0\nvoid proof_inactive(void) {}\n#endif\n")
    assert "proof_inactive" in checker.check(str(harness), FLAGS, entries={"proof_inactive"})
line = "a.c\tproof_a\t-DX\t--unwind 2 --unwindset scan.0:17,strlen.0:10,__builtin___vsnprintf_chk.1:9"
names = checker.inputs([line])[1]["a.c", "-DX"]
assert names == {"scan", "strlen", "__builtin___vsnprintf_chk"}, names
assert checker.stale_bounds(names, "int scan(int n);") == []
assert checker.stale_bounds(names, "int scanner(int n);") == ["scan"]
print("check-cbmc-sources refuses removed functions and missing headers")

with tempfile.TemporaryDirectory() as path:
    checker.ROOT = Path(path)
    directory = checker.ROOT / "verification/cbmc"
    directory.mkdir(parents=True)
    source = "verification/cbmc/sample.c"
    (checker.ROOT / source).write_text("void proof_z(void) {} void proof_a(int n) {}")
    errors = checker.registry_errors({(source, "proof_missing")})
    assert len(errors) == 3 and "proof_missing" in errors[0]
    assert all(source in error and "scripts/verify-cbmc.sh" in error for error in errors)
    assert "proof_a" in errors[1] and "proof_z" in errors[2]
    assert not checker.registry_errors({(source, "proof_a"), (source, "proof_z")})
    (directory / "pending.tsv").write_text(f"{source}\tproof_a\tawaiting a bound\n")
    ledger = directory.parent / "unproved-c.tsv"
    ledger.write_text("")
    assert not checker.registry_errors({(source, "proof_z")})
    assert "stale" in checker.registry_errors({(source, "proof_a"), (source, "proof_z")})[0]
    ledger.write_text("proof_a")
    assert "cites pending" in checker.registry_errors({(source, "proof_z")})[0]
