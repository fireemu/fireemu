#!/usr/bin/env python3
"""check-cbmc-sources refuses a harness or a loop bound that names a removed function, and only that."""

import importlib.util
from pathlib import Path
import re
import tempfile

spec = importlib.util.spec_from_file_location("checker", Path(__file__).with_name("check-cbmc-sources.py"))
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)

REAL = "verification/cbmc/verify_storage_copy_generation.c"
FLAGS = "-Inative/pubsub -Inative/ui"
_, includes = checker.registered((checker.ROOT / "scripts/verify-cbmc.sh").read_text())

with tempfile.TemporaryDirectory(prefix="femu-cbmc-sources-") as path:
    harness = Path(path) / "harness.c"

    def problem(text):
        harness.write_text(text)
        return checker.check(str(harness), f"{includes} {FLAGS}")

    text = (checker.ROOT / REAL).read_text()
    called = re.search(r"^ +(?![*/]).*?\b(femu_\w+\()", text, re.M)[1]
    assert problem(text) is None
    stale = problem(text.replace(called, "femu_gone("))
    assert stale and stale.endswith("calls functions that do not exist: femu_gone"), stale

    own = "int nondet_int(void);\nvoid proof(void) { __CPROVER_assume(nondet_int() > 0); nondet_uint(); }\n"
    assert problem(own) is None
    assert "gone_one, gone_two" in problem("void proof(void) { gone_two(); gone_one(); gone_two(); }\n")
    assert "missing.h" in problem('#include "missing.h"\n')
line = 'ARGS="--unwindset scan.0:17,strlen.0:10"\nharness a.c proof_a 0 "-DX" "--unwind 2 $ARGS,__builtin___vsnprintf_chk.1:9"\n'
names = checker.loop_functions(line)["a.c", "-DX"]
assert names == {"scan", "strlen", "__builtin___vsnprintf_chk"}, names
assert checker.stale_bounds(names, "int scan(int n);") == []
assert checker.stale_bounds(names, "int scanner(int n);") == ["scan"]
print("check-cbmc-sources refuses removed functions and missing headers")
