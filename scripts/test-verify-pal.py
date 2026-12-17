#!/usr/bin/env python3
"""Exercise the real PAL launcher with a translator that exits zero even on diagnostics."""

import csv
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
PAL = r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
out = Path(sys.argv[sys.argv.index("-o") + 1])
diagnostics = os.environ["DIAGNOSTICS"]
body = os.environ["BODY"]
warning = {"severity": 2, "message": "unused declaration"}
error = {"severity": 1, "message": "its contract is weakened"}
reports = {
    "Clean": {}, "Sentinel": {}, "NoSentinel": {},
    "Warning": {"a.c": [warning]},
    "Error": {"a.c": [warning], "b.h": [warning, error]},
    "InvalidEntry": {"a.c": [{"severity": True, "message": "invalid severity"}]},
}
if diagnostics != "NoSentinel":
    marker = "let _ = assert False" if diagnostics == "Sentinel" else ""
    (out / "TranslationErrors.fst").write_text("module TranslationErrors\n" + marker)
if diagnostics != "Missing":
    text = "{" if diagnostics == "Malformed" else json.dumps(reports[diagnostics])
    (out / "diagnostics.json").write_text(text)
(out / "Func_external.fst").write_text("assume (pure False)")
if body != "Missing":
    snippet = {"Verified": "true", "WrongFunction": "true", "Admit": "admit()", "Magic": "magic ()",
               "Assume": "assume (pure False)", "Dropped": "(* contract dropped: unsupported *) true"}[body]
    name = "func_other" if body == "WrongFunction" else "func_example"
    (out / "FuncImpl_example.fst").write_text("fn " + name + " () { " + snippet + " }")
'''
FSTAR = """#!/bin/sh
if [ "$1" = --version ]; then echo fixture; exit 0; fi
for arg in "$@"; do
  if [ "$arg" = --dep ]; then printf 'ALL_FST_FILES= \\\n\tFuncImpl_example.fst\n'; exit 0; fi
done
echo checked >> calls
"""


def exercise(root):
    scripts = root / "scripts"
    scripts.mkdir()
    (root / "pulse").mkdir()
    for name in ("verify-lib.sh", "check-pal-diagnostics.py"):
        if (ROOT / "scripts" / name).exists():
            shutil.copyfile(ROOT / "scripts" / name, scripts / name)
    launcher = (ROOT / "scripts/verify-pal.sh").read_text()
    start = launcher.index("\n", launcher.index("# femu-registry-begin"))
    end = launcher.index("# femu-registry-end", start)
    (scripts / "verify-pal.sh").write_text(launcher[:start] + '\nverify_kernel example a.c example\n' + launcher[end:])
    for name, code in (("pal", PAL), ("fstar", FSTAR)):
        (root / name).write_text(code)
        (root / name).chmod(0o700)
    env = dict(os.environ, PAL_EXE=str(root / "pal"), PAL_ROOT=str(root), FSTAR_EXE=str(root / "fstar"),
               FEMU_VERIFY_JOBS="1", FEMU_VERIFY_NOCACHE="0")
    calls = root / "calls"
    cache = root / "build/pal-proof"

    def invoke(diagnostics, body):
        return subprocess.run(["sh", "scripts/verify-pal.sh"], cwd=root, text=True, capture_output=True,
                              env=dict(env, DIAGNOSTICS=diagnostics, BODY=body))

    with (ROOT / "verification/pict/pal-diagnostics.tsv").open() as cases:
        for index, row in enumerate(csv.DictReader(cases, delimiter="\t"), 1):
            diagnostics, body, state = row["Diagnostics"], row["Body"], row["Cache"]
            warm = state == "Warm"
            if not warm and cache.exists():
                shutil.rmtree(cache)
            if warm and not list(cache.glob("example@*.ok")):
                clean = invoke("Clean", "Verified")
                assert clean.returncode == 0, clean.stderr
            calls.write_text("")
            result = invoke(diagnostics, body)
            passed = diagnostics in ("Clean", "Warning") and body == "Verified"
            context = (row, result.returncode, result.stdout, result.stderr)
            assert (result.returncode == 0) == passed, context
            assert calls.read_text() == ("checked\n" if passed and not warm else ""), context
            assert ("CACHED" in result.stdout) == (passed and warm), context
            assert bool(list(cache.glob("example@*.ok"))) == (warm or passed), context
            if diagnostics == "Error":
                assert "its contract is weakened" in result.stderr and "b.h" in result.stderr, context
        print(f"PAL diagnostics: {index} cases passed")


def exercise_unchecked():
    """The constructs that let F* accept a module without proving it, and lookalikes that do not."""
    spec = importlib.util.spec_from_file_location("diagnostics", ROOT / "scripts/check-pal-diagnostics.py")
    diagnostics = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(diagnostics)
    refused = ["let f () : Lemma False = admit ()", "let f () : Lemma False = admitP False", "assume val x : False",
               "let f () : Lemma False = assume False", "let f = magic ()", "let f : False = unsafe_coerce ()",
               "let f () : Lemma False = _ by (tadmit ())", "#push-options \"--admit_smt_queries true\"",
               "#set-options \"--lax\"", "#reset-options \"--z3rlimit 10 --warn_error -19\"",
               "#push-options \"--report_assumes warn\"", "(* contract dropped: unsupported *)"]
    accepted = ["#push-options \"--z3rlimit 80 --fuel 2\"\nlet f () : Lemma True = ()\n#pop-options",
                "let assumption_free = 1", "let relaxed = 2",
                "fn func_femu_stream_keepalive_admit () { true }"]
    for source in refused:
        assert diagnostics.unchecked(source), source
    for source in accepted:
        assert diagnostics.unchecked(source) is None, source
    print(f"Unchecked F*: {len(refused) + len(accepted)} cases passed")


if __name__ == "__main__":
    exercise_unchecked()
    with tempfile.TemporaryDirectory() as directory:
        exercise(Path(directory))
