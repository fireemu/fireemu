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
if [ "$1" = --locate_lib ]; then echo "$PWD/fstar-library"; exit 0; fi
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


def load_diagnostics():
    spec = importlib.util.spec_from_file_location("diagnostics", ROOT / "scripts/check-pal-diagnostics.py")
    diagnostics = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(diagnostics)
    return diagnostics


def exercise_unchecked():
    """The constructs that let F* accept a module without proving it, and lookalikes that do not."""
    diagnostics = load_diagnostics()
    refused = ["let f () : Lemma False = admit ()", "let f () : Lemma False = admitP False", "assume val x : False",
               "let f () : Lemma False = assume False", "let f = magic ()", "let f : False = unsafe_coerce ()",
               "let f () : Lemma False = _ by (tadmit ())", "#push-options \"--admit_smt_queries true\"",
               "#set-options \"--lax\"", "#reset-options \"--z3rlimit 10 --warn_error -19\"",
               "#push-options \"--report_assumes warn\"", "(* contract dropped: unsupported *)",
               # A comment between the pragma and its options, and tactics that admit (second review).
               "#push-options // bypass\n\"--report_assumes warn\"\nlet f () : Lemma False = assert False by (admit_all ())",
               "#set-options (* c *) \"--warn_error -19\"", "let f () : Lemma False = assert False by (admit1 ())",
               "let f () : Lemma False = FStar.Tactics.V2.admit_all ()", "#set-options \"--no_smt\"",
               "#set-options \"--z3cliopt smt.timeout=1\"", "#push-options \"--unsafe_tactic_exec\"",
               "friend FStar.Ghost", "#lang-fstar", "#reset-options", "#push-options \"--z3rlimit 1;--lax\"",
               "(* never closed"]
    accepted = ["#push-options \"--z3rlimit 80 --fuel 2\"\nlet f () : Lemma True = ()\n#pop-options",
                "let assumption_free = 1", "let relaxed = 2",
                "fn func_femu_stream_keepalive_admit () { true }", "#set-options \"--z3rlimit 40\"",
                "#push-options \"--fuel 1 --ifuel 1 --split_queries always\"", "#restart-solver",
                "(* an admit in a comment, (* nested *) too *) let x = 1", "let message = \"never admit\"",
                "fn f (#perm_s: perm) (#val_s: erased int)\n  requires emp\n  ensures emp\n{ () }"]
    for source in refused:
        assert diagnostics.unchecked(source), source
    for source in accepted:
        assert diagnostics.unchecked(source) is None, (source, diagnostics.unchecked(source))
    print(f"Unchecked F*: {len(refused) + len(accepted)} cases passed")


PLAN_FSTAR = """#!/bin/sh
if [ "$1" = --locate_lib ]; then echo "$FIXTURE_LIBRARY"; exit 0; fi
printf 'ALL_FST_FILES= \\\n'
cat deps.txt
"""
HEADER = "open Pulse\n"
CONTRACT = "fn func_g (x: int)\n  requires emp\n  ensures pure (x > 0)\n"


def exercise_plan(root):
    """What `--plan` trusts: a callee's interface only when a registered kernel proves the same contract against the
    same specification modules; any other generated module is checked, refused if it switches checking off, and must
    come from the translation or the libraries."""
    diagnostics = load_diagnostics()
    fstar = root / "fstar"
    fstar.write_text(PLAN_FSTAR)
    fstar.chmod(0o700)
    (root / "pulse").mkdir()
    (root / "pulse/Pulse.fst").write_text("module Pulse")
    os.environ["FIXTURE_LIBRARY"] = str(root / "library")

    def scenario(name, caller_files, callee_files, deps, registered=True):
        scratch = root / name
        for label, files in (("caller", caller_files), ("callee", callee_files)):
            (scratch / label).mkdir(parents=True)
            for file, text in files.items():
                (scratch / label / file).write_text(text)
        (scratch / "caller/deps.txt").write_text("".join(f"\t{dep} \\\n" for dep in deps) + "\n")
        (scratch / "callee/deps.txt").write_text("\tFunc_g.fst\n")
        rows = ["caller\ta.c\tf"] + (["callee\tb.c\tg"] if registered else [])
        (scratch / "kernels.tsv").write_text("\n".join(rows) + "\n")
        try:
            diagnostics.plan(scratch, str(fstar), str(root / "pulse"), scratch / "cache", 2)
        except ValueError as error:
            return str(error)
        return None

    caller = {"FuncImpl_f.fst": "module FuncImpl_f\nfn func_f () { () }", "Spec.fst": "module Spec\nlet v = 1",
              "Func_g.fsti": "module Func_g\n" + HEADER + CONTRACT}
    callee = {"Func_g.fst": "module Func_g\n" + HEADER + CONTRACT + "{\n  ()\n}", "Spec.fst": "module Spec\nlet v = 1"}
    deps = ["Spec.fst", "Func_g.fsti", "FuncImpl_f.fst"]
    assert scenario("trusted", caller, callee, deps) is None
    assert (root / "trusted/caller/.trust").read_text() == "g callee b.c\n"
    assert (root / "trusted/caller/.dependencies").read_text() == "Spec.fst\n"
    # The caller states a stronger contract than the callee proves.
    stronger = dict(caller, **{"Func_g.fsti": "module Func_g\n" + HEADER + CONTRACT.replace("x > 0", "False")})
    assert "no registered kernel proves" in scenario("stronger", stronger, callee, deps)
    # No kernel proves g any more: the caller cannot go on trusting it.
    assert "no registered kernel proves" in scenario("unregistered", caller, callee, deps, registered=False)
    # An `_include_pulse(Func_g, ...)` module is an implementation the caller does not prove.
    injected = dict(caller, **{"Func_g.fst": "module Func_g\nlet boom () : Lemma False = admit ()"})
    assert "does not prove" in scenario("injected", injected, callee, deps + ["Func_g.fst"])
    # The contract reads a specification module whose text differs from the callee's.
    spec = dict(caller, **{"Func_g.fsti": "module Func_g\n" + HEADER + CONTRACT.replace("x > 0", "x > Spec.v")})
    other = dict(callee, **{"Func_g.fst": callee["Func_g.fst"].replace("x > 0", "x > Spec.v"),
                            "Spec.fst": "module Spec\nlet v = 0"})
    assert "no registered kernel proves" in scenario("spec", spec, other, deps)
    # An interface of a specification module is checked too.
    fsti = dict(caller, **{"Spec.fsti": "module Spec\nassume val boom : unit -> Lemma False"})
    assert "switches checking off" in scenario("fsti", fsti, callee, ["Spec.fsti"] + deps)
    # A module from outside the translation and the libraries, and one that shadows a library module.
    assert "outside the translation" in scenario("outside", caller, callee, ["../elsewhere/Evil.fst"] + deps)
    shadow = dict(caller, **{"Pulse.fst": "module Pulse"})
    assert "named like a library module" in scenario("shadow", shadow, callee, ["Pulse.fst"] + deps)
    print("PAL plan: 8 cases passed")


def exercise_registration(root):
    """Removing the registration of a callee reruns, and fails, a caller whose proof was cached."""
    scripts = root / "scripts"
    scripts.mkdir()
    (root / "pulse").mkdir()
    for name in ("verify-lib.sh", "check-pal-diagnostics.py"):
        shutil.copyfile(ROOT / "scripts" / name, scripts / name)
    (root / "pal").write_text(REGISTRATION_PAL)
    (root / "fstar").write_text(REGISTRATION_FSTAR)
    for name in ("pal", "fstar"):
        (root / name).chmod(0o700)
    launcher = (ROOT / "scripts/verify-pal.sh").read_text()
    start = launcher.index("\n", launcher.index("# femu-registry-begin"))
    end = launcher.index("# femu-registry-end", start)
    env = dict(os.environ, PAL_EXE=str(root / "pal"), PAL_ROOT=str(root), FSTAR_EXE=str(root / "fstar"),
               FEMU_VERIFY_JOBS="1", FEMU_VERIFY_NOCACHE="0")

    def run(registry):
        (scripts / "verify-pal.sh").write_text(launcher[:start] + "\n" + registry + launcher[end:])
        return subprocess.run(["sh", "scripts/verify-pal.sh"], cwd=root, text=True, capture_output=True, env=env)

    both = run("verify_kernel caller a.c f\nverify_kernel callee b.c g\n")
    assert both.returncode == 0, both.stderr
    again = run("verify_kernel caller a.c f\nverify_kernel callee b.c g\n")
    assert again.returncode == 0 and again.stdout.count("CACHED") == 2, again.stdout
    alone = run("verify_kernel caller a.c f\n")
    assert alone.returncode != 0 and "no registered kernel proves" in alone.stderr, (alone.stdout, alone.stderr)
    print("PAL registration: 3 cases passed")


REGISTRATION_PAL = r'''#!/usr/bin/env python3
import sys
from pathlib import Path
out = Path(sys.argv[sys.argv.index("-o") + 1])
contract = "fn func_g (x: int)\n  requires emp\n  ensures pure (x > 0)\n"
(out / "TranslationErrors.fst").write_text("module TranslationErrors\n")
(out / "diagnostics.json").write_text("{}")
if "f" in sys.argv:
    (out / "FuncImpl_f.fst").write_text("module FuncImpl_f\nfn func_f () { () }")
    (out / "Func_g.fsti").write_text("module Func_g\n" + contract)
    (out / "deps.txt").write_text("\tFunc_g.fsti \\\n\tFuncImpl_f.fst\n")
else:
    (out / "Func_g.fst").write_text("module Func_g\n" + contract + "{\n  ()\n}")
    (out / "deps.txt").write_text("\tFunc_g.fst\n")
'''
REGISTRATION_FSTAR = """#!/bin/sh
if [ "$1" = --version ]; then echo fixture; exit 0; fi
if [ "$1" = --locate_lib ]; then echo "$PWD/fstar-library"; exit 0; fi
for arg in "$@"; do
  if [ "$arg" = --dep ]; then printf 'ALL_FST_FILES= \\\n'; cat deps.txt; exit 0; fi
done
"""


if __name__ == "__main__":
    exercise_unchecked()
    with tempfile.TemporaryDirectory() as directory:
        exercise_plan(Path(directory))
    with tempfile.TemporaryDirectory() as directory:
        exercise_registration(Path(directory))
    with tempfile.TemporaryDirectory() as directory:
        exercise(Path(directory))
