#!/usr/bin/env python3
"""Test the PAL job's F* command lines and failure propagation in isolation."""

import csv
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

LAUNCHER = Path(__file__).with_name("verify-pal.sh").read_text()
START = LAUNCHER.index("\nrun_kernel() {")
JOB = LAUNCHER[START:LAUNCHER.index("\n}", START) + 2]
FLAGS = next(line for line in LAUNCHER.splitlines() if line.startswith("FSTAR_FLAGS="))

# Record each argument, including paths with spaces. Simulate a verifier that reports only the interface of an implementation.
VERIFIER = r"""#!/bin/sh
set -eu
printf 'CALL\n' >> calls
printf '%s\n' "$@" >> calls
for arg do
  case "$arg" in
    *.fst|*.fsti)
      name=${arg##*/}
      if [ "$name" = "$FAIL" ]; then
        echo "* Error 19 at $name" >&2
        exit 1
      fi
      if [ "$name" = "$SKIP" ]; then
        if [ "$IFACE" = yes ]; then echo "Verified i'face (or impl+i'face): ${name%.fst}"; fi
      else
        echo "Verified module: ${name%.fst}"
      fi ;;
  esac
done
"""

CASES = [
    ("Primary", "Empty", "None", "Cold", "Never"),
    ("Impl", "One", "First", "Warm", "Never"),
    ("Both", "Multiple", "First", "Disabled", "Never"),
    ("Both", "Empty", "None", "Cold", "Second"),
    ("Primary", "Multiple", "None", "Warm", "Dep"),
    ("Impl", "One", "None", "Disabled", "First"),
    ("Primary", "Empty", "First", "Cold", "Middle"),
    ("Both", "Multiple", "None", "Warm", "Last"),
    ("Primary", "Empty", "None", "Warm", "Silent"),
    ("Impl", "One", "First", "Warm", "OnlyInterface"),
    ("Missing", "Empty", "None", "Cold", "Never"),
    ("Primary", "Multiple", "All", "Warm", "Never"),
    ("Impl", "Empty", "ExceptLast", "Disabled", "Never"),
]


def exercise(root, forms, dependencies, interface, cache, failure):
    out = root / "scratch space" / "sample"
    out.mkdir(parents=True)
    modules = ["Func_a.fst", "Func_b.fst", "Func_c.fst"]
    if forms == "Impl":
        modules[1] = "FuncImpl_b.fst"
    elif forms == "Both":
        modules.insert(2, "FuncImpl_b.fst")
    elif forms == "Missing":
        modules.remove("Func_b.fst")
    deps = {"Empty": [], "One": ["Spec.fst"], "Multiple": ["Data.fsti", "Data.fst", "Spec.fst"]}[dependencies]
    (out / ".dependencies").write_text("".join(name + "\n" for name in deps))
    for name in deps + modules + ["Func_outside.fst", "FuncImpl_outside.fst", "Func_outside.fsti"]:
        (out / name).touch()
    if forms == "Impl":
        (out / "Func_b.fsti").touch()
    isolated = {"None": [], "First": modules[:1], "All": modules, "ExceptLast": modules[:-1]}[interface]
    for name in isolated:
        (out / (name + "i")).touch()
    bad = {"First": modules[0], "Middle": modules[1], "Last": modules[-1], "Second": "FuncImpl_b.fst",
           "Dep": "Spec.fst"}.get(failure, "")
    silent = modules[-1] if failure in ("Silent", "OnlyInterface") else ""
    mod_cache = out.parent / "checked_sample" if cache == "Disabled" else root / "cache" / "fstar_sample"
    if cache == "Warm":
        mod_cache.mkdir(parents=True)
        for name in modules:
            (mod_cache / (name + ".checked")).write_text("previous run")
    (root / "calls").touch()
    verifier = root / "fake fstar"
    verifier.write_text(VERIFIER)
    verifier.chmod(0o700)
    env = dict(os.environ, FEMU_SCRATCH=str(out.parent), FEMU_CACHE_DIR=str(root / "cache"),
               FEMU_NO_CACHE=str(int(cache == "Disabled")), fstar=str(verifier), pal_root=str(root),
               FAIL=bad, SKIP=silent, IFACE="yes" if failure == "OnlyInterface" else "no")
    result = subprocess.run(["sh", "-eu", "-c", FLAGS + JOB + '\nrun_kernel sample a b c\n'],
                            cwd=root, env=env, capture_output=True, text=True)
    good = forms != "Missing" and failure == "Never"
    context = (forms, dependencies, interface, cache, failure, result.returncode, result.stdout, result.stderr)
    assert (result.returncode == 0) == good, context
    assert ("pal-summary: 3 kernels" in result.stdout.splitlines()) == good, context
    if bad:
        assert "* Error 19 at " + bad in result.stderr + result.stdout, context
    if silent:
        assert "F* did not report checking " + silent in result.stderr, context
    if forms == "Missing":
        assert "no generated .fst found for function 'b'" in result.stderr, context
        return
    calls = []
    for line in (root / "calls").read_text().splitlines():
        if line == "CALL":
            calls.append([])
        else:
            calls[-1].append(line)
    separate = deps + isolated
    batches = [[name] for name in separate]
    if len(modules) != len(isolated):
        batches.append(modules[len(isolated):])
    if bad in separate:
        batches = batches[:separate.index(bad) + 1]
    assert len(calls) == len(batches), (context, calls, batches)
    for args, group in zip(calls, batches):
        expected = ["--report_assumes", "error", "--z3rlimit", "40", "--warn_error", "-241-247-271-288",
                    "--include", str(root / "pulse"), "--include", str(out),
                    "--cache_checked_modules", "--cache_dir", str(mod_cache)]
        if len(group) > 1:
            expected += ["--ext", "fly_deps=false"]
        assert args == expected + [str(out / name) for name in group], (context, args, group)


def exercise_fstar(root):
    """Recheck a dependency after a cache hit and retain the abstraction of its interface."""
    fstar = shutil.which(os.environ.get("FSTAR_EXE") or "fstar.exe")
    if not fstar and not os.environ.get("FSTAR_EXE"):
        fstar = shutil.which(str(Path.home() / ".local/bin/fstar.exe"))
    if not fstar:
        print("PAL batch with F* skipped because the verifier is unavailable")
        return
    out = root / "sample"
    out.mkdir()
    (root / "pulse").mkdir()
    env = dict(os.environ, FEMU_SCRATCH=str(root), FEMU_CACHE_DIR=str(root / "cache"), FEMU_NO_CACHE="0",
               fstar=str(Path(fstar).resolve()), pal_root=str(root))

    def verify(error=None):
        result = subprocess.run(["sh", "-eu", "-c", FLAGS + JOB + '\nrun_kernel sample caller helper tail\n'],
                                cwd=root, env=env, capture_output=True, text=True)
        messages = result.stdout + result.stderr
        assert (result.returncode == 0) == (error is None), messages
        assert ("pal-summary: 3 kernels" in messages) == (error is None), messages
        if error is not None:
            assert "* Error 19" in messages and error in messages, messages

    # F* must verify the helper even if the caller appears first on the command line and loads the helper as a dependency.
    helper = out / "Func_helper.fst"
    caller = out / "Func_caller.fst"
    dependency = out / "Spec.fst"
    (out / ".dependencies").write_text("Spec.fst\n")
    (out / "FuncImpl_tail.fst").write_text("module FuncImpl_tail\nlet value = 2\n")
    dependency.write_text("module Spec\nlet limit : nat = 2\n")
    helper.write_text("module Func_helper\nlet value : nat = 1\n")
    caller.write_text("module Func_caller\nlet result = Func_helper.value + Spec.limit\n")
    verify()
    verify()
    false_claim = "let impossible () : Lemma (3 == 4) = ()\n"
    for target in (helper, dependency):
        good = target.read_text()
        target.write_text(good + false_claim)
        verify(target.name)
        target.write_text(good)
    (out / "Func_helper.fsti").write_text("module Func_helper\nval value : nat\n")
    verify()
    caller.write_text(caller.read_text() + "let hidden () : Lemma (Func_helper.value == 1) = ()\n")
    verify(caller.name)
    print("PAL batch with F* passed the cache, dependency and interface checks")


def main():
    if len(sys.argv) > 1:
        with Path(sys.argv[1]).open() as stream:
            cases = list(csv.reader(stream, delimiter="\t"))[1:]
    else:
        cases = CASES
    assert cases
    for case in cases:
        with tempfile.TemporaryDirectory() as directory:
            exercise(Path(directory), *case)
    print(f"PAL batch verification passed {len(cases)} cases")
    with tempfile.TemporaryDirectory() as directory:
        exercise_fstar(Path(directory))


if __name__ == "__main__":
    main()
