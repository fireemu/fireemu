#!/usr/bin/env python3
"""Exercise worktree cache seeding with synthetic completion evidence."""

import csv
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import shutil
import sys
import tempfile
import time

sys.dont_write_bytecode = True

WORKSPACE = Path(__file__).resolve().parent.parent
HELPER = WORKSPACE / "scripts/cbmc-cache-seed.py"
STAMP = "proof_example@" + "a" * 64 + ".ok"
SUCCESS = b"** 0 of 17 failed (1 iterations)\n"
OTHER_SUCCESS = b"** 0 of 18 failed (1 iterations)\n"


def action(worktree, *arguments):
    return subprocess.run([sys.executable, str(HELPER), *map(str, arguments)], cwd=worktree,
                          capture_output=True, text=True, timeout=20)


def cache(worktree):
    directory = worktree / "build/cbmc-cache"
    directory.mkdir(parents=True)
    return directory


def record(worktree):
    state = action(worktree, "begin", "fixture")
    assert state.returncode == 0, state
    attempt = state.stdout.split()[0]
    assert action(worktree, "record", "env-a", attempt, "fixture").returncode == 0


def check_case(root, environment, evidence, destination, freshness):
    source_tree, target_tree = root / "source", root / "target"
    source, target = cache(source_tree), cache(target_tree)
    marker, imported = source / STAMP, target / STAMP
    marker.write_bytes(SUCCESS)
    record(source_tree)
    if evidence != "Regular":
        marker.unlink()
    if evidence == "Corrupt":
        marker.write_bytes(OTHER_SUCCESS)
    elif evidence == "Symlink":
        (source / "regular-proof").write_bytes(SUCCESS)
        marker.symlink_to("regular-proof")
    elif evidence == "Pipe":
        os.mkfifo(marker)
    if destination == "Existing":
        imported.write_bytes(OTHER_SUCCESS)
        original_inode = imported.stat().st_ino
    if freshness == "Superseded":
        assert action(source_tree, "begin", "fixture").returncode == 0
    identity = "env-a" if environment == "Match" else "env-b"
    before = tuple((p.name, p.lstat().st_ino, p.lstat().st_size) for p in sorted(source.iterdir()))
    result = action(target_tree, "seed", identity, source_tree)
    assert result.returncode == int(environment == "Mismatch" or freshness == "Superseded"), result
    assert before == tuple((p.name, p.lstat().st_ino, p.lstat().st_size) for p in sorted(source.iterdir()))
    if destination == "Existing":
        assert imported.read_bytes() == OTHER_SUCCESS and imported.stat().st_ino == original_inode
    elif environment == "Match" and evidence == "Regular" and freshness == "Latest":
        assert imported.read_bytes() == SUCCESS
        assert imported.stat().st_ino != marker.stat().st_ino
        assert action(target_tree, "seed", "env-a", source_tree).returncode == 0
        assert imported.read_bytes() == SUCCESS
    else:
        assert not imported.exists()


def check_active_and_symlink(root):
    source_tree, target_tree = root / "source", root / "target"
    source, target = cache(source_tree), cache(target_tree)
    (source / STAMP).write_bytes(SUCCESS)
    record(source_tree)
    (source / "run.example").mkdir()
    assert action(target_tree, "seed", "env-a", source_tree).returncode == 1
    assert not (target / STAMP).exists()
    (source / "run.example").rmdir()
    target.rmdir()
    target.symlink_to(source, target_is_directory=True)
    assert action(target_tree, "seed", "env-a", source_tree).returncode == 1
    assert (source / STAMP).read_bytes() == SUCCESS


LOCK_PROBE = """
from pathlib import Path
import importlib.util
import sys

sys.dont_write_bytecode = True
helper_path, source, checkpoint = map(Path, sys.argv[1:])
spec = importlib.util.spec_from_file_location("cbmc_seed_probe", helper_path)
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)
native = helper.fcntl.flock

def observe(fd, flags):
    try:
        native(fd, flags | helper.fcntl.LOCK_NB)
    except BlockingIOError:
        checkpoint.write_text("blocked")
        native(fd, flags)
    else:
        checkpoint.write_text("acquired")

helper.fcntl.flock = observe
with helper.cache_dir(source) as directory:
    helper.begin(directory, "fixture")
"""


def check_begin_during_publish(root):
    source_tree, target_tree = root / "source", root / "target"
    source, target = cache(source_tree), cache(target_tree)
    (source / STAMP).write_bytes(SUCCESS)
    record(source_tree)
    checkpoint = root / "lock-observed"
    spec = importlib.util.spec_from_file_location("cbmc_seed_test", HELPER)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    native = helper.publish
    children = []
    observations = []

    def publish(directory, name, data):
        command = [sys.executable, "-c", LOCK_PROBE, str(HELPER), str(source_tree), str(checkpoint)]
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        children.append(process)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and process.poll() is None:
            if checkpoint.exists() and (result := checkpoint.read_text()):
                observations.append(result)
                break
            time.sleep(0.01)
        if not observations and checkpoint.exists():
            observations.append(checkpoint.read_text())
        return native(directory, name, data)

    helper.publish = publish
    try:
        with helper.cache_dir(source_tree) as source_dir, helper.cache_dir(target_tree) as target_dir:
            helper.seed(source_dir, target_dir, "env-a")
    finally:
        for child in children:
            stdout, stderr = child.communicate(timeout=5)
            assert child.returncode == 0, (stdout, stderr)
    assert observations == ["blocked"], observations
    assert (target / STAMP).read_bytes() == SUCCESS
    assert action(target_tree, "seed", "env-a", source_tree).returncode == 1
    assert (target / STAMP).read_bytes() == SUCCESS


def check_interrupted(root):
    directory = cache(root)
    recorded, changed, unrecorded = (f"proof_{name}@{'a' * 64}.ok" for name in ("recorded", "changed", "unrecorded"))
    assert action(root, "begin", "run.first").stdout.split()[1] == "0"
    (directory / recorded).write_bytes(SUCCESS)
    # Nothing was ever completed here, so nothing counts.
    assert action(root, "begin", "run.second").stdout.split()[1] == "1"
    (directory / changed).write_bytes(SUCCESS)
    attempt = action(root, "begin", "run.third").stdout.split()[0]
    assert action(root, "record", "env-a", attempt, "run.third").returncode == 0
    assert action(root, "begin", "run.interrupted").stdout.split()[1] == "0"
    (directory / unrecorded).write_bytes(SUCCESS)
    (directory / changed).write_bytes(OTHER_SUCCESS)
    assert action(root, "begin", "run.next").stdout.split()[1] == "2"
    assert (directory / "seed-recorded").read_text() == recorded + "\n"
    # The shell side reuses exactly the listed stamps.
    script = """
set -eu
. scripts/verify-lib.sh
FEMU_LAYER=test FEMU_NO_CACHE=0 FEMU_SCRIPT_ID=x FEMU_CACHE_DIR=$1 FEMU_SCRATCH=$1 FEMU_TRUSTED_STAMPS=$1/list
for label in listed other; do
  stamp="$label@$(printf '%s\\n%s\\n' key x | femu_sha256_stdin).ok"
  echo ok >"$1/$stamp"
  [ "$label" = other ] || echo "$stamp" >"$1/list"
done
femu_run_job 1 listed key false
femu_run_job 2 other key false
cat "$1/001.rc" "$1/002.rc"
"""
    work = root / "jobs"
    work.mkdir()
    result = subprocess.run(["sh", "-c", script, "sh", str(work)], cwd=WORKSPACE, capture_output=True, text=True)
    assert result.returncode == 0 and result.stdout.split() == ["0", "1"], result


def check_abandoned(root):
    """A crash leaves a run directory behind. It must not void every later run, but a live or unknown owner counts."""
    source_tree, target_tree = root / "source", root / "target"
    directory, target = cache(source_tree), cache(target_tree)
    proofs = {f"proof_by_cbmc@{'a' * 64}.ok": SUCCESS, f"proof_by_tmc@{'b' * 64}.ok": b"PASS proof_by_tmc (bounded, unwind=8)\n",
              f"proof_again@{'c' * 64}.ok": b"HIT proof_again (bounded, unwind=26)\n", f"main@{'d' * 64}.ok": b"PASS main (bounded, unwind=5)\n"}
    refused = {f"proof_failed@{'e' * 64}.ok": b"FAIL proof_failed (bounded, unwind=8)\n",
               f"proof_other@{'f' * 64}.ok": b"PASS proof_by_tmc (bounded, unwind=8)\n",
               f"proof_main@{'0' * 64}.ok": b"HIT main (bounded, unwind=5)\n"}
    for name, text in (proofs | refused).items():
        (directory / name).write_bytes(text)
    left = directory / "run.left"
    left.mkdir()
    owner = left / "owner"

    def check(active):
        state = action(source_tree, "begin", "run.mine").stdout.split()
        if active:
            assert state[1] == "1", state
        assert action(source_tree, "record", "env-a", state[0], "run.mine").returncode == int(active)
        if not active:
            assert set(json.loads((directory / "seed-manifest.json").read_text())["stamps"]) == set(proofs)
            assert action(source_tree, "begin", "run.mine").stdout.split()[1] == "0"
            again = action(source_tree, "begin", "run.mine").stdout.split()
            assert again[1] == "2"
            assert set((directory / "seed-recorded").read_text().split()) == set(proofs)
            assert action(source_tree, "record", "env-a", again[0], "run.mine").returncode == 0
        seeded = action(target_tree, "seed", "env-a", source_tree)
        assert seeded.returncode == int(active), seeded

    check(True)
    owner.write_text("")
    check(True)
    # The verifier is killed while one of its proofs still runs.
    script = 'exec 9>"$1"; python3 "$2" hold 9; sleep 60 & echo $!; kill -9 $$'
    process = subprocess.Popen(["sh", "-c", script, "sh", str(owner), str(HELPER)], stdout=subprocess.PIPE, text=True)
    proof = int(process.stdout.readline())
    try:
        assert process.wait(timeout=10) == -9
        assert owner.read_text() == "held\n"
        check(True)
        assert not list(target.glob("*.ok"))
    finally:
        os.kill(proof, 15)
    process.stdout.read()  # ends when the proof has closed its output
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and subprocess.run(["ps", "-p", str(proof)], capture_output=True).returncode == 0:
        time.sleep(0.01)
    check(False)
    assert {path.name for path in target.glob("*.ok")} == set(proofs)


def check_registry(root):
    """Exercise the production registries without running or caching a proof."""
    scripts = root / "scripts"
    scripts.mkdir()
    launcher = scripts / "verify-cbmc.sh"
    makefile = root / "Makefile"
    source = root / "verification/cbmc/verify_http1_framing.c"
    source.parent.mkdir(parents=True)
    shutil.copytree(WORKSPACE / "verification/cbmc", source.parent, dirs_exist_ok=True)
    for file in (launcher, makefile, scripts / "check-cbmc-sources.py", root / "verification/unproved-c.tsv"):
        shutil.copyfile(WORKSPACE / file.relative_to(root), file)
    original = launcher.read_text()
    rules = makefile.read_text()

    def verify(*command, only="", valid=False):
        result = subprocess.run(command or ["sh", str(launcher), "--check-registry"], cwd=root,
                                capture_output=True, text=True, timeout=10, env=dict(os.environ, FEMU_CBMC_ONLY=only))
        assert (result.returncode == 0) == valid, result
        if not valid:
            assert ("verify-all requires" if "scripts/verify-all.sh" in command else "[cbmc-parity]") in result.stderr, result

    verify(only="proof_fs_charge_usage", valid=True)
    verify(only="proof_functions_outbox_stage_commit", valid=True)
    verify(only="proof_fs_charge_usage,proof_missing")
    verify(only=",,,")
    extra = source.parent / "extra.c"
    extra.write_text("void proof_unregistered(int x) {}")
    verify()
    extra.unlink()
    other = source.parent / "verify_cel_values.c"
    saved = other.read_text()
    other.write_text(saved.replace("proof_cel_values(", "proof_unknown("))
    verify()
    other.write_text(saved)
    launcher.write_text(original.replace("http1_parameters_valid.0:2", "http1_parameters_valid.0:3"))
    verify()
    launcher.write_text("".join(line for line in original.splitlines(True) if " proof_transfer_parameters " not in line))
    makefile.write_text(rules.replace(" proof_transfer_parameters:8", ""))
    verify()
    launcher.write_text(original)
    makefile.write_text(rules)
    verify("make", "verify-http1-framing", "HTTP1_FRAMING_PROOFS=")
    verify("make", "verify-http1-framing", "HTTP1_FRAMING_STUBS=")
    # Stop before the first build, even if the guard regresses.
    aggregate = (WORKSPACE / "scripts/verify-all.sh").read_text().split("\nmkdir -p build", 1)[0]
    (scripts / "verify-all.sh").write_text(aggregate + "\nexit 0\n")
    verify("sh", "scripts/verify-all.sh", only="proof_content_length")


def check_solver_selection(root):
    """A fixed SMT proof must keep its own solver even with an explicit SAT override."""
    scripts = root / "scripts"
    scripts.mkdir()
    for name in ("cbmc-cache-seed.py", "verify-lib.sh", "check-cbmc-sources.py"):
        (scripts / name).write_bytes((WORKSPACE / "scripts" / name).read_bytes())
    launcher = (WORKSPACE / "scripts/verify-cbmc.sh").read_text()
    start = launcher.index("\n", launcher.index("# femu-registry-begin")) + 1
    stop = launcher.index("# femu-registry-end", start)
    source = root / "verification/cbmc/verify_http1_framing.c"
    source.parent.mkdir(parents=True)
    header = source.with_suffix(".h")
    header.write_text("#define INPUT 1\n")
    source.write_text('#ifdef __CPROVER__\n#include "verify_http1_framing.h"\nvoid proof_sat(void) { int x = 1 + INPUT; }\n#endif\n')
    (root / "Makefile").write_text("list-http1-framing:\n\t@echo proof_sat --unwind 2\n")
    registry = ('harness verification/cbmc/verify_http1_framing.c proof_sat 0 "" "--unwind 2"\n'
                'harness verification/cbmc/input.c proof_smt 0 "" "--z3"\n')
    (scripts / "verify-cbmc.sh").write_text(launcher[:start] + registry + launcher[stop:])
    (source.parent / "input.c").write_text("void proof_smt(void) {}\n")
    for name in ("cadical", "z3", "cbmc"):
        program = root / name
        program.write_text("""#!/bin/sh
if [ "$1" = --version ]; then echo fixture; exit 0; fi
echo "$@" >> invocations
echo '** 0 of 1 failed (1 iterations)'
""")
        program.chmod(0o755)
    env = dict(os.environ, PATH=str(root) + os.pathsep + os.environ["PATH"],
               CBMC_EXE=str(root / "cbmc"), FEMU_VERIFY_NOCACHE="0", FEMU_VERIFY_JOBS="1",
               FEMU_MODEL_CHECKER="cbmc", FEMU_CBMC_ONLY="", FEMU_CBMC_SOLVER="cadical", FEMU_CBMC_SEED_FROM="")
    log = root / "invocations"

    def run():
        log.write_text("")
        result = subprocess.run(["sh", "scripts/verify-cbmc.sh"], cwd=root, env=env, capture_output=True, text=True)
        assert result.returncode == 0, result
        return [line.split() for line in log.read_text().splitlines()]

    def check(expected):
        calls = run()
        assert len(calls) == len(expected), (calls, expected)
        for name in expected:
            args, = (args for args in calls if name in args)
            assert ("--z3" in args) == (name == "proof_smt"), args
            assert ("--external-sat-solver" in args) == (name == "proof_sat"), args

    check(["proof_sat", "proof_smt"])
    check([])
    source.write_text(source.read_text().replace("x = 1", "x = 2"))
    check(["proof_sat"])
    check([])
    header.write_text("#define INPUT 2\n")
    check(["proof_sat"])
    check([])
    with (root / "z3").open("a") as output:
        output.write("# changed solver with the same version\n")
    check(["proof_smt"])

    # While tmc runs the SAT proof, its run directory must count as active.
    state = root / "state"
    tmc = root / "tmc"
    tmc.write_text(f"""#!/bin/sh
if [ "$1" = --version ]; then echo fixture; exit 0; fi
for proof; do :; done
echo "$@" >> invocations
"{sys.executable}" scripts/cbmc-cache-seed.py begin run.other >> state
echo "PASS $proof (bounded, unwind=8)"
""")
    tmc.chmod(0o755)
    env.update(FEMU_MODEL_CHECKER="auto", TMC_EXE=str(tmc))

    def check_tmc(expected, states=None):
        state.write_text("")
        calls = run()
        assert [args[-1] for args in calls if "--engine" in args] == expected, calls
        assert [line.split()[1] for line in state.read_text().splitlines()] == ["1"] * (len(expected) if states is None else states), state.read_text()

    check_tmc(["proof_sat"])
    intrusion = next(line for line in tmc.read_text().splitlines(True) if "begin run.other" in line)
    tmc.write_text(tmc.read_text().replace(intrusion, "cat build/cbmc-cache/run.*/owner >> owners\n"))
    check_tmc(["proof_sat"], states=0)
    assert set((root / "owners").read_text().split()) == {"held"}
    check_tmc([])
    # A changed checker of the same version proves everything again.
    with tmc.open("a") as output:
        output.write("# changed\n")
    check_tmc(["proof_sat"], states=0)

    # A successful tmc result must never hide a check that only CBMC can run.
    options = {
        "proof_float": "--float-overflow-check",
        "proof_nan": "--nan-check",
        "proof_both": "--float-overflow-check --nan-check",
        "proof_leak": "--memory-leak-check --unwind 5",
        "proof_loop": "--unwind 9 --unwindset loop.0:21",
        "proof_other": "--unsigned-overflow-check --conversion-check",
        "proof_supported": "--drop-unused-functions --slice-formula --object-bits 12 --unsigned-overflow-check --unwind 11",
    }
    common = {"--bounds-check", "--pointer-check", "--signed-overflow-check", "--div-by-zero-check",
              "--unwinding-assertions", "--malloc-may-fail", "--malloc-fail-null"}
    env["FEMU_CBMC_ONLY"] = ",".join([*options, "proof_smt"])

    def check_options(checker, expected, independent=None):
        extra = "".join(f'harness verification/cbmc/input.c {name} 0 "" "{flags}"\n' for name, flags in options.items())
        (scripts / "verify-cbmc.sh").write_text(launcher[:start] + registry + extra + launcher[stop:])
        env["FEMU_MODEL_CHECKER"] = checker
        calls = run()
        assert len(calls) == len(expected), (calls, expected)
        for name in expected:
            args, = (args for args in calls if name in args)
            if name == independent:
                assert args[:2] == ["--engine", "independent"], args
                assert args[args.index("--unwind") + 1] == "11", args
                assert args[args.index("--object-bits") + 1] == "12", args
                assert "--unsigned-overflow-check" in args, args
            else:
                flags = options.get(name, "--z3").split()
                assert args[-len(flags) - 3:] == flags + ["--function", name, "verification/cbmc/input.c"], args
                assert common.issubset(args), args
                assert ("--external-sat-solver" in args) == (name != "proof_smt"), args

    proofs = [*options, "proof_smt"]
    (source.parent / "input.c").write_text("".join(f"void {fn}(void) {{}}\n" for fn in proofs))
    check_options("tmc", proofs, independent="proof_supported")
    check_options("cbmc", proofs)
    check_options("auto", proofs, independent="proof_supported")
    # Changing only one proof's options must invalidate its earlier success.
    options["proof_supported"] += " --nan-check"
    check_options("auto", ["proof_supported"])

    # A new common check must also reach CBMC, even on a proof with no extra checks.
    script = scripts / "verify-cbmc.sh"
    script.write_text(script.read_text().replace('COMMON_FLAGS="', 'COMMON_FLAGS="--nan-check ', 1))
    env["FEMU_CBMC_ONLY"] = "proof_sat"
    args, = run()
    assert "--nan-check" in args and "--function" in args, args


def main():
    if not __debug__:
        sys.exit("These tests require assertions")
    with tempfile.TemporaryDirectory(prefix="femu-cbmc-registry-") as path:
        check_registry(Path(path))
    print("CBMC registry checks passed")
    with tempfile.TemporaryDirectory(prefix="femu-cbmc-solver-check-") as path:
        check_solver_selection(Path(path))
    print("Checker selection, proof options and solver cache isolation passed")
    with (WORKSPACE / "verification/pict/cbmc-cache-seed.tsv").open() as cases:
        for row in csv.DictReader(cases, delimiter="\t"):
            inputs = row["Environment"], row["Evidence"], row["Destination"], row["Freshness"]
            with tempfile.TemporaryDirectory(prefix="femu-cbmc-seed-check-") as path:
                check_case(Path(path), *inputs)
            print(*inputs, "passed")
    with tempfile.TemporaryDirectory(prefix="femu-cbmc-seed-path-check-") as path:
        check_active_and_symlink(Path(path))
    print("Active source and symlink destination rejected")
    with tempfile.TemporaryDirectory(prefix="femu-cbmc-seed-attempt-check-") as path:
        root = Path(path)
        directory = cache(root)
        (directory / STAMP).write_bytes(SUCCESS)
        record(root)
        older = action(root, "begin", "run.older").stdout.split()
        newer = action(root, "begin", "run.newer").stdout.split()
        assert [older[1], newer[1]] == ["0", "2"]
        assert action(root, "record", "env-a", older[0], "run.older").returncode == 1
        recovery = action(root, "begin", "run.recovery")
        assert recovery.returncode == 0 and recovery.stdout.split()[1] == "2"
    print("Earlier completion rejected")
    with tempfile.TemporaryDirectory(prefix="femu-cbmc-interrupted-check-") as path:
        check_interrupted(Path(path))
    print("After an interruption only unchanged stamps of the last completed attempt count")
    with tempfile.TemporaryDirectory(prefix="femu-cbmc-abandoned-check-") as path:
        check_abandoned(Path(path))
    print("A run left by a crash is ignored, a live or unknown owner is not; tmc proofs are recorded too")
    with tempfile.TemporaryDirectory(prefix="femu-cbmc-seed-lock-check-") as path:
        check_begin_during_publish(Path(path))
    print("A later begin waits for publication without withdrawing imported evidence")


if __name__ == "__main__":
    main()
