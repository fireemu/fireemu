#!/usr/bin/env python3
"""Exercise worktree cache seeding with synthetic completion evidence."""

import csv
import importlib.util
import os
from pathlib import Path
import subprocess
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


def main():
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
        assert [older[1], newer[1]] == ["0", "1"]
        assert action(root, "record", "env-a", older[0], "run.older").returncode == 1
        recovery = action(root, "begin", "run.recovery")
        assert recovery.returncode == 0 and recovery.stdout.split()[1] == "1"
    print("Earlier completion and cache-only recovery rejected")
    with tempfile.TemporaryDirectory(prefix="femu-cbmc-seed-lock-check-") as path:
        check_begin_during_publish(Path(path))
    print("A later begin waits for publication without withdrawing imported evidence")


if __name__ == "__main__":
    main()
