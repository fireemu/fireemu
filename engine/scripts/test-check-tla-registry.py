#!/usr/bin/env python3
"""The registry lint of check-tla-registry.py, and the shards of verify-tla.sh on a stub TLC."""

import importlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
lint = importlib.import_module("check-tla-registry")
SCRIPT = (lint.ROOT / lint.REGISTRY).read_text()
LIGHT = '"$TLC_WORKERS_LIGHT"'


def registry(*entries):
    return "\n".join([lint.BEGIN + ": note", *entries, lint.END, ""])


GOOD = registry(f"schedule_tlc Top {LIGHT}", "schedule_tlc_violation Top broken Safe",
                "for name in Left \\", "            Right; do", f'  schedule_tlc "$name" {LIGHT}', "done",
                "# schedule_tlc Commented 2")
FILES = {"Top.tla", "Top.cfg", "Top.broken.cfg", "Left.tla", "Left.cfg", "Right.tla", "Right.cfg"}


class Registry(unittest.TestCase):
    def refused(self, needle, script=GOOD, files=FILES, helpers=None):
        problems = lint.check(script, files, helpers or {})
        self.assertTrue(any(needle in problem for problem in problems), problems)

    def test_a_complete_registry_passes(self):
        self.assertEqual(lint.check(GOOD, FILES, {}), [])
        self.assertEqual(lint.check(GOOD, FILES | {"Common.tla"}, {"Common": "operators only"}), [])

    def test_an_unregistered_module_or_configuration_is_refused(self):
        self.refused("Dummy.tla: not registered", files=FILES | {"Dummy.tla"})
        self.refused("Commented.tla: not registered", files=FILES | {"Commented.tla"})
        self.refused("Top.other.cfg: no entry", files=FILES | {"Top.other.cfg"})
        self.refused("sub/Deep.tla: verify-tla.sh reads no subdirectory", files=FILES | {"sub/Deep.tla"})

    def test_a_module_whose_variants_alone_are_registered_is_refused(self):
        self.refused("Top.tla: not registered", registry("schedule_tlc_violation Top broken Safe"),
                     {"Top.tla", "Top.broken.cfg"})

    def test_a_registration_without_its_files_is_refused(self):
        self.refused("Left.cfg is missing", files=FILES - {"Left.cfg"})
        self.refused("Left.tla is missing", files=FILES - {"Left.tla"})

    def test_an_entry_that_may_not_run_is_refused(self):
        entry = f"schedule_tlc Top {LIGHT}"
        for lines in (("if false; then", entry, "fi"), (f"false && {entry}",), (f"{entry} || true",), ("exit 0", entry),
                      ("schedule_tlc_violation Top broken",)):
            with self.subTest(lines=lines):
                self.refused("not a plain registration", registry(*lines))
        self.refused("outside the registry", GOOD + entry + "\n")
        self.refused("registered twice", registry(entry, entry))
        self.refused("expected one", GOOD + GOOD)
        self.refused("expected one", entry)

    def test_a_stale_helper_is_refused(self):
        self.refused("HELPERS: verification/tla/Gone.tla is missing", helpers={"Gone": "operators only"})
        self.refused("HELPERS: Top has a configuration", helpers={"Top": "operators only"})

    def test_a_dummy_module_fails_the_command(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "scripts").mkdir()
            (root / lint.MODELS).mkdir(parents=True)
            shutil.copy(lint.__file__, root / "scripts")
            (root / lint.REGISTRY).write_text(GOOD)
            for name in FILES:
                (root / lint.MODELS / name).write_text("")
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)

            def run():
                return subprocess.run([sys.executable, "-B", "scripts/check-tla-registry.py"], cwd=root, text=True,
                                      capture_output=True)

            self.assertEqual(run().returncode, 0, run().stderr)
            (root / lint.MODELS / "Dummy.tla").write_text("---- MODULE Dummy ----\n====\n")
            self.assertEqual(run().returncode, 1)
            self.assertIn("Dummy.tla: not registered", run().stderr)


class Shards(unittest.TestCase):
    """verify-tla.sh itself, with a registry of five entries and a TLC that only records what it was asked to check."""

    ENTRIES = 5

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "scripts").mkdir()
        shutil.copy(lint.ROOT / "scripts/verify-lib.sh", self.root / "scripts")
        start = SCRIPT.index("\n", SCRIPT.index(lint.BEGIN)) + 1
        entries = "".join(f"schedule_tlc M{i} {LIGHT}\n" for i in range(self.ENTRIES))
        (self.root / lint.REGISTRY).write_text(SCRIPT[:start] + entries + SCRIPT[SCRIPT.index(lint.END):])
        self.stub = self.root / "tlc"
        self.stub.write_text('#!/bin/sh\necho "$@" >> calls\necho "Model checking completed. No error has been found."\n'
                             'echo "1 states generated, 1 distinct states found"\n')
        self.stub.chmod(0o755)

    def run_shard(self, shard):
        calls = self.root / "calls"
        calls.unlink(missing_ok=True)
        env = os.environ | {"TLA2TOOLS_EXE": str(self.stub), "FEMU_TLA_CACHE_DIR": "", "FEMU_VERIFY_JOBS": "1"}
        env.pop("FEMU_TLA_SHARD", None)
        if shard is not None:
            env["FEMU_TLA_SHARD"] = shard
        result = subprocess.run(["sh", lint.REGISTRY], cwd=self.root, env=env, text=True, capture_output=True)
        lines = calls.read_text().splitlines() if calls.exists() else []
        return result, [line.rsplit("/", 1)[1].removesuffix(".tla") for line in lines]

    def test_the_shards_check_every_entry_once(self):
        every = [f"M{i}" for i in range(self.ENTRIES)]
        result, checked = self.run_shard(None)
        self.assertEqual((result.returncode, sorted(checked)), (0, every), result.stderr)
        for total in (1, 2, 3, 5):
            union = []
            for shard in range(1, total + 1):
                result, checked = self.run_shard(f"{shard}/{total}")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(checked)
                union += checked
            self.assertEqual(sorted(union), every, total)

    def test_a_shard_without_entries_or_a_malformed_one_fails(self):
        for shard, code in (("6/6", 1), ("0/2", 2), ("3/2", 2), ("1", 2), ("1/", 2), ("/2", 2), ("1/2/2", 2),
                            ("a/2", 2), ("08/9", 2), ("1/100", 2)):
            with self.subTest(shard=shard):
                result, checked = self.run_shard(shard)
                self.assertEqual((result.returncode, checked), (code, []), result.stderr)


if __name__ == "__main__":
    unittest.main()
