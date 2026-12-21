#!/usr/bin/env python3
"""Exercise the C coverage report without compiling the emulator."""

import csv
import importlib
import os
import subprocess
import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

measure = importlib.import_module("measure-c-exercises")
ROOT = Path(__file__).resolve().parent.parent
PICT = ROOT / "verification/pict/c-exercises.tsv"


class ExerciseTests(unittest.TestCase):
    def test_inventory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            legacy = root / "unproved-c-legacy.txt"
            entries = root / "unproved-c.tsv"
            legacy.write_text("# Legacy\n\nnative/a.c\tread\n")
            entries.write_text("# Reason\ntools/b.inc\tread write\talloc: two source buffers\n")
            self.assertEqual(measure.inventory(root), {
                ("native/a.c", "read"): "legacy",
                ("tools/b.inc", "read"): "exception",
                ("tools/b.inc", "write"): "exception",
            })
            for bad in ("native/a.c\tread\tduplicate", "native/a.c\t\tno function", "no fields",
                        "native/a.c\tmissing_reason", "\tfoo\tmissing path"):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    entries.write_text(bad)
                    measure.inventory(root)
            entries.write_text("")
            for bad in ("a.h\ta b", "\ta", "a.h\ta\textra"):
                with self.subTest(legacy=bad), self.assertRaisesRegex(ValueError, "unproved-c-legacy.txt:2:"):
                    legacy.write_text("# First line\n" + bad)
                    measure.inventory(root)

    def test_pict(self):
        key = ("native/a.inc", "start")
        with PICT.open() as table:
            cases = list(csv.DictReader(table, delimiter="\t"))
        self.assertTrue(cases)
        for case in cases:
            with self.subTest(case=case):
                kind = case["Inventory"].lower()
                source = "tools/a.inc" if case["Match"] == "OtherFile" else key[0]
                if case["Path"] == "Absolute":
                    source = str(ROOT / source)
                symbol = "stop" if case["Match"] == "OtherFunction" else key[1]
                if case["Symbol"] == "Static":
                    symbol = "driver.c:" + symbol
                known = set()
                hits = {}
                expected = []
                for binary in ("Test", "CLI"):
                    state = case[binary]
                    if state == "Absent":
                        continue
                    # The probe itself always runs start. Only the separate measured profile is evidence.
                    records = f"SF:{source}\nFNDA:1,{symbol}\nend_of_record\n"
                    mapping = measure.symbols(records, ROOT)
                    known.update(mapping.values())
                    count = {"Zero": 0, "Once": 1, "Many": 32}[state]
                    covered = (symbol + "\n") if count else ""
                    hits[binary] = measure.covered(covered, mapping)
                    if count and case["Match"] == "Exact":
                        expected.append(binary)
                status = "unmapped"
                if case["Match"] == "Exact" and hits:
                    status = "executed" if expected else "unreached"
                self.assertEqual(list(measure.rows({key: kind}, known, hits)),
                                 [(*key, kind, status, " ".join(sorted(expected)))])

    def test_includes_and_static_names(self):
        data = "SF:native/api.h\nFN:1,a.c:leaf\nFNDA:0,a.c:leaf\nFNDA:0,b.c:leaf\nend_of_record\n"
        data += "SF:tools/api.h\nFNDA:0,c.c:leaf\nend_of_record\n"
        mapping = measure.symbols(data, ROOT)
        self.assertEqual(measure.covered("a.c:leaf\nb.c:leaf\n", mapping), {("native/api.h", "leaf")})
        self.assertEqual(measure.covered("c.c:leaf\n", mapping), {("tools/api.h", "leaf")})
        self.assertEqual(measure.symbols("SF:x\nFNDA:1,a:b.c:leaf\nend_of_record\n", ROOT),
                         {"a:b.c:leaf": ("x", "leaf")})
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            measure.symbols(data.replace("c.c:leaf", "b.c:leaf"), ROOT)
        with self.assertRaisesRegex(ValueError, "unmapped"):
            measure.covered("leaf\n", mapping)

    def test_bad_mappings(self):
        for data in ("", "FNDA:0,foo\n", "SF:native/a.c\nFNDA:x,foo\nend_of_record\n",
                     "SF:native/a.c\nFNDA:1,foo\n", "SF:native/a.c\nFNDA:1,\nend_of_record\n",
                     "SF:\nFNDA:1,foo\nend_of_record\n", "SF:a.c\nSF:b.c\nFNDA:1,foo\nend_of_record\n"):
            with self.subTest(data=data), self.assertRaisesRegex(ValueError, "LCOV"):
                measure.symbols(data, ROOT)

    def test_required_binary_and_profile_integrity(self):
        test = ("test/test_main.c", "main")
        cli = ("tools/femu_cli.c", "main")
        catalog = {"1.profraw": ("test_main", {"main": test}),
                   "2.profraw": ("femu_cli", {"main": cli})}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(ValueError, "test_main"):
                measure.group_hits(root, catalog, "test_main", Path.read_text)
            (root / "1.profraw").write_text("main\n")
            self.assertEqual(measure.group_hits(root, catalog, "test_main", Path.read_text),
                             {"test_main": {test}})
            with self.assertRaisesRegex(ValueError, "femu_cli"):
                measure.group_hits(root, catalog, "femu_cli", Path.read_text)
            (root / "2.profraw").write_text("")
            with self.assertRaisesRegex(ValueError, "main"):
                measure.group_hits(root, catalog, "test_main", Path.read_text)
            (root / "2.profraw").write_text("main\n")
            self.assertEqual(measure.group_hits(root, catalog, "test_main", Path.read_text),
                             {"test_main": {test}, "femu_cli": {cli}})
            (root / "3.profraw").write_text("main\n")
            with self.assertRaisesRegex(ValueError, "3.profraw"):
                measure.group_hits(root, catalog, "test_main", Path.read_text)

    def test_check_manifest(self):
        args = ["python3", "test/differential/busy_ports.py", "build/femu_cli", "/with a space/fireemu"]
        cli = {"name": "ports", "argv": args}
        probe = ["build/conformance/own_grammars_driver", "auth"]
        other = {"name": "own", "argv": ["./run-grammars"], "probe": probe}
        self.assertEqual(measure.check_plan([cli, other]), {
            "ports": (("build/femu_cli", "--version"), tuple(args)),
            "own": (tuple(probe), ("./run-grammars",)),
        })
        for bad in ([], {}, 1, [None], [cli, cli], [dict(cli, name=5)], [dict(cli, name="")],
                    [dict(cli, name="bad name")], [dict(cli, argv=[])], [dict(cli, argv="false")],
                    [dict(cli, argv=["x", 1])], [dict(cli, argv=["", "arg"])],
                    [dict(cli, probe=[None])], [dict(cli, probe=[])], [dict(cli, unexpected=True)]):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "check|command"):
                measure.check_plan(bad)

    def test_isolation(self):
        with tempfile.TemporaryDirectory() as scratch:
            directory = Path(scratch) / "has spaces"
            with patch.dict(os.environ, {"LLVM_PROFILE_FILE": "stale", "FEMU_TEST_LIST_SUITES": "1",
                                        "FEMU_TEST_SUITE_FILE": "stale", "FEMU_SUITES_RECHECK": "1"}):
                env = measure.profile_env(directory)
            self.assertEqual(env["LLVM_PROFILE_FILE"], str(directory.resolve() / "%m.profraw"))
            self.assertNotIn("FEMU_TEST_LIST_SUITES", env)
            self.assertNotIn("FEMU_TEST_SUITE_FILE", env)
            self.assertNotEqual(env.get("FEMU_SUITES_RECHECK"), "1")
            with self.assertRaises(FileExistsError):
                measure.profile_env(directory)

    def test_callback_runs_under_lock_and_keeps_the_profile_path_after_chdir(self):
        with tempfile.TemporaryDirectory() as scratch:
            home = Path(scratch) / "changed dir"
            home.mkdir()
            directory = Path(scratch) / "profiles"
            child = [
                sys.executable, "-c",
                "from pathlib import Path; import os,sys; os.chdir(sys.argv[1]); "
                "p=Path(os.environ['LLVM_PROFILE_FILE']); p.write_text(os.environ['FEMU_PORT_LOCK_HELD'])",
                str(home),
            ]
            with patch.dict(os.environ, {"FEMU_PORT_LOCK_FILE": str(home / "private.lock")}):
                measure.run_checked(child, measure.profile_env(directory))
                self.assertEqual((directory / "%m.profraw").read_text(), "1")
                with self.assertRaises(subprocess.CalledProcessError):
                    measure.run_checked([sys.executable, "-c", "raise SystemExit(9)"], measure.profile_env(home / "failed"))

    def test_llvm_errors_and_warnings(self):
        for status, stderr in ((0, "profile mismatch"), (1, "")):
            result = subprocess.CompletedProcess([], status, "main", stderr)
            with self.subTest(result=result), patch.object(subprocess, "run", return_value=result):
                with self.assertRaisesRegex(ValueError, "failed or warned"):
                    measure.llvm_output(["llvm-profdata", "show"])

    def test_multiple_checks(self):
        key = ("tools/cli.c", "read")
        hits = {"test_main:core": {key}, "femu_cli:foo": {key}, "test_main:bar": set()}
        self.assertEqual(list(measure.rows({key: "exception"}, {key}, hits)), [
            (*key, "exception", "executed", "femu_cli:foo test_main:core"),
        ])


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name) / "test root"
        for path in ("build", "scripts", "test/suites"):
            (self.root / path).mkdir(parents=True)
        self.write("test/suites/name.suite", "test_one\n")
        self.write("scripts/with-port-lock.sh", 'exec "$@"\n')
        self.write("scripts/run-suites.sh", """
FEMU_TEST_LIST_SUITES=1 "$1"
FEMU_TEST_SUITE_FILE=test/suites/name.suite "$1"
""")
        self.write("build/test_main", """
p="${LLVM_PROFILE_FILE%/*}/test.profraw"
echo main > "$p"
if [ -n "${FEMU_TEST_LIST_SUITES:-}" ]; then
    echo probe_only >> "$p"
    echo test_one
    exit
fi
[ "$(cat "$FEMU_TEST_SUITE_FILE")" = test_one ]
echo leaf >> "$p"
echo test_one >> "$p"
./build/femu_cli run
echo 'Selected suites passed (1 of 2).'
""")
        self.write("build/femu_cli", """
p="${LLVM_PROFILE_FILE%/*}/cli.profraw"
echo main > "$p"
if [ "$1" = --version ]; then echo probe_only >> "$p"; else echo called >> "$p"; fi
""")
        self.write("build/other", 'echo main > "${LLVM_PROFILE_FILE%/*}/other.profraw"')
        for target, value in (("ROOT", self.root), ("llvm_output", self.llvm), ("llvm_tool", str)):
            patcher = patch.object(measure, target, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def write(self, path, contents):
        file = self.root / path
        file.write_text("#!/bin/sh\nset -eu\n" + contents if not path.endswith(".suite") else contents)
        file.chmod(0o700)

    def llvm(self, command):
        if "show" in command:
            self.assertIn("--covered", command)
            return Path(command[-1]).read_text()
        if "merge" in command:
            self.assertNotIn("--sparse", command)
            return ""
        binary = Path(command[-1]).name
        main_source = {"test_main": "test/test_main.c", "femu_cli": "tools/femu_cli.c", "other": "test/other.c"}[binary]
        return (f"SF:{main_source}\nFNDA:1,main\nFNDA:0,test_one\nend_of_record\n"
                "SF:native/a.h\nFNDA:1,probe_only\nFNDA:0,leaf\nFNDA:0,called\nend_of_record\n")

    def test_all_modes(self):
        checks = measure.check_plan([
            {"name": "comparison", "argv": ["build/femu_cli", "diff"]},
            {"name": "alternate", "probe": ["build/other", "probe"], "argv": ["build/other"]},
        ])
        known, hits = measure.measure(self.root, True, ["test_one"], checks)
        self.assertEqual(set(hits), {"test_main:name.suite", "test_main:test_one", "femu_cli:name.suite",
                                     "femu_cli:test_one", "femu_cli:comparison", "other:alternate"})
        self.assertIn(("native/a.h", "probe_only"), known)
        for keys in hits.values():
            self.assertNotIn(("native/a.h", "probe_only"), keys)
        self.assertEqual(hits["test_main:test_one"], {("test/test_main.c", "main"), ("test/test_main.c", "test_one"), ("native/a.h", "leaf")})
        self.assertEqual(hits["femu_cli:comparison"], {("tools/femu_cli.c", "main"), ("native/a.h", "called")})
        self.assertEqual(hits["other:alternate"], {("test/other.c", "main")})

        index = (self.root / "profiles.tsv").read_text().splitlines()
        self.assertIn("femu_cli:comparison\tcheck-0/cli.profraw", index)
        self.assertIn("test_main:name.suite\tgroups/name.suite/test.profraw", index)
        self.assertNotIn("probe-", "\n".join(index))

    def test_missing_test_counter(self):
        path = self.root / "build/test_main"
        path.write_text(path.read_text().replace('echo test_one >> "$p"', ':'))
        with self.assertRaisesRegex(ValueError, "unexecuted.*test_one"):
            measure.measure(self.root, False, ["test_one"], {})
        self.assertFalse((self.root / "profiles.tsv").exists())

    def test_profile_placeholders_in_path(self):
        with self.assertRaisesRegex(ValueError, "percent"):
            measure.profile_env(self.root / "bad%m")

    def test_incomplete_or_unknown_selection(self):
        with self.assertRaisesRegex(ValueError, "unknown"):
            measure.measure(self.root, False, ["test_missing"], {})

    def test_missing_completion_line(self):
        path = self.root / "build/test_main"
        path.write_text(path.read_text().replace("Selected suites passed", "unfinished"))
        with self.assertRaisesRegex(ValueError, "completion"):
            measure.measure(self.root, False, ["test_one"], {})

    def test_conflicting_profiles(self):
        self.write("build/other", 'echo main > "${LLVM_PROFILE_FILE%/*}/cli.profraw"')
        checks = measure.check_plan([
            {"name": "command", "argv": ["build/femu_cli", "diff"]},
            {"name": "alias", "probe": ["build/other"], "argv": ["build/other"]},
        ])
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            measure.measure(self.root, False, [], checks)
        self.assertFalse((self.root / "profiles.tsv").exists())

    def test_callback_without_profile(self):
        checks = measure.check_plan([{"name": "empty", "argv": ["true"]}])
        with self.assertRaisesRegex(ValueError, "femu_cli"):
            measure.measure(self.root, False, [], checks)


if __name__ == "__main__":
    unittest.main()
