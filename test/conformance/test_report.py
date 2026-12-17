"""Fail-closed evidence tests for scripts/conformance-report.py."""

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

script = Path(__file__).resolve().parents[2] / "scripts/conformance-report.py"
spec = importlib.util.spec_from_file_location("report", script)
report = importlib.util.module_from_spec(spec)
spec.loader.exec_module(report)

RELOAD = """Startup diagnostics: 3 known differences, 0 unexpected
FIFO startup rejection, reload response and recovery passed
Search notes: 13 PICT rows, 0 differences
Enterprise text identifiers: 12 PICT rows, 0 differences
Stable reload: 6 PICT rows and 5 search results, 0 differences
Reload supervisor: 12 checks, 0 differences
TTL reload: 37 cases, 2 known differences, 0 unexpected
"""
RTDB = "strict: 26 RTDB comparisons, 0 differences\nemulator: 28 RTDB comparisons, 0 differences\n"
RE2 = """re2 partial: 16 rows, 0 failures
re2 diagnostics: 41 compile errors, 3 pinned runtime differences, 0 failures
re2 Unicode: 369236 probes, 7792 version differences, 24640 Go Cn differences, 0 failures
re2 class pins: 151
re2 classes: 281 single-character patterns compared on every scalar value, 0 differ
re2: 3944 regexps (0 refused by both engines), 107792 pairs compared with RE2 (2 pinned differences, 0 non-UTF-8 texts skipped), 125832 lines compared with the reference; 0 failures
"""


DIFF = """Pipeline doubles: 10 cases, 0 differences, seed 1
50 checks, 0 failures
[diff-oracle] Verified 10 all-pairs Protobuf decode (0 divergences).
[diff-oracle] Verified 10 malformed/overwritten Proto3 wire (0 divergences).
[diff-oracle] Verified 10 UTF-8, UTF-16 (0 divergences).
[diff-oracle] Verified 10 stateful CoW B+Tree mutations (0 divergences).
[diff-oracle] Verified 10 f64 JSON texts (0 divergences).
[diff-oracle] Verified 10 JSON parse, UTF-16 (0 divergences).
[diff-oracle] Verified 10 SHA-256, Base64 (0 divergences).
[diff-oracle] 10 RFC 3339 ops matched reference 100%.
[diff-oracle] 10 HostGuard cases matched reference 100%.
[diff-oracle] 10 RE2 cases matched reference 100%.
[diff-oracle] 10 CEL cases matched reference 100%.
[diff-oracle] FieldTransforms, RunAggregationQuery (0 divergences).
[diff-oracle] Storage list cases (0 divergences).
[diff-oracle] Cloud Functions PathPattern (10 differential cases) matched reference (0 divergences).
[diff-oracle] Pub/Sub names, labels (10 cases: summary) matched reference (0 divergences).
[diff-oracle] Pub/Sub protobuf codec (1 message; 10 decode cases: summary) matched reference (0 divergences).
[diff-oracle] RTDB keys (1 name_compare pairs, 1 byte keys), paths (1 parses, 1 joins), numbers (1 pairs), push ids (1 runs), server values (1), multipath updates (1) matched reference (0 divergences).
[diff-oracle] RTDB tree: 10 script lines matched reference (0 divergences).
[diff-oracle] RTDB hashes and queries: 10 script lines matched reference (0 divergences).
[diff-oracle] RTDB JSON: 10 script lines matched reference (0 divergences; 1 double).
[diff-oracle] RTDB regex admission: 10 literals; 10 matched the reference's `regex_admission::check` (0 divergences; 0 refused by C at its own bound; 0 more asked again under the large bound, 0 left unanswered by the reference and not admitted by C).
[diff-rtdb-rules] 10 files: 5 loaded and 5 refused by the reference
[diff-rtdb-rules] ok
RTDB optional concatenation: 10 Rules cases passed
RTDB counted expressions: 5 table rows and 5 seeded cases matched
"""


class ParserTests(unittest.TestCase):
    def test_reload(self):
        parse = report.parse_diff_reload_supervisor
        self.assertEqual(parse(RELOAD)[:3], (88, 0, 5))
        for line in RELOAD.splitlines(True):
            with self.subTest(line=line):
                self.assertIsNone(parse(RELOAD.replace(line, ""))[0])
                self.assertIsNone(parse(RELOAD + line)[0])
                wrong = line.replace("0 ", "1 ").replace("passed", "failed")
                self.assertIsNone(parse(RELOAD + wrong)[0])
                self.assertIsNone(parse(RELOAD.replace(line, wrong))[0])
        for count in ("3 known", "13 PICT", "12 PICT", "6 PICT", "5 search", "12 checks", "37 cases", "2 known"):
            self.assertIsNone(parse(RELOAD.replace(count, "99"))[0])

    def test_optimized_rtdb_comparison(self):
        driver = script.parents[1] / "test/differential"
        program = """
import contextlib, sys
import rtdb_0800 as driver
sys.argv = ["driver", "rust", "wrong-C"]
driver.running = lambda binary, *args: contextlib.nullcontext(binary.name)
driver.exercise = lambda address, profile: [address]
driver.rejected_imports = lambda *args: []
driver.main()
"""
        proc = subprocess.run([sys.executable, "-B", "-c", program], cwd=script.parents[1],
                              env=dict(os.environ, PYTHONPATH=str(driver), PYTHONOPTIMIZE="1"),
                              capture_output=True, text=True)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("AssertionError", proc.stderr)
        self.assertIn("wrong-C", proc.stderr)

    def test_optimized_rtdb_setup(self):
        driver = script.parents[1] / "test/differential"
        program = """
import http.client
import rtdb_0800 as driver
class EndOfTable(Exception):
    pass
class Connection:
    def __init__(self, address, **kwargs):
        self.profile = address
    def request(self, method, path, body, headers):
        if method == "PUT" and body == '{"old":1}':
            print(self.profile)
            self.status = 200
        elif method == "PUT" and path.startswith("/.json"):
            raise EndOfTable
        else:
            self.status = 400
    def getresponse(self):
        return self
    def read(self):
        return b""
    def close(self):
        pass
http.client.HTTPConnection = Connection
for profile in ("strict", "emulator"):
    try:
        list(driver.exercise(profile, profile))
    except EndOfTable:
        pass
"""
        for optimize in ("0", "1"):
            proc = subprocess.run([sys.executable, "-B", "-c", program], cwd=script.parents[1],
                                  env=dict(os.environ, PYTHONPATH=str(driver), PYTHONOPTIMIZE=optimize),
                                  capture_output=True, text=True, check=True)
            self.assertEqual(proc.stdout.splitlines(), ["strict"] * 5 + ["emulator"] * 5)

    def test_optimized_rtdb_shutdown(self):
        with tempfile.TemporaryDirectory() as tmp:
            daemon = Path(tmp) / "daemon"
            daemon.write_text("""#!/usr/bin/env python3
from pathlib import Path
import sys
ready = Path(sys.argv[sys.argv.index("--ready-file") + 1])
ready.write_text('{"environment":{"FIREBASE_DATABASE_EMULATOR_HOST":"127.0.0.1:invalid"}}')
sys.stdin.read()
sys.exit("daemon shutdown failed")
""")
            daemon.chmod(0o755)
            proc = subprocess.run([sys.executable, "-B", "-O", "test/differential/rtdb_0800.py", daemon, daemon],
                                  cwd=script.parents[1], env=dict(os.environ, PYTHONOPTIMIZE="1"),
                                  capture_output=True, text=True, timeout=15)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("AssertionError: daemon shutdown failed", proc.stderr)

    def test_linux_stage(self):
        for fault in ("directory", "untracked", "git", "tar", "missing", "valid"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "scripts").mkdir()
                stage = root / "scripts/verify-linux-gcc.sh"
                stage.write_bytes(script.with_name(stage.name).read_bytes())
                (root / "tracked").write_text("input")
                (root / "link").symlink_to("missing-target")
                (root / ".gitignore").write_text("ignored\n")
                subprocess.run(["git", "init", "-q"], cwd=root, check=True)
                subprocess.run(["git", "add", "."], cwd=root, check=True)
                if fault == "directory":
                    (root / "tracked").unlink()
                    (root / "tracked").mkdir()
                    (root / "tracked/ignored").touch()
                if fault == "untracked":
                    (root / "extra").touch()
                tools = root / "ignored"
                tools.mkdir()

                def stub(name, command):
                    path = tools / name
                    path.write_text("#!/bin/sh\n" + command + "\n")
                    path.chmod(0o755)

                stub("curl", "touch reached; exit 1")
                if fault == "git":
                    stub("git", '/usr/bin/git "$@"; exit 1')
                if fault == "tar":
                    stub("tar", '/usr/bin/tar "$@" || exit 1; case "$*" in *-x*) exit 0;; *) exit 1;; esac')
                if fault == "missing":
                    stub("tar", '/usr/bin/tar "$@" || exit 1; find "$TMPDIR" -path "*/src/tracked" -delete')
                tmp = tools / "tmp"
                tmp.mkdir()
                proc = subprocess.run(["sh", stage], cwd=root, capture_output=True,
                                      env=dict(os.environ, PATH=str(tools) + ":" + os.environ["PATH"], TMPDIR=str(tmp)))
                self.assertNotEqual(proc.returncode, 0)
                self.assertEqual((root / "reached").exists(), fault == "valid", proc.stderr)

    def test_optimized_reload_comparison(self):
        driver = script.parents[1] / "test/differential"
        program = """
import reload_supervisor as reload
import sys
sys.argv = ["driver", "native", "reference"]
reload.search_notes = lambda binary, *args: binary
try:
    reload.check_notes()
except AssertionError:
    sys.exit(0)
sys.exit("Optimized Python skipped the mismatch")
"""
        subprocess.run([sys.executable, "-B", "-c", program], cwd=script.parents[1], check=True,
                       env=dict(os.environ, PYTHONPATH=str(driver), PYTHONOPTIMIZE="1"))

    def test_optimized_ttl_comparison(self):
        driver = script.parents[1] / "test/differential"
        program = """
import sys
import reload_supervisor as reload
import ttl_cases
sys.argv = ["driver", "native", "reference"]
reload.ttl_reload = lambda binary, document, profile: binary.encode()
for probe in (reload.check_ttl_reload,
              lambda: ttl_cases.compare("control", b"wrong", b"reference", "startup"),
              lambda: ttl_cases.check(False, "x")):
    try:
        probe()
    except AssertionError:
        continue
    sys.exit("Optimized Python skipped a TTL mismatch")
"""
        subprocess.run([sys.executable, "-B", "-c", program], cwd=script.parents[1], check=True,
                       env=dict(os.environ, PYTHONPATH=str(driver), PYTHONOPTIMIZE="1"))

    def test_rtdb(self):
        parse = report.parse_diff_rtdb_0800
        self.assertEqual(parse(RTDB)[:2], (54, 0))
        self.assertIsNone(parse(RTDB.replace("26", "1").replace("28", "1"))[0])
        self.assertIsNone(parse(RTDB + RTDB)[0])

    def test_re2(self):
        parse = report.parse_conformance_re2
        self.assertEqual(parse(RE2)[:3], (602860, 0, 32588))
        self.assertIsNone(parse(RE2.replace("3 pinned runtime", "1 pinned runtime"))[0])
        self.assertIsNone(parse(RE2 + RE2)[0])
        for line in RE2.splitlines(keepends=True):
            self.assertIsNone(parse(RE2.replace(line, ""))[0])
            self.assertIsNone(parse(RE2 + line)[0])
        self.assertNotEqual(parse(RE2.replace("0 failures", "1 failures", 1))[1], 0)

    def test_pipeline_inventory(self):
        parse = report.parse_diff_pipeline_refusals
        values = ("0.007814407348632812", "-0.007814407348632812", "1000000.0004882812", "-1000000.0004882812",
                  "1000000000000000.2", "5e-324", "5.960464477539063e-08", "10000000.0", "2.0", "-0.0")
        log = "".join(f"{profile} {value} match\n" for profile in ("emulator", "strict") for value in values)
        self.assertEqual(parse(log)[:2], (20, 0))
        self.assertIsNone(parse(log.replace("strict -0.0 match", "strict 2.0 match"))[0])

    def test_public_rest(self):
        ids = report.expected_public_rest_scripts()
        self.assertEqual(len(ids), len(set(ids)))
        self.assertIn("hosting.py", ids)
        self.assertIn("hosting-functions-sdk", ids)
        log = "Functions dotenv: 36 CLI matches, 1 known Rust differences\n"
        log += "".join(f"[public-rest] ok {name}\n" for name in ids)
        parse = report.parse_diff_test_public_rest
        self.assertEqual(parse(log)[:3], (len(ids), 0, 1))
        self.assertIsNone(parse(log.replace("[public-rest] ok hosting-functions-sdk\n", ""))[0])
        self.assertIsNone(parse(log.replace("hosting-functions-sdk", "hosting.py"))[0])
        self.assertIsNone(parse(log + "[public-rest] ok hosting.py\n")[0])

    def test_incomplete_diff(self):
        self.assertIsNone(report.parse_diff_test("[diff-oracle] Verified 1 all-pairs Protobuf (0 divergences).")[0])

    def test_diff_inventory(self):
        parse = report.parse_diff_test
        self.assertEqual(parse(DIFF)[:2], (218, 0))
        self.assertEqual(parse(DIFF.replace("0 divergences; 0 refused", "2 divergences; 0 refused"))[1], 2)
        self.assertNotEqual(parse(DIFF.replace("0 left unanswered", "2 left unanswered"))[1], 0)
        for line in DIFF.splitlines(keepends=True):
            with self.subTest(line=line):
                self.assertIsNone(parse(DIFF.replace(line, ""))[0])
                self.assertIsNone(parse(DIFF + line)[0])


class CargoTests(unittest.TestCase):
    def test_build_target(self):
        launcher = script.parents[1] / "test/conformance/run_with_oracle.py"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cargo = root / "cargo"
            cargo.write_text('#!/bin/sh\ncat "$ARTIFACTS"\n')
            cargo.chmod(0o755)
            artifacts = root / "messages"
            binary = root / "triple/release/conformance-oracle"
            binary.parent.mkdir(parents=True)
            binary.symlink_to(sys.executable)
            stale = root / "release/conformance-oracle"
            stale.parent.mkdir()
            stale.symlink_to(sys.executable)
            env = dict(os.environ, PATH=directory + os.pathsep + os.environ["PATH"], ARTIFACTS=str(artifacts),
                       FEMU_CONFORMANCE_ORACLE=str(stale))
            command = [sys.executable, "-B", str(launcher), directory, sys.executable, "-c",
                       'import os; print(os.environ["FEMU_CONFORMANCE_ORACLE"])']

            def invoke(*paths, name="conformance-oracle"):
                artifacts.write_text("".join(json.dumps({"reason": "compiler-artifact", "executable": str(path),
                                                          "target": {"name": name, "kind": ["bin"]}})
                                             + "\n" for path in paths))
                return subprocess.run(command, text=True, capture_output=True, env=env, timeout=10)

            self.assertEqual(invoke(binary).stdout.strip(), str(binary))
            self.assertNotEqual(invoke().returncode, 0)
            self.assertNotEqual(invoke(binary, stale).returncode, 0)
            command.insert(3, "--http-sig")
            command[-1] = 'import os; print(os.environ["FEMU_HTTP_SIG_ORACLE"])'
            self.assertEqual(invoke(binary, name="http-sig-oracle").stdout.strip(), str(binary))
            self.assertNotEqual(invoke(stale).returncode, 0)

            for flags, name in [(["--grpc"], "grpc-oracle"), (["--diff", "debug"], "femu-diff-oracle"),
                                (["--diff", "release"], "femu-diff-oracle")]:
                with self.subTest(flags=flags):
                    command = [sys.executable, "-B", str(launcher), *flags, directory, sys.executable,
                               "-c", "import sys; print(sys.argv[1])", "@oracle@"]
                    self.assertEqual(invoke(binary, name=name).stdout.strip(), str(binary))
                    self.assertNotEqual(invoke(stale).returncode, 0)


class CacheTests(unittest.TestCase):
    target = "diff-reload-supervisor"

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.ref = self.root / "fireemu"
        self.ref.write_text("#!/bin/sh\necho fixture\n")
        self.ref.chmod(0o755)
        self.output = self.root / "report.json"
        env = patch.dict(os.environ, FEMU_REFERENCE_REPO=str(self.root / "reference"))
        env.start()
        self.addCleanup(env.stop)

        # Keep the worktree hash real while isolating generated evidence outside the fixture repo.
        tree = self.root / "tree"
        tree.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=tree, check=True)
        self.source = tree / "source.c"
        self.source.write_text("int a;")
        subprocess.run(["git", "add", "source.c"], cwd=tree, check=True)
        self.source.write_text("int b;")
        context = patch.multiple(report, ROOT=tree, git_info=lambda: ("abc", "abc", True))
        context.start()
        self.addCleanup(context.stop)

    def invoke(self, *args):
        argv = [str(script), "--targets", self.target, "--log-dir", str(self.root),
                "--json-out", str(self.output), "--md-out", str(self.root / "report.md"), *args]
        with patch.object(sys, "argv", argv), patch.dict(os.environ, FEMU_FIREEMU_REFERENCE=str(self.ref)), \
                contextlib.redirect_stdout(io.StringIO()):
            return report.main()

    def seed(self):
        original = subprocess.run

        def fake_make(cmd, *args, **kwargs):
            if cmd[0] == "make":
                self.assertNotIn("PYTHONOPTIMIZE", kwargs["env"])
                output = "schedule: 3 checks, 0 failures" if self.target == "conformance-schedule" else RELOAD
                return subprocess.CompletedProcess(cmd, 0, stdout=output)
            return original(cmd, *args, **kwargs)

        with patch.object(subprocess, "run", fake_make), patch.dict(os.environ, PYTHONOPTIMIZE="1"):
            self.assertEqual(self.invoke(), 0)
        self.assertEqual(self.invoke("--from-logs"), 0)

    def test_missing_log(self):
        self.assertEqual(self.invoke("--from-logs"), 1)

    def test_missing_reference(self):
        self.ref.unlink()
        self.assertEqual(self.invoke(), 1)

    def test_reference_bytes(self):
        self.seed()
        self.ref.write_text("#!/bin/sh\necho fixture\n# different binary\n")
        self.assertEqual(self.invoke("--from-logs"), 1)

    def test_schedule_dependency(self):
        logger = self.root / "reference/conformance/node_modules/firebase-tools/lib/logger.js"
        logger.parent.mkdir(parents=True)
        logger.write_text("exports.debug = () => {};")
        self.target = "conformance-schedule"
        with patch.object(report.shutil, "which", return_value="/fixture/tool"):
            self.seed()
            logger.write_text("exports.debug = () => { throw Error(); };")
            self.assertEqual(self.invoke("--from-logs"), 1)

    def test_dangling_dependency_link(self):
        shim = self.root / "reference/conformance/node_modules/.bin/glob"
        shim.parent.mkdir(parents=True)
        shim.symlink_to("../glob/dist/missing.js")
        self.seed()
        self.assertEqual(self.invoke("--from-logs"), 0)
        shim.unlink()
        shim.symlink_to("../glob/dist/other.js")
        self.assertEqual(self.invoke("--from-logs"), 1)

    def test_modules_link(self):
        self.check_link_switch(False)

    def test_intermediate_link(self):
        self.check_link_switch(True)

    def check_link_switch(self, indirect):
        modules = self.root / "reference/conformance/node_modules"
        modules.parent.mkdir(parents=True)
        link = modules
        if indirect:
            modules.mkdir()
            link = self.root / "external"
            (modules / "pkg").symlink_to(link)
        for name in ("first", "second"):
            target = self.root / name
            target.mkdir()
            (target / "index.js").write_text("require('../peer')")
            if name == "second":
                link.unlink()
            link.symlink_to(target)
            if name == "first":
                self.seed()
                self.assertEqual(self.invoke("--from-logs"), 0)
        self.assertEqual(self.invoke("--from-logs"), 1)

    def test_live_dependency_link(self):
        lib = self.root / "reference/conformance/node_modules/firebase-tools/lib/functions"
        (lib / "extra").mkdir(parents=True)
        (lib / "real.js").write_text("require('../error');")
        (lib / "extra/real.js").write_text("require('../error');")
        env = lib / "env.js"
        env.symlink_to("real.js")
        self.seed()
        self.assertEqual(self.invoke("--from-logs"), 0)
        env.unlink()
        env.symlink_to("extra/real.js")
        self.assertEqual(self.invoke("--from-logs"), 1)

    def test_reference_sources(self):
        repo = self.root / "reference"
        cron = repo / "crates/fireemu-core-functions/src/cron.rs"
        cron.parent.mkdir(parents=True)
        cron.write_text("const N: u8 = 1;")
        head = repo / ".git/HEAD"
        head.parent.mkdir()
        head.write_text("a" * 40)
        self.target = "conformance-schedule"
        with patch.object(report.shutil, "which", return_value="/fixture/tool"):
            self.seed()
            cron.write_text("const N: u8 = 2;")
            self.assertEqual(self.invoke("--from-logs"), 1)
            cron.write_text("const N: u8 = 1;")
            self.assertEqual(self.invoke("--from-logs"), 0)
            head.write_text("b" * 40)
            self.assertEqual(self.invoke("--from-logs"), 1)

    def test_linked_reference_crates(self):
        repo = self.root / "reference"
        repo.mkdir()
        crates = self.root / "external-crates"
        crates.mkdir()
        (repo / "crates").symlink_to(crates, target_is_directory=True)
        source = crates / "lib.rs"
        source.write_text("fn before() {}")
        self.seed()
        source.write_text("fn after() {}")
        self.assertEqual(self.invoke("--from-logs"), 1)

    def test_worktree_bytes(self):
        self.seed()
        self.source.write_text("int c;")
        self.assertEqual(self.invoke("--from-logs"), 1)

    def test_new_source(self):
        self.seed()
        self.source.with_suffix(".h").write_text("int d;")
        self.assertEqual(self.invoke("--from-logs"), 1)

    def test_unselected_log(self):
        self.seed()
        (self.root / "diff-rtdb-0800.log").write_text("incomplete")
        self.assertEqual(self.invoke("--from-logs"), 0)
        self.assertEqual(json.loads(self.output.read_text())["summary"]["passed"], 1)


if __name__ == "__main__":
    unittest.main()
