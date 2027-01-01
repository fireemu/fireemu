"""Fail-closed evidence tests for scripts/conformance-report.py."""

import ast
from concurrent.futures import ThreadPoolExecutor
import contextlib
import importlib.util
import io
import json
import os
import re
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
TTL reload: 39 cases, 2 known differences, 0 unexpected
"""
RTDB = "strict: 27 RTDB comparisons, 0 differences\nemulator: 29 RTDB comparisons, 0 differences\n"
RE2 = """re2 partial: 16 rows, 0 failures
re2 diagnostics: 42 compile errors, 3 pinned runtime differences, 0 failures
re2 Unicode: 369236 probes, 7792 version differences, 24640 Go Cn differences, 0 failures
re2 fold exclusions: total 0
re2 folds: 3140 patterns, 3491880960 probes, 0 failures
re2 class pins: 172, 0 failures
re2 classes: 281 single-character patterns compared on every scalar value, 0 differ
re2: 3944 regexps (52 refused by both engines), 1776 pairs compared with RE2 (96 pinned differences, 8 non-UTF-8 texts skipped), 2832 lines compared with the reference; 0 failures
"""


DIFF = """[diff-oracle] Verified 10 all-pairs Protobuf decode (0 divergences).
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


def printed_summaries(source, **fields):
    """Render print templates without importing drivers or evaluating their expressions."""
    tree = ast.parse(Path(__file__).parent.joinpath(source + ".py").read_text())
    lines = []
    for call in ast.walk(tree):
        if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Name) or call.func.id != "print" or not call.args:
            continue
        template = call.args[0]
        if isinstance(template, ast.Constant) and isinstance(template.value, str):
            lines.append(template.value)
        if not isinstance(template, ast.JoinedStr):
            continue
        parts = []
        for part in template.values:
            if isinstance(part, ast.Constant):
                parts.append(part.value)
            else:
                key = ast.unparse(part.value)
                parts.append(fields.get(key, "{}" if key.startswith("dict(") else "1"))
        if len(call.args) > 1 and isinstance(call.args[1], ast.Call) and ast.unparse(call.args[1].func) == "dict":
            parts.append(" {}")
        lines.append("".join(parts))
    return "\n".join(lines)


def oracle_summary(module, marker):
    source = (script.parents[1] / "tools/diff-oracle/src" / (module + ".rs")).read_text()
    template = next(line.split('"')[1] for line in source.splitlines() if marker in line and '"' in line)
    return re.sub(r"\{[^}]*\}", "1", template)


def manifest_samples():
    sources = {
        "checks_with_known": "compare_disposition",
        "cases_differences": "compare_seeded",
        "scenarios_failures": "grpc_interop",
        "conformance_cel_programs": "compare_cel_programs",
        "conformance_crypto": "compare_crypto",
        "conformance_google_json": "compare_google_json",
        "conformance_grpc_diag": "grpc_diag",
        "conformance_h2frames": "h2_frames",
        "conformance_h2spec": "check_h2spec",
        "conformance_hpack": "compare_hpack",
        "conformance_http1_framing": "http1_framing",
        "conformance_json": "compare_json",
        "conformance_json_esf": "compare_json_esf",
        "conformance_jwt": "compare_jwt",
        "conformance_misc": "compare_misc",
        "conformance_oracle_deps": "check_oracle_deps",
        "conformance_oracle_sources": "check_oracle_sources",
        "conformance_origin": "compare_origin",
        "conformance_own_grammars": "compare_own_grammars",
        "conformance_proto_diag": "proto_diag",
        "conformance_proto_priority": "proto_grpc_conformance",
        "conformance_toml": "compare_toml",
        "conformance_toml_spec": "compare_toml_spec",
        "conformance_tz": "compare_tz",
        "conformance_urls": "compare_urls",
        "conformance_utf8": "compare_utf8",
        "conformance_ws": "compare_ws",
        "conformance_ws_autobahn": "check_ws_autobahn",
        "diff_google_json": "../differential/google_json",
        "diff_pipeline_double": "../differential/pipeline_double",
        "diff_test_firestore_pipeline": "../differential/firestore_standard_pipeline",
        "diff_test_firestore_rest_h2c": "../differential/firestore_rest_h2c",
        "storage_xml_mpu_sdk": "../sdk/storage_xml_mpu",
    }
    samples = {name: printed_summaries(source) for name, source in sources.items()}
    samples.update({
        "conformance_data": printed_summaries("check_data_sources") + "\n" + "up to date: 1239 extensions, 398 samples",
        "conformance_sdk": printed_summaries("sdk_interop", **{"len(native)": "17", "fixture_checks": "11"}),
        "conformance_toml_library": printed_summaries("compare_toml_library"),
        "conformance_re2": RE2,
        "conformance_re2_exhaustive": RE2.replace("3944 regexps", "107956 regexps"),
        "diff_reload_supervisor": RELOAD,
        "diff_rtdb_0800": RTDB,
        "diff_test": DIFF,
        "diff_btree_fuzz": oracle_summary("main", "stateful CoW B+Tree mutations"),
        "diff_order_fuzz": oracle_summary("order_fuzz", "order-fuzz seed {seed}:"),
        "diff_cel_fuzz": oracle_summary("cel_fuzz", "total evaluations (hist:"),
        "diff_proto_conformance": oracle_summary("proto_conformance", "proto-conformance seed="),
        "diff_pipeline_refusals": pipeline_log(),
        "diff_test_public_rest": public_rest_log(report.expected_public_rest_scripts()),
    })
    return samples


def pipeline_log():
    values = ("0.007814407348632812", "-0.007814407348632812", "1000000.0004882812", "-1000000.0004882812",
              "1000000000000000.2", "5e-324", "5.960464477539063e-08", "10000000.0", "2.0", "-0.0")
    return "".join(f"{profile} {value} match\n" for profile in ("emulator", "strict") for value in values)


def public_rest_log(ids):
    log = "Functions dotenv: 36 CLI matches, 1 known Rust differences\n"
    log += "".join(f"[public-rest] ok {name}\n" for name in ids)
    return log


class ParserTests(unittest.TestCase):
    def test_manifest_summaries(self):
        samples = manifest_samples()
        for entry in json.loads(report.DEFAULT_MANIFEST.read_text())["targets"]:
            name = entry["parser"]
            with self.subTest(target=entry["target"], parser=name):
                parse = report.PARSERS[name]
                inputs, differences, _, detail = parse(samples[name])
                self.assertIsNotNone(inputs, detail)
                self.assertGreater(inputs, 0)
                self.assertIsNotNone(differences)
                inputs, differences, _, detail = parse("unparsable")
                self.assertIsNone(inputs)
                self.assertEqual(report.evaluate_target_result(0, inputs, differences, detail)[0], "fail")

    def test_reload(self):
        parse = report.parse_diff_reload_supervisor
        self.assertEqual(parse(RELOAD)[:3], (90, 0, 5))
        for line in RELOAD.splitlines(True):
            with self.subTest(line=line):
                self.assertIsNone(parse(RELOAD.replace(line, ""))[0])
                self.assertIsNone(parse(RELOAD + line)[0])
                wrong = line.replace("0 ", "1 ").replace("passed", "failed")
                self.assertIsNone(parse(RELOAD + wrong)[0])
                self.assertIsNone(parse(RELOAD.replace(line, wrong))[0])
        for count in ("3 known", "13 PICT", "12 PICT", "6 PICT", "5 search", "12 checks", "39 cases", "2 known"):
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
        self.data = b""
        if method == "POST" and body == '{"sentinel":42}':
            self.status = 200
            self.data = b'{"name":"01234567890123456789"}'
        elif method == "GET" and path.startswith(driver.ROWS.split(".json")[0]):
            self.status = 200
            self.data = b'{"sentinel":42}' if "01234567890123456789" in path else b'{"child":{"sentinel":42}}'
        elif method == "PUT" and body == '{"old":1}':
            print(self.profile)
            self.status = 200
        elif method == "PUT" and path.startswith("/.json"):
            raise EndOfTable
        else:
            self.status = 400
    def getresponse(self):
        return self
    def read(self):
        return self.data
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
            self.assertIn("AssertionError: Daemon exited with status 1\ndaemon shutdown failed", proc.stderr)

    def test_linux_stage(self):
        def stage_result(fault):
            with tempfile.TemporaryDirectory() as directory:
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
                return fault, proc, (root / "reached").exists()

        faults = ("directory", "untracked", "git", "tar", "missing", "valid")
        with ThreadPoolExecutor(max_workers=3) as workers:
            for fault, proc, reached in workers.map(stage_result, faults):
                with self.subTest(fault=fault):
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertEqual(reached, fault == "valid", proc.stderr)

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
        self.assertEqual(parse(RTDB)[:2], (56, 0))
        self.assertIsNone(parse(RTDB.replace("27", "1").replace("29", "1"))[0])
        self.assertIsNone(parse(RTDB + RTDB)[0])

    def test_re2(self):
        parse = report.parse_conformance_re2
        for parser, count in [(parse, 3944), (report.parse_conformance_re2_exhaustive, 107956)]:
            for n in (1, 944, 3943, 3944, 3945, 107955, 107956, 107957):
                self.assertEqual(parser(RE2.replace("3944 regexps", f"{n} regexps"))[0] is not None, n == count)
        self.assertEqual(parse(RE2)[:3], (3492254804, 0, 32703))
        self.assertIsNone(parse(RE2.replace("3 pinned runtime", "1 pinned runtime"))[0])
        self.assertIsNone(parse(RE2 + RE2)[0])
        for line in RE2.splitlines(keepends=True):
            self.assertIsNone(parse(RE2.replace(line, ""))[0])
            self.assertIsNone(parse(RE2 + line)[0])
            if line.startswith(("re2 Unicode:", "re2 class pins:", "re2 fold exclusions:", "re2 folds:")):
                for match in re.finditer(r"\b[0-9]+", line):
                    changed = line[:match.start()] + str(int(match.group()) + 1) + line[match.end():]
                    with self.subTest(changed=changed):
                        self.assertIsNone(parse(RE2.replace(line, changed))[0])
        for line in RE2.splitlines():
            if line.startswith(("re2 partial:", "re2 folds:")):
                inconsistent = RE2.replace(line, line.replace("0 failures", "1 failures"))
                self.assertIsNone(parse(inconsistent)[1])
                consistent = inconsistent.replace("; 0 failures", "; 1 failures")
                self.assertEqual(parse(consistent)[1], 1)

    def test_pipeline_inventory(self):
        parse = report.parse_diff_pipeline_refusals
        log = pipeline_log()
        self.assertEqual(parse(log)[:2], (20, 0))
        self.assertIsNone(parse(log.replace("strict -0.0 match", "strict 2.0 match"))[0])

    def test_public_rest(self):
        ids = report.expected_public_rest_scripts()
        self.assertEqual(len(ids), len(set(ids)))
        self.assertIn("hosting.py", ids)
        self.assertIn("hosting-functions-sdk", ids)
        log = public_rest_log(ids)
        parse = report.parse_diff_test_public_rest
        self.assertEqual(parse(log)[:3], (len(ids), 0, 1))
        self.assertIsNone(parse(log.replace("[public-rest] ok hosting-functions-sdk\n", ""))[0])
        self.assertIsNone(parse(log.replace("hosting-functions-sdk", "hosting.py"))[0])
        self.assertIsNone(parse(log + "[public-rest] ok hosting.py\n")[0])

    def test_incomplete_diff(self):
        self.assertIsNone(report.parse_diff_test("[diff-oracle] Verified 1 all-pairs Protobuf (0 divergences).")[0])

    def test_local_diff_summary(self):
        summary = "RTDB optional concatenation: 26 Rules cases passed\n"
        self.assertEqual(report.parse_diff_test(summary)[:3], (26, 0, 0))
        for invalid in (summary * 2, summary.replace("26", "0"), "[diff-oracle] incomplete\n" + summary):
            self.assertIsNone(report.parse_diff_test(invalid)[0])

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

            (root / "crates").mkdir()
            env["FEMU_ORACLE_SOURCES"] = directory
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
        env = patch.dict(os.environ, FEMU_ORACLE_SOURCES=str(self.root / "reference"))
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
        with patch.object(sys, "argv", argv), patch.dict(os.environ, FEMU_BASELINE_CLI=str(self.ref)), \
                contextlib.redirect_stdout(io.StringIO()):
            return report.main()

    def seed(self):
        original = subprocess.run

        def fake_make(cmd, *args, **kwargs):
            if cmd[0] == "make":
                self.assertNotIn("PYTHONOPTIMIZE", kwargs["env"])
                output = "schedule: 3 checks, 0 failures" if self.target == "conformance-schedule" else RELOAD
                if self.target.startswith("conformance-re2"):
                    output = RE2.replace("3944 regexps", "107956 regexps") if self.target.endswith("exhaustive") else RE2
                return subprocess.CompletedProcess(cmd, 0, stdout=output)
            return original(cmd, *args, **kwargs)

        with patch.object(subprocess, "run", fake_make), patch.dict(os.environ, PYTHONOPTIMIZE="1"):
            self.assertEqual(self.invoke(), 0)
        self.assertEqual(self.invoke("--from-logs"), 0)

    def test_go_cache(self):
        identity = {"executable": "/go", "sha256": "abc", "version": "go1", "unicode": "17.0.0"}
        for self.target in ("conformance-re2", "conformance-re2-exhaustive"):
            with patch.object(report, "go_identity", return_value=identity):
                self.seed()
            for key in identity:
                with patch.object(report, "go_identity", return_value={**identity, key: "changed"}):
                    self.assertEqual(self.invoke("--from-logs"), 1, key)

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

    def test_worktree_link_bytes(self):
        external = self.root / "external"
        external.mkdir()
        linked = external / "input"
        linked.write_text("before")
        self.source.with_suffix(".link").symlink_to(external)
        self.seed()
        linked.write_text("after")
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
