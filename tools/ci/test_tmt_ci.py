"""Unit tests for tools/ci/tmt-ci-run.py and tools/ci/tmt-summary.py."""

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

CI_DIR = Path(__file__).resolve().parent


def load_module(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, CI_DIR / filename)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


tmt_run = load_module("tmt_ci_run", "tmt-ci-run.py")
tmt_summary = load_module("tmt_summary", "tmt-summary.py")


class TmtCiRunTest(unittest.TestCase):
    def test_find_function_line_ranges(self):
        src = (
            "pub fn alpha() -> i32 {\n"
            "    1\n"
            "}\n"
            "\n"
            "impl S {\n"
            "    fn beta(&self) -> bool {\n"
            "        if true {\n"
            "            return false;\n"
            "        }\n"
            "        true\n"
            "    }\n"
            "}\n"
        )
        self.assertEqual(tmt_run.find_function_line_ranges(src, ["alpha", "S::beta"]), [(1, 3), (6, 11)])

    def test_weekly_scope_args_handles_includes_and_excludes(self):
        args = tmt_run.weekly_scope_args(
            "fireemu-core-auth",
            "crates/fireemu-core-auth/src/jwt.rs !crates/fireemu-core-auth/src/lib.rs",
        )
        self.assertEqual(args, ["--lines", "src/jwt.rs", "--exclude-file", "src/lib.rs"])

    def test_critical_lines_for_real_list(self):
        repo_root = CI_DIR.parents[1]
        critical = CI_DIR / "mutation-critical.txt"
        auth_lines = tmt_run.critical_lines_for_package(critical, "fireemu-core-auth", repo_root)
        self.assertEqual(auth_lines, ["src/jwt.rs", "src/mfa.rs", "src/totp.rs"])
        fs_lines = tmt_run.critical_lines_for_package(critical, "fireemu-core-firestore", repo_root)
        self.assertEqual(len(fs_lines), 1)
        self.assertRegex(fs_lines[0], r"^src/store\.rs:\d+-\d+$")


class TmtSummaryTest(unittest.TestCase):
    def _write_shard(self, root: Path, package: str, report: dict, exit_code: int = 0):
        shard = root / f"mutants-shard-{package}"
        shard.mkdir(parents=True, exist_ok=True)
        (shard / "meta.json").write_text(
            json.dumps({"package": package, "exit_code": exit_code}), encoding="utf-8"
        )
        (shard / f"{package}.json").write_text(json.dumps(report), encoding="utf-8")

    def _clean_report(self, package: str, findings=None, unstable=None):
        findings = findings or []
        unstable = unstable or []
        return {
            "package": package,
            "evaluation": "complete",
            "sites": 10,
            "mutants_run": 10,
            "mutants_killed": 10 - len(findings),
            "mutants_survived": len(findings),
            "survivor_breakdown": {"reported": len(findings)},
            "findings": findings,
            "unstable": unstable,
        }

    def test_passes_when_no_new_critical_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            shards = Path(tmp) / "shards"
            out = Path(tmp) / "out"
            finding = {
                "id": "input_gap|src/jwt.rs|decode|x > 0|0",
                "kind": "input_gap",
                "file": "src/jwt.rs",
                "line": 10,
                "item": "decode",
                "code": "x > 0",
                "add_tests": [],
            }
            self._write_shard(shards, "fireemu-core-auth", self._clean_report("fireemu-core-auth", [finding]), exit_code=2)
            baseline = Path(tmp) / "baseline.txt"
            baseline.write_text("# accepted\nfireemu-core-auth|input_gap|src/jwt.rs|decode|x > 0|0\n", encoding="utf-8")
            critical = Path(tmp) / "critical.txt"
            critical.write_text("crates/fireemu-core-auth/src/jwt.rs\n", encoding="utf-8")
            rc = tmt_summary.main([
                "--expected-packages", "fireemu-core-auth",
                "--mutants-result", "success",
                "--baseline", str(baseline),
                "--critical", str(critical),
                "--fail-on-new-critical",
                str(shards), str(out),
            ])
            self.assertEqual(rc, 0)
            data = json.loads((out / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(data["accepted_findings_count"], 1)
            self.assertEqual(data["new_critical_findings"], [])

    def test_fails_code_2_on_new_critical_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            shards = Path(tmp) / "shards"
            out = Path(tmp) / "out"
            finding = {
                "id": "assertion_gap|src/store.rs|FirestoreState::transaction_conflicted|!entry.complete|0",
                "kind": "assertion_gap",
                "file": "src/store.rs",
                "line": 5347,
                "item": "FirestoreState::transaction_conflicted",
                "code": "!entry.complete",
                "add_tests": [],
            }
            self._write_shard(shards, "fireemu-core-firestore", self._clean_report("fireemu-core-firestore", [finding]), exit_code=2)
            critical = Path(tmp) / "critical.txt"
            critical.write_text("crates/fireemu-core-firestore/src/store.rs @ FirestoreState::transaction_conflicted\n", encoding="utf-8")
            rc = tmt_summary.main([
                "--expected-packages", "fireemu-core-firestore",
                "--mutants-result", "success",
                "--critical", str(critical),
                "--fail-on-new-critical",
                str(shards), str(out),
            ])
            self.assertEqual(rc, 2)

    def test_fails_code_1_on_missing_package_or_count_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            shards = Path(tmp) / "shards"
            out = Path(tmp) / "out"
            bad = self._clean_report("fireemu-core-auth")
            bad["mutants_killed"] = 1
            self._write_shard(shards, "fireemu-core-auth", bad, exit_code=0)
            rc = tmt_summary.main([
                "--expected-packages", "fireemu-core-auth fireemu-core-session",
                "--mutants-result", "success",
                str(shards), str(out),
            ])
            self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
