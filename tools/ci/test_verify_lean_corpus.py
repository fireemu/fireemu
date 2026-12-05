#!/usr/bin/env python3
"""Tests for tools/ci/verify-lean-corpus.py."""

from __future__ import annotations

import importlib.util
import pathlib
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "tools" / "ci" / "verify-lean-corpus.py"
SPEC = importlib.util.spec_from_file_location("verify_lean_corpus", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class VerifyLeanCorpusTests(unittest.TestCase):
    def test_all_repo_lean_packages_have_valid_corpus_mappings(self) -> None:
        errors = MOD.check_all_mappings(REPO_ROOT / "verification" / "lean")
        self.assertEqual(errors, [])

    def test_compare_corpus_bytes_accepts_identical_bytes(self) -> None:
        result = MOD.compare_corpus_bytes(
            b"# 1\nrow-a\n",
            b"# 1\nrow-a\n",
            pkg_name="demo",
            target_path=pathlib.Path("lean-demo.corpus"),
        )
        self.assertIsNone(result)

    def test_compare_corpus_bytes_detects_single_byte_edit(self) -> None:
        result = MOD.compare_corpus_bytes(
            b"# 1\nrow-a\n",
            b"# 1\nrow-b\n",
            pkg_name="demo",
            target_path=pathlib.Path("lean-demo.corpus"),
        )
        self.assertIsNotNone(result)
        assert result is not None
        self.assertIn("row-a", result)
        self.assertIn("row-b", result)

    def test_parse_corpus_mapping_rejects_missing_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pkg = pathlib.Path(tmp) / "fake-pkg"
            pkg.mkdir()
            (pkg / "README.md").write_text(
                "```sh\nlake exe corpus > ./missing.corpus\n```\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                MOD.parse_corpus_mapping(pkg)


if __name__ == "__main__":
    unittest.main()
