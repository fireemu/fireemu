#!/usr/bin/env python3
"""Unit tests for check-regression-guards.py (including negative cases)."""

from __future__ import annotations

import importlib.util
import pathlib
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parent / "check-regression-guards.py"
SPEC = importlib.util.spec_from_file_location("check_regression_guards", SCRIPT)
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class RegressionGuardsTest(unittest.TestCase):
    def _write(self, root: pathlib.Path, rel: str, content: str) -> None:
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    def test_workflow_tag_guard_rejects_unguarded_dispatch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write(
                root,
                ".github/workflows/sdks-ci.yml",
                "on:\n  workflow_dispatch:\njobs:\n  pub:\n    if: startsWith(github.ref, 'refs/tags/sdk-v')\n",
            )
            errs = MOD.check_workflow_tag_guards(root)
            self.assertEqual(len(errs), 1)

    def test_workflow_tag_guard_accepts_push_guarded_dispatch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write(
                root,
                ".github/workflows/sdks-ci.yml",
                "on:\n  workflow_dispatch:\njobs:\n  pub:\n"
                "    if: (github.event_name == 'push' && startsWith(github.ref, 'refs/tags/sdk-v')) || inputs.pub\n",
            )
            self.assertEqual(MOD.check_workflow_tag_guards(root), [])

    def test_exec_status_rejects_uint8(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write(
                root,
                "engine/tools/femu_cli_exec.h",
                "static inline uint32_t femu_exec_status(uint8_t code, uint8_t sig) { return code; }\n",
            )
            self.assertEqual(len(MOD.check_exec_status_width(root)), 1)

    def test_rest_fixed_qparams_rejects_direct_qp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write(
                root,
                "engine/native/services/femu_fs_rest.inc",
                "extract_query_masks_and_precond(&qp, arena);\n",
            )
            self.assertEqual(len(MOD.check_firestore_rest_fixed_qparams(root)), 1)

    def test_arena_align_smt_missing_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write(root, "engine/scripts/verify-smt.sh", "# no align smt\n")
            self.assertEqual(len(MOD.check_arena_align_smt_always_on(root)), 2)

    def test_storage_generation_routing_missing_selected_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write(
                root,
                "engine/native/services/femu_storage_requests.h",
                "static inline uint32_t femu_storage_handler_kind(uint32_t m, uint32_t p, bool u, bool l);\n",
            )
            self.assertEqual(len(MOD.check_storage_generation_routing(root)), 1)


if __name__ == "__main__":
    unittest.main()
