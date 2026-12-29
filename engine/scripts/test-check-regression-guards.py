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

    def test_workflow_tag_guard_rejects_unguarded_single_line(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write(
                root,
                ".github/workflows/sdks-ci.yml",
                "on:\n  workflow_dispatch:\njobs:\n  pub:\n    if: startsWith(github.ref, 'refs/tags/sdk-v')\n",
            )
            self.assertEqual(len(MOD.check_workflow_tag_guards(root)), 1)

    def test_workflow_tag_guard_rejects_unguarded_multiline_folded(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write(
                root,
                ".github/workflows/sdks-ci.yml",
                "on:\n  workflow_dispatch:\njobs:\n  publish-pypi:\n"
                "    if: >-\n"
                "      github.repository == 'fireemu/fireemu' &&\n"
                "      (startsWith(github.ref, 'refs/tags/sdk-python-v') ||\n"
                "       (github.event_name == 'workflow_dispatch' && inputs.publish_pypi == true))\n",
            )
            self.assertEqual(len(MOD.check_workflow_tag_guards(root)), 1)

    def test_workflow_tag_guard_accepts_push_guarded_multiline(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write(
                root,
                ".github/workflows/sdks-ci.yml",
                "on:\n  workflow_dispatch:\njobs:\n  publish-pypi:\n"
                "    if: >-\n"
                "      github.repository == 'fireemu/fireemu' &&\n"
                "      ((github.event_name == 'push' && startsWith(github.ref, 'refs/tags/sdk-python-v')) ||\n"
                "       (github.event_name == 'workflow_dispatch' && inputs.publish_pypi == true))\n",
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

    def test_rest_fixed_qparams_rejects_direct_qp_and_document_id(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write(
                root,
                "engine/native/services/femu_fs_rest.inc",
                'extract_query_masks_and_precond(&qp, arena);\n'
                'femu_svc_get_qparam(&qp, "documentId", &doc_id);\n',
            )
            self.assertEqual(len(MOD.check_firestore_rest_fixed_qparams(root)), 2)

    def test_workflow_tag_guard_boolean_structure_and_comments(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write(
                root,
                ".github/workflows/sdks-ci.yml",
                "on:\n"                                                                                          # 1
                "  workflow_dispatch:\n"                                                                         # 2
                "jobs:\n"                                                                                        # 3
                "  bad-or:\n"                                                                                    # 4
                "    if: >-\n"                                                                                   # 5
                "      (github.event_name == 'workflow_dispatch' ||\n"                                           # 6
                "       github.event_name == 'push') &&\n"                                                       # 7
                "      startsWith(github.ref, 'refs/tags/sdk-python-v')\n"                                       # 8
                "  bad-nospace:\n"                                                                               # 9
                "    if: startsWith(github.ref,'refs/tags/sdk-jvm-v')\n"                                         # 10
                "  bad-comment:\n"                                                                               # 11
                "    if: startsWith(github.ref, 'refs/tags/sdk-go-v') # github.event_name == 'push'\n"           # 12
                "  bad-neg-unknown:\n"                                                                           # 13
                "    if: startsWith(github.ref, 'refs/tags/sdk-a-') && !cancelled()\n"                           # 14
                "  bad-neg-tag:\n"                                                                               # 15
                "    if: startsWith(github.ref, 'refs/tags/sdk-a-') && !startsWith(github.ref, 'refs/tags/b-')\n" # 16
                "  bad-quoted:\n"                                                                                # 17
                "    if: \"${{ github.event_name == 'push' || startsWith(github.ref, 'refs/tags/sdk-c-') }}\"\n" # 18
                "  bad-trailing:\n"                                                                              # 19
                "    if: (github.event_name == 'push') == false && startsWith(github.ref, 'refs/tags/sdk-d-')\n" # 20
                "  good-outer-push:\n"                                                                           # 21
                "    if: >-\n"                                                                                   # 22
                "      github.event_name == 'push' && !cancelled() &&\n"                                         # 23
                "      (startsWith(github.ref, 'refs/tags/sdk-a-') ||\n"                                         # 24
                "       startsWith(github.ref, 'refs/tags/sdk-b-'))\n"                                          # 25
                "  good-quoted:\n"                                                                               # 26
                "    if: \"${{ github.event_name == 'push' && (startsWith(github.ref, 'refs/tags/sdk-a-') || startsWith(github.ref, 'refs/tags/sdk-b-')) }}\"\n" # 27
                "    steps:\n"                                                                                   # 28
                "      - if: startsWith(github.ref, 'refs/tags/sdk-dart-v')\n"                                   # 29
                "        run: echo hi\n",                                                                        # 30
            )
            errs = MOD.check_workflow_tag_guards(root)
            lines = {int(e.split(":")[1]) for e in errs}
            self.assertEqual(lines, {5, 10, 12, 14, 16, 18, 20, 29})

    def test_arena_align_smt_inside_if_fails_and_outside_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self._write(root, "engine/verification/smt/verify_arena_align_equiv.smt2", "(check-sat)\n")
            self._write(
                root,
                "engine/scripts/verify-smt.sh",
                'if [ -z "$PEQUIV" ]; then\n  schedule_smt "verification/smt/verify_arena_align_equiv.smt2" 1\nfi\n',
            )
            self.assertEqual(len(MOD.check_arena_align_smt_always_on(root)), 1)
            self._write(
                root,
                "engine/scripts/verify-smt.sh",
                'if [ -z "$PEQUIV" ]; then\n  schedule_smt "verification/smt/verify_simd_equiv.smt2" 4\nfi\n'
                'schedule_smt "verification/smt/verify_arena_align_equiv.smt2" 1\n',
            )
            self.assertEqual(MOD.check_arena_align_smt_always_on(root), [])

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
