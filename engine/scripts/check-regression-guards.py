#!/usr/bin/env python3
"""Static regression guards for recurring defect classes."""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]


def check_workflow_tag_guards(root: pathlib.Path) -> list[str]:
    """Ensure tag-triggered publish jobs in workflow_dispatch workflows require push."""
    errors: list[str] = []
    wf_dir = root / ".github" / "workflows"
    if not wf_dir.is_dir():
        return errors
    for path in sorted(wf_dir.glob("*.yml")):
        text = path.read_text(encoding="utf-8")
        if "workflow_dispatch" not in text:
            continue
        for idx, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if not stripped.startswith("if:"):
                continue
            if "startsWith(github.ref, 'refs/tags/" not in stripped:
                continue
            if "github.event_name == 'push'" not in stripped:
                errors.append(
                    f"{path.relative_to(root)}:{idx}: tag condition in workflow_dispatch "
                    f"workflow must guard with `github.event_name == 'push'`"
                )
    return errors


def check_exec_status_width(root: pathlib.Path) -> list[str]:
    """Ensure femu_exec_status does not truncate process exit codes to uint8_t."""
    errors: list[str] = []
    path = root / "engine" / "tools" / "femu_cli_exec.h"
    if not path.is_file():
        return [f"missing {path.relative_to(root)}"]
    text = path.read_text(encoding="utf-8")
    m = re.search(r"femu_exec_status\s*\(\s*([^,)]+)", text)
    if not m:
        return [f"{path.relative_to(root)}: femu_exec_status signature not found"]
    first_arg = m.group(1).strip()
    if re.search(r"\buint8_t\b", first_arg):
        errors.append(
            f"{path.relative_to(root)}: femu_exec_status exit code parameter must not be uint8_t ({first_arg})"
        )
    return errors


def check_firestore_rest_fixed_qparams(root: pathlib.Path) -> list[str]:
    """Ensure Firestore REST write paths do not pass fixed-capacity femu_qparams_t directly."""
    errors: list[str] = []
    path = root / "engine" / "native" / "services" / "femu_fs_rest.inc"
    if not path.is_file():
        return [f"missing {path.relative_to(root)}"]
    text = path.read_text(encoding="utf-8")
    for idx, line in enumerate(text.splitlines(), 1):
        if re.search(r"extract_query_masks_and_precond\s*\(\s*&qp\b", line):
            errors.append(
                f"{path.relative_to(root)}:{idx}: extract_query_masks_and_precond must use "
                f"expanded variable-length query parameters, not fixed-size &qp"
            )
    return errors


def check_arena_align_smt_always_on(root: pathlib.Path) -> list[str]:
    """Ensure arena alignment SMT proof exists and runs unconditionally in verify-smt.sh."""
    errors: list[str] = []
    smt = root / "engine" / "verification" / "smt" / "verify_arena_align_equiv.smt2"
    script = root / "engine" / "scripts" / "verify-smt.sh"
    if not smt.is_file():
        errors.append(f"missing {smt.relative_to(root)}")
    if not script.is_file():
        return errors + [f"missing {script.relative_to(root)}"]
    text = script.read_text(encoding="utf-8")
    if "verify_arena_align_equiv.smt2" not in text:
        errors.append(f"{script.relative_to(root)}: does not invoke verify_arena_align_equiv.smt2")
    return errors


def check_storage_generation_routing(root: pathlib.Path) -> list[str]:
    """Ensure femu_storage_handler_kind explicitly routes generation-selected requests."""
    errors: list[str] = []
    path = root / "engine" / "native" / "services" / "femu_storage_requests.h"
    if not path.is_file():
        return [f"missing {path.relative_to(root)}"]
    text = path.read_text(encoding="utf-8")
    m = re.search(r"femu_storage_handler_kind\s*\(([^)]+)\)", text)
    if not m:
        return [f"{path.relative_to(root)}: femu_storage_handler_kind signature not found"]
    params = m.group(1)
    if "selected" not in params:
        errors.append(
            f"{path.relative_to(root)}: femu_storage_handler_kind must accept generation selection flag"
        )
    return errors


def run_all(root: pathlib.Path = ROOT) -> list[str]:
    errors: list[str] = []
    errors.extend(check_workflow_tag_guards(root))
    errors.extend(check_exec_status_width(root))
    errors.extend(check_firestore_rest_fixed_qparams(root))
    errors.extend(check_arena_align_smt_always_on(root))
    errors.extend(check_storage_generation_routing(root))
    return errors


def main() -> int:
    errors = run_all(ROOT)
    if errors:
        for err in errors:
            print(f"regression-guard FAIL: {err}", file=sys.stderr)
        return 1
    print("regression-guards: all 5 checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
