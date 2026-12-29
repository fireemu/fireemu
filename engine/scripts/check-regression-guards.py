#!/usr/bin/env python3
"""Static regression guards for recurring defect classes."""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]


def _extract_yaml_if_expressions(text: str) -> list[tuple[int, str]]:
    """Extract single-line and folded/literal multiline `if:` expressions from GitHub Actions YAML."""
    lines = text.splitlines()
    results: list[tuple[int, str]] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        m = re.match(r"^(\s*)if:\s*(.*)$", line)
        if not m:
            i += 1
            continue
        indent = len(m.group(1))
        rest = m.group(2).strip()
        start_line = i + 1
        if rest in (">", ">-", ">+", "|", "|-", "|+"):
            parts: list[str] = []
            i += 1
            while i < len(lines):
                nxt = lines[i]
                if nxt.strip() == "":
                    i += 1
                    continue
                nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                if nxt_indent <= indent:
                    break
                parts.append(nxt.strip())
                i += 1
            results.append((start_line, " ".join(parts)))
        else:
            results.append((start_line, rest))
            i += 1
    return results


def check_workflow_tag_guards(root: pathlib.Path) -> list[str]:
    """Ensure tag-triggered publish jobs/steps in workflow_dispatch workflows require push."""
    errors: list[str] = []
    wf_dir = root / ".github" / "workflows"
    if not wf_dir.is_dir():
        return errors
    for path in sorted(wf_dir.glob("*.yml")):
        text = path.read_text(encoding="utf-8")
        if "workflow_dispatch" not in text:
            continue
        for start_line, expr in _extract_yaml_if_expressions(text):
            if "startsWith(github.ref, 'refs/tags/" not in expr:
                continue
            # Check each tag trigger branch in the expression has a push guard nearby.
            for m in re.finditer(r"startsWith\(github\.ref,\s*'refs/tags/[^']*'\)", expr):
                window_start = max(0, m.start() - 80)
                window_end = min(len(expr), m.end() + 80)
                window = expr[window_start:window_end]
                if "github.event_name == 'push'" not in window:
                    errors.append(
                        f"{path.relative_to(root)}:{start_line}: tag condition in workflow_dispatch "
                        f"workflow must guard `{m.group(0)}` with `github.event_name == 'push'`"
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
        if re.search(r'femu_svc_get_qparam\s*\(\s*&qp\s*,\s*"(documentId|updateMask\.fieldPaths|currentDocument\.)', line):
            errors.append(
                f"{path.relative_to(root)}:{idx}: Firestore REST write parameter lookup must not use fixed-size &qp"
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
    unconditional_found = False
    depth = 0
    for line in script.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        code = stripped.split("#", 1)[0]
        opens = len(re.findall(r"(?:^|[;&|]\s*)if\b", code))
        closes = len(re.findall(r"(?:^|[;&|]\s*)fi\b", code))
        depth += opens
        if depth == 0 and re.search(r"^\s*schedule_smt\s+['\"]?verification/smt/verify_arena_align_equiv\.smt2['\"]?", code):
            unconditional_found = True
        depth = max(0, depth - closes)
    if not unconditional_found:
        errors.append(
            f"{script.relative_to(root)}: verify_arena_align_equiv.smt2 must be scheduled unconditionally (outside if/else)"
        )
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
