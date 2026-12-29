#!/usr/bin/env python3
"""Static regression guards for recurring defect classes."""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]


def _strip_yaml_comment(text: str) -> str:
    """Strip unquoted YAML `# ...` comments."""
    in_single = False
    in_double = False
    for idx, ch in enumerate(text):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double and (idx == 0 or text[idx - 1].isspace()):
            return text[:idx].rstrip()
    return text.rstrip()


def _extract_yaml_if_expressions(text: str) -> list[tuple[int, str]]:
    """Extract single-line and folded/literal multiline `if:` expressions from GitHub Actions YAML."""
    lines = text.splitlines()
    results: list[tuple[int, str]] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        m = re.match(r"^(\s*(?:-\s+)?)if:\s*(.*)$", line)
        if not m:
            i += 1
            continue
        indent = len(m.group(1))
        rest = _strip_yaml_comment(m.group(2)).strip()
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


_TAG_MATCH_RE = re.compile(r"startsWith\(\s*github\.ref\s*,\s*'refs/tags/[^']*'\s*\)")


def _unquote_yaml_scalar(text: str) -> str:
    """Strip outer single or double YAML quotes if the entire scalar is quoted."""
    s = text.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return s[1:-1]
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return s[1:-1].replace("''", "'")
    return s


def _eval_atom_on_dispatch_tag(atom: str) -> bool | None:
    """Kleene 3-valued evaluation (True, False, None=Unknown) under workflow_dispatch + tag ref + inputs.*=false."""
    s = _unquote_yaml_scalar(atom).strip()
    if s.startswith("${{") and s.endswith("}}"):
        s = s[3:-2].strip()
    if s == "true":
        return True
    if s == "false":
        return False
    if re.fullmatch(r"github\.event_name\s*==\s*'push'", s):
        return False
    if re.fullmatch(r"github\.event_name\s*!=\s*'push'", s):
        return True
    if re.fullmatch(r"github\.event_name\s*==\s*'workflow_dispatch'", s):
        return True
    if re.fullmatch(r"github\.event_name\s*!=\s*'workflow_dispatch'", s):
        return False
    if re.fullmatch(r"inputs\.[A-Za-z0-9_-]+\s*==\s*true", s) or re.fullmatch(r"inputs\.[A-Za-z0-9_-]+", s):
        return False
    if re.fullmatch(r"inputs\.[A-Za-z0-9_-]+\s*==\s*false", s):
        return True
    # Any tag match or other predicate could be True or False depending on the concrete tag/context.
    return None


def _k_not(v: bool | None) -> bool | None:
    return None if v is None else (not v)


def _k_and(a: bool | None, b: bool | None) -> bool | None:
    if a is False or b is False:
        return False
    if a is True and b is True:
        return True
    return None


def _k_or(a: bool | None, b: bool | None) -> bool | None:
    if a is True or b is True:
        return True
    if a is False and b is False:
        return False
    return None


def _eval_expr_on_dispatch_tag(expr: str) -> bool:
    """Return True if expr can possibly evaluate true on workflow_dispatch with inputs.*=false (or fails to parse)."""
    s = _unquote_yaml_scalar(expr).strip()
    if s.startswith("${{") and s.endswith("}}"):
        s = s[3:-2].strip()
    tokens: list[str] = []
    i = 0
    n = len(s)
    buf: list[str] = []
    in_single = False
    in_double = False
    paren_call = 0

    def flush() -> None:
        chunk = "".join(buf).strip()
        if chunk:
            tokens.append(chunk)
        buf.clear()

    while i < n:
        ch = s[i]
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue
        if not in_single and not in_double:
            if paren_call == 0 and s[i : i + 2] in ("||", "&&"):
                flush()
                tokens.append(s[i : i + 2])
                i += 2
                continue
            if ch == "(":
                prev = "".join(buf).rstrip()
                if prev and re.search(r"[A-Za-z0-9_]$", prev):
                    paren_call += 1
                    buf.append(ch)
                else:
                    flush()
                    tokens.append("(")
                i += 1
                continue
            if ch == ")":
                if paren_call > 0:
                    paren_call -= 1
                    buf.append(ch)
                else:
                    flush()
                    tokens.append(")")
                i += 1
                continue
            if ch == "!" and s[i : i + 2] != "!=" and paren_call == 0 and not "".join(buf).strip():
                tokens.append("!")
                i += 1
                continue
        buf.append(ch)
        i += 1
    flush()

    pos = 0
    parse_error = False

    def parse_or() -> bool | None:
        nonlocal pos
        val = parse_and()
        while pos < len(tokens) and tokens[pos] == "||":
            pos += 1
            rhs = parse_and()
            val = _k_or(val, rhs)
        return val

    def parse_and() -> bool | None:
        nonlocal pos
        val = parse_not()
        while pos < len(tokens) and tokens[pos] == "&&":
            pos += 1
            rhs = parse_not()
            val = _k_and(val, rhs)
        return val

    def parse_not() -> bool | None:
        nonlocal pos
        if pos < len(tokens) and tokens[pos] == "!":
            pos += 1
            return _k_not(parse_not())
        return parse_primary()

    def parse_primary() -> bool | None:
        nonlocal pos, parse_error
        if pos >= len(tokens):
            parse_error = True
            return None
        tok = tokens[pos]
        if tok == "(":
            pos += 1
            val = parse_or()
            if pos < len(tokens) and tokens[pos] == ")":
                pos += 1
            else:
                parse_error = True
            return val
        if tok in (")", "||", "&&"):
            parse_error = True
            return None
        pos += 1
        return _eval_atom_on_dispatch_tag(tok)

    result = parse_or()
    if parse_error or pos != len(tokens):
        return True
    # Conservative: only False proves the expression cannot fire on workflow_dispatch with inputs=false.
    return result is not False


def check_workflow_tag_guards(root: pathlib.Path) -> list[str]:
    """Ensure tag-triggered publish jobs/steps in workflow_dispatch workflows cannot fire on dispatch with inputs=false."""
    errors: list[str] = []
    wf_dir = root / ".github" / "workflows"
    if not wf_dir.is_dir():
        return errors
    for path in sorted(wf_dir.glob("*.yml")):
        text = path.read_text(encoding="utf-8")
        if "workflow_dispatch" not in text:
            continue
        for start_line, expr in _extract_yaml_if_expressions(text):
            if not _TAG_MATCH_RE.search(expr):
                continue
            if _eval_expr_on_dispatch_tag(expr):
                errors.append(
                    f"{path.relative_to(root)}:{start_line}: tag condition in workflow_dispatch "
                    f"workflow still evaluates true on workflow_dispatch with publish inputs=false ({expr})"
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
