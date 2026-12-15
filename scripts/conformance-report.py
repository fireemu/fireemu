#!/usr/bin/env python3
"""Generate a machine-readable JSON and Markdown conformance report from Makefile targets.

Validates test/conformance/report_manifest.json against every `conformance*` and `diff*` target
in Makefile (failing on missing or stale entries), runs eligible targets, parses input counts,
differences, and known differences from each target's output, and writes:
  - build/conformance-report.json
  - build/conformance-report.md

Usage:
  python3 scripts/conformance-report.py [--check-manifest] [--include-slow]
                                        [--targets t1,t2] [--from-logs]
                                        [--json-out PATH] [--md-out PATH]
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST = ROOT / "test" / "conformance" / "report_manifest.json"
DEFAULT_MAKEFILE = ROOT / "Makefile"
DEFAULT_JSON_OUT = ROOT / "build" / "conformance-report.json"
DEFAULT_MD_OUT = ROOT / "build" / "conformance-report.md"
DEFAULT_LOG_DIR = ROOT / "build" / "conformance-report-logs"

VALID_ORACLE_KINDS = {"spec", "library", "product", "spec+library", "spec+product"}
VALID_TIERS = {"standalone", "reference", "slow"}
REQUIRED_TARGET_FIELDS = (
    "target",
    "tier",
    "aggregates",
    "component",
    "source_dirs",
    "oracle_kind",
    "oracle_name",
    "oracle_version",
    "requires",
    "parser",
)


def extract_makefile_targets(makefile_path: Path) -> set:
    text = makefile_path.read_text(encoding="utf-8")
    return set(re.findall(r"^((?:conformance|diff)[A-Za-z0-9_-]*)\s*:", text, re.M))


def rel_path(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(ROOT))
    except ValueError:
        return str(path)


def load_and_validate_manifest(manifest_path: Path, makefile_path: Path) -> dict:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema_version") != 1:
        raise ValueError(f"unsupported manifest schema_version: {manifest.get('schema_version')!r}")

    excluded = manifest.get("excluded_targets")
    targets = manifest.get("targets")
    if not isinstance(excluded, dict) or not isinstance(targets, list):
        raise ValueError("manifest must contain object 'excluded_targets' and list 'targets'")

    seen_targets = set()
    for entry in targets:
        for field in REQUIRED_TARGET_FIELDS:
            if field not in entry:
                raise ValueError(f"manifest target {entry.get('target')!r} missing field {field!r}")
        name = entry["target"]
        if name in seen_targets:
            raise ValueError(f"duplicate manifest target: {name}")
        seen_targets.add(name)
        if entry["tier"] not in VALID_TIERS:
            raise ValueError(f"manifest target {name}: invalid tier {entry['tier']!r}")
        if entry["oracle_kind"] not in VALID_ORACLE_KINDS:
            raise ValueError(f"manifest target {name}: invalid oracle_kind {entry['oracle_kind']!r}")
        if not entry["source_dirs"] or not isinstance(entry["source_dirs"], list):
            raise ValueError(f"manifest target {name}: source_dirs must be a non-empty list")
        if entry["parser"] not in PARSERS:
            raise ValueError(f"manifest target {name}: unknown parser {entry['parser']!r}")

    for name, meta in excluded.items():
        if not isinstance(meta, dict) or meta.get("kind") not in ("aggregate", "helper") or not meta.get("reason", "").strip():
            raise ValueError(f"excluded target {name!r} must have kind ('aggregate'|'helper') and non-empty reason")

    overlap = seen_targets & set(excluded)
    if overlap:
        raise ValueError(f"targets listed in both 'targets' and 'excluded_targets': {sorted(overlap)}")

    make_targets = extract_makefile_targets(makefile_path)
    manifest_all = seen_targets | set(excluded)
    missing = sorted(make_targets - manifest_all)
    stale = sorted(manifest_all - make_targets)
    errors = []
    if missing:
        errors.append(f"Makefile targets missing from {rel_path(manifest_path)}: {', '.join(missing)}")
    if stale:
        errors.append(f"Stale manifest entries not in Makefile: {', '.join(stale)}")
    if errors:
        raise ValueError("; ".join(errors))
    return manifest


# --- Per-target output parsers ---
# Each parser returns (inputs: int | None, diffs: int | None, known_diffs: int | None, detail: str).

def parse_conformance_urls(text: str):
    m = re.search(
        r"inputs=(\d+)\s+Rust checks=(\d+)(?:\s+layered checks=(\d+))?\s+C mismatches=(\d+)\s+WHATWG differences=(\d+)",
        text,
    )
    if not m:
        return None, None, None, ""
    inputs = int(m.group(1))
    layered = int(m.group(3)) if m.group(3) else int(m.group(2))
    diffs = int(m.group(4))
    known = int(m.group(5))
    return inputs, diffs, known, f"{layered} layered checks; {known} pinned WHATWG diffs"


def parse_conformance_origin(text: str):
    m = re.search(r"(\d+)\s+values\s+\((\d+)\s+browser origins\),\s+(\d+)\s+failures", text)
    if not m:
        return None, None, None, ""
    return int(m.group(1)), int(m.group(3)), 0, f"{m.group(2)} browser origins"


def parse_checks_with_known(text: str):
    m = re.search(r"(\d+)\s+checks,\s+(\d+)\s+failures", text)
    if not m:
        return None, None, None, ""
    known = 0
    km = re.search(r"known differences:\s*(.*)", text)
    if km and km.group(1).strip():
        known = sum(int(x) for x in re.findall(r"\b(\d+)\b", km.group(1)))
    return int(m.group(1)), int(m.group(2)), known, ""


def parse_conformance_toml(text: str):
    m = re.search(
        r"toml conformance:\s+(\d+)\s+valid\s+\+\s+(\d+)\s+invalid toml-test files,\s+"
        r"(\d+)\s+reference comparisons.*?,\s+(\d+)\s+known differences,\s+"
        r"(\d+)\s+pinned diagnostic differences,\s+(\d+)\s+unexpected,\s+(\d+)\s+stale",
        text,
    )
    if not m:
        return None, None, None, ""
    spec_total = int(m.group(1)) + int(m.group(2))
    compat = int(m.group(3))
    known_val = int(m.group(4))
    known_msg = int(m.group(5))
    diffs = int(m.group(6)) + int(m.group(7))
    return spec_total + compat, diffs, known_val + known_msg, f"{spec_total} toml-test + {compat} compat; {known_msg} pinned diagnostic diffs"


def parse_conformance_hpack(text: str):
    m = re.search(
        r"hpack conformance:.*?(\d+)\s+spec blocks,\s+(\d+)\s+mutants,\s+(\d+)\s+PICT rows,\s+(?:\d+\s+dynamic table probes,\s+)?"
        r"(\d+)\s+blocks compared with Go,\s+(\d+)\s+field lists compared with h2,\s+"
        r"pinned differences\s+(\{[^}]*\}),\s+(\d+)\s+failures",
        text,
    )
    if not m:
        return None, None, None, ""
    spec_blocks = int(m.group(1))
    mutants = int(m.group(2))
    go_blocks = int(m.group(4))
    pinned_dict = m.group(6)
    known = sum(int(x) for x in re.findall(r":\s*(\d+)", pinned_dict))
    diffs = int(m.group(7))
    return go_blocks, diffs, known, f"{spec_blocks} spec blocks + {mutants} mutants"


def parse_scenarios_failures(text: str):
    m = re.search(r"(\d+)\s+(?:scenarios|rows),\s+(?:\d+\s+message differences,\s+)?(\d+)\s+failures", text)
    if not m:
        return None, None, None, ""
    return int(m.group(1)), int(m.group(2)), 0, ""


def parse_conformance_crypto(text: str):
    m = re.search(r"(\d+)\s+checks,\s+(\d+)\s+failures", text)
    if not m:
        return None, None, None, ""
    cat_m = re.search(r"refusal categories:\s*(.*)", text)
    detail = cat_m.group(1).strip() if cat_m else ""
    return int(m.group(1)), int(m.group(2)), 0, detail


def parse_conformance_jwt(text: str):
    m = re.search(r"(\d+)\s+checks,\s+(\d+)\s+failures", text)
    if not m:
        return None, None, None, ""
    total = int(m.group(1))
    diffs = int(m.group(2))
    pict_m = re.search(r"(?:ok|BAD)\s+(\d+)\s+(\d+)\s+jwt-pict", text)
    if pict_m:
        total += int(pict_m.group(1))
        diffs += int(pict_m.group(2))
    known = 0
    km = re.search(r"known differences:\s*(.*)", text)
    if km and km.group(1).strip():
        known = sum(int(x) for x in re.findall(r"\b(\d+)\b", km.group(1)))
    cat_m = re.search(r"refusal categories:\s*(.*)", text)
    detail = cat_m.group(1).strip() if cat_m else ""
    return total, diffs, known, detail


def parse_conformance_tz(text: str):
    m = re.search(r"tzdb\s+(\S+):\s+(\d+)\s+zones,\s+(\d+)\s+checks,\s+(\d+)\s+differences", text)
    if not m:
        return None, None, None, ""
    return int(m.group(3)), int(m.group(4)), 0, f"tzdb {m.group(1)}, {m.group(2)} zones"


def parse_conformance_json(text: str):
    sm = re.search(r"JSONTestSuite:\s+(\d+)\s+files.*?generated:\s+(\d+);", text)
    dm = re.search(r"doubles:\s+(\d+)\s+compared with serde_json,\s+(\d+)\s+different", text)
    fm = re.search(r"^(\d+)\s+failures\s*$", text, re.M)
    if not sm or not dm or not fm:
        return None, None, None, ""
    inputs = int(sm.group(1)) + int(sm.group(2)) + int(dm.group(1))
    diffs = int(fm.group(1))
    pinned_lines = re.findall(r"^\s*pinned\s+\S+:\s*(.+)$", text, re.M)
    known = sum(len([x for x in line.split(",") if x.strip()]) for line in pinned_lines)
    return inputs, diffs, known, f"{sm.group(1)} JSONTestSuite + {sm.group(2)} generated + {dm.group(1)} f64"


def parse_conformance_google_json(text: str):
    m = re.search(r"Google JSON:\s+(\d+)\s+PICT rows,\s+(\d+)\s+oracle cases,\s+(\d+)\s+differences", text)
    if not m:
        return None, None, None, ""
    return int(m.group(2)), int(m.group(3)), 0, f"{m.group(1)} PICT rows"


def parse_conformance_json_esf(text: str):
    m = re.search(r"ESF:\s+(\d+)\s+cases\s+\((\d+)\s+PICT\),\s+(\d+)\s+accepted,\s+(\d+)\s+differences", text)
    if not m:
        return None, None, None, ""
    return int(m.group(1)), int(m.group(4)), 0, f"{m.group(2)} PICT, {m.group(3)} accepted"


def parse_conformance_ws(text: str):
    m = re.search(
        r"websocket:\s+(\d+)\s+RFC 6455 cases.*?,\s+(\d+)\s+mutants,(?:\s+(\d+)\s+PICT traces,)?\s+(\d+)\s+handshake keys;\s+(\d+)\s+failures",
        text,
    )
    if not m:
        return None, None, None, ""
    pict = int(m.group(3)) if m.group(3) else 0
    total = int(m.group(1)) + int(m.group(2)) + pict + int(m.group(4))
    pict_part = f" + {pict} PICT" if pict else ""
    return total, int(m.group(5)), 0, f"{m.group(1)} RFC + {m.group(2)} mutants{pict_part} + {m.group(4)} keys"


def parse_conformance_re2_exhaustive(text: str):
    if not re.search(r"^re2:\s+107956\s+regexps\b", text, re.M):
        return None, None, None, ""
    return parse_conformance_re2(text)


def parse_conformance_re2(text: str):
    m = re.search(
        r"re2:\s+(\d+)\s+regexps.*?,\s+(\d+)\s+pairs compared with RE2\s+\((\d+)\s+pinned differences.*?,\s+(\d+)\s+lines compared with the reference;\s+(\d+)\s+failures",
        text,
    )
    if not m:
        return None, None, None, ""
    cm = re.search(r"re2 classes:\s+(\d+)\s+single-character patterns", text)
    class_n = int(cm.group(1)) if cm else 0
    inputs = int(m.group(2)) + int(m.group(4))
    return inputs, int(m.group(5)), int(m.group(3)), f"{m.group(1)} regexps, {class_n} Unicode classes"


def parse_conformance_utf8(text: str):
    m = re.search(
        r"utf-8:\s+(\d+)\s+sequences stepped,\s+(\d+)\s+strings validated and measured in UTF-16(?:\s*\([^)]*\))?;\s+(\d+)\s+failures",
        text,
    )
    if not m:
        return None, None, None, ""
    return int(m.group(1)) + int(m.group(2)), int(m.group(3)), 0, f"{m.group(1)} stepped + {m.group(2)} strings"


def parse_conformance_misc(text: str):
    tm = re.search(r"rfc3339:\s+(\d+)\s+valid and\s+(\d+)\s+invalid timestamps,\s+(\d+)\s+mutations.*?;\s+(\d+)\s+failures", text)
    gm = re.search(r"glob:\s+(\d+)\s+patterns.*?,\s+(\d+)\s+pattern and name pairs.*?;\s+(\d+)\s+failures", text)
    xm = re.search(r"xml:\s+(\d+)\s+texts.*?;\s+(\d+)\s+failures", text)
    if not tm or not gm or not xm:
        return None, None, None, ""
    t_in = int(tm.group(1)) + int(tm.group(2)) + int(tm.group(3))
    g_in = int(gm.group(1)) + int(gm.group(2))
    x_in = int(xm.group(1))
    diffs = int(tm.group(4)) + int(gm.group(3)) + int(xm.group(2))
    return t_in + g_in + x_in, diffs, 0, f"rfc3339={t_in}, glob={g_in}, xml={x_in}"


def parse_diff_proto_conformance(text: str):
    m = re.search(
        r"proto-conformance\s+seed=\S+\s+generated=(\d+)\s+boundary=(\d+)\s+differences=(\d+)\s+new=(\d+)\s+stale=(\d+)",
        text,
    )
    if not m:
        return None, None, None, ""
    inputs = int(m.group(1)) + int(m.group(2))
    known = int(m.group(3)) - int(m.group(4))
    diffs = int(m.group(4)) + int(m.group(5))
    return inputs, diffs, max(0, known), f"{m.group(1)} generated + {m.group(2)} boundary"


def parse_diff_cel_fuzz(text: str):
    matches = re.findall(
        r"cel-fuzz\s+\(profile=(\w+),.*?=\s+(\d+)\s+total evaluations.*?;\s+(\d+)\s+pinned differences,\s+(\d+)\s+unpinned/stale failures",
        text,
    )
    if not matches:
        return None, None, None, ""
    inputs = sum(int(m[1]) for m in matches)
    known = sum(int(m[2]) for m in matches)
    diffs = sum(int(m[3]) for m in matches)
    return inputs, diffs, known, ", ".join(f"{m[0]}={m[1]}" for m in matches)


def parse_diff_order_fuzz(text: str):
    matches = re.findall(r"\[diff-oracle\]\s+order-fuzz[^:]*:\s+(\d+)\s+pairs.*?,\s+(\d+)\s+differences", text)
    if not matches:
        return None, None, None, ""
    inputs = sum(int(m[0]) for m in matches)
    diffs = sum(int(m[1]) for m in matches)
    return inputs, diffs, 0, f"{len(matches)} batches"


def parse_diff_btree_fuzz(text: str):
    matches = re.findall(r"Verified\s+(\d+)\s+stateful CoW B\+Tree mutations.*?\((\d+)\s+divergences\)", text)
    if not matches:
        return None, None, None, ""
    inputs = sum(int(m[0]) for m in matches)
    diffs = sum(int(m[1]) for m in matches)
    return inputs, diffs, 0, f"{len(matches)} runs"


def parse_diff_pipeline_double(text: str):
    m = re.search(r"Pipeline doubles:\s+(\d+)\s+cases,\s+(\d+)\s+differences", text)
    if not m:
        return None, None, None, ""
    return int(m.group(1)), int(m.group(2)), 0, ""


def parse_diff_test(text: str):
    total = 0
    groups = 0
    # 1. "[diff-oracle] Verified N ..."
    for m in re.finditer(r"\[diff-oracle\]\s+Verified\s+(\d+)\b", text):
        total += int(m.group(1))
        groups += 1
    # 2. "[diff-oracle] N <subsystem> ... matched ..."
    for m in re.finditer(r"\[diff-oracle\]\s+(\d+)\s+.*?\bmatched\b", text):
        total += int(m.group(1))
        groups += 1
    # 3. Cloud Functions (N differential cases), Pub/Sub (N cases: ...), Pub/Sub protobuf (N decode cases: ...)
    for pat in (
        r"\((\d+)\s+differential cases\)",
        r"\((\d+)\s+cases:",
        r";\s+(\d+)\s+decode cases:",
        r"\[diff-oracle\]\s+RTDB tree:\s+(\d+)\s+script lines",
        r"\[diff-oracle\]\s+RTDB hashes and queries:\s+(\d+)\s+script lines",
        r"\[diff-oracle\]\s+RTDB JSON:\s+(\d+)\s+script lines",
        r"\[diff-oracle\]\s+RTDB regex admission:\s+(\d+)\s+literals",
        r"\[diff-rtdb-rules\]\s+(\d+)\s+files:",
        r"RTDB optional concatenation:\s+(\d+)\s+Rules cases passed",
    ):
        for m in re.finditer(pat, text):
            total += int(m.group(1))
            groups += 1
    # 4. RTDB keys/paths/numbers/push ids/server values/multipath updates
    km = re.search(
        r"\[diff-oracle\]\s+RTDB keys\s+\((\d+)\s+name_compare pairs,\s+(\d+)\s+byte keys\),\s+"
        r"paths\s+\((\d+)\s+parses,\s+(\d+)\s+joins\),\s+numbers\s+\((\d+)\s+pairs\),\s+"
        r"push ids\s+\((\d+)\s+runs\),\s+server values\s+\((\d+)\),\s+multipath updates\s+\((\d+)\)",
        text,
    )
    if km:
        total += sum(int(km.group(i)) for i in range(1, 9))
        groups += 1
    # 5. RTDB counted expressions
    cm = re.search(r"RTDB counted expressions:\s+(\d+)\s+table rows and\s+(\d+)\s+seeded cases matched", text)
    if cm:
        total += int(cm.group(1)) + int(cm.group(2))
        groups += 1
    if groups == 0:
        return None, None, None, ""
    divs = sum(int(x) for x in re.findall(r"\((\d+)\s+divergences?\)", text))
    return total, divs, 0, f"{groups} oracle groups"


def parse_cases_differences(text: str):
    m = re.search(r"(\d+)\s+cases,\s+(\d+)\s+differences", text)
    if not m:
        return None, None, None, ""
    return int(m.group(1)), int(m.group(2)), 0, ""


def parse_conformance_h2frames(text: str):
    m = re.search(r"(\d+)\s+scenarios,\s+(\d+)\s+failures", text)
    if not m:
        return None, None, None, ""
    diff_lines = len(re.findall(r"^(?:ok |BAD)\s+DIFF\s+", text, re.M))
    failures = int(m.group(2))
    known = diff_lines if failures == 0 else max(0, diff_lines - failures)
    return int(m.group(1)), failures, known, f"{known} pinned RFC-vs-h2 diffs"


def parse_diff_pipeline_refusals(text: str):
    rows = re.findall(r"^(?:emulator|strict)\s+\S+\s+(match|DIFF)\s*$", text, re.M)
    if not rows:
        return None, None, None, ""
    diffs = sum(1 for r in rows if r == "DIFF")
    return len(rows), diffs, 0, "emulator + strict profiles"


def parse_diff_rtdb_0794(text: str):
    matches = re.findall(r"^(strict|emulator):\s+(\d+)\s+RTDB comparisons,\s+(\d+)\s+differences", text, re.M)
    if not matches:
        return None, None, None, ""
    inputs = sum(int(m[1]) for m in matches)
    diffs = sum(int(m[2]) for m in matches)
    return inputs, diffs, 0, ", ".join(f"{m[0]}={m[1]}" for m in matches)


def parse_diff_google_json(text: str):
    m = re.search(r"Remote Config quoting:\s+(\d+)\s+cases,\s+(\d+)\s+pinned,\s+(\d+)\s+unexpected or stale", text)
    if not m:
        return None, None, None, ""
    return int(m.group(1)), int(m.group(3)), int(m.group(2)), ""


def parse_diff_test_firestore_pipeline(text: str):
    m = re.search(r"(\d+)\s+matches,\s+(\d+)\s+new differences", text)
    if not m:
        return None, None, None, ""
    refusals = len(re.findall(r"^config refusal\s+", text, re.M))
    return int(m.group(1)) + int(m.group(2)) + refusals, int(m.group(2)), 0, f"{refusals} config refusal checks"


def parse_diff_test_firestore_rest_h2c(text: str):
    m = re.search(
        r"firestore_rest_h2c:\s+(\d+)\s+cases.*?,\s+(\d+)\s+diffs\s+\((\d+)\s+pinned\),\s+(\d+)\s+problems",
        text,
    )
    if not m:
        return None, None, None, ""
    return int(m.group(1)), int(m.group(4)), int(m.group(3)), ""


def parse_conformance_h2spec(text: str):
    m = re.search(
        r"h2spec:\s+(\d+)\s+cases,\s+(\d+)\s+failing\s+\((\d+)\s+pinned\),\s+(\d+)\s+skipped,\s+(\d+)\s+problems",
        text,
    )
    if not m:
        return None, None, None, ""
    return int(m.group(1)), int(m.group(5)), int(m.group(3)), f"{m.group(4)} skipped by h2spec"


def parse_diff_test_public_rest(text: str):
    # Count executed python differential script invocations echoed by make/scripts.
    # The recipes are silent (@), so count the scripts they run from the Makefile; set -e stops at the first failure.
    dotenv = re.search(r"^Functions dotenv: 36 CLI matches, (\d+) known Rust differences$", text, re.M)
    if not dotenv:
        return None, None, None, ""
    recipe, keep = [], False
    for line in DEFAULT_MAKEFILE.read_text(encoding="utf-8").splitlines():
        if re.match(r"^public-rest-(core|functions|dotenv):", line):
            keep = True
            continue
        if keep and not line.startswith("\t"):
            keep = False
        if keep:
            recipe.append(line)
    body = "\n".join(recipe)
    loop = sum(len(m.split()) for m in re.findall(r"for name in ([^;]*);", body))
    direct = len(re.findall(r"test/differential/[A-Za-z0-9_]+\.py", body))
    return loop + direct, 0, int(dotenv.group(1)), "public-rest-core + public-rest-functions + public-rest-dotenv scripts (counted from the Makefile recipes)"


def _regex_parser(pattern, inputs_of, diffs_of, known_of, detail_of=lambda m: ""):
    def parse(text: str):
        m = re.search(pattern, text)
        if not m:
            return None, None, None, ""
        return inputs_of(m), diffs_of(m), known_of(m), detail_of(m)
    return parse


parse_conformance_cel_programs = _regex_parser(
    r"(\d+) programs, (\d+) known official difference\(s\), (\d+) unexplained",
    lambda m: int(m.group(1)), lambda m: int(m.group(3)), lambda m: int(m.group(2)))
parse_conformance_grpc_diag = _regex_parser(
    r"gRPC: (\d+) unary bodies, (\d+) raw or normalized",
    lambda m: int(m.group(1)), lambda m: int(m.group(2)), lambda m: 0)
parse_conformance_data = _regex_parser(
    r"(\d+) data files and (\d+) regeneration checks passed[\s\S]*?Hosting: (\d+) cases, (\d+) differences",
    lambda m: sum(map(int, m.groups()[:3])), lambda m: int(m.group(4)), lambda m: 0,
    lambda m: f"{m.group(1)} files, {m.group(2)} regenerated tables, {m.group(3)} MIME rows")
parse_conformance_oracle_sources = _regex_parser(
    r"(\d+) source files and (\d+) oracle excerpts checked, (\d+) changes",
    lambda m: int(m.group(1)) + int(m.group(2)), lambda m: int(m.group(3)), lambda m: 0,
    lambda m: f"{m.group(1)} files, {m.group(2)} excerpts")
parse_conformance_oracle_deps = _regex_parser(
    r"oracle-deps:\s+(\d+)\s+crate pins checked across\s+(\d+)\s+lockfiles,\s+(\d+)\s+mismatches",
    lambda m: int(m.group(1)), lambda m: int(m.group(3)), lambda m: 0,
    lambda m: f"{m.group(2)} lockfiles")
parse_conformance_ws_autobahn = _regex_parser(
    r"ws-autobahn:\s+(\d+)\s+cases,\s+(\d+)\s+OK,\s+(\d+)\s+NON-STRICT\s+\((\d+)\s+pinned\),\s+(\d+)\s+INFORMATIONAL,\s+(\d+)\s+FAILED\s+\((\d+)\s+total pinned\),\s+(\d+)\s+problems",
    lambda m: int(m.group(1)), lambda m: int(m.group(8)), lambda m: int(m.group(7)),
    lambda m: f"{m.group(2)} OK, {m.group(3)} NON-STRICT, {m.group(5)} INFORMATIONAL")
parse_conformance_proto_priority = _regex_parser(
    r"(\d+) cases, \d+ observed differences, (\d+) known, (\d+) unexplained",
    lambda m: int(m.group(1)), lambda m: int(m.group(3)), lambda m: int(m.group(2)))
parse_conformance_proto_diag = _regex_parser(
    r"(\d+) cases, (\d+) invalid strings, (\d+) differences",
    lambda m: int(m.group(1)), lambda m: int(m.group(3)), lambda m: 0,
    lambda m: f"{m.group(2)} invalid strings")
parse_conformance_toml_spec = _regex_parser(
    r"(\d+) valid, (\d+) invalid, (\d+) differences",
    lambda m: int(m.group(1)) + int(m.group(2)), lambda m: int(m.group(3)), lambda m: 0)
# Reject cached partial runs, including --only and missing official fixtures.
parse_conformance_sdk = _regex_parser(
    r"sdk-interop:\s+(17)\s+scenarios\s+\((11)\s+official-fixture checks\),\s+(\d+)\s+pinned differences,\s+(\d+)\s+failures",
    lambda m: int(m.group(1)), lambda m: int(m.group(4)), lambda m: int(m.group(3)),
    lambda m: f"{m.group(2)} official-fixture checks")


def parse_conformance_toml_library(text: str):
    m = re.search(r"(\d+) inputs \{", text)
    d = re.search(r"(\d+) differing inputs", text)
    bad = sum(int(x) for x in re.findall(r"^(?:new|changed|stale) (\d+)", text, flags=re.M))
    if not m or not d:
        return None, None, None, ""
    return int(m.group(1)), bad, int(d.group(1)), "known = pinned differing inputs"


PARSERS = {
    "conformance_http1_framing": _regex_parser(
        r"HTTP/1 framing: (\d+) inputs, (\d+) known, (\d+) unexplained",
        lambda m: int(m.group(1)), lambda m: int(m.group(3)), lambda m: int(m.group(2))),
    "conformance_own_grammars": _regex_parser(
        r"Own grammars: (\d+) inputs, (\d+) known, (\d+) unexplained",
        lambda m: int(m.group(1)), lambda m: int(m.group(3)), lambda m: int(m.group(2))),
    "conformance_urls": parse_conformance_urls,
    "conformance_origin": parse_conformance_origin,
    "checks_with_known": parse_checks_with_known,
    "conformance_toml": parse_conformance_toml,
    "conformance_hpack": parse_conformance_hpack,
    "scenarios_failures": parse_scenarios_failures,
    "conformance_crypto": parse_conformance_crypto,
    "conformance_jwt": parse_conformance_jwt,
    "conformance_tz": parse_conformance_tz,
    "conformance_json": parse_conformance_json,
    "conformance_google_json": parse_conformance_google_json,
    "conformance_json_esf": parse_conformance_json_esf,
    "conformance_ws": parse_conformance_ws,
    "conformance_re2": parse_conformance_re2,
    "conformance_re2_exhaustive": parse_conformance_re2_exhaustive,
    "conformance_utf8": parse_conformance_utf8,
    "conformance_misc": parse_conformance_misc,
    "diff_proto_conformance": parse_diff_proto_conformance,
    "diff_cel_fuzz": parse_diff_cel_fuzz,
    "diff_order_fuzz": parse_diff_order_fuzz,
    "diff_btree_fuzz": parse_diff_btree_fuzz,
    "diff_pipeline_double": parse_diff_pipeline_double,
    "diff_test": parse_diff_test,
    "cases_differences": parse_cases_differences,
    "conformance_h2frames": parse_conformance_h2frames,
    "diff_pipeline_refusals": parse_diff_pipeline_refusals,
    "diff_rtdb_0794": parse_diff_rtdb_0794,
    "diff_google_json": parse_diff_google_json,
    "diff_test_firestore_pipeline": parse_diff_test_firestore_pipeline,
    "diff_test_firestore_rest_h2c": parse_diff_test_firestore_rest_h2c,
    "conformance_h2spec": parse_conformance_h2spec,
    "diff_test_public_rest": parse_diff_test_public_rest,
    "conformance_cel_programs": parse_conformance_cel_programs,
    "conformance_grpc_diag": parse_conformance_grpc_diag,
    "conformance_data": parse_conformance_data,
    "conformance_oracle_sources": parse_conformance_oracle_sources,
    "conformance_oracle_deps": parse_conformance_oracle_deps,
    "conformance_ws_autobahn": parse_conformance_ws_autobahn,
    "conformance_proto_priority": parse_conformance_proto_priority,
    "conformance_proto_diag": parse_conformance_proto_diag,
    "conformance_toml_spec": parse_conformance_toml_spec,
    "conformance_toml_library": parse_conformance_toml_library,
    "storage_xml_mpu_sdk": _regex_parser(
        r"storage-xml-mpu-sdk: (\d+) scenarios, (\d+) failures",
        lambda m: int(m.group(1)), lambda m: int(m.group(2)), lambda m: 0),
    "conformance_sdk": parse_conformance_sdk,
}


def check_prereqs(entry: dict, include_slow: bool, selected: set | None) -> str | None:
    name = entry["target"]
    if selected is not None and name not in selected:
        return "not selected via --targets"
    if entry["tier"] == "slow" and not include_slow and (selected is None or name not in selected):
        return "slow tier (run with REPORT_INCLUDE_SLOW=1 or make conformance-slow)"
    for req in entry["requires"]:
        if req == "FEMU_FIREEMU_REFERENCE":
            val = os.environ.get("FEMU_FIREEMU_REFERENCE", "")
            if not val or not os.access(val, os.X_OK):
                return "requires executable FEMU_FIREEMU_REFERENCE"
        elif req == "FEMU_REFERENCE_REPO":
            val = os.environ.get("FEMU_REFERENCE_REPO", "")
            if not val or not os.path.isdir(val):
                return "requires directory FEMU_REFERENCE_REPO"
        else:
            if shutil.which(req) is None:
                return f"requires tool '{req}' on PATH"
    return None


def git_info():
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    short = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, text=True).strip()
    dirty = bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True).strip())
    return commit, short, dirty


def reference_info():
    ref = os.environ.get("FEMU_FIREEMU_REFERENCE", "")
    if not ref or not os.access(ref, os.X_OK):
        return None, None
    try:
        ver = subprocess.check_output([ref, "--version"], text=True, stderr=subprocess.STDOUT, timeout=10).strip()
    except Exception:
        ver = "unknown"
    return ref, ver


def run_target(target: str, log_path: Path) -> tuple[int, str, float]:
    env = dict(os.environ)
    env.setdefault("CARGO_BUILD_JOBS", "4")
    env.setdefault("JOBS", "4")
    # For diff-test inside the report, avoid duplicating reference-tier targets already run separately.
    if target == "diff-test":
        env.pop("FEMU_FIREEMU_REFERENCE", None)
    t0 = time.monotonic()
    proc = subprocess.run(
        ["make", "--no-print-directory", target],
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    elapsed = round(time.monotonic() - t0, 2)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text(proc.stdout, encoding="utf-8")
    return proc.returncode, proc.stdout, elapsed


def fmt_int(v):
    return "-" if v is None else f"{v:,}"


def render_markdown(report: dict) -> str:
    lines = []
    lines.append("# Conformance & Differential Verification Report")
    lines.append("")
    lines.append(f"- Generated at (UTC): `{report['generated_at']}`")
    lines.append(f"- Git commit: `{report['git_commit_short']}` (`{report['git_commit']}`)" + (" (dirty)" if report["git_dirty"] else ""))
    if report["reference_version"]:
        lines.append(f"- Reference binary: `{report['reference_version']}` (`{report['reference_binary']}`)")
    else:
        lines.append("- Reference binary: not set (`FEMU_FIREEMU_REFERENCE` unset)")
    s = report["summary"]
    lines.append(
        f"- Summary: **{s['passed']}/{s['total_targets']} passed**, {s['failed']} failed, {s['skipped']} skipped; "
        f"total inputs={s['total_inputs']:,}, unexpected diffs={s['total_diffs']:,}, known diffs={s['total_known_diffs']:,}"
    )
    lines.append("")
    lines.append("## Target Results")
    lines.append("")
    lines.append("| Target | Tier | Component | Source dirs | Oracle kind | Oracle & version | Inputs | Diffs | Known diffs | Status | Time (s) |")
    lines.append("| --- | --- | --- | --- | --- | --- | ---: | ---: | ---: | --- | ---: |")
    for r in report["results"]:
        src = ", ".join(f"`{d}`" for d in r["source_dirs"])
        status = r["status"]
        if status == "skipped" and r.get("skip_reason"):
            status = f"skipped ({r['skip_reason']})"
        elif status == "pass" and r.get("detail"):
            status = f"pass ({r['detail']})"
        elapsed = "-" if r["elapsed_seconds"] is None else f"{r['elapsed_seconds']:.2f}"
        oracle_cell = f"{r['oracle_name']} (`{r['oracle_version']}`)"
        lines.append(
            f"| `{r['target']}` | {r['tier']} | {r['component']} | {src} | `{r['oracle_kind']}` | "
            f"{oracle_cell} | {fmt_int(r['inputs'])} | {fmt_int(r['diffs'])} | {fmt_int(r['known_diffs'])} | "
            f"{status} | {elapsed} |"
        )
    lines.append("")
    lines.append("## Aggregate & Helper Targets")
    lines.append("")
    lines.append("| Target | Kind | Reason |")
    lines.append("| --- | --- | --- |")
    for name, meta in sorted(report["excluded_targets"].items()):
        lines.append(f"| `{name}` | {meta['kind']} | {meta['reason']} |")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    ap.add_argument("--makefile", type=Path, default=DEFAULT_MAKEFILE)
    ap.add_argument("--json-out", type=Path, default=DEFAULT_JSON_OUT)
    ap.add_argument("--md-out", type=Path, default=DEFAULT_MD_OUT)
    ap.add_argument("--log-dir", type=Path, default=DEFAULT_LOG_DIR)
    ap.add_argument("--check-manifest", action="store_true", help="Only validate manifest completeness against Makefile.")
    ap.add_argument("--include-slow", action="store_true", help="Also run slow/VM targets (conformance-h2spec, diff-test-public-rest).")
    ap.add_argument("--targets", help="Comma-separated subset of targets to execute (all targets still appear in report).")
    ap.add_argument("--from-logs", action="store_true", help="Parse existing logs in --log-dir instead of executing make.")
    args = ap.parse_args()

    try:
        manifest = load_and_validate_manifest(args.manifest, args.makefile)
    except ValueError as err:
        print(f"conformance-report: manifest check FAILED: {err}", file=sys.stderr)
        return 1

    if args.check_manifest:
        print(
            f"conformance-report: manifest ok ({len(manifest['targets'])} leaf targets, "
            f"{len(manifest['excluded_targets'])} aggregate/helper targets)"
        )
        return 0

    include_slow = args.include_slow or os.environ.get("REPORT_INCLUDE_SLOW", "0") == "1"
    selected = None
    if args.targets:
        selected = {t.strip() for t in args.targets.split(",") if t.strip()}
        known_names = {e["target"] for e in manifest["targets"]}
        unknown = sorted(selected - known_names)
        if unknown:
            print(f"conformance-report: unknown --targets: {', '.join(unknown)}", file=sys.stderr)
            return 2

    commit, short, dirty = git_info()
    ref_bin, ref_ver = reference_info()
    generated_at = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    results = []
    any_failed = False

    for entry in manifest["targets"]:
        name = entry["target"]
        log_path = args.log_dir / f"{name}.log"
        parser_fn = PARSERS[entry["parser"]]
        row = {
            "target": name,
            "tier": entry["tier"],
            "aggregates": entry["aggregates"],
            "component": entry["component"],
            "source_dirs": entry["source_dirs"],
            "oracle_kind": entry["oracle_kind"],
            "oracle_name": entry["oracle_name"],
            "oracle_version": entry["oracle_version"],
            "inputs": None,
            "diffs": None,
            "known_diffs": None,
            "status": "skipped",
            "skip_reason": None,
            "detail": "",
            "elapsed_seconds": None,
            "log_file": rel_path(log_path),
        }

        if args.from_logs:
            if not log_path.is_file():
                row["skip_reason"] = "no cached log"
                results.append(row)
                continue
            text = log_path.read_text(encoding="utf-8")
            inputs, diffs, known_diffs, detail = parser_fn(text)
            if inputs is None:
                row["status"] = "fail"
                row["detail"] = "failed to parse target output from log"
                any_failed = True
            else:
                row["inputs"] = inputs
                row["diffs"] = diffs
                row["known_diffs"] = known_diffs
                row["detail"] = detail
                row["status"] = "pass" if diffs == 0 else "fail"
                if diffs != 0:
                    any_failed = True
            results.append(row)
            continue

        skip_reason = check_prereqs(entry, include_slow, selected)
        if skip_reason is not None:
            row["skip_reason"] = skip_reason
            print(f"SKIP {name:30} {skip_reason}", flush=True)
            results.append(row)
            continue

        print(f"RUN  {name:30} ...", flush=True)
        rc, out, elapsed = run_target(name, log_path)
        inputs, diffs, known_diffs, detail = parser_fn(out)
        row["inputs"] = inputs
        row["diffs"] = diffs
        row["known_diffs"] = known_diffs
        row["detail"] = detail
        row["elapsed_seconds"] = elapsed
        if rc != 0:
            row["status"] = "fail"
            row["detail"] = f"exit {rc}" + (f"; {detail}" if detail else "")
            any_failed = True
            print(f"FAIL {name:30} exit={rc} ({elapsed:.2f}s) log={row['log_file']}", flush=True)
        elif inputs is None:
            row["status"] = "fail"
            row["detail"] = "parser could not extract input count from output"
            any_failed = True
            print(f"FAIL {name:30} unparsed output ({elapsed:.2f}s) log={row['log_file']}", flush=True)
        else:
            row["status"] = "pass"
            print(
                f"PASS {name:30} inputs={inputs:,} diffs={diffs} known={known_diffs} ({elapsed:.2f}s)",
                flush=True,
            )
        results.append(row)

    summary = {
        "total_targets": len(results),
        "passed": sum(1 for r in results if r["status"] == "pass"),
        "failed": sum(1 for r in results if r["status"] == "fail"),
        "skipped": sum(1 for r in results if r["status"] == "skipped"),
        "total_inputs": sum(r["inputs"] for r in results if r["inputs"] is not None),
        "total_diffs": sum(r["diffs"] for r in results if r["diffs"] is not None),
        "total_known_diffs": sum(r["known_diffs"] for r in results if r["known_diffs"] is not None),
    }

    report = {
        "schema_version": 1,
        "generated_at": generated_at,
        "git_commit": commit,
        "git_commit_short": short,
        "git_dirty": dirty,
        "reference_binary": ref_bin,
        "reference_version": ref_ver,
        "summary": summary,
        "excluded_targets": manifest["excluded_targets"],
        "results": results,
    }

    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.md_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    args.md_out.write_text(render_markdown(report), encoding="utf-8")
    print(
        f"conformance-report: wrote {rel_path(args.md_out)} and {rel_path(args.json_out)} "
        f"({summary['passed']} passed, {summary['failed']} failed, {summary['skipped']} skipped)"
    )
    return 1 if any_failed else 0


if __name__ == "__main__":
    sys.exit(main())
