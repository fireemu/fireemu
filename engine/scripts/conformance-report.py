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
from collections import Counter
import datetime
import hashlib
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
    return parse_conformance_re2(text, 107956)


# The search tests (944) and the first 3,000 regexps of the exhaustive corpus, as `make conformance-re2` runs them.
def parse_conformance_re2(text: str, expected_regexps: int = 3944):
    main = re.findall(
        r"^re2: (\d+) regexps.*?, (\d+) pairs compared with RE2 \((\d+) pinned differences.*?, (\d+) lines compared with the reference; (\d+) failures$",
        text, re.M,
    )
    diagnostics = re.findall(r"^re2 diagnostics: (\d+) compile errors, (\d+) pinned runtime differences, (\d+) failures$", text, re.M)
    classes = re.findall(r"^re2 classes: (\d+) single-character patterns compared on every scalar value, (\d+) differ$", text, re.M)
    partial = re.findall(r"^re2 partial: (\d+) rows, (\d+) failures$", text, re.M)
    unicode_rows = re.findall(r"^re2 Unicode: (\d+) probes, (\d+) version differences, (\d+) Go Cn differences, (\d+) failures$", text, re.M)
    class_pins = re.findall(r"^re2 class pins: (\d+), (\d+) failures$", text, re.M)
    folds = re.findall(r"^re2 folds: (\d+) patterns, (\d+) probes, (\d+) failures$", text, re.M)
    exclusions = re.findall(r"^re2 fold exclusions: (\S+) (\d+)$", text, re.M)
    if any(len(rows) != 1 for rows in (main, diagnostics, classes, partial, unicode_rows, class_pins, folds)):
        return None, None, None, ""
    regexps, pairs, pins, lines, failures = map(int, main[0])
    errors, runtime_pins, diagnostic_failures = map(int, diagnostics[0])
    class_n, class_failures = map(int, classes[0])
    partial_n, partial_failures = map(int, partial[0])
    probes, versions, cn, unicode_failures = map(int, unicode_rows[0])
    pinned, pin_failures = map(int, class_pins[0])
    patterns, fold_probes, fold_failures = map(int, folds[0])
    if (unicode_failures or pin_failures
            or (probes, versions, cn, pinned) != (369236, 7792, 24640, 172)
            or (patterns, fold_probes) != (3140, 3491880960)
            or exclusions != [("total", "0")]):
        return None, None, None, "inconsistent RE2 Unicode summaries"
    if (failures < unicode_failures + fold_failures + partial_failures + class_failures + diagnostic_failures
            or (partial_n, class_n, errors, runtime_pins) != (16, 281, 42, 3)
            or regexps != expected_regexps or not pairs or not lines):
        return None, None, None, "inconsistent RE2 summaries"
    return pairs + lines + probes + fold_probes, failures, pins + runtime_pins + pinned + versions + cn, f"{regexps} regexps, {class_n} Unicode classes, {runtime_pins} runtime pins"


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
    # One summary per subsystem of the default 'diff' command and its Make prerequisites.
    # Capture only input counts. FieldTransforms and Storage print a verdict without a count.
    oracle = r"\[diff-oracle\] "
    verdict = r".*\(\d+ divergences?[;)]"
    summaries = [
        *(oracle + r"Verified (\d+) " + re.escape(label) + verdict for label in (
            "all-pairs Protobuf", "malformed/overwritten Proto3", "UTF-8,", "stateful CoW B+Tree",
            "f64 JSON", "JSON parse,", "SHA-256,",
        )),
        *(oracle + r"(\d+) " + label + r" .*matched .*100%\." for label in (
            "RFC 3339", "HostGuard", "RE2", "CEL",
        )),
        oracle + r"FieldTransforms," + verdict,
        oracle + r"Storage list " + verdict,
        oracle + r"Cloud Functions .*\((\d+) differential cases\)" + verdict,
        oracle + r"Pub/Sub names, .*\((\d+) cases:" + verdict,
        oracle + r"Pub/Sub protobuf codec .*; (\d+) decode cases:" + verdict,
        oracle + r"RTDB keys \((\d+) name_compare pairs, (\d+) byte keys\), paths \((\d+) parses, (\d+) joins\), "
                 r"numbers \((\d+) pairs\), push ids \((\d+) runs\), server values \((\d+)\), multipath updates \((\d+)\)" + verdict,
        *(oracle + r"RTDB " + label + r": (\d+) script lines" + verdict for label in ("tree", "hashes and queries", "JSON")),
        oracle + r"RTDB regex admission: (\d+) literals" + verdict + r".*\d+ left unanswered by the reference",
        r"\[diff-rtdb-rules\] (\d+) files:",
        r"\[diff-rtdb-rules\] ok$",
        r"RTDB optional concatenation: (\d+) Rules cases passed$",
        r"RTDB counted expressions: (\d+) table rows and (\d+) seeded cases matched$",
    ]
    total = 0
    for pattern in summaries:
        rows = list(re.finditer("^" + pattern, text, re.M))
        if len(rows) != 1:
            return None, None, None, f"expected one summary for {pattern}, found {len(rows)}"
        counts = list(map(int, rows[0].groups()))
        if counts and not sum(counts):
            return None, None, None, "empty differential subsystem"
        total += sum(counts)
    # FEMU_REPORT_TARGET leaves the pipeline and query prerequisites to their own targets in this report.
    divs = sum(map(int, re.findall(r"\((\d+) divergences?[;)]", text)))
    divs += sum(map(int, re.findall(r"(\d+) left unanswered by the reference", text)))
    return total, divs, 0, f"{len(summaries)} oracle summaries"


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
    rows = re.findall(r"^(emulator|strict) (\S+) (match|DIFF)$", text, re.M)
    doubles = (.007814407348632812, -.007814407348632812, 1000000.0004882812, -1000000.0004882812,
               1000000000000000.25, 5e-324, 2.**-24, 1e7, 2., -0.)
    expected = {(p, str(d)) for p in ("emulator", "strict") for d in doubles}
    if len(rows) != len(expected) or {(p, d) for p, d, _ in rows} != expected:
        return None, None, None, ""
    return len(rows), sum(verdict == "DIFF" for _, _, verdict in rows), 0, "emulator + strict profiles"


def parse_diff_rtdb_0800(text: str):
    matches = re.findall(r"^(strict|emulator): (\d+) RTDB comparisons, (\d+) differences$", text, re.M)
    # rtdb_0800.py: 19 fixed comparisons per profile plus 8/10 from ref0800.tsv. The 767- and
    # 768-byte key writes are each seeded, written and read back (6 comparisons, formerly 2).
    if sorted((profile, int(n)) for profile, n, _ in matches) != [("emulator", 29), ("strict", 27)]:
        return None, None, None, "incomplete RTDB profile inventory"
    inputs = sum(int(m[1]) for m in matches)
    diffs = sum(int(m[2]) for m in matches)
    return inputs, diffs, 0, ", ".join(f"{m[0]}={m[1]}" for m in matches)


def parse_diff_reload_supervisor(text: str):
    summaries = {
        "Startup diagnostics": ": 3 known differences, 0 unexpected",
        "FIFO startup": " rejection, reload response and recovery passed",
        "Search notes": ": 13 PICT rows, 0 differences",
        "Enterprise text identifiers": ": 12 PICT rows, 0 differences",
        "Stable reload": ": 6 PICT rows and 5 search results, 0 differences",
        "Reload supervisor": ": 12 checks, 0 differences",
        "TTL reload": ": 39 cases, 2 known differences, 0 unexpected",
    }
    lines = text.splitlines()
    for prefix, suffix in summaries.items():
        if [line for line in lines if line.startswith(prefix)] != [prefix + suffix]:
            return None, None, None, f"expected exactly one valid {prefix} summary"
    # Count diagnostic comparisons as inputs. FIFO is a native-only prerequisite.
    return 3 + 13 + 12 + 6 + 5 + 12 + 39, 0, 3 + 2, ""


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


def expected_public_rest_scripts(makefile_path: Path = DEFAULT_MAKEFILE) -> list[str]:
    recipe, keep = [], False
    for line in makefile_path.read_text(encoding="utf-8").splitlines():
        if re.match(r"^public-rest-(core|functions|dotenv):", line):
            keep = True
            continue
        if keep and not line.startswith("\t"):
            keep = False
        if keep:
            recipe.append(line)
    body = "\n".join(recipe)
    expected: list[str] = []
    for m in re.findall(r'echo "\[public-rest\] ok ([^"$]+)"', body):
        expected.append(m.strip())
    for m in re.findall(r"for name in ([^;]*);", body):
        for name in m.split():
            expected.append(f"{name}.py")
    for m in re.findall(r"\brun_pr\s+(\S+)\s+", body):
        expected.append(m.strip())
    return expected


def parse_diff_test_public_rest(text: str):
    dotenv = re.findall(r"^Functions dotenv: 36 CLI matches, (\d+) known Rust differences$", text, re.M)
    ran = Counter(re.findall(r"^\[public-rest\] ok (\S+)$", text, re.M))
    expected = Counter(expected_public_rest_scripts())
    if len(dotenv) != 1 or not expected or any(n != 1 for n in expected.values()):
        return None, None, None, "expected one dotenv summary and unique public-rest invocation IDs"
    if ran != expected:
        return None, None, None, f"public-rest inventory mismatch: missing {expected - ran}, extra {ran - expected}"
    return len(ran), 0, int(dotenv[0]), f"{len(ran)} executed public-rest scripts"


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
    r"(\d+) data files and (\d+) regeneration checks passed[\s\S]*?up to date: (\d+) extensions, (\d+) samples",
    lambda m: sum(map(int, m.groups())), lambda m: 0, lambda m: 0,
    lambda m: f"{m.group(1)} files, {m.group(2)} regenerated tables, {m.group(3)} MIME rows, {m.group(4)} samples")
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
    "diff_rtdb_0800": parse_diff_rtdb_0800,
    "diff_reload_supervisor": parse_diff_reload_supervisor,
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
            if not val or not os.path.isfile(val) or not os.access(val, os.X_OK):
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


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def hash_source_tree(digest, root: Path, path: Path, ancestors: set, installed=False):
    digest.update(os.fsencode(path.relative_to(root)) + b"\0")
    if path.is_symlink():
        digest.update(b"link\0" + os.fsencode(os.readlink(path)) + b"\0")
        try:
            identity = path.resolve(strict=True)
        except (FileNotFoundError, NotADirectoryError):
            digest.update(b"dangling\0")
            return
        # Node looks up imports relative to the real location, including through intermediate links.
        digest.update(os.fsencode(identity) + b"\0")
    else:
        identity = None
    if path.is_file():
        digest.update(f"file:{path.stat().st_mode}:{file_sha256(path)}".encode())
        return
    if not path.is_dir():
        raise ValueError("unsupported entry in source tree")
    digest.update(b"directory\0")
    identity = identity or path.resolve(strict=True)
    if identity in ancestors:
        raise ValueError("cyclic directory link in source tree")
    parents = ancestors | {identity}
    for child in sorted(path.iterdir()):
        if not installed and child.name in {".git", ".worktree", "docs.local", "target", "node_modules", "__pycache__"}:
            continue
        hash_source_tree(digest, root, child, parents, installed)


def worktree_sha256() -> str:
    """Hash actual bytes and modes, including staged edits and non-ignored new files."""
    files = subprocess.check_output(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=ROOT)
    digest = hashlib.sha256()
    for name in sorted(set(files.split(b"\0")) - {b""}):
        path = ROOT / os.fsdecode(name)
        digest.update(name + b"\0")
        if path.is_symlink():
            hash_source_tree(digest, ROOT, path, set(), installed=True)
        elif path.is_file():
            digest.update(f"{path.stat().st_mode}:{file_sha256(path)}".encode())
        elif path.exists():
            raise ValueError(f"unsupported worktree entry: {name!r}")
        else:
            digest.update(b"deleted")
        digest.update(b"\0")
    return digest.hexdigest()


def reference_commit(root: Path) -> str | None:
    """Read a snapshot's revision without invoking Git in the reference checkout."""
    git = root / ".git"
    if git.is_file():
        git = root / git.read_text().strip().removeprefix("gitdir: ")
    if not (git / "HEAD").is_file():
        return None
    head = (git / "HEAD").read_text().strip()
    if head.startswith("ref: "):
        ref = head[5:]
        if not ref.startswith("refs/") or ".." in Path(ref).parts:
            raise ValueError("invalid reference HEAD")
        if (git / "commondir").is_file():
            git = git / (git / "commondir").read_text().strip()
        if (git / ref).is_file():
            head = (git / ref).read_text().strip()
        else:
            packed = git / "packed-refs"
            lines = packed.read_text().splitlines() if packed.is_file() else []
            head = next((line.split()[0] for line in lines if line.endswith(" " + ref)), None)
            if head is None:
                return None  # Unborn branch.
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", head):
        raise ValueError("invalid reference revision")
    return head


def reference_sources(root: Path) -> dict:
    """Include dirty and untracked inputs, even in a source export without Git metadata."""
    digest = hashlib.sha256()

    hash_source_tree(digest, root, root, set())
    modules = root / "conformance/node_modules"
    if modules.is_symlink() or modules.exists():
        hash_source_tree(digest, root, modules, set(), installed=True)
    return {"path": str(root), "commit": reference_commit(root), "sha256": digest.hexdigest()}


def reference_checkouts():
    requested = os.environ.get("FEMU_REFERENCE_REPO")
    # The Cargo path dependencies and the provenance checks have distinct defaults.
    roots = [Path(requested)] if requested else [ROOT.parent / "firebase-emulator", Path.home() / "work/firebase-emulator"]
    if not requested:
        # run-diff-test.sh also looks beside the main checkout when it runs from a linked worktree.
        common = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--path-format=absolute", "--git-common-dir"],
                                capture_output=True, text=True)
        if common.returncode == 0 and common.stdout.strip():
            roots.append(Path(common.stdout.strip()).parent.parent / "firebase-emulator")
    return [reference_sources(root) for root in dict.fromkeys(p.resolve() for p in roots) if root.is_dir()]


def go_identity():
    executable = shutil.which("go")
    if not executable:
        raise FileNotFoundError("Go is required for RE2 evidence")
    go = Path(executable).resolve()
    probe = ROOT / "test/conformance/re2_fold.go"
    return {
        "executable": str(go),
        "sha256": file_sha256(go),
        "version": subprocess.check_output([executable, "version"], cwd=ROOT, text=True).strip(),
        "unicode": subprocess.check_output([executable, "run", probe, "--unicode-version"], cwd=ROOT, text=True).strip(),
    }


def reference_info():
    ref = os.environ.get("FEMU_FIREEMU_REFERENCE", "")
    if not ref or not os.path.isfile(ref) or not os.access(ref, os.X_OK):
        return None, None
    ref = str(Path(ref).resolve())
    try:
        ver = subprocess.check_output([ref, "--version"], text=True, stderr=subprocess.STDOUT, timeout=10).strip()
    except Exception:
        ver = "unknown"
    return ref, ver


def log_meta_path(log_path: Path) -> Path:
    return log_path.with_suffix(".meta.json")


def log_sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def evaluate_target_result(rc: int, inputs, diffs, detail: str) -> tuple[str, str]:
    if rc != 0:
        return "fail", f"exit {rc}" + (f"; {detail}" if detail else "")
    if inputs is None:
        return "fail", detail or "parser could not extract input count from output"
    if diffs is None or diffs != 0:
        return "fail", f"{diffs} unexpected difference(s)" + (f"; {detail}" if detail else "")
    return "pass", detail


def run_target(target: str, log_path: Path, provenance: dict) -> tuple[int, str, float]:
    env = dict(os.environ)
    env.pop("PYTHONOPTIMIZE", None)
    env.setdefault("CARGO_BUILD_JOBS", "4")
    env.setdefault("JOBS", "4")
    # For diff-test inside the report, avoid duplicating reference-tier targets already run separately.
    if target == "diff-test":
        env.pop("FEMU_FIREEMU_REFERENCE", None)
        env["FEMU_REPORT_TARGET"] = "1"
    t0 = time.monotonic()
    proc = subprocess.run(
        ["make", "--no-print-directory", "--keep-going", target],
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    if proc.returncode and ("EADDRNOTAVAIL" in proc.stdout or "Errno 49]" in proc.stdout or "Errno 99]" in proc.stdout):
        print(f"{target}: EADDRNOTAVAIL", file=sys.stderr)
    elapsed = round(time.monotonic() - t0, 2)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text(proc.stdout, encoding="utf-8")
    meta = {
        "target": target,
        "exit_code": proc.returncode,
        **provenance,
        "elapsed_seconds": elapsed,
        "log_sha256": log_sha256(proc.stdout),
    }
    log_meta_path(log_path).write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return proc.returncode, proc.stdout, elapsed


def fmt_int(v):
    return "-" if v is None else f"{v:,}"


def render_markdown(report: dict) -> str:
    lines = []
    lines.append("# Conformance & Differential Verification Report")
    lines.append("")
    lines.append(f"- Generated at (UTC): `{report['generated_at']}`")
    lines.append(f"- Git commit: `{report['git_commit_short']}` (`{report['git_commit']}`)" + (" (dirty)" if report["git_dirty"] else ""))
    lines.append(f"- Worktree SHA-256: `{report['worktree_sha256']}`")
    if report["reference_version"]:
        lines.append(f"- Reference SHA-256: `{report['reference_sha256']}`")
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
        elif r.get("detail"):
            status = f"{status} ({r['detail']})"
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
    if args.targets is not None:
        selected = {t.strip() for t in args.targets.split(",") if t.strip()}
        if not selected:
            ap.error("--targets requires at least one target")
        known_names = {e["target"] for e in manifest["targets"]}
        unknown = sorted(selected - known_names)
        if unknown:
            print(f"conformance-report: unknown --targets: {', '.join(unknown)}", file=sys.stderr)
            return 2

    commit, short, dirty = git_info()
    ref_bin, ref_ver = reference_info()
    provenance = {
        "git_commit": commit,
        "git_dirty": dirty,
        "worktree_sha256": worktree_sha256(),
        "reference_binary": ref_bin,
        "reference_version": ref_ver,
        "reference_sha256": file_sha256(Path(ref_bin)) if ref_bin else None,
        "reference_repo": os.environ.get("FEMU_REFERENCE_REPO"),
        "reference_sources": reference_checkouts(),
    }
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

        requested = selected is not None and name in selected
        skip_reason = check_prereqs(entry, include_slow, selected)
        if not skip_reason and args.from_logs and not log_path.is_file():
            skip_reason = "no cached log"
        if skip_reason:
            if requested:
                row["status"] = "fail"
                row["detail"] = skip_reason
                any_failed = True
                print(f"FAIL {name:30} {skip_reason}", flush=True)
            else:
                row["skip_reason"] = skip_reason
                print(f"SKIP {name:30} {skip_reason}", flush=True)
            results.append(row)
            continue

        target_provenance = provenance
        if name in ("conformance-re2", "conformance-re2-exhaustive"):
            try:
                row["go"] = go_identity()
                target_provenance = {**provenance, "go": row["go"]}
            except (OSError, subprocess.CalledProcessError) as err:
                row["status"] = "fail"
                row["detail"] = f"cannot identify Go toolchain: {err}"
                print(f"FAIL {name:30} {row['detail']}", flush=True)
                any_failed = True
                results.append(row)
                continue

        if args.from_logs:
            try:
                meta = json.loads(log_meta_path(log_path).read_text(encoding="utf-8"))
                if not isinstance(meta, dict):
                    raise ValueError("expected metadata object")
                row["cached_reference"] = {k: meta.get(k) for k in provenance if k.startswith("reference_")}
                out = log_path.read_text(encoding="utf-8")
                for key, expected in {**target_provenance, "target": name, "log_sha256": log_sha256(out)}.items():
                    if key not in meta or meta[key] != expected:
                        raise ValueError(f"cached {key} mismatch")
                rc, elapsed = meta.get("exit_code"), meta.get("elapsed_seconds")
                if type(rc) is not int or type(elapsed) not in (float, int):
                    raise ValueError("expected integer exit_code and numeric elapsed_seconds")
            except (OSError, ValueError) as err:
                row["status"] = "fail"
                row["detail"] = f"invalid cached evidence: {err}"
                print(f"FAIL {name:30} {row['detail']}", flush=True)
                any_failed = True
                results.append(row)
                continue
        else:
            print(f"RUN  {name:30} ...", flush=True)
            rc, out, elapsed = run_target(name, log_path, target_provenance)
        inputs, diffs, known_diffs, detail = parser_fn(out)
        row["inputs"] = inputs
        row["diffs"] = diffs
        row["known_diffs"] = known_diffs
        row["elapsed_seconds"] = elapsed
        status, final_detail = evaluate_target_result(rc, inputs, diffs, detail)
        row["status"] = status
        row["detail"] = final_detail
        if status != "pass":
            any_failed = True
            print(f"FAIL {name:30} {final_detail} ({elapsed:.2f}s) log={row['log_file']}", flush=True)
        else:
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
        **provenance,
        "git_commit_short": short,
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
    if os.environ.get("FEMU_PORT_LOCK_HELD") != "1" and not {"--check-manifest", "--from-logs"}.intersection(sys.argv):
        os.execvp("sh", ["sh", str(ROOT / "scripts/with-port-lock.sh"), sys.executable, "-B", *sys.argv])
    sys.exit(main())
