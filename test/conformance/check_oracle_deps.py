#!/usr/bin/env python3
"""Verify that protocol and behavior-defining crate versions in the Rust conformance/diff
oracles match the reference fireemu Cargo.lock.

Checks tools/diff-oracle/Cargo.lock, tools/conformance-oracle/Cargo.lock, tools/grpc-oracle/Cargo.lock and
tools/http-sig-oracle/Cargo.lock against $FEMU_REFERENCE_REPO/Cargo.lock. Fails if any tracked
crate differs from the reference or the independent multipart oracle pin.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
ORACLES = (
    "tools/diff-oracle/Cargo.lock",
    "tools/conformance-oracle/Cargo.lock",
    "tools/grpc-oracle/Cargo.lock",
    "tools/http-sig-oracle/Cargo.lock",
)
TRACKED_CRATES = (
    "bytes",
    "h2",
    "http",
    "http-body-util",
    "httparse",
    "httpdate",
    "hyper",
    "hyper-util",
    "multer",
    "rsa",
    "sha2",
    "futures-util",
    "jiff-tzdb",
    "prost",
    "prost-types",
    "serde_json",
    "tokio",
    "toml",
    "toml_datetime",
    "toml_parser",
    "tonic",
)

# The reference has its own multipart parser. Multer is an independent comparator.
HTTP_REQUIRED = {"bytes", "futures-util", "http", "http-body-util", "httparse", "httpdate",
                 "hyper", "hyper-util", "multer", "rsa", "serde_json", "sha2", "tokio"}

PKG_RE = re.compile(r'\[\[package\]\]\nname = "([^"]+)"\nversion = "([^"]+)"')


def parse_lock(path: Path) -> dict[str, set[str]]:
    text = path.read_text(encoding="utf-8")
    pkgs: dict[str, set[str]] = {}
    for match in PKG_RE.finditer(text):
        pkgs.setdefault(match.group(1), set()).add(match.group(2))
    return pkgs


def main() -> int:
    ref_repo = Path(os.environ.get("FEMU_REFERENCE_REPO", Path.home() / "work/firebase-emulator"))
    ref_lock = ref_repo / "Cargo.lock"
    if not ref_lock.is_file():
        print(f"FAIL: reference Cargo.lock not found at {ref_lock}", file=sys.stderr)
        return 1
    ref_pkgs = parse_lock(ref_lock)

    checked = 0
    mismatches = 0
    for rel in ORACLES:
        lock_path = ROOT / rel
        if not lock_path.is_file():
            print(f"FAIL: oracle lockfile missing: {rel}", file=sys.stderr)
            mismatches += 1
            continue
        oracle_pkgs = parse_lock(lock_path)
        for crate in TRACKED_CRATES:
            required = rel == "tools/http-sig-oracle/Cargo.lock" and crate in HTTP_REQUIRED
            if not required and crate not in oracle_pkgs:
                continue
            checked += 1
            got = oracle_pkgs.get(crate, set())
            want = {"3.1.0"} if crate == "multer" else ref_pkgs.get(crate, set())
            if not got or not got.issubset(want):
                mismatches += 1
                print(
                    f"FAIL: {rel}: {crate} resolved to {sorted(got)}, "
                    f"expected versions {sorted(want)}",
                    file=sys.stderr,
                )
    print(f"oracle-deps: {checked} crate pins checked across {len(ORACLES)} lockfiles, {mismatches} mismatches")
    return 1 if mismatches else 0


if __name__ == "__main__":
    sys.exit(main())
