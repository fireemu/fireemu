#!/usr/bin/env python3
"""Differential test for events.delivery and events.maxAttempts against Rust 0.79.3."""

from __future__ import annotations

import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
TABLE = ROOT / "verification/pict/events-config.tsv"
SHOW_KEYS = {"events.delivery", "events.maxAttempts"}


def run_show(binary: Path, cfg: dict, workdir: Path) -> tuple[int, dict | None, str]:
    workdir.mkdir(parents=True, exist_ok=True)
    p = workdir / "fireemu.json"
    p.write_text(json.dumps(cfg) + "\n", encoding="utf-8")
    proc = subprocess.run(
        [str(binary), "config", "show", "--config", str(p), "--json"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    if proc.returncode != 0:
        err = proc.stderr.strip().replace(str(p), "<cfg>")
        if ": " in err:
            err = err.split(": ", 1)[1]
        return proc.returncode, None, err
    data = json.loads(proc.stdout)
    filtered = {e["key"]: (e["value"], e["source"]) for e in data if e["key"] in SHOW_KEYS}
    return 0, filtered, ""


def build_cfg(row: dict[str, str]) -> dict:
    ev: dict = {}
    if row["Delivery"] == "exactly_once":
        ev["delivery"] = "exactly-once-test"
    elif row["Delivery"] == "at_least_once":
        ev["delivery"] = "at-least-once"
    ma = row["MaxAttempts"]
    if ma == "zero":
        ev["maxAttempts"] = 0
    elif ma == "one":
        ev["maxAttempts"] = 1
    elif ma == "seven":
        ev["maxAttempts"] = 7
    elif ma == "huge":
        ev["maxAttempts"] = 5000000000
    cfg: dict = {"schemaVersion": 1, "profile": row["Profile"]}
    if ev:
        cfg["events"] = ev
    return cfg


def main() -> int:
    if len(sys.argv) != 3:
        print(f"usage: {sys.argv[0]} <native-cli> <reference-cli>", file=sys.stderr)
        return 2
    native = Path(sys.argv[1]).resolve()
    reference = Path(sys.argv[2]).resolve()

    with TABLE.open(newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t"))

    with tempfile.TemporaryDirectory(prefix="femu-events-cfg-") as td:
        tdir = Path(td)
        for idx, row in enumerate(rows):
            cfg = build_cfg(row)
            got = run_show(native, cfg, tdir / f"n{idx}")
            exp = run_show(reference, cfg, tdir / f"r{idx}")
            if got != exp:
                print(f"PICT ROW MISMATCH [{idx}] {row}:\n  native={got}\n  ref   ={exp}", file=sys.stderr)
                return 1

        # Unknown key, type-mismatch, and UINT64 clamp checks
        extra_cases = [
            {"schemaVersion": 1, "events": {"bogus": 1}},
            {"schemaVersion": 1, "events": []},
            {"schemaVersion": 1, "events": {"delivery": True}},
            {"schemaVersion": 1, "events": {"delivery": "typo"}},
            {"schemaVersion": 1, "events": {"delivery": "chaos"}},
            {"schemaVersion": 1, "events": {"delivery": "at-least-once", "maxAttempts": 0}},
            {"schemaVersion": 1, "events": {"maxAttempts": "7"}},
            {"schemaVersion": 1, "events": {"maxAttempts": 7.0}},
            {"schemaVersion": 1, "events": {"maxAttempts": 9223372036854775808}},
            {"schemaVersion": 1, "events": {"maxAttempts": 18446744073709551615}},
        ]
        for idx, extra in enumerate(extra_cases):
            got_ex = run_show(native, extra, tdir / f"ex-n{idx}")
            exp_ex = run_show(reference, extra, tdir / f"ex-r{idx}")
            if got_ex != exp_ex:
                print(f"EXTRA CASE MISMATCH [{idx}] {extra}:\n  native={got_ex}\n  ref   ={exp_ex}", file=sys.stderr)
                return 1

    print(f"events_config: {len(rows)} PICT rows + {len(extra_cases)} edge cases matched Rust")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
