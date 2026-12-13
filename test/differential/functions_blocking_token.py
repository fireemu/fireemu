#!/usr/bin/env python3
"""Differential test for functions.authBlockingToken and auth.logActionCodes against Rust 0.79.3."""

from __future__ import annotations

import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
TABLE = ROOT / "verification/pict/functions-blocking-token.tsv"

ERROR_CASES = [
    ("abt_int", {"profile": "strict", "functions": {"authBlockingToken": 1}}),
    ("abt_bad_str", {"profile": "strict", "functions": {"authBlockingToken": "signed"}}),
    ("abt_prod_emu", {"profile": "emulator", "functions": {"authBlockingToken": "production"}}),
    ("log_str", {"profile": "strict", "auth": {"logActionCodes": "no"}}),
    ("log_int", {"profile": "emulator", "auth": {"logActionCodes": 0}}),
    ("log_null", {"profile": "strict", "auth": {"logActionCodes": None}}),
]


def run_show_path(binary: Path, path: Path) -> tuple[int, dict | None, str]:
    proc = subprocess.run(
        [str(binary), "config", "show", "--config", str(path), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return proc.returncode, None, proc.stderr.strip().splitlines()[-1]
    rows = json.loads(proc.stdout)
    picked = {
        r["key"]: (r["value"], r["source"])
        for r in rows
        if r["key"] in ("functions.authBlockingToken", "auth.logActionCodes")
    }
    return 0, picked, ""


def run_pair(native: Path, reference: Path, cfg: dict) -> tuple[tuple[int, dict | None, str], tuple[int, dict | None, str]]:
    body = {"schemaVersion": 1, **cfg}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(body, f)
        path = Path(f.name)
    try:
        return run_show_path(native, path), run_show_path(reference, path)
    finally:
        path.unlink(missing_ok=True)


def build_cfg(row: dict[str, str]) -> dict:
    cfg: dict = {"profile": row["Profile"]}
    if row["ProductionExact"] == "true":
        cfg["productionExact"] = True
    elif row["ProductionExact"] == "false":
        cfg["productionExact"] = False
    if row["AuthBlockingToken"] != "omit":
        cfg["functions"] = {"authBlockingToken": row["AuthBlockingToken"]}
    if row["LogActionCodes"] == "true":
        cfg["auth"] = {"logActionCodes": True}
    elif row["LogActionCodes"] == "false":
        cfg["auth"] = {"logActionCodes": False}
    return cfg


def main() -> None:
    native = Path(sys.argv[1]).resolve()
    reference = Path(sys.argv[2]).resolve()

    for name, cfg in ERROR_CASES:
        (nrc, _, nerr), (rrc, _, rerr) = run_pair(native, reference, cfg)
        assert nrc != 0 and rrc != 0, (name, nrc, nerr, rrc, rerr)
        assert nerr == rerr, (name, "\nNATIVE:", nerr, "\nRUST:", rerr)

    with TABLE.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle, delimiter="\t"))
    assert rows, "empty PICT table"

    for row in rows:
        cfg = build_cfg(row)
        (nrc, nval, nerr), (rrc, rval, rerr) = run_pair(native, reference, cfg)
        assert nrc == 0 and rrc == 0, (row, nrc, nerr, rrc, rerr)
        assert nval == rval, (row, "\nNATIVE:", nval, "\nRUST:", rval)

    print(f"functions.authBlockingToken & auth.logActionCodes ({len(ERROR_CASES)} error cases) and {len(rows)} PICT rows matched Rust")


if __name__ == "__main__":
    main()
