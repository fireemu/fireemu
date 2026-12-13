#!/usr/bin/env python3
"""Differential test for rules.denialLog against Rust 0.79.3."""

from __future__ import annotations

import csv
import http.client
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
TABLE = ROOT / "verification/pict/rules-denial-log.tsv"
PROJECT = "demo-rules-denial"

ERROR_CASES = [
    ("str_bad", {"profile": "strict", "rules": {"denialLog": "verbose"}}),
    ("bool", {"profile": "strict", "rules": {"denialLog": False}}),
    ("int", {"profile": "emulator", "rules": {"denialLog": 0}}),
    ("null", {"profile": "strict", "rules": {"denialLog": None}}),
    ("denial_before_exec", {"profile": "strict", "rules": {"denialLog": "bad", "executionMode": "unknown"}}),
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
        if r["key"] == "rules.denialLog"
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
    if row["DenialLog"] != "omit":
        cfg["rules"] = {"denialLog": row["DenialLog"]}
    return cfg


def wait_ready(ready: Path, proc: subprocess.Popen, label: str) -> dict:
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        if ready.exists() and ready.stat().st_size > 0:
            return json.loads(ready.read_text())
        if proc.poll() is not None:
            raise RuntimeError(f"{label} exited early rc={proc.returncode}")
        time.sleep(0.05)
    raise RuntimeError(f"{label} did not become ready")


def probe_runtime_denial(binary: Path, mode: str | None, quiet: bool, workdir: Path) -> dict:
    workdir.mkdir()
    rules_path = workdir / "firestore.rules"
    rules_path.write_text("rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n    match /{document=**} { allow read, write: if false; }\n  }\n}\n")
    cfg: dict = {"schemaVersion": 1, "profile": "strict", "rules": {"source": str(rules_path)}}
    if mode is not None:
        cfg["rules"]["denialLog"] = mode
    cfg_path = workdir / "fireemu.json"
    cfg_path.write_text(json.dumps(cfg))
    ready = workdir / "ready.json"
    err_log = workdir / "stderr.log"
    args = [
        str(binary), "up", "--only", "firestore", "--project", PROJECT,
        "--config", str(cfg_path), "--owner-stdin", "--ready-file", str(ready),
        "--http-port", "0", "--firestore-port", "0",
    ]
    if quiet:
        args += ["--log-verbosity", "quiet"]
    with err_log.open("w") as serr:
        proc = subprocess.Popen(args, cwd=workdir, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=serr)
        try:
            info = wait_ready(ready, proc, f"{binary.name} denial={mode} quiet={quiet}")
            port = int(info["environment"]["FIRESTORE_EMULATOR_HOST"].rpartition(":")[2])
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            conn.request("GET", f"/v1/projects/{PROJECT}/databases/(default)/documents/secret/doc1")
            resp = conn.getresponse()
            _ = resp.read()
            conn.close()
            time.sleep(0.1)
        finally:
            try:
                proc.stdin.close()
            except Exception:
                pass
            try:
                proc.wait(8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
    stderr_text = err_log.read_text()
    return {
        "http_status": resp.status,
        "has_denial_note": "note: firestore: Security Rules denied get on " in stderr_text,
    }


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

    with tempfile.TemporaryDirectory(prefix="rules-denial-") as tmp:
        root = Path(tmp)
        for idx, (mode, quiet) in enumerate([(None, False), ("summary", False), ("off", False), ("summary", True)]):
            got = probe_runtime_denial(native, mode, quiet, root / f"nat-{idx}")
            want = probe_runtime_denial(reference, mode, quiet, root / f"rust-{idx}")
            assert got == want, ((mode, quiet), "\nNATIVE:", got, "\nRUST:", want)

    print(f"rules.denialLog ({len(ERROR_CASES)} error cases, 4 runtime denial cases) and {len(rows)} PICT rows matched Rust")


if __name__ == "__main__":
    main()
