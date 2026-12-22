#!/usr/bin/env python3
"""Differential test for functions.authBlockingToken and auth.logActionCodes against Rust 0.79.3."""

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
TABLE = ROOT / "verification/pict/functions-blocking-token.tsv"
PROJECT = "demo-abt-log"

ERROR_CASES = [
    ("abt_int", {"profile": "strict", "functions": {"authBlockingToken": 1}}),
    ("abt_bad_str", {"profile": "strict", "functions": {"authBlockingToken": "signed"}}),
    ("abt_prod_emu", {"profile": "emulator", "functions": {"authBlockingToken": "production"}}),
    ("abt_before_iso", {"profile": "strict", "functions": {"authBlockingToken": "signed", "isolation": "bad"}}),
    ("abt_before_unserved", {"profile": "strict", "functions": {"authBlockingToken": "signed", "unservedTriggers": "bad"}}),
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


def wait_ready(ready: Path, proc: subprocess.Popen, label: str) -> dict:
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        if ready.exists() and ready.stat().st_size > 0:
            return json.loads(ready.read_text())
        if proc.poll() is not None:
            raise RuntimeError(f"{label} exited early rc={proc.returncode}")
        time.sleep(0.05)
    raise RuntimeError(f"{label} did not become ready")


def http_json(port: int, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    raw = json.dumps(body).encode() if body is not None else None
    hdrs = {"Content-Type": "application/json"} if raw is not None else {}
    conn.request(method, path, raw, hdrs)
    resp = conn.getresponse()
    data = resp.read()
    conn.close()
    return resp.status, json.loads(data.decode())


def probe_action_code_logging(binary: Path, log_setting: bool | None, quiet: bool, workdir: Path, no_config: bool = False) -> dict:
    workdir.mkdir()
    args = [
        str(binary), "up", "--only", "auth", "--project", PROJECT,
        "--owner-stdin", "--ready-file", str(workdir / "ready.json"),
        "--http-port", "0",
    ]
    if not no_config:
        cfg: dict = {"schemaVersion": 1, "profile": "strict"}
        if log_setting is not None:
            cfg["auth"] = {"logActionCodes": log_setting}
        cfg_path = workdir / "fireemu.json"
        cfg_path.write_text(json.dumps(cfg))
        args += ["--config", str(cfg_path)]
    ready = workdir / "ready.json"
    out_log = workdir / "stdout.log"
    err_log = workdir / "stderr.log"
    if quiet:
        args += ["--log-verbosity", "quiet"]
    with out_log.open("w") as sout, err_log.open("w") as serr:
        proc = subprocess.Popen(args, cwd=workdir, stdin=subprocess.PIPE, stdout=sout, stderr=serr)
        try:
            info = wait_ready(ready, proc, f"{binary.name} log={log_setting} quiet={quiet} no_cfg={no_config}")
            port = int(info["environment"]["FIREBASE_AUTH_EMULATOR_HOST"].rpartition(":")[2])
            st1, _ = http_json(port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:sendOobCode?key=fake", {
                "requestType": "EMAIL_SIGNIN",
                "email": "alice@example.com",
                "continueUrl": "http://localhost/finish",
            })
            assert st1 == 200, (binary.name, st1)
            # Admin returnOobLink=true must NOT log to stdout
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            raw = json.dumps({
                "requestType": "EMAIL_SIGNIN",
                "email": "admin-only@example.com",
                "continueUrl": "http://localhost/admin",
                "returnOobLink": True,
            }).encode()
            conn.request("POST", f"/identitytoolkit.googleapis.com/v1/projects/{PROJECT}/accounts:sendOobCode", raw, {
                "Content-Type": "application/json",
                "Authorization": "Bearer owner",
            })
            resp = conn.getresponse()
            _ = resp.read()
            conn.close()
            assert resp.status == 200, (binary.name, resp.status)
            st2, _ = http_json(port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:sendVerificationCode?key=fake", {
                "phoneNumber": "+15550101234",
            })
            assert st2 == 200, (binary.name, st2)
            st3, oobs = http_json(port, "GET", f"/emulator/v1/projects/{PROJECT}/oobCodes")
            st4, vcodes = http_json(port, "GET", f"/emulator/v1/projects/{PROJECT}/verificationCodes")
            assert st3 == 200 and st4 == 200, (binary.name, st3, st4)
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
    stdout_text = out_log.read_text()
    has_email_log = "To sign in as alice@example.com, follow this link:" in stdout_text
    has_continue = "continueUrl=http%3A%2F%2Flocalhost%2Ffinish" in stdout_text
    has_admin_log = "admin-only@example.com" in stdout_text
    has_phone_log = "To verify the phone number +15550101234, use the code " in stdout_text
    return {
        "has_email_log": has_email_log,
        "has_continue": has_continue,
        "has_admin_log": has_admin_log,
        "has_phone_log": has_phone_log,
        "oob_count": len(oobs.get("oobCodes", [])),
        "vcode_count": len(vcodes.get("verificationCodes", [])),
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

    with tempfile.TemporaryDirectory(prefix="abt-log-") as tmp:
        root = Path(tmp)
        for idx, (setting, quiet, no_cfg) in enumerate([(None, False, True), (None, False, False), (False, False, False), (True, True, False)]):
            got = probe_action_code_logging(native, setting, quiet, root / f"nat-{idx}", no_config=no_cfg)
            want = probe_action_code_logging(reference, setting, quiet, root / f"rust-{idx}", no_config=no_cfg)
            assert got == want, ((setting, quiet, no_cfg), "\nNATIVE:", got, "\nRUST:", want)

    print(f"functions.authBlockingToken & auth.logActionCodes ({len(ERROR_CASES)} error cases, 4 runtime logging cases) and {len(rows)} PICT rows matched Rust")


if __name__ == "__main__":
    main()
