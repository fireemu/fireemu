#!/usr/bin/env python3
"""Differential test for Auth SignupQuota runtime enforcement and totpCodes.clockRunning against Rust 0.79.3."""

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
TABLE = ROOT / "verification/pict/auth-signup-quota.tsv"
PROJECT = "demo-auth-quota"
CLOCK_START = "2026-06-01T10:15:00Z"


def http_json(port: int, method: str, path: str, body: dict | None = None, headers: dict | None = None) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    payload = json.dumps(body).encode("utf-8") if body is not None else b""
    try:
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        try:
            data = json.loads(raw) if raw else {}
        except Exception:
            data = {"_raw": raw}
        return resp.status, data
    finally:
        conn.close()


def start_daemon(binary: Path, cfg: dict, workdir: Path) -> tuple[subprocess.Popen, int, int]:
    workdir.mkdir(parents=True, exist_ok=True)
    cfg_path = workdir / "fireemu.json"
    cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    ready_path = workdir / "ready.json"
    proc = subprocess.Popen(
        [
            str(binary), "up", "--only", "auth", "--project", PROJECT,
            "--config", str(cfg_path), "--owner-stdin", "--ready-file", str(ready_path),
            "--http-port", "0",
        ],
        cwd=workdir,
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    deadline = time.monotonic() + 15.0
    ready = None
    while time.monotonic() < deadline:
        if ready_path.exists():
            raw = ready_path.read_text(encoding="utf-8").strip()
            if raw:
                ready = json.loads(raw)
                break
        if proc.poll() is not None:
            err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
            raise RuntimeError(f"{binary} exited early ({proc.returncode}): {err}")
        time.sleep(0.05)
    if not ready:
        proc.kill()
        proc.wait()
        raise RuntimeError(f"{binary} did not write ready file")
    auth_host = ready["environment"]["FIREBASE_AUTH_EMULATOR_HOST"]
    auth_port = int(auth_host.rpartition(":")[2])
    ctrl_port = int(ready["endpoints"]["http"].rpartition(":")[2]) if "endpoints" in ready and "http" in ready["endpoints"] else auth_port
    return proc, ctrl_port, auth_port


def stop_daemon(proc: subprocess.Popen) -> None:
    try:
        if proc.stdin:
            proc.stdin.close()
    except Exception:
        pass
    try:
        proc.wait(8)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def signup(auth_port: int, email: str, password: str = "ValidPass123!") -> tuple[int, str]:
    st, data = http_json(
        auth_port,
        "POST",
        "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=fake-api-key",
        {"email": email, "password": password, "returnSecureToken": True},
    )
    msg = data.get("error", {}).get("message", "") if st != 200 else "OK"
    return st, msg


def admin_create(auth_port: int, email: str) -> tuple[int, str]:
    st, data = http_json(
        auth_port,
        "POST",
        f"/identitytoolkit.googleapis.com/v1/projects/{PROJECT}/accounts",
        {"email": email, "password": "ValidPass123!"},
        headers={"Authorization": "Bearer owner"},
    )
    msg = data.get("error", {}).get("message", "") if st != 200 else "OK"
    return st, msg


def build_pict_cfg(row: dict[str, str]) -> dict:
    clock_mode = row["Clock"]
    daemon_cfg: dict = {"authProject": PROJECT, "clock": clock_mode}
    if clock_mode == "frozen":
        daemon_cfg["clockStart"] = CLOCK_START
    auth_cfg: dict = {
        "quotaSimulation": {
            "mode": row["Mode"],
            "defaultQuotaPerHour": int(row["DefaultQuota"]),
            "maxTrackedBuckets": 64,
        }
    }
    tq = row["TempQuota"]
    if tq == "active_higher":
        auth_cfg["quota"] = {
            "signUpQuotaConfig": {
                "quota": "3",
                "startTime": "2026-06-01T10:00:00Z",
                "quotaDuration": "3600s",
            }
        }
    elif tq == "active_zero":
        auth_cfg["quota"] = {
            "signUpQuotaConfig": {
                "quota": "0",
                "startTime": "2026-06-01T10:00:00Z",
                "quotaDuration": "3600s",
            }
        }
    elif tq == "expired":
        auth_cfg["quota"] = {
            "signUpQuotaConfig": {
                "quota": "0",
                "startTime": "2026-06-01T08:00:00Z",
                "quotaDuration": "3600s",
            }
        }
    return {
        "schemaVersion": 1,
        "profile": row["Profile"],
        "daemon": daemon_cfg,
        "auth": auth_cfg,
    }


def probe_pict_row(binary: Path, row: dict[str, str], workdir: Path) -> list[tuple[int, str]]:
    cfg = build_pict_cfg(row)
    proc, _ctrl, auth = start_daemon(binary, cfg, workdir)
    try:
        out = []
        for i in range(4):
            out.append(signup(auth, f"user{i}@example.com"))
        return out
    finally:
        stop_daemon(proc)


def probe_runtime(binary: Path, workdir: Path) -> dict:
    results: dict = {}

    # 1. Enforce mode with defaultQuotaPerHour=2, failed signup non-consumption,
    #    clock advance window reset, admin bypass, session reset, and totpCodes.clockRunning=false.
    cfg_frozen = {
        "schemaVersion": 1,
        "profile": "strict",
        "daemon": {"authProject": PROJECT, "clock": "frozen", "clockStart": CLOCK_START},
        "auth": {
            "quotaSimulation": {"mode": "enforce", "defaultQuotaPerHour": 2, "maxTrackedBuckets": 64},
            "totp": {"revealCodes": True},
        },
    }
    proc, ctrl, auth = start_daemon(binary, cfg_frozen, workdir / "frozen")
    try:
        r1 = signup(auth, "a1@example.com")
        # Weak password fails and must NOT consume quota
        r_weak = signup(auth, "weak@example.com", password="123")
        # Duplicate email fails and must NOT consume quota
        r_dup = signup(auth, "a1@example.com")
        r2 = signup(auth, "a2@example.com")
        # 3rd signup in same hour hits quota
        r3 = signup(auth, "a3@example.com")
        # Admin account creation bypasses quota
        r_admin = admin_create(auth, "admin1@example.com")
        # Advance clock by 3600s (next hourly window)
        st_adv, _ = http_json(ctrl, "POST", "/v1/sessions/default/clock:advance", {"seconds": 3600})
        r4 = signup(auth, "a4@example.com")
        r5 = signup(auth, "a5@example.com")
        r6 = signup(auth, "a6@example.com")
        # Reset default session preserves quota buckets (matches Rust AuthStore::clear)
        st_rst, _ = http_json(ctrl, "POST", "/v1/sessions/default/reset", {})
        r7 = signup(auth, "a7@example.com")

        # Create verified user via Admin (bypasses quota), sign in, enroll TOTP, and check clockRunning == false
        st_adm, _ = http_json(
            auth,
            "POST",
            f"/identitytoolkit.googleapis.com/v1/projects/{PROJECT}/accounts",
            {"email": "totp@example.com", "password": "ValidPass123!", "emailVerified": True},
            headers={"Authorization": "Bearer owner"},
        )
        st_si, si_data = http_json(
            auth,
            "POST",
            "/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=fake-api-key",
            {"email": "totp@example.com", "password": "ValidPass123!", "returnSecureToken": True},
        )
        id_tok = si_data.get("idToken", "")
        st_se, _ = http_json(
            auth,
            "POST",
            "/identitytoolkit.googleapis.com/v2/accounts/mfaEnrollment:start?key=fake-api-key",
            {"idToken": id_tok, "totpEnrollmentInfo": {}},
        )
        st_tc, tc_data = http_json(
            auth,
            "GET",
            f"/emulator/v1/projects/{PROJECT}/totpCodes",
            headers={"Authorization": "Bearer owner"},
        )
        codes = tc_data.get("totpCodes", [])
        frozen_clock_running = codes[0].get("clockRunning") if codes else None

        results["frozen"] = {
            "r1": r1,
            "r_weak": r_weak,
            "r_dup": r_dup,
            "r2": r2,
            "r3": r3,
            "r_admin": r_admin,
            "st_adv": st_adv,
            "r4": r4,
            "r5": r5,
            "r6": r6,
            "st_rst": st_rst,
            "r7": r7,
            "st_adm": st_adm,
            "st_si": st_si,
            "st_se": st_se,
            "st_tc": st_tc,
            "frozen_clock_running": frozen_clock_running,
        }
    finally:
        stop_daemon(proc)

    # 2. Realtime clock -> totpCodes.clockRunning == true
    cfg_rt = {
        "schemaVersion": 1,
        "profile": "strict",
        "daemon": {"authProject": PROJECT, "clock": "realtime"},
        "auth": {"totp": {"revealCodes": True}},
    }
    proc, _ctrl, auth = start_daemon(binary, cfg_rt, workdir / "realtime")
    try:
        st_adm, _ = http_json(
            auth,
            "POST",
            f"/identitytoolkit.googleapis.com/v1/projects/{PROJECT}/accounts",
            {"email": "totp-rt@example.com", "password": "ValidPass123!", "emailVerified": True},
            headers={"Authorization": "Bearer owner"},
        )
        st_si, si_data = http_json(
            auth,
            "POST",
            "/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=fake-api-key",
            {"email": "totp-rt@example.com", "password": "ValidPass123!", "returnSecureToken": True},
        )
        id_tok = si_data.get("idToken", "")
        st_se, _ = http_json(
            auth,
            "POST",
            "/identitytoolkit.googleapis.com/v2/accounts/mfaEnrollment:start?key=fake-api-key",
            {"idToken": id_tok, "totpEnrollmentInfo": {}},
        )
        st_tc, tc_data = http_json(
            auth,
            "GET",
            f"/emulator/v1/projects/{PROJECT}/totpCodes",
            headers={"Authorization": "Bearer owner"},
        )
        codes = tc_data.get("totpCodes", [])
        results["realtime"] = {
            "st_adm": st_adm,
            "st_si": st_si,
            "st_se": st_se,
            "st_tc": st_tc,
            "realtime_clock_running": codes[0].get("clockRunning") if codes else None,
        }
    finally:
        stop_daemon(proc)

    return results


def main() -> int:
    if len(sys.argv) != 3:
        print(f"usage: {sys.argv[0]} <native-cli> <reference-cli>", file=sys.stderr)
        return 2
    native = Path(sys.argv[1]).resolve()
    reference = Path(sys.argv[2]).resolve()

    with TABLE.open(newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t"))

    with tempfile.TemporaryDirectory(prefix="femu-auth-quota-") as td:
        tdir = Path(td)
        for idx, row in enumerate(rows):
            got = probe_pict_row(native, row, tdir / f"n{idx}")
            exp = probe_pict_row(reference, row, tdir / f"r{idx}")
            if got != exp:
                print(f"PICT ROW MISMATCH [{idx}] {row}:\n  native={got}\n  ref   ={exp}", file=sys.stderr)
                return 1

        got_rt = probe_runtime(native, tdir / "rt-native")
        exp_rt = probe_runtime(reference, tdir / "rt-ref")
        if got_rt != exp_rt:
            print(f"RUNTIME MISMATCH:\n  native={json.dumps(got_rt, indent=2)}\n  ref   ={json.dumps(exp_rt, indent=2)}", file=sys.stderr)
            return 1
        assert got_rt["frozen"]["st_adv"] == 200, got_rt["frozen"]
        assert got_rt["frozen"]["r3"] == (400, "SIGNUP_QUOTA_EXCEEDED"), got_rt["frozen"]
        assert got_rt["frozen"]["r4"] == (200, "OK"), got_rt["frozen"]
        assert got_rt["frozen"]["r6"] == (400, "SIGNUP_QUOTA_EXCEEDED"), got_rt["frozen"]
        assert got_rt["frozen"]["frozen_clock_running"] is False, got_rt["frozen"]
        assert got_rt["realtime"]["realtime_clock_running"] is True, got_rt["realtime"]

    print(f"auth_signup_quota: {len(rows)} PICT rows + runtime matched Rust")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
