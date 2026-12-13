#!/usr/bin/env python3
"""Differential test for multi-project unknown-API-key refusal against Rust 0.79.3."""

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
TABLE = ROOT / "verification/pict/auth-multi-api-key.tsv"
PROJECT = "demo-default-ak"
NAMED_PROJECT = "demo-named-ak"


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
    auth_port = int(ready["environment"]["FIREBASE_AUTH_EMULATOR_HOST"].rpartition(":")[2])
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


def extract_error_summary(st: int, data: dict) -> tuple[int, str, str, str, bool]:
    err = data.get("error", {}) if isinstance(data, dict) else {}
    msg = err.get("message", "") if isinstance(err, dict) else ""
    reason = ""
    service = ""
    if isinstance(err, dict) and isinstance(err.get("details"), list):
        for d in err["details"]:
            if isinstance(d, dict) and d.get("reason"):
                reason = str(d["reason"])
                meta = d.get("metadata")
                if isinstance(meta, dict) and meta.get("service"):
                    service = str(meta["service"])
                break
    has_errors = (isinstance(err, dict) and isinstance(err.get("errors"), list) and len(err["errors"]) > 0) if reason == "API_KEY_INVALID" else False
    return st, msg, reason, service, has_errors


def probe_row(binary: Path, row: dict[str, str], workdir: Path) -> tuple[int, str, str]:
    cfg: dict = {
        "schemaVersion": 1,
        "profile": row["Profile"],
        "daemon": {"authProject": PROJECT},
        "auth": {},
    }
    if row["DefaultKeys"] == "declared":
        cfg["auth"]["apiKeys"] = ["default-key-1"]
    proc, ctrl, auth = start_daemon(binary, cfg, workdir)
    try:
        if row["NamedSession"] == "registered":
            st_s, _ = http_json(
                ctrl,
                "POST",
                "/v1/sessions",
                {"project": NAMED_PROJECT, "name": "sess1", "apiKeys": ["sess-key-1"]},
            )
            assert st_s == 200, f"create session failed: {st_s}"

        key = {
            "default_key": "default-key-1",
            "session_key": "sess-key-1",
            "unknown_key": "unknown-key-999",
        }[row["KeyKind"]]

        route = row["Route"]
        if route == "idtk_signup":
            st, data = http_json(
                auth,
                "POST",
                f"/identitytoolkit.googleapis.com/v1/accounts:signUp?key={key}",
                {"email": "u@example.com", "password": "ValidPassword1!", "returnSecureToken": True},
            )
        elif route == "securetoken":
            st, data = http_json(
                auth,
                "POST",
                f"/securetoken.googleapis.com/v1/token?key={key}",
                {"grant_type": "refresh_token", "refresh_token": "bogus-refresh"},
            )
        else:
            st, data = http_json(
                auth,
                "POST",
                f"/identitytoolkit.googleapis.com/v1/projects/{PROJECT}/accounts?key={key}",
                {"email": "admin-u@example.com", "password": "ValidPassword1!"},
                headers={"Authorization": "Bearer owner"},
            )
        return extract_error_summary(st, data)
    finally:
        stop_daemon(proc)


def probe_lifecycle(binary: Path, workdir: Path) -> dict:
    cfg = {
        "schemaVersion": 1,
        "profile": "strict",
        "daemon": {"authProject": PROJECT},
    }
    proc, ctrl, auth = start_daemon(binary, cfg, workdir)
    try:
        before = extract_error_summary(*http_json(
            auth, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=fake-key",
            {"email": "u1@example.com", "password": "ValidPassword1!", "returnSecureToken": True},
        ))
        st_add, _ = http_json(
            ctrl, "POST", "/v1/sessions",
            {"project": NAMED_PROJECT, "name": "sess1", "apiKeys": ["sess-key-1"]},
        )
        during_unknown = extract_error_summary(*http_json(
            auth, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=fake-key",
            {"email": "u2@example.com", "password": "ValidPassword1!", "returnSecureToken": True},
        ))
        during_session = extract_error_summary(*http_json(
            auth, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=sess-key-1",
            {"email": "u3@example.com", "password": "ValidPassword1!", "returnSecureToken": True},
        ))
        st_del, _ = http_json(ctrl, "DELETE", "/v1/sessions/sess1")
        after_del = extract_error_summary(*http_json(
            auth, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=fake-key",
            {"email": "u4@example.com", "password": "ValidPassword1!", "returnSecureToken": True},
        ))
        return {
            "before": before,
            "st_add": st_add,
            "during_unknown": during_unknown,
            "during_session": during_session,
            "st_del": st_del,
            "after_del": after_del,
        }
    finally:
        stop_daemon(proc)


def probe_edge_cases(binary: Path, workdir: Path) -> dict:
    out: dict = {}

    # 1. App Check enforced + named session + unknown key -> 400 API_KEY_INVALID before App Check (strict & emulator).
    for prof in ("strict", "emulator"):
        cfg: dict = {
            "schemaVersion": 1,
            "profile": prof,
            "daemon": {"authProject": PROJECT},
            "appCheck": {"enabled": True, "services": {"auth": "enforced"}},
        }
        if prof == "emulator":
            cfg["auth"] = {"requireClientApiKey": False}
        proc, ctrl, auth = start_daemon(binary, cfg, workdir / f"ac-{prof}")
        try:
            st_s, _ = http_json(ctrl, "POST", "/v1/sessions", {"project": NAMED_PROJECT, "name": "s1", "apiKeys": ["sk1"]})
            assert st_s == 200
            out[f"ac_{prof}_unknown"] = extract_error_summary(*http_json(
                auth, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=bad-key",
                {"email": "x@example.com", "password": "ValidPassword1!"},
            ))
            out[f"ac_{prof}_undef_proj_route"] = extract_error_summary(*http_json(
                auth, "POST", f"/identitytoolkit.googleapis.com/v1/projects/{PROJECT}/noSuchRoute?key=bad-key",
                {},
            ))
        finally:
            stop_daemon(proc)

    # 2. Deleted tenant ID token + unknown key on accounts:lookup -> TENANT_DELETED (strict) before multi-project key refusal.
    cfg_t = {
        "schemaVersion": 1,
        "profile": "strict",
        "daemon": {"authProject": PROJECT},
        "auth": {"multiTenant": {"allowTenants": True}},
    }
    proc, ctrl, auth = start_daemon(binary, cfg_t, workdir / "del-tenant")
    try:
        owner = {"Authorization": "Bearer owner"}
        st_tc, tc_data = http_json(auth, "POST", f"/identitytoolkit.googleapis.com/v2/projects/{PROJECT}/tenants", {"displayName": "TenantOne", "allowPasswordSignup": True}, headers=owner)
        assert st_tc == 200, tc_data
        tid = tc_data["name"].rsplit("/", 1)[-1]
        st_su, su_data = http_json(
            auth, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=fake-key",
            {"email": "tu@example.com", "password": "ValidPassword1!", "tenantId": tid, "returnSecureToken": True},
        )
        assert st_su == 200, su_data
        id_tok = su_data["idToken"]
        st_td, _ = http_json(auth, "DELETE", f"/identitytoolkit.googleapis.com/v2/projects/{PROJECT}/tenants/{tid}", headers=owner)
        assert st_td == 200
        st_s, _ = http_json(ctrl, "POST", "/v1/sessions", {"project": NAMED_PROJECT, "name": "s1", "apiKeys": ["sk1"]})
        assert st_s == 200
        out["deleted_tenant_lookup"] = extract_error_summary(*http_json(
            auth, "POST", "/identitytoolkit.googleapis.com/v1/accounts:lookup?key=bad-key",
            {"idToken": id_tok},
        ))
    finally:
        stop_daemon(proc)

    return out


def main() -> int:
    if len(sys.argv) != 3:
        print(f"usage: {sys.argv[0]} <native-cli> <reference-cli>", file=sys.stderr)
        return 2
    native = Path(sys.argv[1]).resolve()
    reference = Path(sys.argv[2]).resolve()

    with TABLE.open(newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t"))

    with tempfile.TemporaryDirectory(prefix="femu-auth-multi-ak-") as td:
        tdir = Path(td)
        for idx, row in enumerate(rows):
            got = probe_row(native, row, tdir / f"n{idx}")
            exp = probe_row(reference, row, tdir / f"r{idx}")
            if got != exp:
                print(f"PICT ROW MISMATCH [{idx}] {row}:\n  native={got}\n  ref   ={exp}", file=sys.stderr)
                return 1

        got_lc = probe_lifecycle(native, tdir / "lc-native")
        exp_lc = probe_lifecycle(reference, tdir / "lc-ref")
        if got_lc != exp_lc:
            print(f"LIFECYCLE MISMATCH:\n  native={got_lc}\n  ref   ={exp_lc}", file=sys.stderr)
            return 1
        assert got_lc["before"][0] == 200, got_lc
        assert got_lc["during_unknown"][0] == 400 and got_lc["during_unknown"][2] == "API_KEY_INVALID", got_lc
        assert got_lc["during_session"][0] == 200, got_lc
        assert got_lc["after_del"][0] == 200, got_lc

        got_ec = probe_edge_cases(native, tdir / "ec-native")
        exp_ec = probe_edge_cases(reference, tdir / "ec-ref")
        if got_ec != exp_ec:
            print(f"EDGE CASE MISMATCH:\n  native={json.dumps(got_ec, indent=2)}\n  ref   ={json.dumps(exp_ec, indent=2)}", file=sys.stderr)
            return 1
        assert got_ec["ac_strict_unknown"][0] == 400 and got_ec["ac_strict_unknown"][2] == "API_KEY_INVALID", got_ec
        assert got_ec["ac_emulator_unknown"][0] == 400 and got_ec["ac_emulator_unknown"][2] == "API_KEY_INVALID", got_ec
        assert got_ec["ac_strict_undef_proj_route"][0] == 400 and got_ec["ac_strict_undef_proj_route"][2] == "API_KEY_INVALID", got_ec
        assert got_ec["deleted_tenant_lookup"][1] == "TENANT_DELETED", got_ec

    print(f"auth_multi_api_key: {len(rows)} PICT rows + lifecycle + edge cases matched Rust")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
