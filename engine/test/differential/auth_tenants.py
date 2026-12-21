#!/usr/bin/env python3
"""Differential test for auth.tenants against Rust 0.79.3."""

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
TABLE = ROOT / "verification/pict/auth-tenants.tsv"
PROJECT = "demo-auth-tenants"

ERROR_CASES = [
    ("not_array", {"profile": "strict", "auth": {"tenants": {}}}),
    ("entry_not_obj", {"profile": "strict", "auth": {"tenants": ["bad"]}}),
    ("missing_id", {"profile": "strict", "auth": {"tenants": [{"displayName": "acme"}]}}),
    ("id_not_str", {"profile": "strict", "auth": {"tenants": [{"tenantId": 1, "displayName": "acme"}]}}),
    ("unknown_member", {"profile": "strict", "auth": {"tenants": [{"tenantId": "tenant-a", "displayName": "acme", "unknownField": True}]}}),
    ("missing_display_name", {"profile": "strict", "auth": {"tenants": [{"tenantId": "tenant-a"}]}}),
    ("bad_readable_digit", {"profile": "strict", "auth": {"tenants": [{"tenantId": "1tenant", "displayName": "acme"}]}}),
    ("bad_readable_underscore", {"profile": "strict", "auth": {"tenants": [{"tenantId": "tenant_a", "displayName": "acme"}]}}),
    ("bad_readable_long", {"profile": "strict", "auth": {"tenants": [{"tenantId": "a" * 64, "displayName": "acme"}]}}),
    ("bad_generated_shape", {"profile": "strict", "auth": {"tenantIdFormat": "generated", "tenants": [{"tenantId": "tenant-a", "displayName": "acme"}]}}),
    ("bad_generated_upper", {"profile": "strict", "auth": {"tenantIdFormat": "generated", "tenants": [{"tenantId": "acme-1234A", "displayName": "acme"}]}}),
    ("dup_ci", {
        "profile": "strict",
        "auth": {
            "tenants": [
                {"tenantId": "tenant-a", "displayName": "acme"},
                {"tenantId": "TENANT-A", "displayName": "beta"},
            ]
        },
    }),
    ("strict_exact_no_allow", {
        "profile": "strict",
        "productionExact": True,
        "auth": {"tenants": [{"tenantId": "acme-12345", "displayName": "acme"}]},
    }),
    ("strict_allow_false", {
        "profile": "strict",
        "auth": {
            "multiTenant": {"allowTenants": False},
            "tenants": [{"tenantId": "tenant-a", "displayName": "acme"}],
        },
    }),
]

SHOW_KEYS = {"auth.tenants", "auth.multiTenant.allowTenants", "auth.tenantIdFormat"}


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
        if r["key"] in SHOW_KEYS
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
    auth: dict = {}
    if row["AllowTenants"] == "true":
        auth["multiTenant"] = {"allowTenants": True}
    elif row["AllowTenants"] == "false":
        auth["multiTenant"] = {"allowTenants": False}
    if row["IdFormat"] != "omit":
        auth["tenantIdFormat"] = row["IdFormat"]
    if row["Tenants"] == "empty":
        auth["tenants"] = []
    elif row["Tenants"] == "readable_one":
        auth["tenants"] = [{"tenantId": "tenant-a", "displayName": "acme", "allowPasswordSignup": True}]
    elif row["Tenants"] == "generated_one":
        auth["tenants"] = [{"tenantId": "acme-ab12c", "displayName": "acme", "allowPasswordSignup": True}]
    if auth:
        cfg["auth"] = auth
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


def http_json(port: int, method: str, path: str, body: dict | None = None, headers: dict | None = None) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    hdrs = dict(headers or {})
    raw = None
    if body is not None:
        raw = json.dumps(body).encode()
        hdrs["Content-Type"] = "application/json"
    conn.request(method, path, body=raw, headers=hdrs)
    resp = conn.getresponse()
    data = resp.read()
    conn.close()
    return resp.status, json.loads(data.decode()) if data else {}


def probe_runtime(binary: Path, workdir: Path) -> dict:
    workdir.mkdir()
    cfg = {
        "schemaVersion": 1,
        "profile": "strict",
        "daemon": {"authProject": PROJECT},
        "auth": {
            "tenants": [
                {"tenantId": "tenant-a", "displayName": "acme", "allowPasswordSignup": True},
                {"tenantId": "tenant-b", "displayName": "beta", "allowPasswordSignup": False},
            ]
        },
    }
    cfg_path = workdir / "fireemu.json"
    cfg_path.write_text(json.dumps(cfg))
    ready = workdir / "ready.json"
    args = [
        str(binary), "up", "--only", "auth", "--project", PROJECT,
        "--config", str(cfg_path), "--owner-stdin", "--ready-file", str(ready),
        "--http-port", "0",
    ]
    proc = subprocess.Popen(args, cwd=workdir, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        info = wait_ready(ready, proc, f"{binary.name} runtime")
        port = int(info["environment"]["FIREBASE_AUTH_EMULATOR_HOST"].rpartition(":")[2])
        owner = {"Authorization": "Bearer owner"}

        st_list, list_body = http_json(port, "GET", f"/identitytoolkit.googleapis.com/v2/projects/{PROJECT}/tenants", headers=owner)
        names = sorted(t.get("name", "") for t in list_body.get("tenants", []))
        st_get, get_body = http_json(port, "GET", f"/identitytoolkit.googleapis.com/v2/projects/{PROJECT}/tenants/tenant-a", headers=owner)
        st_su_a, _ = http_json(
            port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=fake-key",
            {"email": "u1@example.com", "password": "Password1!", "tenantId": "tenant-a"},
        )
        st_su_b, su_b_body = http_json(
            port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=fake-key",
            {"email": "u2@example.com", "password": "Password1!", "tenantId": "tenant-b"},
        )
        st_reset, _ = http_json(port, "POST", "/v1/sessions/default/reset", {})
        st_after, after_body = http_json(port, "GET", f"/identitytoolkit.googleapis.com/v2/projects/{PROJECT}/tenants/tenant-a", headers=owner)
        return {
            "list_status": st_list,
            "names": names,
            "get_status": st_get,
            "get_display": get_body.get("displayName"),
            "su_a_status": st_su_a,
            "su_b_status": st_su_b,
            "su_b_msg": su_b_body.get("error", {}).get("message"),
            "reset_status": st_reset,
            "after_status": st_after,
            "after_display": after_body.get("displayName"),
        }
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


def main() -> int:
    if len(sys.argv) != 3:
        print(f"usage: {sys.argv[0]} <native-cli> <reference-cli>", file=sys.stderr)
        return 2
    native = Path(sys.argv[1]).resolve()
    reference = Path(sys.argv[2]).resolve()

    for name, cfg in ERROR_CASES:
        got, exp = run_pair(native, reference, cfg)
        if got[0] != exp[0] or got[2] != exp[2]:
            print(f"ERROR CASE MISMATCH [{name}]:\n  native={got}\n  ref   ={exp}", file=sys.stderr)
            return 1

    with TABLE.open(newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    for idx, row in enumerate(rows):
        cfg = build_cfg(row)
        got, exp = run_pair(native, reference, cfg)
        if got != exp:
            print(f"PICT ROW MISMATCH [{idx}] {row}:\n  native={got}\n  ref   ={exp}", file=sys.stderr)
            return 1

    with tempfile.TemporaryDirectory(prefix="femu-auth-tn-") as td:
        tdir = Path(td)
        got_rt = probe_runtime(native, tdir / "native")
        exp_rt = probe_runtime(reference, tdir / "ref")
        if got_rt != exp_rt:
            print(f"RUNTIME MISMATCH:\n  native={got_rt}\n  ref   ={exp_rt}", file=sys.stderr)
            return 1

    print(f"auth_tenants: {len(ERROR_CASES)} error cases + {len(rows)} PICT rows + runtime matched Rust")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
