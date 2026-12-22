#!/usr/bin/env python3
"""Differential test for auth.configOverrides and auth.passwordPolicyOverrides against Rust 0.79.3."""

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
TABLE = ROOT / "verification/pict/auth-overrides.tsv"
PROJECT = "demo-auth-ov"

ERROR_CASES = [
    ("cfg_not_array", {"profile": "strict", "auth": {"configOverrides": {}}}),
    ("cfg_entry_not_obj", {"profile": "strict", "auth": {"configOverrides": ["bad"]}}),
    ("cfg_unknown_key", {"profile": "strict", "auth": {"configOverrides": [{"projectId": "demo-a", "extra": 1, "config": {"improvedEmailPrivacy": True}}]}}),
    ("cfg_missing_project", {"profile": "strict", "auth": {"configOverrides": [{"config": {"improvedEmailPrivacy": True}}]}}),
    ("cfg_empty_project", {"profile": "strict", "auth": {"configOverrides": [{"projectId": "", "config": {"improvedEmailPrivacy": True}}]}}),
    ("cfg_slash_project", {"profile": "strict", "auth": {"configOverrides": [{"projectId": "demo/a", "config": {"improvedEmailPrivacy": True}}]}}),
    ("cfg_bad_tenant_type", {"profile": "strict", "auth": {"configOverrides": [{"projectId": "demo-a", "tenantId": 1, "config": {"improvedEmailPrivacy": True}}]}}),
    ("cfg_slash_tenant", {"profile": "strict", "auth": {"configOverrides": [{"projectId": "demo-a", "tenantId": "t/1", "config": {"improvedEmailPrivacy": True}}]}}),
    ("cfg_dup_ns", {
        "profile": "strict",
        "auth": {
            "configOverrides": [
                {"projectId": "demo-a", "config": {"improvedEmailPrivacy": True}},
                {"projectId": "demo-a", "config": {"improvedEmailPrivacy": False}},
            ]
        },
    }),
    ("cfg_missing_config", {"profile": "strict", "auth": {"configOverrides": [{"projectId": "demo-a"}]}}),
    ("cfg_empty_config", {"profile": "strict", "auth": {"configOverrides": [{"projectId": "demo-a", "config": {}}]}}),
    ("cfg_dup_root_client", {
        "profile": "strict",
        "daemon": {"authProject": "demo-a"},
        "auth": {
            "client": {"permissions": {"disabledUserSignup": True}},
            "configOverrides": [{"projectId": "demo-a", "config": {"client": {"permissions": {"disabledUserDeletion": True}}}}],
        },
    }),
    ("cfg_dup_root_privacy", {
        "profile": "strict",
        "daemon": {"authProject": "demo-a"},
        "auth": {
            "improvedEmailPrivacy": False,
            "configOverrides": [{"projectId": "demo-a", "config": {"improvedEmailPrivacy": True}}],
        },
    }),
    ("pw_not_array", {"profile": "strict", "auth": {"passwordPolicyOverrides": {}}}),
    ("pw_unknown_key", {"profile": "strict", "auth": {"passwordPolicyOverrides": [{"projectId": "demo-a", "extra": 1, "passwordPolicy": {"enforcementState": "OFF"}}]}}),
    ("pw_dup_ns", {
        "profile": "strict",
        "auth": {
            "passwordPolicyOverrides": [
                {"projectId": "demo-a", "tenantId": "t1", "passwordPolicy": {"enforcementState": "OFF"}},
                {"projectId": "demo-a", "tenantId": "t1", "passwordPolicy": {"enforcementState": "ENFORCE"}},
            ]
        },
    }),
    ("pw_ambiguous_default", {
        "profile": "strict",
        "daemon": {"authProject": "demo-a"},
        "auth": {
            "passwordPolicy": {"enforcementState": "OFF"},
            "passwordPolicyOverrides": [{"projectId": "demo-a", "passwordPolicy": {"enforcementState": "ENFORCE"}}],
        },
    }),
    ("pw_missing_policy", {"profile": "strict", "auth": {"passwordPolicyOverrides": [{"projectId": "demo-a"}]}}),
    ("pw_null_policy", {"profile": "strict", "auth": {"passwordPolicyOverrides": [{"projectId": "demo-a", "passwordPolicy": None}]}}),
    ("pw_bad_minlen", {"profile": "strict", "auth": {"passwordPolicyOverrides": [{"projectId": "demo-a", "passwordPolicy": {"enforcementState": "ENFORCE", "constraints": {"minLength": 4}}}]}}),
]

SHOW_KEYS = {
    "auth.configOverrides",
    "auth.passwordPolicyOverrides",
    "auth.passwordPolicy",
    "auth.client.permissions",
    "auth.improvedEmailPrivacy",
}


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
    auth: dict = {}
    if row["RootClient"] == "true":
        auth["client"] = {"permissions": {"disabledUserSignup": True}}
    if row["RootPrivacy"] == "false":
        auth["improvedEmailPrivacy"] = False
    if row["RootPwPolicy"] == "enforce":
        auth["passwordPolicy"] = {"enforcementState": "ENFORCE", "constraints": {"minLength": 8}}
    if row["CfgOverrideScope"] != "none":
        entry: dict = {}
        if row["CfgOverrideScope"] == "default_project":
            entry["projectId"] = PROJECT
        elif row["CfgOverrideScope"] == "other_project":
            entry["projectId"] = "demo-other"
        else:
            entry["projectId"] = PROJECT
            entry["tenantId"] = "tenant-1"
        cfg_val: dict = {}
        if row["CfgOverrideField"] in ("perms", "both"):
            cfg_val["client"] = {"permissions": {"disabledUserSignup": True, "disabledUserDeletion": False}}
        if row["CfgOverrideField"] in ("privacy", "both"):
            cfg_val["improvedEmailPrivacy"] = True
        entry["config"] = cfg_val
        auth["configOverrides"] = [entry]
    if row["PwOverrideScope"] != "none":
        pw_entry: dict = {
            "passwordPolicy": {
                "enforcementState": "ENFORCE",
                "forceUpgradeOnSignin": True,
                "constraints": {"minLength": 10, "requireUppercase": True},
            }
        }
        if row["PwOverrideScope"] == "default_project":
            pw_entry["projectId"] = PROJECT
        elif row["PwOverrideScope"] == "other_project":
            pw_entry["projectId"] = "demo-other"
        else:
            pw_entry["projectId"] = PROJECT
            pw_entry["tenantId"] = "tenant-1"
        auth["passwordPolicyOverrides"] = [pw_entry]
    return {"profile": row["Profile"], "daemon": {"authProject": PROJECT}, "auth": auth}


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
            "multiTenant": {"allowTenants": True},
            "tenantIdFormat": "readable",
            "tenants": [
                {"tenantId": "acme-1", "displayName": "acme", "allowPasswordSignup": True},
            ],
            "configOverrides": [
                {
                    "projectId": PROJECT,
                    "config": {
                        "client": {"permissions": {"disabledUserSignup": True, "disabledUserDeletion": True}},
                        "improvedEmailPrivacy": False,
                    },
                },
                {
                    "projectId": PROJECT,
                    "tenantId": "acme-1",
                    "config": {
                        "client": {"permissions": {"disabledUserSignup": True}},
                        "improvedEmailPrivacy": False,
                    },
                },
            ],
            "passwordPolicyOverrides": [
                {
                    "projectId": PROJECT,
                    "passwordPolicy": {
                        "enforcementState": "ENFORCE",
                        "constraints": {"minLength": 10, "requireUppercase": True},
                    },
                },
                {
                    "projectId": PROJECT,
                    "tenantId": "acme-1",
                    "passwordPolicy": {
                        "enforcementState": "ENFORCE",
                        "constraints": {"minLength": 12, "requireNumeric": True},
                    },
                },
            ],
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

        # 1. Admin GET project config reflects project-level configOverrides + passwordPolicyOverrides.
        st_cfg, proj_cfg = http_json(port, "GET", f"/identitytoolkit.googleapis.com/admin/v2/projects/{PROJECT}/config", headers=owner)

        # 2. Client signUp refused due to project-level disabledUserSignup: true.
        st_su, su_body = http_json(port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=fake-key",
                                   {"email": "a@example.com", "password": "ValidPassword1!"})

        # 3. Client GET v2/passwordPolicy reflects project-level passwordPolicyOverrides.
        st_pp, pp_body = http_json(port, "GET", "/identitytoolkit.googleapis.com/v2/passwordPolicy?key=fake-key")

        # 4. Re-enable signup via admin PATCH, then verify weak password refused by project-level passwordPolicyOverrides.
        st_patch, _ = http_json(
            port, "PATCH",
            f"/identitytoolkit.googleapis.com/admin/v2/projects/{PROJECT}/config?updateMask=client.permissions.disabledUserSignup",
            {"client": {"permissions": {"disabledUserSignup": False}}},
            headers=owner,
        )
        st_weak, weak_body = http_json(port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=fake-key",
                                       {"email": "b@example.com", "password": "lowercase12"})
        st_ok, _ = http_json(port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=fake-key",
                             {"email": "b@example.com", "password": "Uppercase12"})

        # 5. Verify seeded tenant `acme-1` gets tenant-level configOverrides + passwordPolicyOverrides.
        st_tn, tn_body = http_json(
            port, "GET",
            f"/identitytoolkit.googleapis.com/v2/projects/{PROJECT}/tenants/acme-1",
            headers=owner,
        )
        tn_id = (tn_body.get("name") or "").rsplit("/", 1)[-1]
        st_tn_su, tn_su_body = http_json(
            port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=fake-key",
            {"email": "t@example.com", "password": "ValidPassword1!", "tenantId": tn_id},
        )
        st_tn_pp, tn_pp_body = http_json(
            port, "GET", f"/identitytoolkit.googleapis.com/v2/passwordPolicy?key=fake-key&tenantId={tn_id}"
        )

        return {
            "cfg_status": st_cfg,
            "cfg_signup_disabled": proj_cfg.get("client", {}).get("permissions", {}).get("disabledUserSignup"),
            "cfg_delete_disabled": proj_cfg.get("client", {}).get("permissions", {}).get("disabledUserDeletion"),
            "cfg_privacy": proj_cfg.get("emailPrivacyConfig", {}).get("enableImprovedEmailPrivacy"),
            "cfg_pw_state": proj_cfg.get("passwordPolicyConfig", {}).get("passwordPolicyEnforcementState"),
            "signup_refused_status": st_su,
            "signup_refused_msg": su_body.get("error", {}).get("message"),
            "pp_status": st_pp,
            "pp_min_len": pp_body.get("customStrengthOptions", {}).get("minPasswordLength"),
            "pp_upper": pp_body.get("customStrengthOptions", {}).get("containsUppercaseCharacter"),
            "patch_status": st_patch,
            "weak_status": st_weak,
            "weak_msg": weak_body.get("error", {}).get("message"),
            "ok_status": st_ok,
            "tn_status": st_tn,
            "tn_id": tn_id,
            "tn_signup_disabled": tn_body.get("client", {}).get("permissions", {}).get("disabledUserSignup"),
            "tn_pw_state": tn_body.get("passwordPolicyConfig", {}).get("passwordPolicyEnforcementState"),
            "tn_su_status": st_tn_su,
            "tn_su_msg": tn_su_body.get("error", {}).get("message"),
            "tn_pp_status": st_tn_pp,
            "tn_pp_min_len": tn_pp_body.get("customStrengthOptions", {}).get("minPasswordLength"),
            "tn_pp_num": tn_pp_body.get("customStrengthOptions", {}).get("containsNumericCharacter"),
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

    with tempfile.TemporaryDirectory(prefix="femu-auth-ov-") as td:
        tdir = Path(td)
        got_rt = probe_runtime(native, tdir / "native")
        exp_rt = probe_runtime(reference, tdir / "ref")
        if got_rt != exp_rt:
            print(f"RUNTIME MISMATCH:\n  native={got_rt}\n  ref   ={exp_rt}", file=sys.stderr)
            return 1

    print(f"auth_overrides: {len(ERROR_CASES)} error cases + {len(rows)} PICT rows + runtime matched Rust")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
