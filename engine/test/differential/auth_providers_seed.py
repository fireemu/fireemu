#!/usr/bin/env python3
"""Differential test for auth.providers (oidc and saml seeds) against Rust 0.79.3."""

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
TABLE = ROOT / "verification/pict/auth-providers-seed.tsv"
PROJECT = "demo-auth-prov"

SAMPLE_CERT = (
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtest\n"
    "-----END CERTIFICATE-----"
)

VALID_OIDC = {
    "name": "oidc.okta",
    "displayName": "Okta",
    "enabled": True,
    "clientId": "okta-client",
    "clientSecret": "super-secret-value",
    "issuer": "https://issuer.example.test",
    "responseType": {"code": True},
}

VALID_SAML = {
    "name": "saml.corp",
    "displayName": "Corp SAML",
    "enabled": True,
    "idpConfig": {
        "idpEntityId": "https://idp.example.test/meta",
        "ssoUrl": "https://idp.example.test/sso",
        "idpCertificates": [{"x509Certificate": SAMPLE_CERT}],
        "signRequest": False,
    },
    "spConfig": {
        "spEntityId": "https://sp.example.test/meta",
        "callbackUri": "https://demo-auth-prov.firebaseapp.com/__/auth/handler",
    },
}

ERROR_CASES = [
    ("not_object", {"profile": "strict", "auth": {"providers": []}}),
    ("unknown_key", {"profile": "strict", "auth": {"providers": {"googleSignIn": {}}}}),
    ("oidc_not_array", {"profile": "strict", "auth": {"providers": {"oidc": {}}}}),
    ("saml_not_array", {"profile": "strict", "auth": {"providers": {"saml": {}}}}),
    ("oidc_missing_name", {"profile": "strict", "auth": {"providers": {"oidc": [{"clientId": "c", "issuer": "https://a.example"}]}}}),
    ("oidc_slash_name", {"profile": "strict", "auth": {"providers": {"oidc": [{"name": "projects/p/oauthIdpConfigs/oidc.a", "clientId": "c", "issuer": "https://a.example"}]}}}),
    ("saml_slash_name", {"profile": "strict", "auth": {"providers": {"saml": [{"name": "projects/p/inboundSamlConfigs/saml.a"}]}}}),
    ("oidc_bad_id_strict", {"profile": "strict", "auth": {"providers": {"oidc": [{"name": "bad", "clientId": "c", "issuer": "https://a.example"}]}}}),
    ("oidc_missing_client_strict", {"profile": "strict", "auth": {"providers": {"oidc": [{"name": "oidc.okta", "issuer": "https://a.example"}]}}}),
    ("oidc_dup_strict", {"profile": "strict", "auth": {"providers": {"oidc": [VALID_OIDC, VALID_OIDC]}}}),
    ("saml_bad_id", {"profile": "strict", "auth": {"providers": {"saml": [{"name": "bad"}]}}}),
    ("saml_dup", {"profile": "strict", "auth": {"providers": {"saml": [VALID_SAML, VALID_SAML]}}}),
]

SHOW_KEYS = {"auth.providers.oidc", "auth.providers.saml"}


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
    prov: dict = {}
    if row["Oidc"] == "null":
        prov["oidc"] = None
    elif row["Oidc"] == "empty":
        prov["oidc"] = []
    elif row["Oidc"] == "one":
        prov["oidc"] = [VALID_OIDC]
    if row["Saml"] == "null":
        prov["saml"] = None
    elif row["Saml"] == "empty":
        prov["saml"] = []
    elif row["Saml"] == "one":
        prov["saml"] = [VALID_SAML]
    cfg: dict = {"profile": row["Profile"]}
    if prov:
        cfg["auth"] = {"providers": prov}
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
            "providers": {
                "oidc": [VALID_OIDC],
                "saml": [VALID_SAML],
            }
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

        st_o, o_body = http_json(port, "GET", f"/identitytoolkit.googleapis.com/v2/projects/{PROJECT}/oauthIdpConfigs/oidc.okta", headers=owner)
        st_s, s_body = http_json(port, "GET", f"/identitytoolkit.googleapis.com/v2/projects/{PROJECT}/inboundSamlConfigs/saml.corp", headers=owner)
        st_del, _ = http_json(port, "DELETE", f"/identitytoolkit.googleapis.com/v2/projects/{PROJECT}/oauthIdpConfigs/oidc.okta", headers=owner)
        st_gone, _ = http_json(port, "GET", f"/identitytoolkit.googleapis.com/v2/projects/{PROJECT}/oauthIdpConfigs/oidc.okta", headers=owner)
        st_reset, _ = http_json(port, "POST", "/v1/sessions/default/reset", {})
        st_after, after_body = http_json(port, "GET", f"/identitytoolkit.googleapis.com/v2/projects/{PROJECT}/oauthIdpConfigs/oidc.okta", headers=owner)
        return {
            "oidc_status": st_o,
            "oidc_client": o_body.get("clientId"),
            "oidc_issuer": o_body.get("issuer"),
            "saml_status": st_s,
            "saml_entity": s_body.get("idpConfig", {}).get("idpEntityId"),
            "del_status": st_del,
            "gone_status": st_gone,
            "reset_status": st_reset,
            "after_status": st_after,
            "after_client": after_body.get("clientId"),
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

    with tempfile.TemporaryDirectory(prefix="femu-auth-prov-") as td:
        tdir = Path(td)
        got_rt = probe_runtime(native, tdir / "native")
        exp_rt = probe_runtime(reference, tdir / "ref")
        if got_rt != exp_rt:
            print(f"RUNTIME MISMATCH:\n  native={got_rt}\n  ref   ={exp_rt}", file=sys.stderr)
            return 1

    print(f"auth_providers_seed: {len(ERROR_CASES)} error cases + {len(rows)} PICT rows + runtime matched Rust")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
