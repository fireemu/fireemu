#!/usr/bin/env python3
"""Compare auth.passwordPolicy config validation, config show, Admin config, signUp enforcement, named-session isolation, and reset against Rust."""

import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
TABLE = ROOT / "verification/pict/auth-password-policy.tsv"
PROJECT = "demo-pw-pol"


def wait_ready(ready_path, proc, label):
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        if ready_path.is_file():
            return json.loads(ready_path.read_text())
        if proc.poll() is not None:
            raise AssertionError(f"{label} exited early ({proc.returncode})")
        time.sleep(0.05)
    raise AssertionError(f"{label} timed out")


def http_json(port, method, path, body=None, headers=None):
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8")
        try:
            return err.code, json.loads(raw)
        except json.JSONDecodeError:
            return err.code, raw


def check_errors(native, reference, root):
    cases = [
        ("null", None),
        ("bool", True),
        ("arr", []),
        ("unknown_key", {"enforcementState": "OFF", "extra": 1}),
        ("missing_state", {}),
        ("bad_state", {"enforcementState": "NOTIFY"}),
        ("bad_force", {"enforcementState": "OFF", "forceUpgradeOnSignin": "yes"}),
        ("bad_cons_type", {"enforcementState": "OFF", "constraints": []}),
        ("bad_cons_key", {"enforcementState": "OFF", "constraints": {"extra": 1}}),
        ("min_str", {"enforcementState": "OFF", "constraints": {"minLength": "6"}}),
        ("min_low", {"enforcementState": "OFF", "constraints": {"minLength": 5}}),
        ("min_high", {"enforcementState": "OFF", "constraints": {"minLength": 31}}),
        ("max_str", {"enforcementState": "OFF", "constraints": {"maxLength": "10"}}),
        ("max_lt_min", {"enforcementState": "OFF", "constraints": {"minLength": 10, "maxLength": 9}}),
        ("max_high", {"enforcementState": "OFF", "constraints": {"maxLength": 4097}}),
        ("bad_upper", {"enforcementState": "OFF", "constraints": {"requireUppercase": 1}}),
    ]
    for name, pol in cases:
        cfg_path = root / f"err-{name}.json"
        cfg_path.write_text(json.dumps({"schemaVersion": 1, "profile": "strict", "auth": {"passwordPolicy": pol}}))
        nat = subprocess.run([str(native), "config", "show", "--config", str(cfg_path), "--json", "--only", "auth"], capture_output=True, text=True)
        ref = subprocess.run([str(reference), "config", "show", "--config", str(cfg_path), "--json", "--only", "auth"], capture_output=True, text=True)
        assert nat.returncode != 0 and ref.returncode != 0, (name, nat.returncode, ref.returncode)
        assert nat.stderr.strip().splitlines()[-1] == ref.stderr.strip().splitlines()[-1], (name, "\nNATIVE:", nat.stderr, "\nRUST:", ref.stderr)


def probe_row(binary, row, workdir):
    workdir.mkdir()
    cfg = {"schemaVersion": 1, "profile": row["Profile"]}
    if row["Enforcement"] != "unset":
        pol = {
            "enforcementState": "ENFORCE" if row["Enforcement"] == "enforce" else "OFF",
            "forceUpgradeOnSignin": row["ForceUpgrade"] == "true",
        }
        cons = {}
        if row["MinLen"] != "default":
            cons["minLength"] = int(row["MinLen"])
        if row["MaxLen"] != "null":
            cons["maxLength"] = int(row["MaxLen"])
        if row["CharClass"] == "upper_num":
            cons["requireUppercase"] = True
            cons["requireNumeric"] = True
        if cons:
            pol["constraints"] = cons
        cfg["auth"] = {"passwordPolicy": pol}
    cfg_path = workdir / "fireemu.json"
    cfg_path.write_text(json.dumps(cfg))

    show = subprocess.run([str(binary), "config", "show", "--config", str(cfg_path), "--json", "--only", "auth"], capture_output=True, text=True)
    assert show.returncode == 0, (binary.name, row, show.stderr)
    shown = next((r["value"], r["source"]) for r in json.loads(show.stdout) if r["key"] == "auth.passwordPolicy")

    ready = workdir / "ready.json"
    log = workdir / "daemon.log"
    args = [
        str(binary), "up", "--only", "auth", "--project", PROJECT,
        "--config", str(cfg_path), "--owner-stdin", "--ready-file", str(ready),
        "--http-port", "0", "--firestore-port", "0",
    ]
    with log.open("w") as stream:
        proc = subprocess.Popen(args, cwd=workdir, stdin=subprocess.PIPE, stdout=stream, stderr=stream)
        try:
            info = wait_ready(ready, proc, f"{binary.name} {row}")
            port = int(info["environment"]["FIREBASE_AUTH_EMULATOR_HOST"].rpartition(":")[2])
            token = info.get("controlToken", "")
            owner_hdr = {"Authorization": "Bearer owner"}
            ctrl_hdr = {"Authorization": f"Bearer {token}"}

            def check_signup(key, email, pw):
                st, body = http_json(
                    port, "POST", f"/identitytoolkit.googleapis.com/v1/accounts:signUp?key={key}",
                    {"email": email, "password": pw, "returnSecureToken": True},
                )
                return st, ("OK" if st == 200 else body.get("error", {}).get("message", ""))

            cfg_st, cfg_body = http_json(port, "GET", f"/identitytoolkit.googleapis.com/admin/v2/projects/{PROJECT}/config", headers=owner_hdr)
            weak_def = check_signup("fake", "w@example.com", "abcdef")
            strong_def = check_signup("fake", "s@example.com", "Abcdef123456")
            bad_email_weak = check_signup("fake", "invalid", "abcdef")

            # Admin update: missing/empty localId and localId+idToken combinations must match Rust's target-selection order.
            def check_admin_upd(payload):
                st, body = http_json(
                    port, "POST", f"/identitytoolkit.googleapis.com/v1/projects/{PROJECT}/accounts:update",
                    payload, headers=owner_hdr,
                )
                return st, body.get("error", {}).get("message", "") if isinstance(body, dict) else body

            admin_upd_no_lid = check_admin_upd({"password": "abcdef"})
            admin_upd_empty_lid = check_admin_upd({"localId": "", "password": "abcdef"})
            admin_upd_with_lid = check_admin_upd({"localId": "nonexistent-uid", "password": "abcdef"})
            admin_upd_lid_and_tok = check_admin_upd({"localId": "nonexistent-uid", "idToken": "invalid", "password": "abcdef"})
            admin_upd_empty_lid_tok = check_admin_upd({"localId": "", "idToken": "invalid", "password": "abcdef"})

            # Password reset: short (<6) and policy-violating passwords must be refused without consuming OOB code.
            oob_send_st, _ = http_json(
                port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:sendOobCode?key=fake",
                {"requestType": "PASSWORD_RESET", "email": "s@example.com"},
            )
            assert oob_send_st == 200
            oob_list_st, oob_list = http_json(port, "GET", f"/emulator/v1/projects/{PROJECT}/oobCodes", headers=owner_hdr)
            assert oob_list_st == 200
            oob_code = oob_list["oobCodes"][-1]["oobCode"]

            def check_reset(pw):
                st, body = http_json(
                    port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:resetPassword?key=fake",
                    {"oobCode": oob_code, "newPassword": pw},
                )
                return st, ("OK" if st == 200 else body.get("error", {}).get("message", ""))

            reset_tiny = check_reset("abc")
            reset_weak = check_reset("abcdef")
            reset_strong = check_reset("NewStrong123")

            # Reset default session and verify policy still applies.
            rst_st, _ = http_json(port, "POST", "/v1/sessions/default/reset", {}, headers=ctrl_hdr)
            assert rst_st == 200
            weak_after_rst = check_signup("fake", "w2@example.com", "abcdef")

            # Named session should NOT inherit default project's auth.passwordPolicy.
            sess_st, _ = http_json(port, "POST", "/v1/sessions", {"name": "named", "project": "demo-other-pw", "apiKeys": ["named-key"]}, headers=ctrl_hdr)
            assert sess_st in (200, 201)
            ncfg_st, ncfg_body = http_json(port, "GET", "/identitytoolkit.googleapis.com/admin/v2/projects/demo-other-pw/config", headers=owner_hdr)
            weak_named = check_signup("named-key", "nw@example.com", "abcdef")
            return {
                "shown": shown,
                "admin_pol": (cfg_st, cfg_body.get("passwordPolicyConfig") if isinstance(cfg_body, dict) else cfg_body),
                "weak_def": weak_def,
                "strong_def": strong_def,
                "bad_email_weak": bad_email_weak,
                "admin_upd_no_lid": admin_upd_no_lid,
                "admin_upd_empty_lid": admin_upd_empty_lid,
                "admin_upd_with_lid": admin_upd_with_lid,
                "admin_upd_lid_and_tok": admin_upd_lid_and_tok,
                "admin_upd_empty_lid_tok": admin_upd_empty_lid_tok,
                "reset_tiny": reset_tiny,
                "reset_weak": reset_weak,
                "reset_strong": reset_strong,
                "weak_after_rst": weak_after_rst,
                "named_pol": (ncfg_st, ncfg_body.get("passwordPolicyConfig") if isinstance(ncfg_body, dict) else ncfg_body),
                "weak_named": weak_named,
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


def main():
    native = Path(sys.argv[1]).resolve()
    reference = Path(sys.argv[2]).resolve()
    with tempfile.TemporaryDirectory(prefix="auth-pwpol-") as tmp:
        root = Path(tmp)
        check_errors(native, reference, root)
        with TABLE.open() as handle:
            rows = list(csv.DictReader(handle, delimiter="\t"))
        for idx, row in enumerate(rows):
            got = probe_row(native, row, root / f"native-{idx}")
            want = probe_row(reference, row, root / f"rust-{idx}")
            assert got == want, (row, "\nNATIVE:", got, "\nRUST:", want)
        print(f"auth.passwordPolicy (16 error cases) and {len(rows)} PICT rows matched Rust")


if __name__ == "__main__":
    main()
