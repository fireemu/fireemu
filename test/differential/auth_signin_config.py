#!/usr/bin/env python3
"""Compare auth.signIn.{email,anonymous,phoneNumber} config validation, display, and runtime Auth effects against Rust."""

import csv
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
TABLE = ROOT / "verification/pict/auth-signin-config.tsv"
PROJECT = "demo-signin-cfg"


def wait_ready(ready_path, proc, label):
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        if ready_path.is_file():
            return json.loads(ready_path.read_text())
        if proc.poll() is not None:
            raise AssertionError(f"{label} exited early ({proc.returncode})")
        time.sleep(0.05)
    raise AssertionError(f"{label} timed out waiting for ready file")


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


def config_for_row(row):
    sign_in = {}
    if row["Email"] == "disabled":
        sign_in["email"] = {"enabled": False}
    elif row["Email"] == "passwordRequired":
        sign_in["email"] = {"enabled": True, "passwordRequired": True}
    if row["Anonymous"] == "disabled":
        sign_in["anonymous"] = {"enabled": False}
    if row["Phone"] == "disabled":
        sign_in["phoneNumber"] = {"enabled": False}
    elif row["Phone"] == "testNumbers":
        sign_in["phoneNumber"] = {"enabled": True, "testPhoneNumbers": {"+16505550100": "123456"}}
    cfg = {"schemaVersion": 1, "profile": row["Profile"]}
    if sign_in:
        cfg["auth"] = {"signIn": sign_in}
    return cfg


def probe_runtime(binary, row, workdir):
    workdir.mkdir()
    cfg_path = workdir / "fireemu.json"
    cfg_path.write_text(json.dumps(config_for_row(row)))
    show = subprocess.run(
        [str(binary), "config", "show", "--config", str(cfg_path), "--json", "--only", "auth"],
        capture_output=True, text=True, check=True,
    )
    shown = {
        item["key"]: (item["value"], item["source"])
        for item in json.loads(show.stdout)
        if item["key"].startswith("auth.signIn.")
    }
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

            def sample_once():
                admin_st, admin_cfg = http_json(
                    port, "GET", f"/identitytoolkit.googleapis.com/admin/v2/projects/{PROJECT}/config",
                    headers=owner_hdr,
                )
                signup_st, signup_body = http_json(
                    port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=fake",
                    {"email": "user@example.com", "password": "Password1!"},
                )
                link_st, link_body = http_json(
                    port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:sendOobCode?key=fake",
                    {"requestType": "EMAIL_SIGNIN", "email": "link@example.com", "continueUrl": "http://localhost/finish"},
                )
                anon_st, anon_body = http_json(
                    port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=fake",
                    {},
                )
                phone_st, phone_body = http_json(
                    port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:sendVerificationCode?key=fake",
                    {"phoneNumber": "+16505550100"},
                )
                phone_verify_st = None
                phone_verify_err = None
                if phone_st == 200 and isinstance(phone_body, dict) and phone_body.get("sessionInfo"):
                    vst, vbody = http_json(
                        port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signInWithPhoneNumber?key=fake",
                        {"sessionInfo": phone_body["sessionInfo"], "code": "123456"},
                    )
                    phone_verify_st = vst
                    phone_verify_err = vbody.get("error", {}).get("message") if isinstance(vbody, dict) else vbody
                return {
                    "admin_status": admin_st,
                    "admin_signin": admin_cfg.get("signIn") if isinstance(admin_cfg, dict) else admin_cfg,
                    "signup": (signup_st, signup_body.get("error", {}).get("message") if signup_st != 200 else "OK"),
                    "email_link": (link_st, link_body.get("error", {}).get("message") if link_st != 200 else "OK"),
                    "anon": (anon_st, anon_body.get("error", {}).get("message") if anon_st != 200 else "OK"),
                    "phone_send": (phone_st, phone_body.get("error", {}).get("message") if phone_st != 200 else "OK"),
                    "phone_verify": (phone_verify_st, phone_verify_err),
                }

            before_reset = sample_once()
            rst_st, _ = http_json(port, "POST", "/v1/sessions/default/reset", {}, headers=ctrl_hdr)
            assert rst_st == 200, (binary.name, row, rst_st)
            after_reset = sample_once()
            return {"shown": shown, "before": before_reset, "after": after_reset}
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


def check_invalid_configs(native, reference, root):
    eleven = {f"+165055501{i:02d}": "123456" for i in range(11)}
    cases = [
        ("email_not_obj", {"email": True}),
        ("email_unknown_key", {"email": {"bogus": True}}),
        ("email_enabled_not_bool", {"email": {"enabled": "yes"}}),
        ("email_pwreq_not_bool", {"email": {"passwordRequired": 1}}),
        ("anon_not_obj", {"anonymous": []}),
        ("anon_unknown_key", {"anonymous": {"extra": False}}),
        ("anon_enabled_not_bool", {"anonymous": {"enabled": "no"}}),
        ("phone_not_obj", {"phoneNumber": "yes"}),
        ("phone_unknown_key", {"phoneNumber": {"other": True}}),
        ("phone_enabled_not_bool", {"phoneNumber": {"enabled": 0}}),
        ("test_phones_not_obj", {"phoneNumber": {"testPhoneNumbers": []}}),
        ("test_phones_too_many", {"phoneNumber": {"testPhoneNumbers": eleven}}),
        ("e164_no_plus", {"phoneNumber": {"testPhoneNumbers": {"16505550100": "123456"}}}),
        ("e164_leading_zero", {"phoneNumber": {"testPhoneNumbers": {"+06505550100": "123456"}}}),
        ("e164_too_short", {"phoneNumber": {"testPhoneNumbers": {"+1": "123456"}}}),
        ("e164_too_long", {"phoneNumber": {"testPhoneNumbers": {"+1234567890123456": "123456"}}}),
        ("e164_non_digit", {"phoneNumber": {"testPhoneNumbers": {"+1650-555-0100": "123456"}}}),
        ("e164_nul", {"phoneNumber": {"testPhoneNumbers": {"+12\x00z": "123456"}}}),
        ("code_not_text", {"phoneNumber": {"testPhoneNumbers": {"+16505550100": 123456}}}),
    ]
    for name, sign_in in cases:
        cfg_path = root / f"bad-{name}.json"
        cfg_path.write_text(json.dumps({"schemaVersion": 1, "auth": {"signIn": sign_in}}))
        nat = subprocess.run([str(native), "config", "show", "--config", str(cfg_path), "--json"], capture_output=True, text=True)
        ref = subprocess.run([str(reference), "config", "show", "--config", str(cfg_path), "--json"], capture_output=True, text=True)
        assert nat.returncode != 0 and ref.returncode != 0, (name, nat.returncode, ref.returncode)
        nat_err = nat.stderr.strip().splitlines()[-1] if nat.stderr.strip() else ""
        ref_err = ref.stderr.strip().splitlines()[-1] if ref.stderr.strip() else ""
        assert nat_err == ref_err, (name, nat_err, ref_err)

    # Compound error precedence: auth.client > auth.signIn providers > allowDuplicateEmails
    for name, auth_obj in [
        ("precedence_client_before_signin", {"signIn": {"allowDuplicateEmails": "bad", "email": {"enabled": "bad"}}, "client": "bad"}),
        ("precedence_provider_before_dup", {"signIn": {"allowDuplicateEmails": "bad", "email": {"enabled": "bad"}}}),
    ]:
        cfg_path = root / f"bad-{name}.json"
        cfg_path.write_text(json.dumps({"schemaVersion": 1, "auth": auth_obj}))
        nat = subprocess.run([str(native), "config", "show", "--config", str(cfg_path), "--json"], capture_output=True, text=True)
        ref = subprocess.run([str(reference), "config", "show", "--config", str(cfg_path), "--json"], capture_output=True, text=True)
        assert nat.returncode != 0 and ref.returncode != 0, (name, nat.returncode, ref.returncode)
        assert nat.stderr.strip().splitlines()[-1] == ref.stderr.strip().splitlines()[-1], (name, nat.stderr, ref.stderr)

    # Short E.164 (2..6 digits): accepted by `config show`, rejected by `up` with `error: auth.signIn: InvalidPhoneNumber`
    for short_num in ("+12", "+123456"):
        cfg_path = root / f"short-{short_num[1:]}.json"
        cfg_path.write_text(json.dumps({"schemaVersion": 1, "auth": {"signIn": {"phoneNumber": {"testPhoneNumbers": {short_num: "123456"}}}}}))
        for b in (native, reference):
            show = subprocess.run([str(b), "config", "show", "--config", str(cfg_path), "--json"], capture_output=True, text=True)
            assert show.returncode == 0, (b.name, short_num, show.stderr)
            up = subprocess.run(
                [str(b), "up", "--only", "auth", "--project", PROJECT, "--config", str(cfg_path), "--http-port", "0", "--firestore-port", "0"],
                capture_output=True, text=True, timeout=10,
            )
            assert up.returncode == 1, (b.name, short_num, up.returncode, up.stderr)
            assert up.stderr.strip().splitlines()[-1] == "error: auth.signIn: InvalidPhoneNumber", (b.name, short_num, up.stderr)


def check_export_and_named_project(native, reference, root):
    def run_case(binary, workdir):
        workdir.mkdir()
        cfg_path = workdir / "fireemu.json"
        export_dir = workdir / "exported"
        cfg_path.write_text(json.dumps({
            "schemaVersion": 1,
            "profile": "strict",
            "auth": {"signIn": {
                "email": {"enabled": True},
                "anonymous": {"enabled": False},
                "phoneNumber": {"testPhoneNumbers": {"+16505550199": "x" * 513}},
            }},
        }))
        ready = workdir / "ready.json"
        log = workdir / "daemon.log"
        args = [
            str(binary), "up", "--only", "auth", "--project", PROJECT,
            "--config", str(cfg_path), "--owner-stdin", "--ready-file", str(ready),
            "--export-on-exit", str(export_dir), "--http-port", "0", "--firestore-port", "0",
        ]
        with log.open("w") as stream:
            proc = subprocess.Popen(args, cwd=workdir, stdin=subprocess.PIPE, stdout=stream, stderr=stream)
            try:
                info = wait_ready(ready, proc, f"{binary.name} export-named")
                port = int(info["environment"]["FIREBASE_AUTH_EMULATOR_HOST"].rpartition(":")[2])
                token = info.get("controlToken", "")
                owner_hdr = {"Authorization": "Bearer owner"}
                ctrl_hdr = {"Authorization": f"Bearer {token}"}
                # Edit client permissions on default project, then create a named session
                patch_st, _ = http_json(
                    port, "PATCH", f"/identitytoolkit.googleapis.com/admin/v2/projects/{PROJECT}/config?updateMask=client.permissions.disabledUserSignup",
                    {"client": {"permissions": {"disabledUserSignup": True}}}, headers=owner_hdr,
                )
                assert patch_st == 200, (binary.name, patch_st)
                sess_st, sess_body = http_json(port, "POST", "/v1/sessions", {"name": "named", "project": "demo-other"}, headers=ctrl_hdr)
                assert sess_st in (200, 201), (binary.name, sess_st, sess_body)
                default_st, default_cfg = http_json(port, "GET", f"/identitytoolkit.googleapis.com/admin/v2/projects/{PROJECT}/config", headers=owner_hdr)
                other_st, other_cfg = http_json(port, "GET", "/identitytoolkit.googleapis.com/admin/v2/projects/demo-other/config", headers=owner_hdr)
                return_data = {
                    "default": (default_st, default_cfg.get("signIn")),
                    "other": (other_st, other_cfg.get("signIn"), other_cfg.get("client")),
                }
            finally:
                try:
                    proc.stdin.close()
                except Exception:
                    pass
                rc = proc.wait(10)
            return_data["exit_code"] = rc
            return_data["exported_exists"] = (export_dir / "auth_export" / "accounts.json").is_file()
            return return_data

    got = run_case(native, root / "export-native")
    want = run_case(reference, root / "export-rust")
    assert got == want, ("\nNATIVE:", got, "\nRUST:", want)


def main():
    native = Path(sys.argv[1]).resolve()
    reference = Path(sys.argv[2]).resolve()
    with tempfile.TemporaryDirectory(prefix="auth-signin-cfg-") as tmp:
        root = Path(tmp)
        check_invalid_configs(native, reference, root)
        check_export_and_named_project(native, reference, root)
        with TABLE.open() as handle:
            rows = list(csv.DictReader(handle, delimiter="\t"))
        for idx, row in enumerate(rows):
            got = probe_runtime(native, row, root / f"native-{idx}")
            want = probe_runtime(reference, row, root / f"rust-{idx}")
            assert got == want, (row, "\nNATIVE:", got, "\nRUST:", want)
        print(f"auth.signIn config validation (18 invalid cases) and {len(rows)} PICT runtime rows matched Rust")


if __name__ == "__main__":
    main()
