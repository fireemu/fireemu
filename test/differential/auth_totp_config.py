#!/usr/bin/env python3
"""Compare auth.totp config validation, config show, TOTP enrollment start/finalize, custom period/digits/TTL, and /totpCodes revealCodes against Rust."""

import base64
import csv
import hashlib
import hmac
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
TABLE = ROOT / "verification/pict/auth-totp-config.tsv"
PROJECT = "demo-totp-cfg"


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


def compute_totp(secret_b32: str, unix_sec: int, period: int, digits: int) -> str:
    padded = secret_b32.upper() + "=" * ((8 - len(secret_b32) % 8) % 8)
    key = base64.b32decode(padded)
    step = unix_sec // period
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[off : off + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return f"{code_int:0{digits}d}"


def check_errors(native, reference, root):
    cases = [
        ("null", None),
        ("arr", []),
        ("unknown", {"extra": 1}),
        ("bad_reveal", {"revealCodes": "yes"}),
        ("period_zero", {"periodSeconds": 0}),
        ("period_neg", {"periodSeconds": -5}),
        ("period_str", {"periodSeconds": "30"}),
        ("period_huge", {"periodSeconds": 4294967296}),
        ("digits_5", {"digits": 5}),
        ("digits_9", {"digits": 9}),
        ("digits_str", {"digits": "6"}),
        ("win_neg", {"windowSteps": -1}),
        ("win_11", {"windowSteps": 11}),
        ("ttl_zero", {"enrollmentSessionTtlSeconds": 0}),
        ("ttl_str", {"enrollmentSessionTtlSeconds": "900"}),
    ]
    for name, totp in cases:
        cfg_path = root / f"err-{name}.json"
        cfg_path.write_text(json.dumps({"schemaVersion": 1, "profile": "strict", "auth": {"totp": totp}}))
        nat = subprocess.run([str(native), "config", "show", "--config", str(cfg_path), "--json", "--only", "auth"], capture_output=True, text=True)
        ref = subprocess.run([str(reference), "config", "show", "--config", str(cfg_path), "--json", "--only", "auth"], capture_output=True, text=True)
        assert nat.returncode != 0 and ref.returncode != 0, (name, nat.returncode, ref.returncode)
        assert nat.stderr.strip().splitlines()[-1] == ref.stderr.strip().splitlines()[-1], (name, "\nNATIVE:", nat.stderr, "\nRUST:", ref.stderr)


def probe_row(binary, row, workdir):
    workdir.mkdir()
    cfg = {
        "schemaVersion": 1,
        "profile": row["Profile"],
        "daemon": {"clockStart": "2026-09-28T00:00:00Z", "clock": "frozen"},
    }
    if row["ProductionExact"] == "true":
        cfg["productionExact"] = True
    if row["Totp"] == "reveal_only_false":
        cfg["auth"] = {"totp": {"revealCodes": False}}
    elif row["Totp"] == "empty":
        cfg["auth"] = {"totp": {}}
    elif row["Totp"] == "custom":
        totp = {"periodSeconds": 45, "digits": 8, "windowSteps": 2, "enrollmentSessionTtlSeconds": 120}
        if row["RevealCodes"] != "default":
            totp["revealCodes"] = row["RevealCodes"] == "true"
        cfg["auth"] = {"totp": totp}
    cfg_path = workdir / "fireemu.json"
    cfg_path.write_text(json.dumps(cfg))

    show = subprocess.run([str(binary), "config", "show", "--config", str(cfg_path), "--json", "--only", "auth"], capture_output=True, text=True)
    assert show.returncode == 0, (binary.name, row, show.stderr)
    shown = {
        r["key"]: (r["value"], r["source"])
        for r in json.loads(show.stdout)
        if r["key"].startswith("auth.totp.")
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
            owner_hdr = {"Authorization": "Bearer owner"}

            # Sign up + verify email so user can enroll TOTP.
            su_st, su = http_json(
                port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=fake",
                {"email": "totp@example.com", "password": "StrongPassword1!", "returnSecureToken": True},
            )
            assert su_st == 200
            uid = su["localId"]
            upd_st, _ = http_json(
                port, "POST", f"/identitytoolkit.googleapis.com/v1/projects/{PROJECT}/accounts:update",
                {"localId": uid, "emailVerified": True}, headers=owner_hdr,
            )
            assert upd_st == 200
            si_st, si = http_json(
                port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=fake",
                {"email": "totp@example.com", "password": "StrongPassword1!", "returnSecureToken": True},
            )
            assert si_st == 200
            id_token = si["idToken"]

            # Attempt TOTP enrollment start.
            st_start, b_start = http_json(
                port, "POST", "/identitytoolkit.googleapis.com/v2/accounts/mfaEnrollment:start?key=fake",
                {"idToken": id_token, "totpEnrollmentInfo": {}},
            )
            finalize_out = None
            signin_out = None
            replay_out = None
            if st_start == 200:
                tsi = b_start["totpSessionInfo"]
                period = int(tsi["periodSec"])
                digits = int(tsi["verificationCodeLength"])
                start_out = (200, period, digits, tsi.get("finalizeEnrollmentTime"))
                # Compute valid code from sharedSecretKey and finalize enrollment.
                unix_sec = 1790553600  # 2026-09-28T00:00:00Z
                code = compute_totp(tsi["sharedSecretKey"], unix_sec, period, digits)
                f_st, f_body = http_json(
                    port, "POST", "/identitytoolkit.googleapis.com/v2/accounts/mfaEnrollment:finalize?key=fake",
                    {
                        "idToken": id_token,
                        "displayName": "AuthApp",
                        "totpVerificationInfo": {"sessionInfo": tsi["sessionInfo"], "verificationCode": code},
                    },
                )
                finalize_out = f_st
                if f_st == 200:
                    # Sign in -> MFA challenge -> complete with next-step code, then verify replay refusal.
                    si2_st, si2 = http_json(
                        port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=fake",
                        {"email": "totp@example.com", "password": "StrongPassword1!", "returnSecureToken": True},
                    )
                    assert si2_st == 200 and "mfaPendingCredential" in si2
                    eid = si2["mfaInfo"][0]["mfaEnrollmentId"]
                    pend = si2["mfaPendingCredential"]
                    # Advance clock by 1 period so code is fresh.
                    token = info.get("controlToken", "")
                    adv_st, _ = http_json(
                        port, "POST", "/v1/sessions/default/clock:advance",
                        {"seconds": period}, headers={"Authorization": f"Bearer {token}"},
                    )
                    assert adv_st == 200
                    code2 = compute_totp(tsi["sharedSecretKey"], unix_sec + period, period, digits)
                    mf_st, mf_b = http_json(
                        port, "POST", "/identitytoolkit.googleapis.com/v2/accounts/mfaSignIn:finalize?key=fake",
                        {"mfaPendingCredential": pend, "mfaEnrollmentId": eid, "totpVerificationInfo": {"verificationCode": code2}},
                    )
                    signin_out = mf_st
                    # Replay same code in same step must be refused.
                    si3_st, si3 = http_json(
                        port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=fake",
                        {"email": "totp@example.com", "password": "StrongPassword1!", "returnSecureToken": True},
                    )
                    assert si3_st == 200 and "mfaPendingCredential" in si3
                    rep_st, rep_b = http_json(
                        port, "POST", "/identitytoolkit.googleapis.com/v2/accounts/mfaSignIn:finalize?key=fake",
                        {"mfaPendingCredential": si3["mfaPendingCredential"], "mfaEnrollmentId": eid, "totpVerificationInfo": {"verificationCode": code2}},
                    )
                    replay_out = (rep_st, rep_b.get("error", {}).get("message", "") if isinstance(rep_b, dict) else rep_b)
            else:
                start_out = (st_start, b_start.get("error", {}).get("message", "") if isinstance(b_start, dict) else b_start)

            # Query /emulator/v1/projects/{PROJECT}/totpCodes.
            tc_st, tc_body = http_json(port, "GET", f"/emulator/v1/projects/{PROJECT}/totpCodes")
            if tc_st == 200:
                entries = tc_body.get("totpCodes", [])
                tc_out = (
                    200,
                    len(entries),
                    [(len(e["code"]), e["periodSeconds"], e["secondsRemaining"], e.get("alreadyUsed")) for e in entries],
                )
            else:
                tc_out = (tc_st, "NOT_FOUND")
            return {
                "shown": shown,
                "start": start_out,
                "finalize": finalize_out,
                "signin": signin_out,
                "replay": replay_out,
                "totp_codes": tc_out,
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
    with tempfile.TemporaryDirectory(prefix="auth-totp-") as tmp:
        root = Path(tmp)
        check_errors(native, reference, root)
        with TABLE.open() as handle:
            rows = list(csv.DictReader(handle, delimiter="\t"))
        for idx, row in enumerate(rows):
            got = probe_row(native, row, root / f"native-{idx}")
            want = probe_row(reference, row, root / f"rust-{idx}")
            assert got == want, (row, "\nNATIVE:", got, "\nRUST:", want)
        print(f"auth.totp (15 error cases) and {len(rows)} PICT rows matched Rust")


if __name__ == "__main__":
    main()
