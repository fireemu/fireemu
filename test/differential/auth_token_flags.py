#!/usr/bin/env python3
"""Compare auth.allowUnsignedCustomTokens and auth.allowUnsignedIdTokens config validation, config show, and runtime enforcement against Rust."""

import base64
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
TABLE = ROOT / "verification/pict/auth-token-flags.tsv"
PROJECT = "demo-tok"


def b64u(obj):
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def make_unsigned_custom_token(now_s):
    hdr = b64u({"alg": "none", "typ": "JWT"})
    pay = b64u({
        "iss": "firebase-adminsdk@demo-tok.iam.gserviceaccount.com",
        "sub": "firebase-adminsdk@demo-tok.iam.gserviceaccount.com",
        "aud": "https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit",
        "uid": "u1",
        "iat": now_s,
        "exp": now_s + 3600,
    })
    return f"{hdr}.{pay}."


def make_sdk_mock_id_token():
    # Exact shape written by @firebase/rules-unit-testing createMockUserToken:
    # alg=none (no typ), aud + sub + user_id, no iss/iat/exp/auth_time.
    hdr = b64u({"alg": "none"})
    pay = b64u({
        "aud": PROJECT,
        "sub": "mock-u1",
        "user_id": "mock-u1",
        "firebase": {"identities": {}, "sign_in_provider": "custom"},
    })
    return f"{hdr}.{pay}."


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
    cases = []
    for key in ("allowUnsignedCustomTokens", "allowUnsignedIdTokens"):
        for idx, bad in enumerate([None, "false", 0, [], {}]):
            cases.append((f"{key}_{idx}", {"auth": {key: bad}}))
    cases.append(("prec_custom_id", {"auth": {"allowUnsignedCustomTokens": "x", "allowUnsignedIdTokens": "y"}}))
    cases.append(("prec_id_signers", {"auth": {"allowUnsignedIdTokens": "y", "customTokenSigners": 1}}))
    for name, body in cases:
        cfg = {"schemaVersion": 1, "profile": "strict", **body}
        cfg_path = root / f"err-{name}.json"
        cfg_path.write_text(json.dumps(cfg))
        nat = subprocess.run([str(native), "config", "show", "--config", str(cfg_path), "--json", "--only", "auth"], capture_output=True, text=True)
        ref = subprocess.run([str(reference), "config", "show", "--config", str(cfg_path), "--json", "--only", "auth"], capture_output=True, text=True)
        assert nat.returncode != 0 and ref.returncode != 0, (name, nat.returncode, ref.returncode)
        nat_err = nat.stderr.strip().splitlines()[-1]
        ref_err = ref.stderr.strip().splitlines()[-1]
        assert nat_err == ref_err, (name, "\nNATIVE:", nat_err, "\nRUST:", ref_err)


def build_cfg(row, rules_path):
    cfg = {
        "schemaVersion": 1,
        "profile": row["Profile"],
        "rules": {"source": str(rules_path)},
        "daemon": {"clockStart": "2026-06-01T00:00:00Z", "clock": "frozen"},
    }
    if row["ProductionExact"] != "unset":
        cfg["productionExact"] = row["ProductionExact"] == "true"
    auth = {}
    if row["CustomFlag"] != "unset":
        auth["allowUnsignedCustomTokens"] = row["CustomFlag"] == "true"
    if row["IdFlag"] != "unset":
        auth["allowUnsignedIdTokens"] = row["IdFlag"] == "true"
    if row["IdTokenSigning"] != "unset":
        auth["idTokenSigning"] = row["IdTokenSigning"]
    if auth:
        cfg["auth"] = auth
    return cfg


def probe_row(binary, row, workdir, rules_path):
    workdir.mkdir()
    cfg = build_cfg(row, rules_path)
    cfg_path = workdir / "fireemu.json"
    cfg_path.write_text(json.dumps(cfg))

    show = subprocess.run([str(binary), "config", "show", "--config", str(cfg_path), "--json", "--only", "auth"], capture_output=True, text=True)
    assert show.returncode == 0, (binary.name, row, show.stderr)
    rows = {r["key"]: (r["value"], r["source"]) for r in json.loads(show.stdout)}
    shown = {
        "custom": rows["auth.allowUnsignedCustomTokens"],
        "id": rows["auth.allowUnsignedIdTokens"],
    }

    ready = workdir / "ready.json"
    log = workdir / "daemon.log"
    args = [
        str(binary), "up", "--only", "auth,firestore", "--project", PROJECT,
        "--config", str(cfg_path), "--owner-stdin", "--ready-file", str(ready),
        "--http-port", "0", "--firestore-port", "0",
    ]
    now_s = 1780272000  # 2026-06-01T00:00:00Z
    with log.open("w") as stream:
        proc = subprocess.Popen(args, cwd=workdir, stdin=subprocess.PIPE, stdout=stream, stderr=stream)
        try:
            info = wait_ready(ready, proc, f"{binary.name} {row}")
            auth_port = int(info["environment"]["FIREBASE_AUTH_EMULATOR_HOST"].rpartition(":")[2])
            fs_port = int(info["environment"]["FIRESTORE_EMULATOR_HOST"].rpartition(":")[2])
            # Seed one Firestore doc as admin.
            seed_st, _ = http_json(
                fs_port, "PATCH", f"/v1/projects/{PROJECT}/databases/(default)/documents/items/doc1",
                {"fields": {"v": {"integerValue": "1"}}},
                headers={"Authorization": "Bearer owner"},
            )
            assert seed_st == 200, (binary.name, row, seed_st)

            # Sign up a real user to obtain a valid Auth-issued ID token (must be accepted even when
            # allowUnsignedIdTokens=false!).
            su_st, su_body = http_json(
                auth_port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=fake",
                {"email": "real@example.com", "password": "password123", "returnSecureToken": True},
            )
            assert su_st == 200 and "idToken" in su_body, (binary.name, row, su_st, su_body)
            real_id_tok = su_body["idToken"]

            ct_st, ct_body = http_json(
                auth_port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signInWithCustomToken?key=fake",
                {"token": make_unsigned_custom_token(now_s), "returnSecureToken": True},
            )
            fs_mock_st, fs_mock_body = http_json(
                fs_port, "GET", f"/v1/projects/{PROJECT}/databases/(default)/documents/items/doc1",
                headers={"Authorization": f"Bearer {make_sdk_mock_id_token()}"},
            )
            fs_real_st, fs_real_body = http_json(
                fs_port, "GET", f"/v1/projects/{PROJECT}/databases/(default)/documents/items/doc1",
                headers={"Authorization": f"Bearer {real_id_tok}"},
            )
            return {
                "shown": shown,
                "custom": (ct_st, "OK" if ct_st == 200 else ct_body.get("error", {}).get("message")),
                "fs_mock": (fs_mock_st, "OK" if fs_mock_st == 200 else fs_mock_body.get("error", {}).get("status")),
                "fs_real": (fs_real_st, "OK" if fs_real_st == 200 else fs_real_body.get("error", {}).get("status")),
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
    with tempfile.TemporaryDirectory(prefix="auth-tok-") as tmp:
        root = Path(tmp)
        rules_path = root / "firestore.rules"
        rules_path.write_text("rules_version = '2';\nservice cloud.firestore {\n  match /databases/{d}/documents {\n    match /{document=**} { allow read: if request.auth != null; }\n  }\n}\n")
        check_errors(native, reference, root)
        with TABLE.open() as handle:
            rows = list(csv.DictReader(handle, delimiter="\t"))
        for idx, row in enumerate(rows):
            got = probe_row(native, row, root / f"native-{idx}", rules_path)
            want = probe_row(reference, row, root / f"rust-{idx}", rules_path)
            assert got == want, (row, "\nNATIVE:", got, "\nRUST:", want)
        print(f"auth.allowUnsigned*Tokens (12 error cases) and {len(rows)} PICT rows matched Rust")


if __name__ == "__main__":
    main()
