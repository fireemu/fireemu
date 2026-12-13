#!/usr/bin/env python3
"""Differential test for Emulator UI POST /ui/api/auth/emulator/v1/projects/{p}/accounts:mintIdToken against Rust 0.79.3."""

from __future__ import annotations

import base64
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http_json(method: str, url: str, body: bytes | None = None, headers: dict[str, str] | None = None) -> tuple[int, dict]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        parsed = json.loads(raw) if raw.strip().startswith("{") else {"raw": raw}
        return e.code, parsed


def decode_jwt_payload(tok: str) -> dict:
    parts = tok.split(".")
    assert len(parts) == 3, f"not a JWT: {tok!r}"
    pad = "=" * (-len(parts[1]) % 4)
    return json.loads(base64.urlsafe_b64decode(parts[1] + pad).decode("utf-8"))


def run_scenario(binary: Path, workdir: Path) -> dict:
    workdir.mkdir(parents=True, exist_ok=True)
    http_port = free_port()
    fs_port = free_port()
    ui_port = free_port()
    ready_file = workdir / "ready.json"
    cfg = {
        "schemaVersion": 1,
        "daemon": {"httpPort": http_port, "firestorePort": fs_port, "uiPort": ui_port},
    }
    cfg_path = workdir / "fireemu.json"
    cfg_path.write_text(json.dumps(cfg) + "\n", encoding="utf-8")
    proc = subprocess.Popen(
        [str(binary), "up", "--ui-port", str(ui_port), "--config", str(cfg_path), "--project", "demo-app", "--ready-file", str(ready_file)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + 15.0
        while not ready_file.exists():
            if proc.poll() is not None:
                raise RuntimeError(f"{binary} exited early: {proc.stderr.read()}")
            if time.monotonic() > deadline:
                raise RuntimeError(f"{binary} ready file timed out")
            time.sleep(0.05)

        ui = f"http://127.0.0.1:{ui_port}"
        auth_base = f"http://127.0.0.1:{http_port}"
        hdrs = {"Content-Type": "application/json", "Authorization": "Bearer owner"}

        # 1. Create active user & disabled user via Identity Toolkit.
        st_u1, u1 = http_json(
            "POST",
            f"{auth_base}/identitytoolkit.googleapis.com/v1/projects/demo-app/accounts",
            json.dumps({"localId": "u-active", "email": "active@example.com", "password": "secret"}).encode(),
            hdrs,
        )
        assert st_u1 == 200, (st_u1, u1)
        st_u2, u2 = http_json(
            "POST",
            f"{auth_base}/identitytoolkit.googleapis.com/v1/projects/demo-app/accounts",
            json.dumps({"localId": "u-disabled", "email": "dis@example.com", "disabled": True}).encode(),
            hdrs,
        )
        assert st_u2 == 200, (st_u2, u2)

        # 2. Mint for active user -> 200 + valid JWT matching claims.
        st_ok, body_ok = http_json(
            "POST",
            f"{ui}/ui/api/auth/emulator/v1/projects/demo-app/accounts:mintIdToken",
            json.dumps({"localId": "u-active"}).encode(),
            {"Content-Type": "application/json"},
        )
        claims = decode_jwt_payload(body_ok["idToken"]) if st_ok == 200 else {}
        claims_summary = {
            **{k: claims.get(k) for k in ("iss", "aud", "sub", "user_id", "email")},
            "ttl": (claims.get("exp") or 0) - (claims.get("iat") or 0),
            "auth_eq_iat": claims.get("auth_time") == claims.get("iat"),
        }

        # 3. Mint for disabled user -> 400 USER_DISABLED.
        st_dis, body_dis = http_json(
            "POST",
            f"{ui}/ui/api/auth/emulator/v1/projects/demo-app/accounts:mintIdToken",
            json.dumps({"localId": "u-disabled"}).encode(),
            {"Content-Type": "application/json"},
        )

        # 4. Mint for missing user -> 404 USER_NOT_FOUND.
        st_nf, body_nf = http_json(
            "POST",
            f"{ui}/ui/api/auth/emulator/v1/projects/demo-app/accounts:mintIdToken",
            json.dumps({"localId": "no-such-user"}).encode(),
            {"Content-Type": "application/json"},
        )

        # 5. Mint for unknown project -> 404 NOT_FOUND : no session owns project "other-project".
        st_proj, body_proj = http_json(
            "POST",
            f"{ui}/ui/api/auth/emulator/v1/projects/other-project/accounts:mintIdToken",
            json.dumps({"localId": "u-active"}).encode(),
            {"Content-Type": "application/json"},
        )

        # 6. Missing localId -> 400 INVALID_ARGUMENT : localId is required.
        st_bad, body_bad = http_json(
            "POST",
            f"{ui}/ui/api/auth/emulator/v1/projects/demo-app/accounts:mintIdToken",
            json.dumps({}).encode(),
            {"Content-Type": "application/json"},
        )

        # 7. GET method -> 405 METHOD_NOT_ALLOWED.
        st_get, body_get = http_json(
            "GET",
            f"{ui}/ui/api/auth/emulator/v1/projects/demo-app/accounts:mintIdToken",
        )

        return {
            "active": (st_ok, body_ok.get("expiresIn"), body_ok.get("localId"), claims_summary),
            "disabled": (st_dis, body_dis),
            "missing_user": (st_nf, body_nf),
            "unknown_project": (st_proj, body_proj),
            "missing_localId": (st_bad, body_bad),
            "get_method": (st_get, body_get),
        }
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def main() -> int:
    if len(sys.argv) != 3:
        print(f"usage: {sys.argv[0]} <native-cli> <reference-cli>", file=sys.stderr)
        return 2
    native = Path(sys.argv[1]).resolve()
    reference = Path(sys.argv[2]).resolve()
    with tempfile.TemporaryDirectory(prefix="femu-ui-mint-") as td:
        tdir = Path(td)
        got = run_scenario(native, tdir / "native")
        exp = run_scenario(reference, tdir / "ref")
        if got != exp:
            for k in sorted(set(got) | set(exp)):
                if got.get(k) != exp.get(k):
                    print(f"MISMATCH [{k}]:\n  native={got.get(k)}\n  ref   ={exp.get(k)}", file=sys.stderr)
            return 1
    print(f"ui_mint_token: {len(got)} scenarios matched Rust")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
