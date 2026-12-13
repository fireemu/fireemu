#!/usr/bin/env python3
"""Compare auth.requireClientApiKey config validation, config show, and runtime Identity Toolkit / Secure Token responses against Rust."""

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
TABLE = ROOT / "verification/pict/auth-require-api-key.tsv"
PROJECT = "demo-reqkey"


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
        ("null", {"requireClientApiKey": None}),
        ("str", {"requireClientApiKey": "true"}),
        ("int", {"requireClientApiKey": 1}),
        ("arr", {"requireClientApiKey": []}),
        ("obj", {"requireClientApiKey": {}}),
        ("prec_apikeys", {"requireClientApiKey": "bad", "apiKeys": []}),
    ]
    for name, auth in cases:
        cfg_path = root / f"err-{name}.json"
        cfg_path.write_text(json.dumps({"schemaVersion": 1, "profile": "emulator", "auth": auth}))
        nat = subprocess.run([str(native), "config", "show", "--config", str(cfg_path), "--json", "--only", "auth"], capture_output=True, text=True)
        ref = subprocess.run([str(reference), "config", "show", "--config", str(cfg_path), "--json", "--only", "auth"], capture_output=True, text=True)
        assert nat.returncode != 0 and ref.returncode != 0, (name, nat.returncode, ref.returncode)
        assert nat.stderr.strip().splitlines()[-1] == ref.stderr.strip().splitlines()[-1], (name, nat.stderr, ref.stderr)


def probe_row(binary, row, workdir):
    workdir.mkdir()
    cfg = {"schemaVersion": 1, "profile": row["Profile"]}
    if row["RequireKey"] != "unset":
        cfg["auth"] = {"requireClientApiKey": row["RequireKey"] == "true"}
    cfg_path = workdir / "fireemu.json"
    cfg_path.write_text(json.dumps(cfg))

    show = subprocess.run([str(binary), "config", "show", "--config", str(cfg_path), "--json", "--only", "auth"], capture_output=True, text=True)
    assert show.returncode == 0, (binary.name, row, show.stderr)
    shown = next((r["value"], r["source"]) for r in json.loads(show.stdout) if r["key"] == "auth.requireClientApiKey")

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
            if row["Route"] == "identitytoolkit":
                path = "/identitytoolkit.googleapis.com/v1/accounts:signUp"
                payload = {"email": "u@example.com", "password": "password123"}
            else:
                path = "/securetoken.googleapis.com/v1/token"
                payload = {"grant_type": "refresh_token", "refresh_token": "bogus"}
            headers = {}
            if row["Identity"] == "api_key":
                path += "?key=fake"
            elif row["Identity"] == "auth_header":
                headers["Authorization"] = "Bearer owner"
            st, body = http_json(port, "POST", path, payload, headers=headers)
            if st == 200:
                norm = "OK"
            elif st == 403:
                norm = body
            else:
                norm = body.get("error", {}).get("message") if isinstance(body, dict) else body
            return {"shown": shown, "status": st, "body": norm}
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
    with tempfile.TemporaryDirectory(prefix="auth-reqkey-") as tmp:
        root = Path(tmp)
        check_errors(native, reference, root)
        with TABLE.open() as handle:
            rows = list(csv.DictReader(handle, delimiter="\t"))
        for idx, row in enumerate(rows):
            got = probe_row(native, row, root / f"native-{idx}")
            want = probe_row(reference, row, root / f"rust-{idx}")
            assert got == want, (row, "\nNATIVE:", got, "\nRUST:", want)
        print(f"auth.requireClientApiKey (6 error cases) and {len(rows)} PICT rows matched Rust")


if __name__ == "__main__":
    main()
