#!/usr/bin/env python3
"""Compare auth.authorizedDomains config validation, normalization, display, named sessions, and sendOobCode continueUrl against Rust."""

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
TABLE = ROOT / "verification/pict/auth-authorized-domains.tsv"
PROJECT = "demo-auth-dom"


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


def check_config_show_and_errors(native, reference, root):
    cases = [
        ("strict_norm", "strict", [1, True, None, "UPPER.test", "UPPER.test"]),
        ("emulator_url_wild", "emulator", ["https://app.test", "*.test"]),
        ("strict_url_wild_err", "strict", ["https://app.test", "*.test"]),
        ("strict_empty_str", "strict", [""]),
        ("emulator_empty_str", "emulator", [""]),
        ("strict_obj_elem", "strict", [{}]),
        ("strict_bool", "strict", False),
        ("strict_str", "strict", "app.test"),
        ("strict_obj", "strict", {}),
        ("strict_null", "strict", None),
        ("strict_empty_arr", "strict", []),
    ]
    for name, profile, domains in cases:
        cfg_path = root / f"cfg-{name}.json"
        cfg_path.write_text(json.dumps({"schemaVersion": 1, "profile": profile, "auth": {"authorizedDomains": domains}}))
        nat = subprocess.run([str(native), "config", "show", "--config", str(cfg_path), "--json", "--only", "auth"], capture_output=True, text=True)
        ref = subprocess.run([str(reference), "config", "show", "--config", str(cfg_path), "--json", "--only", "auth"], capture_output=True, text=True)
        assert (nat.returncode == 0) == (ref.returncode == 0), (name, nat.returncode, nat.stderr, ref.returncode, ref.stderr)
        if nat.returncode != 0:
            nat_err = nat.stderr.strip().splitlines()[-1]
            ref_err = ref.stderr.strip().splitlines()[-1]
            assert nat_err == ref_err, (name, "\nNATIVE:", nat_err, "\nRUST:", ref_err)
        else:
            nat_row = next(r for r in json.loads(nat.stdout) if r["key"] == "auth.authorizedDomains")
            ref_row = next(r for r in json.loads(ref.stdout) if r["key"] == "auth.authorizedDomains")
            assert nat_row["value"] == ref_row["value"], (name, nat_row["value"], ref_row["value"])


def probe_row(binary, row, workdir):
    workdir.mkdir()
    cfg = {"schemaVersion": 1, "profile": row["Profile"]}
    if row["Domains"] == "null":
        cfg["auth"] = {"authorizedDomains": None}
    elif row["Domains"] == "empty":
        cfg["auth"] = {"authorizedDomains": []}
    elif row["Domains"] == "custom":
        cfg["auth"] = {"authorizedDomains": ["allowed.example", "UPPER.test", 1, True, None]}
    cfg_path = workdir / "fireemu.json"
    cfg_path.write_text(json.dumps(cfg))
    ready = workdir / "ready.json"
    log = workdir / "daemon.log"
    args = [
        str(binary), "up", "--only", "auth", "--project", PROJECT,
        "--config", str(cfg_path), "--owner-stdin", "--ready-file", str(ready),
        "--http-port", "0", "--firestore-port", "0",
    ]
    urls = {
        "localhost": "http://localhost/finish",
        "listed": "https://allowed.example/finish",
        "unlisted": "https://evil.example/finish",
    }
    with log.open("w") as stream:
        proc = subprocess.Popen(args, cwd=workdir, stdin=subprocess.PIPE, stdout=stream, stderr=stream)
        try:
            info = wait_ready(ready, proc, f"{binary.name} {row}")
            port = int(info["environment"]["FIREBASE_AUTH_EMULATOR_HOST"].rpartition(":")[2])
            token = info.get("controlToken", "")
            owner_hdr = {"Authorization": "Bearer owner"}
            ctrl_hdr = {"Authorization": f"Bearer {token}"}

            def sample(proj_id):
                st, body = http_json(port, "GET", f"/identitytoolkit.googleapis.com/admin/v2/projects/{proj_id}/config", headers=owner_hdr)
                oob_st, oob_body = http_json(
                    port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:sendOobCode?key=fake",
                    {"requestType": "EMAIL_SIGNIN", "email": "u@example.com", "continueUrl": urls[row["ContinueUrl"]]},
                )
                return {
                    "admin": (st, body.get("authorizedDomains") if isinstance(body, dict) else body),
                    "oob": (oob_st, oob_body.get("error", {}).get("message") if oob_st != 200 else "OK"),
                }

            before = sample(PROJECT)
            rst_st, _ = http_json(port, "POST", "/v1/sessions/default/reset", {}, headers=ctrl_hdr)
            assert rst_st == 200
            after = sample(PROJECT)
            sess_st, sess_body = http_json(port, "POST", "/v1/sessions", {"name": "named", "project": "demo-other-dom"}, headers=ctrl_hdr)
            assert sess_st in (200, 201), (binary.name, row, sess_st)
            named_st, named_body = http_json(port, "GET", "/identitytoolkit.googleapis.com/admin/v2/projects/demo-other-dom/config", headers=owner_hdr)
            named_key = sess_body.get("authApiKey") or sess_body.get("apiKey") or ""
            named_oob = None
            if named_key:
                noob_st, noob_body = http_json(
                    port, "POST", f"/identitytoolkit.googleapis.com/v1/accounts:sendOobCode?key={named_key}",
                    {"requestType": "EMAIL_SIGNIN", "email": "u@example.com", "continueUrl": urls[row["ContinueUrl"]]},
                )
                named_oob = (noob_st, noob_body.get("error", {}).get("message") if noob_st != 200 else "OK")
            return {
                "before": before,
                "after": after,
                "named": (named_st, named_body.get("authorizedDomains") if isinstance(named_body, dict) else named_body),
                "named_oob": named_oob,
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
    with tempfile.TemporaryDirectory(prefix="auth-dom-") as tmp:
        root = Path(tmp)
        check_config_show_and_errors(native, reference, root)
        with TABLE.open() as handle:
            rows = list(csv.DictReader(handle, delimiter="\t"))
        for idx, row in enumerate(rows):
            got = probe_row(native, row, root / f"native-{idx}")
            want = probe_row(reference, row, root / f"rust-{idx}")
            assert got == want, (row, "\nNATIVE:", got, "\nRUST:", want)
        print(f"auth.authorizedDomains config validation/normalization (11 cases) and {len(rows)} PICT rows matched Rust")


if __name__ == "__main__":
    main()
