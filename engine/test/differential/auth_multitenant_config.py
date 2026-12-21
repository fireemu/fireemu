#!/usr/bin/env python3
"""Compare auth.multiTenant.allowTenants config validation, config show, Admin config, tenant creation, named sessions, and reset against Rust."""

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
TABLE = ROOT / "verification/pict/auth-multitenant-config.tsv"
PROJECT = "demo-mt-cfg"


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
        ("bool", True),
        ("int", 1),
        ("str", "true"),
        ("arr", []),
        ("unknown_key", {"bogus": True}),
        ("long_unknown_key", {"x" * 200: True}),
        ("val_null", {"allowTenants": None}),
        ("val_str", {"allowTenants": "true"}),
        ("val_int", {"allowTenants": 1}),
        ("val_arr", {"allowTenants": []}),
        ("val_obj", {"allowTenants": {}}),
    ]
    for name, mt in cases:
        cfg_path = root / f"err-{name}.json"
        cfg_path.write_text(json.dumps({"schemaVersion": 1, "profile": "strict", "auth": {"multiTenant": mt}}))
        nat = subprocess.run([str(native), "config", "show", "--config", str(cfg_path), "--json", "--only", "auth"], capture_output=True, text=True)
        ref = subprocess.run([str(reference), "config", "show", "--config", str(cfg_path), "--json", "--only", "auth"], capture_output=True, text=True)
        assert nat.returncode != 0 and ref.returncode != 0, (name, nat.returncode, ref.returncode)
        assert nat.stderr.strip().splitlines()[-1] == ref.stderr.strip().splitlines()[-1], (name, nat.stderr, ref.stderr)
    # Precedence: tenantIdFormat precedes multiTenant.
    p_path = root / "err-prec-tenant-fmt.json"
    p_path.write_text(json.dumps({"schemaVersion": 1, "profile": "strict", "auth": {"tenantIdFormat": "short", "multiTenant": True}}))
    nat = subprocess.run([str(native), "config", "show", "--config", str(p_path), "--json", "--only", "auth"], capture_output=True, text=True)
    ref = subprocess.run([str(reference), "config", "show", "--config", str(p_path), "--json", "--only", "auth"], capture_output=True, text=True)
    assert nat.returncode != 0 and ref.returncode != 0
    assert nat.stderr.strip().splitlines()[-1] == ref.stderr.strip().splitlines()[-1], (nat.stderr, ref.stderr)


def probe_row(binary, row, workdir):
    workdir.mkdir()
    cfg = {"schemaVersion": 1, "profile": row["Profile"]}
    if row["ProductionExact"] != "unset":
        cfg["productionExact"] = row["ProductionExact"] == "true"
    at = row["AllowTenants"]
    if at == "null_obj":
        cfg["auth"] = {"multiTenant": None}
    elif at == "empty_obj":
        cfg["auth"] = {"multiTenant": {}}
    elif at in ("true", "false"):
        cfg["auth"] = {"multiTenant": {"allowTenants": at == "true"}}
    cfg_path = workdir / "fireemu.json"
    cfg_path.write_text(json.dumps(cfg))

    show = subprocess.run([str(binary), "config", "show", "--config", str(cfg_path), "--json", "--only", "auth"], capture_output=True, text=True)
    assert show.returncode == 0, (binary.name, row, show.stderr)
    shown = next((r["value"], r["source"]) for r in json.loads(show.stdout) if r["key"] == "auth.multiTenant.allowTenants")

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

            def sample(proj):
                cfg_st, cfg_body = http_json(port, "GET", f"/identitytoolkit.googleapis.com/admin/v2/projects/{proj}/config", headers=owner_hdr)
                t_st, t_body = http_json(port, "POST", f"/identitytoolkit.googleapis.com/v2/projects/{proj}/tenants", {"displayName": "acme"}, headers=owner_hdr)
                return {
                    "admin": (cfg_st, cfg_body.get("multiTenant") if isinstance(cfg_body, dict) else cfg_body),
                    "create": (t_st, "OK" if t_st == 200 else t_body.get("error", {}).get("message")),
                }

            before = sample(PROJECT)
            # Flip allowTenants via Admin PATCH, then reset: declared value must be restored, undeclared keeps PATCH.
            flip = not bool(before["admin"][1].get("allowTenants")) if isinstance(before["admin"][1], dict) else True
            pst, _ = http_json(
                port, "PATCH",
                f"/identitytoolkit.googleapis.com/admin/v2/projects/{PROJECT}/config?updateMask=multiTenant.allowTenants",
                {"multiTenant": {"allowTenants": flip}},
                headers=owner_hdr,
            )
            assert pst == 200, (binary.name, row, pst)
            rst_st, _ = http_json(port, "POST", "/v1/sessions/default/reset", {}, headers=ctrl_hdr)
            assert rst_st == 200
            after = sample(PROJECT)
            sess_st, _ = http_json(port, "POST", "/v1/sessions", {"name": "named", "project": "demo-other-mt"}, headers=ctrl_hdr)
            assert sess_st in (200, 201)
            named_before = sample("demo-other-mt")
            npst, _ = http_json(
                port, "PATCH",
                "/identitytoolkit.googleapis.com/admin/v2/projects/demo-other-mt/config?updateMask=multiTenant.allowTenants",
                {"multiTenant": {"allowTenants": flip}},
                headers=owner_hdr,
            )
            assert npst == 200
            nrst_st, _ = http_json(port, "POST", "/v1/sessions/named/reset", {}, headers=ctrl_hdr)
            assert nrst_st == 200
            named_after = sample("demo-other-mt")
            return {"shown": shown, "before": before, "after": after, "named_before": named_before, "named_after": named_after}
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
    with tempfile.TemporaryDirectory(prefix="auth-mt-") as tmp:
        root = Path(tmp)
        check_errors(native, reference, root)
        with TABLE.open() as handle:
            rows = list(csv.DictReader(handle, delimiter="\t"))
        for idx, row in enumerate(rows):
            got = probe_row(native, row, root / f"native-{idx}")
            want = probe_row(reference, row, root / f"rust-{idx}")
            assert got == want, (row, "\nNATIVE:", got, "\nRUST:", want)
        print(f"auth.multiTenant.allowTenants (12 error cases) and {len(rows)} PICT rows matched Rust")


if __name__ == "__main__":
    main()
