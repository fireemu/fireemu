#!/usr/bin/env python3
"""Compare auth.quota and auth.quotaSimulation validation, config show, Admin v2 /config, and reset against Rust 0.79.3."""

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
TABLE = ROOT / "verification/pict/auth-quota-config.tsv"
PROJECT = "demo-auth-quota"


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
        ("q_not_obj", {"quota": 1}),
        ("q_unknown", {"quota": {"extra": 1}}),
        ("sq_not_obj", {"quota": {"signUpQuotaConfig": []}}),
        ("sq_unknown", {"quota": {"signUpQuotaConfig": {"extra": 1}}}),
        ("sq_bad_q", {"quota": {"signUpQuotaConfig": {"quota": -1, "startTime": "2030-01-01T00:00:00Z", "quotaDuration": "3600s"}}}),
        ("sq_neg_q", {"quota": {"signUpQuotaConfig": {"quota": "-5", "startTime": "2030-01-01T00:00:00Z", "quotaDuration": "3600s"}}}),
        ("sq_no_start", {"quota": {"signUpQuotaConfig": {"quota": "10", "quotaDuration": "3600s"}}}),
        ("sq_no_dur", {"quota": {"signUpQuotaConfig": {"quota": "10", "startTime": "2030-01-01T00:00:00Z"}}}),
        ("sq_zero_dur", {"quota": {"signUpQuotaConfig": {"quota": "10", "startTime": "2030-01-01T00:00:00Z", "quotaDuration": "0s"}}}),
        ("sq_bad_dur", {"quota": {"signUpQuotaConfig": {"quota": "10", "startTime": "2030-01-01T00:00:00Z", "quotaDuration": "10m"}}}),
        ("sq_bad_month", {"quota": {"signUpQuotaConfig": {"quota": "10", "startTime": "2030-13-01T00:00:00Z", "quotaDuration": "1s"}}}),
        ("sim_not_obj", {"quotaSimulation": True}),
        ("sim_unknown", {"quotaSimulation": {"extra": 1}}),
        ("sim_bad_mode", {"quotaSimulation": {"mode": "strict"}}),
        ("sim_bad_alg", {"quotaSimulation": {"algorithm": "sliding"}}),
        ("sim_ph_high", {"quotaSimulation": {"defaultQuotaPerHour": 1000001}}),
        ("sim_bkt_zero", {"quotaSimulation": {"maxTrackedBuckets": 0}}),
        ("sim_bkt_high", {"quotaSimulation": {"maxTrackedBuckets": 65537}}),
    ]
    for name, auth in cases:
        cfg_path = root / f"err-{name}.json"
        cfg_path.write_text(json.dumps({"schemaVersion": 1, "profile": "strict", "auth": auth}))
        nat = subprocess.run([str(native), "config", "show", "--config", str(cfg_path), "--json", "--only", "auth"], capture_output=True, text=True)
        ref = subprocess.run([str(reference), "config", "show", "--config", str(cfg_path), "--json", "--only", "auth"], capture_output=True, text=True)
        assert nat.returncode != 0 and ref.returncode != 0, (name, nat.returncode, ref.returncode)
        assert nat.stderr.strip().splitlines()[-1] == ref.stderr.strip().splitlines()[-1], (name, "\nNATIVE:", nat.stderr, "\nRUST:", ref.stderr)


def probe_row(binary, row, workdir):
    workdir.mkdir()
    cfg = {"schemaVersion": 1, "profile": row["Profile"]}
    auth = {}
    if row["Quota"] == "empty":
        auth["quota"] = {}
    elif row["Quota"] == "null_cfg":
        auth["quota"] = {"signUpQuotaConfig": None}
    elif row["Quota"] == "active":
        auth["quota"] = {
            "signUpQuotaConfig": {
                "quota": "250",
                "startTime": "2030-01-01T00:00:00Z",
                "quotaDuration": "86400s",
            }
        }
    if row["SimMode"] != "unset":
        auth["quotaSimulation"] = {
            "mode": row["SimMode"],
            "defaultQuotaPerHour": 500,
            "maxTrackedBuckets": 32,
        }
    if auth:
        cfg["auth"] = auth
    cfg_path = workdir / "fireemu.json"
    cfg_path.write_text(json.dumps(cfg))

    show = subprocess.run([str(binary), "config", "show", "--config", str(cfg_path), "--json", "--only", "auth"], capture_output=True, text=True)
    assert show.returncode == 0, (binary.name, row, show.stderr)
    shown = {
        r["key"]: (r["value"], r["source"])
        for r in json.loads(show.stdout)
        if r["key"] in ("auth.quota", "auth.quotaSimulation")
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

            st1, b1 = http_json(port, "GET", f"/identitytoolkit.googleapis.com/admin/v2/projects/{PROJECT}/config", headers=owner_hdr)
            rst_st, _ = http_json(port, "POST", "/v1/sessions/default/reset", {}, headers=ctrl_hdr)
            assert rst_st == 200
            st2, b2 = http_json(port, "GET", f"/identitytoolkit.googleapis.com/admin/v2/projects/{PROJECT}/config", headers=owner_hdr)
            return {
                "shown": shown,
                "quota_before": (st1, b1.get("quota") if isinstance(b1, dict) else b1),
                "quota_after": (st2, b2.get("quota") if isinstance(b2, dict) else b2),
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


def check_edge_cases(native, reference, root):
    edge_configs = [
        (
            "leading_zero_frac",
            {
                "schemaVersion": 1,
                "profile": "strict",
                "auth": {
                    "quota": {
                        "signUpQuotaConfig": {
                            "quota": "0007",
                            "startTime": "2030-01-01T09:00:00.123+09:00",
                            "quotaDuration": "0.1s",
                        }
                    },
                    "quotaSimulation": {"mode": "observe"},
                },
            },
        ),
        (
            "year_oob_and_big_dur",
            {
                "schemaVersion": 1,
                "profile": "emulator",
                "auth": {
                    "quota": {
                        "signUpQuotaConfig": {
                            "quota": "9223372036854775807",
                            "startTime": "0000-01-01T00:00:00+00:01",
                            "quotaDuration": "9223372036854775808s",
                        }
                    },
                    "quotaSimulation": {"mode": "observe", "defaultQuotaPerHour": 500, "maxTrackedBuckets": 32},
                },
            },
        ),
    ]
    for name, cfg in edge_configs:
        results = {}
        for label, binary in (("native", native), ("rust", reference)):
            wd = root / f"edge-{name}-{label}"
            wd.mkdir()
            cfg_path = wd / "fireemu.json"
            cfg_path.write_text(json.dumps(cfg))
            show = subprocess.run([str(binary), "config", "show", "--config", str(cfg_path), "--json", "--only", "auth"], capture_output=True, text=True)
            assert show.returncode == 0, (name, label, show.stderr)
            shown = {
                r["key"]: (r["value"], r["source"])
                for r in json.loads(show.stdout)
                if r["key"] in ("auth.quota", "auth.quotaSimulation")
            }
            ready = wd / "ready.json"
            log = wd / "daemon.log"
            export_dir = wd / "export"
            args = [
                str(binary), "up", "--only", "auth", "--project", PROJECT,
                "--config", str(cfg_path), "--owner-stdin", "--ready-file", str(ready),
                "--http-port", "0", "--firestore-port", "0", "--export-on-exit", str(export_dir),
            ]
            with log.open("w") as stream:
                proc = subprocess.Popen(args, cwd=wd, stdin=subprocess.PIPE, stdout=stream, stderr=stream)
                try:
                    info = wait_ready(ready, proc, f"{label} {name}")
                    port = int(info["environment"]["FIREBASE_AUTH_EMULATOR_HOST"].rpartition(":")[2])
                    token = info.get("controlToken", "")
                    owner_hdr = {"Authorization": "Bearer owner"}
                    ctrl_hdr = {"Authorization": f"Bearer {token}"}
                    st1, b1 = http_json(port, "GET", f"/identitytoolkit.googleapis.com/admin/v2/projects/{PROJECT}/config", headers=owner_hdr)
                    if name == "leading_zero_frac":
                        # Verify an unrelated Admin PATCH preserves config-seeded quota in export/reimport.
                        ps, pb = http_json(
                            port, "PATCH",
                            f"/identitytoolkit.googleapis.com/admin/v2/projects/{PROJECT}/config?updateMask=client.permissions.disabledUserSignup",
                            {"client": {"permissions": {"disabledUserSignup": True}}},
                            headers=owner_hdr,
                        )
                        assert ps == 200, (name, label, ps, pb)
                    cs, cb = http_json(port, "POST", "/v1/sessions", {"project": "demo-named"}, headers=ctrl_hdr)
                    assert cs in (200, 201), (name, label, cs, cb)
                    st_named, b_named = http_json(port, "GET", "/identitytoolkit.googleapis.com/admin/v2/projects/demo-named/config", headers=owner_hdr)
                finally:
                    try:
                        proc.stdin.close()
                    except Exception:
                        pass
                    rc = proc.wait(10)
            assert rc == 0, (name, label, rc, log.read_text())
            sidecar_path = export_dir / "auth_export" / "fireemu-auth-settings.json"
            sidecar = json.loads(sidecar_path.read_text()) if sidecar_path.is_file() else None
            # Re-import without config file and verify restored quota matches Rust.
            reimport_quota = None
            if name == "leading_zero_frac":
                wd2 = root / f"reimport-{name}-{label}"
                wd2.mkdir()
                cfg2_path = wd2 / "bare.json"
                cfg2_path.write_text(json.dumps({"schemaVersion": 1, "profile": cfg["profile"]}))
                ready2 = wd2 / "ready.json"
                log2 = wd2 / "daemon.log"
                args2 = [
                    str(binary), "up", "--only", "auth", "--project", PROJECT,
                    "--config", str(cfg2_path), "--import", str(export_dir),
                    "--owner-stdin", "--ready-file", str(ready2),
                    "--http-port", "0", "--firestore-port", "0",
                ]
                with log2.open("w") as stream2:
                    proc2 = subprocess.Popen(args2, cwd=wd2, stdin=subprocess.PIPE, stdout=stream2, stderr=stream2)
                    try:
                        info2 = wait_ready(ready2, proc2, f"{label} reimport {name}")
                        port2 = int(info2["environment"]["FIREBASE_AUTH_EMULATOR_HOST"].rpartition(":")[2])
                        st_ri, b_ri = http_json(port2, "GET", f"/identitytoolkit.googleapis.com/admin/v2/projects/{PROJECT}/config", headers={"Authorization": "Bearer owner"})
                        reimport_quota = (st_ri, b_ri.get("quota") if isinstance(b_ri, dict) else b_ri)
                    finally:
                        try:
                            proc2.stdin.close()
                        except Exception:
                            pass
                        proc2.wait(10)
            results[label] = {
                "shown": shown,
                "default_quota": (st1, b1.get("quota") if isinstance(b1, dict) else b1),
                "named_quota": (st_named, b_named.get("quota") if isinstance(b_named, dict) else b_named),
                "sidecar_project": (sidecar.get("project") if isinstance(sidecar, dict) else None) if name == "leading_zero_frac" else None,
                "reimport_quota": reimport_quota,
            }
        assert results["native"] == results["rust"], (name, "\nNATIVE:", results["native"], "\nRUST:", results["rust"])

    # Startup IntervalOverflow check: startTime + quotaDuration overflows signed 128-bit nanos (both --only auth and --only firestore).
    ovf_cfg = root / "interval-overflow.json"
    ovf_cfg.write_text(json.dumps({
        "schemaVersion": 1,
        "profile": "strict",
        "auth": {
            "quota": {
                "signUpQuotaConfig": {
                    "quota": "1",
                    "startTime": "2030-01-01T00:00:00Z",
                    "quotaDuration": "170141183460469231731687303715s",
                }
            }
        },
    }))
    for only in ("auth", "firestore"):
        for label, binary in (("native", native), ("rust", reference)):
            proc = subprocess.run(
                [str(binary), "up", "--only", only, "--project", PROJECT, "--config", str(ovf_cfg), "--http-port", "0", "--firestore-port", "0"],
                capture_output=True, text=True, timeout=10,
            )
            assert proc.returncode != 0, (only, label, proc.returncode, proc.stderr)
            assert "IntervalOverflow" in proc.stderr, (only, label, proc.stderr)

    # Admin PATCH with quota="0" must export configMembers.signUpQuotaConfig and re-import cleanly.
    patch0_results = {}
    for label, binary in (("native", native), ("rust", reference)):
        wd = root / f"patch0-{label}"
        wd.mkdir()
        cfg_path = wd / "bare.json"
        cfg_path.write_text(json.dumps({"schemaVersion": 1, "profile": "strict"}))
        ready = wd / "ready.json"
        log = wd / "daemon.log"
        export_dir = wd / "export"
        args = [
            str(binary), "up", "--only", "auth", "--project", PROJECT,
            "--config", str(cfg_path), "--owner-stdin", "--ready-file", str(ready),
            "--http-port", "0", "--firestore-port", "0", "--export-on-exit", str(export_dir),
        ]
        with log.open("w") as stream:
            proc = subprocess.Popen(args, cwd=wd, stdin=subprocess.PIPE, stdout=stream, stderr=stream)
            try:
                info = wait_ready(ready, proc, f"{label} patch0")
                port = int(info["environment"]["FIREBASE_AUTH_EMULATOR_HOST"].rpartition(":")[2])
                owner_hdr = {"Authorization": "Bearer owner"}
                ps, pb = http_json(
                    port, "PATCH",
                    f"/identitytoolkit.googleapis.com/admin/v2/projects/{PROJECT}/config?updateMask=quota.signUpQuotaConfig",
                    {"quota": {"signUpQuotaConfig": {"quota": "0", "startTime": "2030-01-01T09:00:00+09:00", "quotaDuration": "60s"}}},
                    headers=owner_hdr,
                )
                assert ps == 200, (label, ps, pb)
            finally:
                try:
                    proc.stdin.close()
                except Exception:
                    pass
                rc = proc.wait(10)
        assert rc == 0, (label, rc, log.read_text())
        patch0_sidecar_path = export_dir / "auth_export" / "fireemu-auth-settings.json"
        patch0_sidecar = json.loads(patch0_sidecar_path.read_text()) if patch0_sidecar_path.is_file() else None
        # Corrupt sidecar import checks (invalid startTime, zero duration) must fail in both native and Rust.
        for bad_name, bad_temp in (
            ("bad_start", {"quota": 1, "startTime": "invalid", "quotaDuration": "60s"}),
            ("zero_dur", {"quota": 1, "startTime": "2030-01-01T00:00:00Z", "quotaDuration": "0s"}),
        ):
            bad_dir = wd / f"bad-{bad_name}"
            bad_dir.mkdir()
            (bad_dir / "firebase-export-metadata.json").write_text((export_dir / "firebase-export-metadata.json").read_text())
            bad_auth = bad_dir / "auth_export"
            bad_auth.mkdir()
            for p in (export_dir / "auth_export").iterdir():
                (bad_auth / p.name).write_bytes(p.read_bytes())
            (bad_auth / "fireemu-auth-settings.json").write_text(json.dumps({
                "version": 2,
                "projectId": PROJECT,
                "project": {
                    "quota": {
                        "mode": "observe",
                        "algorithm": "fixed-window-v1",
                        "defaultQuotaPerHour": 100,
                        "maxTrackedBuckets": 4096,
                        "temporary": bad_temp,
                    }
                },
                "namespaces": [],
            }))
            bad_proc = subprocess.run(
                [str(binary), "up", "--only", "auth", "--project", PROJECT, "--config", str(cfg_path),
                 "--import", str(bad_dir), "--http-port", "0", "--firestore-port", "0"],
                capture_output=True, text=True, timeout=10,
            )
            assert bad_proc.returncode != 0, (label, bad_name, bad_proc.returncode, bad_proc.stderr)
        # Re-import valid patch0 export.
        wd2 = root / f"patch0-ri-{label}"
        wd2.mkdir()
        ready2 = wd2 / "ready.json"
        log2 = wd2 / "daemon.log"
        args2 = [
            str(binary), "up", "--only", "auth", "--project", PROJECT,
            "--config", str(cfg_path), "--import", str(export_dir),
            "--owner-stdin", "--ready-file", str(ready2),
            "--http-port", "0", "--firestore-port", "0",
        ]
        with log2.open("w") as stream2:
            proc2 = subprocess.Popen(args2, cwd=wd2, stdin=subprocess.PIPE, stdout=stream2, stderr=stream2)
            try:
                info2 = wait_ready(ready2, proc2, f"{label} patch0-ri")
                port2 = int(info2["environment"]["FIREBASE_AUTH_EMULATOR_HOST"].rpartition(":")[2])
                st_ri, b_ri = http_json(port2, "GET", f"/identitytoolkit.googleapis.com/admin/v2/projects/{PROJECT}/config", headers={"Authorization": "Bearer owner"})
                patch0_results[label] = {
                    "sidecar_project": patch0_sidecar.get("project") if isinstance(patch0_sidecar, dict) else None,
                    "reimport_quota": (st_ri, b_ri.get("quota") if isinstance(b_ri, dict) else b_ri),
                }
            finally:
                try:
                    proc2.stdin.close()
                except Exception:
                    pass
                proc2.wait(10)
    assert patch0_results["native"] == patch0_results["rust"], ("patch0", "\nNATIVE:", patch0_results["native"], "\nRUST:", patch0_results["rust"])


def main():
    native = Path(sys.argv[1]).resolve()
    reference = Path(sys.argv[2]).resolve()
    with tempfile.TemporaryDirectory(prefix="auth-quota-") as tmp:
        root = Path(tmp)
        check_errors(native, reference, root)
        check_edge_cases(native, reference, root)
        with TABLE.open() as handle:
            rows = list(csv.DictReader(handle, delimiter="\t"))
        for idx, row in enumerate(rows):
            got = probe_row(native, row, root / f"native-{idx}")
            want = probe_row(reference, row, root / f"rust-{idx}")
            assert got == want, (row, "\nNATIVE:", got, "\nRUST:", want)
        print(f"auth.quota/quotaSimulation (18 error cases + edge/named/export/overflow) and {len(rows)} PICT rows matched Rust")


if __name__ == "__main__":
    main()
