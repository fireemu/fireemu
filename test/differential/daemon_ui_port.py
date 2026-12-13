#!/usr/bin/env python3
"""Differential test for daemon.uiPort and firebase.json emulators.ui.{port,enabled}."""

import json
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_live(binary, cfg_path, extra_args, tdir):
    ready_file = tdir / "ready.json"
    cmd = [
        str(binary),
        "up",
        "--config",
        str(cfg_path),
        "--http-port",
        "0",
        "--firestore-port",
        "0",
        "--ready-file",
        str(ready_file),
    ] + extra_args
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            if ready_file.exists():
                text = ready_file.read_text()
                if text.strip():
                    return proc, json.loads(text)
            if proc.poll() is not None:
                raise RuntimeError(f"{binary} exited early ({proc.returncode}): {proc.stderr.read()}")
            time.sleep(0.05)
        raise TimeoutError(f"{binary} did not write ready.json")
    except Exception:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        raise


def stop_proc(proc):
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def live_ui_status(binary, cfg, fb, extra_args, tdir):
    tdir.mkdir(parents=True, exist_ok=True)
    if fb is not None:
        (tdir / "fb.json").write_text(json.dumps(fb))
    cfg_path = tdir / "cfg.json"
    cfg_path.write_text(json.dumps(cfg))
    proc, ready = start_live(binary, cfg_path, extra_args, tdir)
    try:
        assert "uiUrl" in ready, ready
        ui_url = ready["uiUrl"]
        if ui_url is None:
            return None
        assert ui_url.startswith("http://") and ui_url.endswith("/ui/"), ui_url
        ui_addr = ui_url[len("http://"):-len("/ui/")]
        req = urllib.request.Request(
            f"http://{ui_addr}/ui/api/config",
            headers={"Authorization": f"Bearer {ready['controlToken']}"},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            return (ui_url, resp.status, body.get("uiAddr") == ui_addr)
    finally:
        stop_proc(proc)


def main():
    if len(sys.argv) != 3:
        print(f"usage: {sys.argv[0]} <native-cli> <reference-cli>", file=sys.stderr)
        return 2
    native, rust = Path(sys.argv[1]), Path(sys.argv[2])
    with tempfile.TemporaryDirectory(prefix="femu-ui-port-") as td:
        root = Path(td)
        config_cases = [
            ("default", {"schemaVersion": 1}, None),
            ("ui4012", {"schemaVersion": 1, "daemon": {"uiPort": 4012}}, None),
            ("ui0", {"schemaVersion": 1, "daemon": {"uiPort": 0}}, None),
            ("fb_port", {"schemaVersion": 1, "firebaseJson": "fb.json"}, {"emulators": {"ui": {"port": 4020}}}),
            ("fb_disabled", {"schemaVersion": 1, "firebaseJson": "fb.json"}, {"emulators": {"ui": {"enabled": False, "port": 4020}}}),
            ("fb_enabled_default", {"schemaVersion": 1, "firebaseJson": "fb.json"}, {"emulators": {"ui": {"enabled": True}}}),
            ("daemon_and_fb", {"schemaVersion": 1, "firebaseJson": "fb.json", "daemon": {"uiPort": 4030}}, {"emulators": {"ui": {"port": 4020}}}),
            ("bad_enabled", {"schemaVersion": 1, "firebaseJson": "fb.json"}, {"emulators": {"ui": {"enabled": "yes"}}}),
            ("bad_port", {"schemaVersion": 1, "daemon": {"uiPort": 70000}}, None),
        ]
        for name, cfg, fb in config_cases:
            d = root / f"cfg-{name}"
            d.mkdir()
            if fb is not None:
                (d / "fb.json").write_text(json.dumps(fb))
            (d / "cfg.json").write_text(json.dumps(cfg))
            rn = subprocess.run([str(native), "config", "show", "--json", "--config", str(d / "cfg.json")], capture_output=True, text=True)
            rr = subprocess.run([str(rust), "config", "show", "--json", "--config", str(d / "cfg.json")], capture_output=True, text=True)
            assert rn.returncode == rr.returncode, (name, rn.returncode, rr.returncode, rn.stderr, rr.stderr)
            if rn.returncode == 0:
                en = {e["key"]: e for e in json.loads(rn.stdout)}["daemon.uiPort"]
                er = {e["key"]: e for e in json.loads(rr.stdout)}["daemon.uiPort"]
                assert en == er, (name, en, er)
            else:
                assert rn.stderr.strip() == rr.stderr.strip(), (name, rn.stderr, rr.stderr)

        # Verify `up` exit code on invalid emulators.ui.enabled matches Rust (1).
        bad_dir = root / "cfg-bad_enabled"
        rn_up = subprocess.run([str(native), "up", "--config", str(bad_dir / "cfg.json"), "--ui-port", "0"], capture_output=True, text=True)
        rr_up = subprocess.run([str(rust), "up", "--config", str(bad_dir / "cfg.json"), "--ui-port", "0"], capture_output=True, text=True)
        assert rn_up.returncode == rr_up.returncode == 1, (rn_up.returncode, rr_up.returncode, rn_up.stderr, rr_up.stderr)

        # Live startup cases verifying actual uiUrl and /ui/api/config responses.
        p1, p2, p3, p4 = free_port(), free_port(), free_port(), free_port()
        live_cases = [
            ("daemon_ui_port", {"schemaVersion": 1, "daemon": {"uiPort": p1}}, None, [], f"http://127.0.0.1:{p1}/ui/"),
            ("daemon_ui_zero", {"schemaVersion": 1, "daemon": {"uiPort": 0}}, None, [], None),
            ("fb_ui_port", {"schemaVersion": 1, "firebaseJson": "fb.json"}, {"emulators": {"ui": {"port": p2}}}, [], f"http://127.0.0.1:{p2}/ui/"),
            ("fb_ui_disabled", {"schemaVersion": 1, "firebaseJson": "fb.json"}, {"emulators": {"ui": {"enabled": False, "port": p3}}}, [], None),
            ("cli_override_port", {"schemaVersion": 1, "daemon": {"uiPort": p1}}, None, ["--ui-port", str(p4)], f"http://127.0.0.1:{p4}/ui/"),
            ("cli_zero_override", {"schemaVersion": 1, "daemon": {"uiPort": p1}}, None, ["--ui-port", "0"], None),
        ]
        for name, cfg, fb, extra, expected_url in live_cases:
            got = live_ui_status(native, cfg, fb, extra, root / f"live-n-{name}")
            exp = live_ui_status(rust, cfg, fb, extra, root / f"live-r-{name}")
            assert got == exp, (name, got, exp)
            if expected_url is None:
                assert got is None, (name, got)
            else:
                assert got == (expected_url, 200, True), (name, got, expected_url)

        # Best-effort default port 4000: if 4000 is held busy, default startup still succeeds with uiUrl=None.
        holder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        holder.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        bound = False
        try:
            holder.bind(("127.0.0.1", 4000))
            holder.listen(1)
            bound = True
        except OSError:
            pass
        try:
            if bound:
                got_busy = live_ui_status(native, {"schemaVersion": 1}, None, [], root / "live-n-busy4000")
                exp_busy = live_ui_status(rust, {"schemaVersion": 1}, None, [], root / "live-r-busy4000")
                assert got_busy is None and exp_busy is None, (got_busy, exp_busy)
        finally:
            holder.close()

    print(f"daemon_ui_port: {len(config_cases)} config cases + {len(live_cases)} live cases + busy-default matched Rust")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
