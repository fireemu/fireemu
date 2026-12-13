#!/usr/bin/env python3
"""Differential test for network.allowNonLoopbackHosts + network.allowedHosts against Rust 0.79.3."""

from __future__ import annotations

import csv
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
TABLE = ROOT / "verification/pict/network-hosts.tsv"
SHOW_KEYS = {"network.allowNonLoopbackHosts", "network.allowedHosts"}


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run_show(binary: Path, cfg: dict, workdir: Path) -> tuple[int, dict | None, str]:
    workdir.mkdir(parents=True, exist_ok=True)
    p = workdir / "fireemu.json"
    p.write_text(json.dumps(cfg) + "\n", encoding="utf-8")
    proc = subprocess.run(
        [str(binary), "config", "show", "--config", str(p), "--json"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    if proc.returncode != 0:
        err = proc.stderr.strip().replace(str(p), "<cfg>")
        if ": " in err:
            err = err.split(": ", 1)[1]
        return proc.returncode, None, err
    data = json.loads(proc.stdout)
    filtered = {e["key"]: (e["value"], e["source"]) for e in data if e["key"] in SHOW_KEYS}
    return 0, filtered, ""


def send_host_req(port: int, host_header: str) -> tuple[int, dict]:
    raw = (
        f"GET /health/ready HTTP/1.1\r\n"
        f"Host: {host_header}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("utf-8")
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(raw)
        chunks = []
        while True:
            d = s.recv(4096)
            if not d:
                break
            chunks.append(d)
    resp = b"".join(chunks).decode("utf-8", errors="replace")
    head, _, body = resp.partition("\r\n\r\n")
    status = int(head.splitlines()[0].split()[1])
    parsed = json.loads(body) if body.strip().startswith("{") else {}
    return status, parsed


def run_live_checks(binary: Path, cfg_base: dict, hosts: list[str], workdir: Path) -> dict[str, tuple[int, str]]:
    workdir.mkdir(parents=True, exist_ok=True)
    http_port = free_port()
    fs_port = free_port()
    ready_file = workdir / "ready.json"
    cfg = dict(cfg_base)
    cfg["daemon"] = {"httpPort": http_port, "firestorePort": fs_port}
    cfg_path = workdir / "fireemu.json"
    cfg_path.write_text(json.dumps(cfg) + "\n", encoding="utf-8")
    proc = subprocess.Popen(
        [str(binary), "up", "--config", str(cfg_path), "--project", "demo-net", "--ready-file", str(ready_file)],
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
        out = {}
        for h in hosts:
            st, body = send_host_req(http_port, h)
            msg = body.get("error", {}).get("message", "") if st == 403 else "OK"
            out[h] = (st, msg)
        return out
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

    # 1. Config show + validation parity across valid and invalid network configs.
    config_cases = [
        {"schemaVersion": 1},
        {"schemaVersion": 1, "network": {"allowNonLoopbackHosts": True}},
        {"schemaVersion": 1, "network": {"allowedHosts": ["App.Example.COM.", ".Corp.Internal.Example."]}},
        {"schemaVersion": 1, "network": {"allowNonLoopbackHosts": True, "allowedHosts": ["*"]}},
        {"schemaVersion": 1, "network": {"allowedHosts": ["127.0.0.1"]}},
        {"schemaVersion": 1, "network": {"allowedHosts": ["http://example.com"]}},
        {"schemaVersion": 1, "network": {"allowedHosts": ["example.com:8080"]}},
        {"schemaVersion": 1, "network": {"allowNonLoopbackHosts": "yes"}},
        {"schemaVersion": 1, "network": {"bogus": True}},
    ]
    with tempfile.TemporaryDirectory(prefix="femu-net-hosts-") as td:
        tdir = Path(td)
        for idx, cfg in enumerate(config_cases):
            got = run_show(native, cfg, tdir / f"cfg-n{idx}")
            exp = run_show(reference, cfg, tdir / f"cfg-r{idx}")
            if got != exp:
                print(f"CONFIG MISMATCH [{idx}] {cfg}:\n  native={got}\n  ref   ={exp}", file=sys.stderr)
                return 1

        # 2. Live HTTP/1 Host header guard parity across 3 policies.
        hosts = [
            "localhost:8080",
            "sub.localhost",
            "127.0.0.1:8080",
            "[::1]:8080",
            "host.docker.internal",
            "fireemu",
            "app.example.com",
            "corp.example",
            "api.corp.example",
            "badcorp.example",
            "evil.com",
            "evil.com:99999",
        ]
        live_policies = [
            ("default", {"schemaVersion": 1}),
            ("single_label_and_entries", {
                "schemaVersion": 1,
                "network": {
                    "allowNonLoopbackHosts": True,
                    "allowedHosts": ["App.Example.COM.", ".Corp.Example"],
                },
            }),
            ("wildcard", {"schemaVersion": 1, "network": {"allowedHosts": ["*"]}}),
        ]
        for name, cfg in live_policies:
            got_live = run_live_checks(native, cfg, hosts, tdir / f"live-n-{name}")
            exp_live = run_live_checks(reference, cfg, hosts, tdir / f"live-r-{name}")
            if got_live != exp_live:
                for h in hosts:
                    if got_live[h] != exp_live[h]:
                        print(f"LIVE HOST MISMATCH [{name}] host={h}:\n  native={got_live[h]}\n  ref   ={exp_live[h]}", file=sys.stderr)
                return 1

    print(f"network_hosts: {len(config_cases)} config cases + {len(live_policies) * len(hosts)} live Host checks matched Rust")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
