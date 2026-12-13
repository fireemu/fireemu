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


def send_host_req(port: int, host_header: str, path: str = "/health/ready") -> tuple[int, dict[str, str], dict]:
    raw = (
        f"GET {path} HTTP/1.1\r\n"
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
    lines = head.splitlines()
    status = int(lines[0].split()[1])
    hdrs: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            hdrs[k.strip().lower()] = v.strip().lower()
    parsed = json.loads(body) if body.strip().startswith("{") else {}
    return status, hdrs, parsed


def run_live_checks(binary: Path, cfg_base: dict, hosts: list[str], workdir: Path, check_control_and_product: bool = False) -> dict[str, tuple]:
    workdir.mkdir(parents=True, exist_ok=True)
    http_port = free_port()
    fs_port = free_port()
    rtdb_port = free_port()
    ready_file = workdir / "ready.json"
    cfg = dict(cfg_base)
    cfg["daemon"] = {"httpPort": http_port, "firestorePort": fs_port, "databasePort": rtdb_port}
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
        out: dict[str, tuple] = {}
        for h in hosts:
            st, hdrs, body = send_host_req(http_port, h)
            ctype = hdrs.get("content-type", "")
            msg = body.get("error", {}).get("message", "") if st == 403 else "OK"
            if st == 403 and "application/json" not in ctype:
                msg = f"BAD_CTYPE:{ctype}:{msg}"
            out[h] = (st, msg)
        if check_control_and_product:
            st_root, _, _ = send_host_req(http_port, "localhost", "/")
            out["__root__"] = (st_root,)
            st_c, _, body_c = send_host_req(http_port, "localhost", "/v1/status")
            out["__control__"] = (st_c, body_c if st_c == 403 else "OK")
            st_res, hdrs_res, body_res = send_host_req(http_port, "localhost", "/v1/sessions/default/resources")
            out["__resources__"] = (st_res, hdrs_res.get("cache-control", ""), body_res if st_res == 403 else "OK")
            st_p, hdrs_p, body_p = send_host_req(rtdb_port, "evil.com", "/.json")
            ctype_p = hdrs_p.get("content-type", "")
            msg_p = body_p.get("error", {}).get("message", "") if st_p == 403 else "OK"
            if st_p == 403 and "application/json" not in ctype_p:
                msg_p = f"BAD_CTYPE:{ctype_p}:{msg_p}"
            out["__rtdb_evil__"] = (st_p, msg_p)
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

        # 2. Live HTTP/1 Host header guard parity across policies.
        hosts = [
            "localhost:8080",
            "localhost:000080",
            "sub.localhost",
            "127.0.0.1:8080",
            "[::1]:8080",
            "host.docker.internal",
            "fireemu",
            "app.example.com",
            "corp.example",
            "api.corp.example",
            "badcorp.example",
            "h129.example",
            "evil.com",
            "evil.com:99999",
        ]
        many_hosts = [f"h{i}.example" for i in range(130)]
        live_policies = [
            ("default", {"schemaVersion": 1}, True),
            ("single_label_and_entries", {
                "schemaVersion": 1,
                "network": {
                    "allowNonLoopbackHosts": True,
                    "allowedHosts": ["App.Example.COM.", ".Corp.Example"] + many_hosts,
                },
            }, True),
            ("wildcard", {"schemaVersion": 1, "network": {"allowedHosts": ["*"]}}, False),
        ]
        for name, cfg, extra in live_policies:
            got_live = run_live_checks(native, cfg, hosts, tdir / f"live-n-{name}", check_control_and_product=extra)
            exp_live = run_live_checks(reference, cfg, hosts, tdir / f"live-r-{name}", check_control_and_product=extra)
            if got_live != exp_live:
                for k in sorted(set(got_live) | set(exp_live)):
                    if got_live.get(k) != exp_live.get(k):
                        print(f"LIVE HOST MISMATCH [{name}] key={k}:\n  native={got_live.get(k)}\n  ref   ={exp_live.get(k)}", file=sys.stderr)
                return 1

        # 3. Execute all rows from verification/pict/network-hosts.tsv against Rust 0.79.3.
        entry_map = {
            "none": [],
            "exact": ["App.Example.COM."],
            "suffix": [".Corp.Example"],
            "wildcard": ["*"],
            "invalid_ip": ["127.0.0.1"],
            "invalid_syntax": ["http://example.com"],
        }
        req_host_map = {
            "localhost": "localhost:8080",
            "ipv4": "127.0.0.1:8080",
            "ipv6": "[::1]:8080",
            "internal": "host.docker.internal",
            "single_label": "fireemu",
            "exact_match": "app.example.com",
            "suffix_root": "corp.example",
            "suffix_sub": "api.corp.example",
            "evil_com": "evil.com",
            "bad_port": "evil.com:99999",
        }
        with TABLE.open(encoding="utf-8") as fh:
            pict_rows = list(csv.DictReader(fh, delimiter="\t"))
        pict_groups: dict[tuple[str, str], list[str]] = {}
        for row in pict_rows:
            key = (row["AllowNonLoopback"], row["AllowedEntry"])
            pict_groups.setdefault(key, []).append(req_host_map[row["RequestHost"]])
        for gidx, ((anl, ae), g_hosts) in enumerate(sorted(pict_groups.items())):
            cfg: dict = {"schemaVersion": 1, "network": {"allowNonLoopbackHosts": anl == "true"}}
            if entry_map[ae]:
                cfg["network"]["allowedHosts"] = entry_map[ae]
            if ae in ("invalid_ip", "invalid_syntax"):
                got = run_show(native, cfg, tdir / f"pict-cfg-n{gidx}")
                exp = run_show(reference, cfg, tdir / f"pict-cfg-r{gidx}")
                if got != exp:
                    print(f"PICT CONFIG MISMATCH [{anl}/{ae}]:\n  native={got}\n  ref   ={exp}", file=sys.stderr)
                    return 1
            else:
                uniq_hosts = list(dict.fromkeys(g_hosts))
                got_live = run_live_checks(native, cfg, uniq_hosts, tdir / f"pict-n-{gidx}")
                exp_live = run_live_checks(reference, cfg, uniq_hosts, tdir / f"pict-r-{gidx}")
                if got_live != exp_live:
                    for k in sorted(set(got_live) | set(exp_live)):
                        if got_live.get(k) != exp_live.get(k):
                            print(f"PICT LIVE MISMATCH [{anl}/{ae}] host={k}:\n  native={got_live.get(k)}\n  ref   ={exp_live.get(k)}", file=sys.stderr)
                    return 1

    print(
        f"network_hosts: {len(config_cases)} config cases + {len(live_policies) * len(hosts)} boundary live checks "
        f"+ {len(pict_rows)} PICT rows matched Rust"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
