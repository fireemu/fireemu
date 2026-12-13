#!/usr/bin/env python3
"""Differential test for Firestore Admin databases:bulkDeleteDocuments against Rust 0.79.3."""

from __future__ import annotations

import csv
import http.client
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
TABLE = ROOT / "verification/pict/firestore-bulk-delete.tsv"
PROJECT = "demo-fs-bulk"
CLOCK_START = "2026-06-01T10:15:30Z"
OWNER = {"Authorization": "Bearer owner"}


def http_json(port: int, method: str, path: str, body: dict | None = None, headers: dict | None = None) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    payload = json.dumps(body).encode("utf-8") if body is not None else b""
    try:
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        try:
            data = json.loads(raw) if raw else {}
        except Exception:
            data = {"_raw": raw}
        return resp.status, data
    finally:
        conn.close()


def start_daemon(binary: Path, profile: str, workdir: Path) -> tuple[subprocess.Popen, int]:
    workdir.mkdir(parents=True, exist_ok=True)
    cfg_path = workdir / "fireemu.json"
    cfg = {
        "schemaVersion": 1,
        "profile": profile,
        "daemon": {"clock": "frozen", "clockStart": CLOCK_START},
    }
    cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    ready_path = workdir / "ready.json"
    proc = subprocess.Popen(
        [
            str(binary), "up", "--only", "firestore", "--project", PROJECT,
            "--config", str(cfg_path), "--owner-stdin", "--ready-file", str(ready_path),
            "--http-port", "0",
        ],
        cwd=workdir,
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    deadline = time.monotonic() + 15.0
    ready = None
    while time.monotonic() < deadline:
        if ready_path.exists():
            raw = ready_path.read_text(encoding="utf-8").strip()
            if raw:
                ready = json.loads(raw)
                break
        if proc.poll() is not None:
            err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
            raise RuntimeError(f"{binary} exited early ({proc.returncode}): {err}")
        time.sleep(0.05)
    if not ready:
        proc.kill()
        proc.wait()
        raise RuntimeError(f"{binary} did not write ready file")
    fs_port = int(ready["environment"]["FIRESTORE_EMULATOR_HOST"].rpartition(":")[2])
    return proc, fs_port


def stop_daemon(proc: subprocess.Popen) -> None:
    try:
        if proc.stdin:
            proc.stdin.close()
    except Exception:
        pass
    try:
        proc.wait(8)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def create_doc(port: int, rel_path: str, fields: dict) -> None:
    st, data = http_json(
        port,
        "PATCH",
        f"/v1/projects/{PROJECT}/databases/(default)/documents/{rel_path}",
        {"fields": fields},
        headers=OWNER,
    )
    assert st == 200, f"create_doc {rel_path} failed: {st} {data}"


def doc_exists(port: int, rel_path: str) -> bool:
    st, _ = http_json(
        port,
        "GET",
        f"/v1/projects/{PROJECT}/databases/(default)/documents/{rel_path}",
        headers=OWNER,
    )
    return st == 200


def normalize_op(op: dict) -> dict:
    if "error" in op:
        return {
            "error": {
                "code": op["error"].get("code"),
                "status": op["error"].get("status"),
                "message": op["error"].get("message"),
            }
        }
    out = dict(op)
    if "name" in out:
        prefix, _, _tail = out["name"].rpartition("/")
        out["name"] = prefix + "/<op>"
    return out


def probe_row(binary: Path, row: dict[str, str], workdir: Path) -> dict:
    proc, port = start_daemon(binary, row["Profile"], workdir)
    try:
        # Seed documents: items/a, items/b, users/u1, users/u1/items/c, logs/l1
        create_doc(port, "items/a", {"title": {"stringValue": "alpha"}})
        create_doc(port, "items/b", {"count": {"integerValue": "42"}})
        create_doc(port, "users/u1", {"name": {"stringValue": "Alice"}})
        create_doc(port, "users/u1/items/c", {"title": {"stringValue": "nested"}})
        create_doc(port, "logs/l1", {"ok": {"booleanValue": True}})

        db = "(default)" if row["Database"] == "default" else "no-such-db"
        flt = row["Filter"]
        body = {
            "empty": {},
            "single_col": {"collectionIds": ["items"]},
            "multi_col": {"collectionIds": ["items", "logs"]},
            "subcol": {"collectionIds": ["users"]},
            "missing_col": {"collectionIds": ["nope"]},
            "namespace_only": {"namespaceIds": ["ns1"]},
        }[flt]

        st_post, post_data = http_json(
            port,
            "POST",
            f"/v1/projects/{PROJECT}/databases/{db}:bulkDeleteDocuments",
            body,
            headers=OWNER,
        )
        poll_st, poll_data = None, None
        list_done_count = None
        if st_post == 200 and "name" in post_data:
            poll_st, poll_data = http_json(port, "GET", f"/v1/{post_data['name']}", headers=OWNER)
            st_ld, ld_data = http_json(
                port, "GET", f"/v1/projects/{PROJECT}/databases/{db}/operations?filter=done%3Dtrue", headers=OWNER
            )
            assert st_ld == 200, ld_data
            list_done_count = len(ld_data.get("operations", []))

        remaining = {
            p: doc_exists(port, p)
            for p in ("items/a", "items/b", "users/u1", "users/u1/items/c", "logs/l1")
        }
        return {
            "st_post": st_post,
            "post": normalize_op(post_data),
            "poll_st": poll_st,
            "poll": normalize_op(poll_data) if poll_data is not None else None,
            "list_done_count": list_done_count,
            "remaining": remaining,
        }
    finally:
        stop_daemon(proc)


def main() -> int:
    if len(sys.argv) != 3:
        print(f"usage: {sys.argv[0]} <native-cli> <reference-cli>", file=sys.stderr)
        return 2
    native = Path(sys.argv[1]).resolve()
    reference = Path(sys.argv[2]).resolve()

    with TABLE.open(newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t"))

    with tempfile.TemporaryDirectory(prefix="femu-fs-bulk-") as td:
        tdir = Path(td)
        for idx, row in enumerate(rows):
            got = probe_row(native, row, tdir / f"n{idx}")
            exp = probe_row(reference, row, tdir / f"r{idx}")
            if got != exp:
                print(
                    f"PICT ROW MISMATCH [{idx}] {row}:\n  native={json.dumps(got, indent=2)}\n  ref   ={json.dumps(exp, indent=2)}",
                    file=sys.stderr,
                )
                return 1

    print(f"firestore_bulk_delete: {len(rows)} PICT rows matched Rust")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
