#!/usr/bin/env python3
"""Differential test for Firestore Admin databases:exportDocuments and databases:importDocuments against Rust 0.79.3."""

from __future__ import annotations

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


def http_json(url: str, method: str = "GET", body: dict | None = None, headers: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8")
        return e.code, json.loads(raw) if raw.startswith("{") else {"raw": raw}


def norm_op(op: dict) -> dict:
    out = json.loads(json.dumps(op))
    if "name" in out and "/operations/" in out["name"]:
        out["name"] = out["name"].split("/operations/")[0] + "/operations/<ID>"
    md = out.get("metadata")
    if isinstance(md, dict):
        for k in ("startTime", "endTime"):
            if k in md:
                md[k] = "<TS>"
        # Normalize progressBytes presence (non-zero vs empty) since field ordering/schema differs slightly.
        if "progressBytes" in md and md["progressBytes"]:
            pb = md["progressBytes"]
            md["progressBytes"] = {k: "<NONZERO>" if int(v) > 0 else "0" for k, v in pb.items()}
    return out


def run_scenario(binary: Path, workdir: Path) -> dict:
    workdir.mkdir(parents=True, exist_ok=True)
    http_port = free_port()
    fs_port = free_port()
    st_port = free_port()
    ready_file = workdir / "ready.json"
    cfg = {
        "schemaVersion": 1,
        "profile": "strict",
        "daemon": {"httpPort": http_port, "firestorePort": fs_port, "storagePort": st_port},
    }
    cfg_path = workdir / "fireemu.json"
    cfg_path.write_text(json.dumps(cfg) + "\n", encoding="utf-8")
    proc = subprocess.Popen(
        [str(binary), "up", "--config", str(cfg_path), "--project", "demo-exp", "--ready-file", str(ready_file)],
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

        owner = {"Authorization": "Bearer owner"}
        base = f"http://127.0.0.1:{fs_port}/v1/projects/demo-exp/databases/(default)"
        results = {}

        # 1. Seed 3 docs across 2 collections (with string, int, bool, array, map, reference).
        docs = {
            "users/u1": {
                "fields": {
                    "name": {"stringValue": "Alice"},
                    "age": {"integerValue": "30"},
                    "active": {"booleanValue": True},
                    "tags": {"arrayValue": {"values": [{"stringValue": "a"}, {"stringValue": "b"}]}},
                    "empty": {"arrayValue": {}},
                    "meta": {"mapValue": {"fields": {"k": {"stringValue": "v"}}}},
                    "ref": {"referenceValue": "projects/demo-exp/databases/(default)/documents/items/i1"},
                }
            },
            "users/u2": {"fields": {"name": {"stringValue": "Bob"}}},
            "items/i1": {"fields": {"title": {"stringValue": "Widget"}, "price": {"doubleValue": 9.5}}},
        }
        for path, payload in docs.items():
            st, _ = http_json(f"{base}/documents/{path}", "PATCH", payload, owner)
            assert st == 200, f"seed {path} failed: {st}"

        # 2. Validation errors on exportDocuments & importDocuments.
        results["exp_missing_uri"] = http_json(f"{base}:exportDocuments", "POST", {}, owner)
        results["exp_bad_uri"] = http_json(f"{base}:exportDocuments", "POST", {"outputUriPrefix": "http://bad"}, owner)
        results["exp_missing_bucket"] = http_json(
            f"{base}:exportDocuments", "POST", {"outputUriPrefix": "gs://no-such-bucket/p"}, owner
        )
        results["exp_too_many_cols"] = http_json(
            f"{base}:exportDocuments",
            "POST",
            {"outputUriPrefix": "gs://demo-exp.appspot.com/p", "collectionIds": [f"c{i}" for i in range(101)]},
            owner,
        )
        results["imp_missing_uri"] = http_json(f"{base}:importDocuments", "POST", {}, owner)
        results["imp_missing_meta"] = http_json(
            f"{base}:importDocuments", "POST", {"inputUriPrefix": "gs://demo-exp.appspot.com/nope"}, owner
        )

        # 3. Export all collections to default bucket.
        st, exp_init = http_json(
            f"{base}:exportDocuments",
            "POST",
            {"outputUriPrefix": "gs://demo-exp.appspot.com/backups/run1"},
            owner,
        )
        assert st == 200, f"export failed: {st} {exp_init}"
        _, exp_poll = http_json(f"http://127.0.0.1:{fs_port}/v1/{exp_init['name']}", "GET", None, owner)
        results["exp_all_init"] = (st, norm_op(exp_init))
        results["exp_all_poll"] = norm_op(exp_poll)

        # 3b. Export specific collections ["users", "items"] so per-kind partitions exist.
        st, exp_cols_init = http_json(
            f"{base}:exportDocuments",
            "POST",
            {"outputUriPrefix": "gs://demo-exp.appspot.com/backups/run2", "collectionIds": ["users", "items"]},
            owner,
        )
        assert st == 200, f"export cols failed: {st} {exp_cols_init}"
        _, exp_cols_poll = http_json(f"http://127.0.0.1:{fs_port}/v1/{exp_cols_init['name']}", "GET", None, owner)
        results["exp_cols_poll"] = norm_op(exp_cols_poll)

        # 4. Bulk delete users and items.
        st, _ = http_json(f"{base}:bulkDeleteDocuments", "POST", {"collectionIds": ["users", "items"]}, owner)
        assert st == 200
        st_u1_gone, _ = http_json(f"{base}/documents/users/u1", "GET", None, owner)
        results["after_delete_u1"] = st_u1_gone

        # 4b. Importing collectionIds=["users"] from AllKinds export (run1) must be refused (KindsUnavailable).
        results["imp_kinds_unavailable"] = http_json(
            f"{base}:importDocuments",
            "POST",
            {"inputUriPrefix": "gs://demo-exp.appspot.com/backups/run1", "collectionIds": ["users"]},
            owner,
        )

        # 5. Import back only "users" collection from per-kind export (run2).
        st, imp_init = http_json(
            f"{base}:importDocuments",
            "POST",
            {"inputUriPrefix": "gs://demo-exp.appspot.com/backups/run2", "collectionIds": ["users"]},
            owner,
        )
        assert st == 200, f"import failed: {st} {imp_init}"
        _, imp_poll = http_json(f"http://127.0.0.1:{fs_port}/v1/{imp_init['name']}", "GET", None, owner)
        results["imp_users_init"] = (st, norm_op(imp_init))
        results["imp_users_poll"] = norm_op(imp_poll)

        # 6. Verify users/u1 restored with all fields and items/i1 still absent.
        st_u1, u1_doc = http_json(f"{base}/documents/users/u1", "GET", None, owner)
        st_i1, _ = http_json(f"{base}/documents/items/i1", "GET", None, owner)
        results["restored_u1"] = (st_u1, u1_doc.get("fields"))
        results["filtered_i1"] = st_i1

        # 7. Import into a second database and verify Reference retargeting!
        st, _ = http_json(
            f"http://127.0.0.1:{fs_port}/v1/projects/demo-exp/databases?databaseId=target-db",
            "POST",
            {"type": "FIRESTORE_NATIVE", "locationId": "nam5"},
            owner,
        )
        assert st == 200
        base2 = f"http://127.0.0.1:{fs_port}/v1/projects/demo-exp/databases/target-db"
        st, _ = http_json(
            f"{base2}:importDocuments",
            "POST",
            {"inputUriPrefix": "gs://demo-exp.appspot.com/backups/run1"},
            owner,
        )
        assert st == 200
        st_t1, t1_doc = http_json(f"{base2}/documents/users/u1", "GET", None, owner)
        results["retargeted_ref"] = (st_t1, t1_doc.get("fields", {}).get("ref"))

        return results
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
    with tempfile.TemporaryDirectory(prefix="femu-fs-exp-") as td:
        tdir = Path(td)
        got = run_scenario(native, tdir / "native")
        exp = run_scenario(reference, tdir / "ref")
        for k in sorted(exp.keys()):
            if got.get(k) != exp.get(k):
                print(f"MISMATCH [{k}]:\n  native={got.get(k)}\n  ref   ={exp.get(k)}", file=sys.stderr)
                return 1
    print(f"firestore_export_import: {len(exp)} scenarios matched Rust")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
