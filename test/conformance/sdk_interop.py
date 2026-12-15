#!/usr/bin/env python3
"""Runs official Firebase JS SDK (firebase@12.18.0 + firebase-admin@14.3.0, Node + headless Chromium)
interop scenarios against both the C emulator (`build/femu_cli`) and the Rust reference binary,
compares every scenario's normalized result, and checks key invariants against recorded
official-emulator fixtures in `$FEMU_REFERENCE_REPO/conformance/fixtures/`.

usage: sdk_interop.py NATIVE_CLI REFERENCE_CLI [--only NAME1,NAME2]
"""
from __future__ import annotations

import argparse
import filecmp
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RUNNER = ROOT / "test" / "sdk" / "runner.mjs"
KNOWN_PATH = Path(__file__).with_name("sdk_interop_known.json")
PROJECT = "demo-sdk-interop"

# Keep this ordered inventory independent of the runner so common omissions fail.
SCENARIOS = {
    "firestore_webchannel_listen_long_polling": "webchannel-listen-lp",
    "firestore_webchannel_listen_streaming": "webchannel-listen-stream",
    "firestore_webchannel_write_and_txn": "webchannel-write",
    "firestore_node_values_and_ordering": "grpc-admin",
    "firestore_node_lite_rest": "rest-lite",
    "firestore_node_transactions": "grpc-admin",
    "firestore_node_listen": "grpc-web-node",
    "rtdb_ws_crud_and_query": "websocket-v5",
    "rtdb_ws_listen_and_transaction": "websocket-v5",
    "rtdb_ws_ondisconnect": "websocket-v5",
    "rtdb_long_polling_browser": "rtdb-long-polling",
    "rtdb_sse_browser": "rtdb-sse",
    "rtdb_admin_sdk": "websocket-admin",
    "auth_client_signup_signin_errors": "http-auth-client",
    "auth_client_token_refresh_and_profile": "http-auth-client",
    "auth_admin_lifecycle_and_verify": "http-auth-admin",
    "storage_client_and_admin": "http-storage",
}
FIXTURE_CHECKS = {
    "firestore_node_values_and_ordering": 2,
    "auth_client_signup_signin_errors": 6,
    "storage_client_and_admin": 3,
}

FIRESTORE_RULES = """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /{document=**} {
      allow read, write: if true;
    }
  }
}
"""

STORAGE_RULES = """rules_version = '2';
service firebase.storage {
  match /b/{bucket}/o {
    match /conf_public/{allPaths=**} {
      allow read, write: if true;
    }
    match /conf_closed/{allPaths=**} {
      allow read, write: if false;
    }
    match /{allPaths=**} {
      allow read, write: if false;
    }
  }
}
"""


def write_emulator_config(tmp_dir: Path) -> Path:
    (tmp_dir / "firestore.rules").write_text(FIRESTORE_RULES, encoding="utf-8")
    (tmp_dir / "storage.rules").write_text(STORAGE_RULES, encoding="utf-8")
    cfg = {
        "firestore": {"rules": "firestore.rules"},
        "storage": {"rules": "storage.rules"},
        "emulators": {
            "firestore": {"port": 0},
            "auth": {"port": 0},
            "storage": {"port": 0},
            "database": {"port": 0},
            "hub": {"port": 0},
            "ui": {"enabled": False},
        },
    }
    cfg_path = tmp_dir / "firebase.json"
    cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    return cfg_path


def run_side(binary: str, conformance_dir: Path, only: str | None) -> list[dict]:
    with tempfile.TemporaryDirectory(prefix="sdk-interop-") as td:
        tmp_dir = Path(td)
        cfg_path = write_emulator_config(tmp_dir)
        cmd = [
            binary,
            "exec",
            "--no-config-discovery",
            "--firebase-json",
            str(cfg_path),
            "--project",
            PROJECT,
            "--only",
            "firestore,auth,storage,database",
            "--firestore-port",
            "0",
            "--auth-port",
            "0",
            "--storage-port",
            "0",
            "--database-port",
            "0",
            "--hub-port",
            "0",
            "--ui-port",
            "0",
            "--logging-port",
            "0",
            "--log-verbosity",
            "silent",
            "--",
            "node",
            str(RUNNER),
            "--conformance-dir",
            str(conformance_dir),
        ]
        if only:
            cmd.extend(["--only", only])
        env = dict(os.environ)
        # Ensure no stale emulator env vars leak into exec
        for k in (
            "FIRESTORE_EMULATOR_HOST",
            "FIREBASE_AUTH_EMULATOR_HOST",
            "FIREBASE_STORAGE_EMULATOR_HOST",
            "FIREBASE_DATABASE_EMULATOR_HOST",
            "FIREBASE_EMULATOR_HUB",
        ):
            env.pop(k, None)
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300, env=env)
    if proc.returncode != 0:
        sys.exit(
            f"sdk-interop runner failed against {binary} (exit {proc.returncode}):\n"
            f"--- stderr ---\n{proc.stderr}\n--- stdout ---\n{proc.stdout}"
        )
    rows = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        if not line.startswith("{"):
            continue
        rows.append(json.loads(line))
    if not rows:
        sys.exit(f"sdk-interop runner produced no JSON rows against {binary}:\n{proc.stderr}")
    return rows


def fixture_step_value(fixture_path: Path, step_id: str):
    data = json.loads(fixture_path.read_text(encoding="utf-8"))
    for step in data.get("steps", []):
        if step.get("id") == step_id:
            return step.get("value")
    raise KeyError(f"step {step_id!r} not found in {fixture_path}")


def check_official_fixtures(native_by_name: dict[str, dict], conformance_dir: Path) -> tuple[int, list[str]]:
    fixtures_dir = conformance_dir / "fixtures"
    checks = 0
    errors = []

    # 1. Firestore type ordering & value round-trip vs official emulator fixture
    if "firestore_node_values_and_ordering" in native_by_name and native_by_name["firestore_node_values_and_ordering"]["ok"]:
        fs_fix = fixtures_dir / "firestore" / "values-and-ordering.json"
        if not fs_fix.is_file():
            errors.append(f"missing official fixture: {fs_fix}")
        else:
            expected_order = fixture_step_value(fs_fix, "type-ordering")
            actual_order = native_by_name["firestore_node_values_and_ordering"]["result"]["typeOrdering"]
            checks += 1
            if actual_order != expected_order:
                errors.append(f"official fixture firestore/values-and-ordering#type-ordering: got {actual_order}, want {expected_order}")

            expected_transforms = fixture_step_value(fs_fix, "server-transforms")
            actual_transforms = native_by_name["firestore_node_values_and_ordering"]["result"]["transforms"]
            checks += 1
            if actual_transforms["n"] != expected_transforms["n"] or actual_transforms["tags"] != expected_transforms["tags"] or not actual_transforms["hasTimestamp"]:
                errors.append(f"official fixture firestore/values-and-ordering#server-transforms: got {actual_transforms}")

    # 2. Auth sign-up / sign-in error codes & JWT shape vs official emulator fixture
    if "auth_client_signup_signin_errors" in native_by_name and native_by_name["auth_client_signup_signin_errors"]["ok"]:
        auth_fix = fixtures_dir / "auth" / "sign-up-and-sign-in-errors.json"
        if not auth_fix.is_file():
            errors.append(f"missing official fixture: {auth_fix}")
        else:
            res = native_by_name["auth_client_signup_signin_errors"]["result"]
            mapping = [
                ("dupCode", "sign-up-with-an-email-already-in-use"),
                ("weakCode", "sign-up-with-a-weak-password"),
                ("badEmailCode", "sign-up-with-a-malformed-email"),
            ]
            for field, step_id in mapping:
                want_code = fixture_step_value(auth_fix, step_id)["code"]
                checks += 1
                if res[field] != want_code:
                    errors.append(f"official fixture auth/sign-up-and-sign-in-errors#{step_id}: got {res[field]!r}, want {want_code!r}")
            # Under default improvedEmailPrivacy=true (production behavior), both wrong-password and
            # unknown-user return auth/invalid-credential (conformance/fixtures/auth was recorded with
            # improvedEmailPrivacy=false in baseline emulator mode).
            for field in ("wrongPassCode", "unknownCode"):
                checks += 1
                if res[field] != "auth/invalid-credential":
                    errors.append(f"auth default email enumeration protection ({field}): got {res[field]!r}, want 'auth/invalid-credential'")

            want_tok = fixture_step_value(auth_fix, "sign-in-succeeds-and-mints-an-id-token")
            got_tok = res["tokenShape"]
            checks += 1
            if (
                got_tok["headerAlg"] != want_tok["headerAlg"]
                or got_tok["claimKeys"] != want_tok["claimKeys"]
                or got_tok["firebaseSignInProvider"] != want_tok["firebaseSignInProvider"]
            ):
                errors.append(f"official fixture auth tokenShape mismatch: got {got_tok}, want alg={want_tok['headerAlg']} keys={want_tok['claimKeys']}")

    # 3. Storage client protocol & Rules denials vs official emulator fixture
    if "storage_client_and_admin" in native_by_name and native_by_name["storage_client_and_admin"]["ok"]:
        st_fix = fixtures_dir / "storage" / "client-protocol-and-rules.json"
        if not st_fix.is_file():
            errors.append(f"missing official fixture: {st_fix}")
        else:
            client = native_by_name["storage_client_and_admin"]["result"]["client"]
            st_checks = [
                ("deniedWriteCode", "upload-into-a-rules-closed-path-is-denied"),
                ("deniedReadCode", "read-a-rules-closed-object-is-denied"),
                ("deletedReadCode", "delete-and-then-read"),
            ]
            for field, step_id in st_checks:
                want_code = fixture_step_value(st_fix, step_id)["code"]
                checks += 1
                if client[field] != want_code:
                    errors.append(f"official fixture storage/client-protocol-and-rules#{step_id}: got {client[field]!r}, want {want_code!r}")

    expected = sum(FIXTURE_CHECKS.get(name, 0) for name in native_by_name)
    if checks != expected:
        errors.append(f"ran {checks} official-fixture checks, expected {expected}")
    return checks, errors


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("native_cli", help="Path to C build/femu_cli")
    ap.add_argument("reference_cli", help="Path to Rust fireemu reference binary")
    ap.add_argument("--only", help="Comma-separated scenario names to run")
    args = ap.parse_args()

    if os.path.samefile(args.native_cli, args.reference_cli) or filecmp.cmp(args.native_cli, args.reference_cli, shallow=False):
        ap.error("the reference executable must be independent of the native CLI")

    selected = set(args.only.split(",")) if args.only is not None else set(SCENARIOS)
    unknown = selected.difference(SCENARIOS)
    if unknown:
        ap.error(f"unknown SDK scenarios: {sorted(unknown)}")
    expected = [(name, transport) for name, transport in SCENARIOS.items() if name in selected]

    if not os.environ.get("FEMU_REFERENCE_REPO"):
        ap.error("set FEMU_REFERENCE_REPO to the reference source directory")
    ref_repo = Path(os.environ["FEMU_REFERENCE_REPO"])
    conformance_dir = ref_repo / "conformance"
    if not (conformance_dir / "node_modules" / "firebase").is_dir():
        sys.exit(f"Missing firebase SDK in {conformance_dir / 'node_modules'}")

    native = run_side(args.native_cli, conformance_dir, args.only)
    ref = run_side(args.reference_cli, conformance_dir, args.only)

    for side, rows in (("native", native), ("reference", ref)):
        actual = [(row["name"], row["transport"]) for row in rows]
        if actual != expected:
            sys.exit(f"{side} SDK scenario inventory mismatch: got {actual}, expected {expected}")

    known = json.loads(KNOWN_PATH.read_text(encoding="utf-8"))
    if args.only:
        known = {k: v for k, v in known.items() if k in selected}

    failures = 0
    pinned_count = 0
    for n, r in zip(native, ref):
        name = n["name"]
        both_ok = bool(n.get("ok")) and bool(r.get("ok"))
        same = n.get("ok") == r.get("ok") and n.get("result") == r.get("result") and n.get("error") == r.get("error")

        # Transport assertions for browser WebChannel / RTDB long-polling
        transport_ok = True
        if name.startswith("firestore_webchannel_listen_") and n.get("ok"):
            if not n["result"].get("hasListenChannel"):
                transport_ok = False
        if name == "firestore_webchannel_write_and_txn" and n.get("ok"):
            if not n["result"].get("hasWriteChannel"):
                transport_ok = False
        if name == "rtdb_long_polling_browser" and n.get("ok"):
            if not n["result"].get("usedLongPolling"):
                transport_ok = False

        if not same or not both_ok or not transport_ok:
            pin = known.pop(name, None)
            if (
                pin
                and pin.get("reason", "").strip()
                and pin.get("native") == {"ok": n.get("ok"), "result": n.get("result"), "error": n.get("error")}
                and pin.get("reference") == {"ok": r.get("ok"), "result": r.get("result"), "error": r.get("error")}
            ):
                pinned_count += 1
                print(f"PIN DIFF {name:40} [{n['transport']}] ({pin['reason']})")
            else:
                failures += 1
                status_tag = "BAD" if (not both_ok or not transport_ok) else "ok "
                print(f"{status_tag} DIFF {name:40} [{n['transport']}]")
                print(f"      native:    ok={n.get('ok')} err={n.get('error')} res={json.dumps(n.get('result'))[:240]}")
                print(f"      reference: ok={r.get('ok')} err={r.get('error')} res={json.dumps(r.get('result'))[:240]}")
        else:
            if name in known:
                # Stale pin will be reported below
                pass
            print(f"ok  same {name:40} [{n['transport']}]")

    if known:
        print(f"stale pinned differences: {sorted(known)}")
        failures += len(known)

    native_by_name = {n["name"]: n for n in native}
    fixture_checks, fixture_errors = check_official_fixtures(native_by_name, conformance_dir)
    for err in fixture_errors:
        print(f"FIXTURE MISMATCH: {err}")
        failures += 1

    print(
        f"sdk-interop: {len(native)} scenarios ({fixture_checks} official-fixture checks), "
        f"{pinned_count} pinned differences, {failures} failures"
    )
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
