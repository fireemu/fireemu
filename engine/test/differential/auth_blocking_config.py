#!/usr/bin/env python3
"""Differential test for auth.forwardInboundCredentials and auth.blockingFunctions against Rust."""

from __future__ import annotations

import csv
import json
import os
import subprocess
import sys
import tempfile

PICT_PATH = os.path.join(
    os.path.dirname(__file__), "..", "..", "verification", "pict", "auth-blocking-config.tsv"
)

ERROR_CASES = [
    ("global_non_bool", {"auth": {"forwardInboundCredentials": "yes"}}),
    ("blocking_non_obj", {"auth": {"blockingFunctions": []}}),
    ("blocking_unknown", {"auth": {"blockingFunctions": {"extra": 1}}}),
    ("triggers_non_obj", {"auth": {"blockingFunctions": {"triggers": []}}}),
    ("triggers_unknown", {"auth": {"blockingFunctions": {"triggers": {"beforeSendEmail": None}}}}),
    ("bc_non_obj", {"auth": {"blockingFunctions": {"triggers": {"beforeCreate": "fn"}}}}),
    ("bc_unknown", {"auth": {"blockingFunctions": {"triggers": {"beforeCreate": {"function": "f", "extra": 1}}}}}),
    ("bc_empty_fn", {"auth": {"blockingFunctions": {"triggers": {"beforeCreate": {"function": ""}}}}}),
    ("bc_missing_fn", {"auth": {"blockingFunctions": {"triggers": {"beforeCreate": {"region": "us-central1"}}}}}),
    ("bc_empty_region", {"auth": {"blockingFunctions": {"triggers": {"beforeCreate": {"function": "f", "region": ""}}}}}),
    ("bsi_non_str_region", {"auth": {"blockingFunctions": {"triggers": {"beforeSignIn": {"function": "f", "region": 1}}}}}),
    ("fwd_non_obj", {"auth": {"blockingFunctions": {"forwardInboundCredentials": True}}}),
    ("fwd_unknown", {"auth": {"blockingFunctions": {"forwardInboundCredentials": {"extra": True}}}}),
    ("fwd_id_non_bool", {"auth": {"blockingFunctions": {"forwardInboundCredentials": {"idToken": "yes"}}}}),
    ("fwd_acc_non_bool", {"auth": {"blockingFunctions": {"forwardInboundCredentials": {"accessToken": 1}}}}),
    ("fwd_ref_non_bool", {"auth": {"blockingFunctions": {"forwardInboundCredentials": {"refreshToken": None}}}}),
    (
        "fwd_enabled_while_global_false",
        {"auth": {"forwardInboundCredentials": False, "blockingFunctions": {"forwardInboundCredentials": {"idToken": True}}}},
    ),
    (
        "fwd_enabled_while_global_omit",
        {"auth": {"blockingFunctions": {"forwardInboundCredentials": {"accessToken": True}}}},
    ),
]


def run_show(binary: str, cfg: dict) -> tuple[int, dict | None, str]:
    body = {"schemaVersion": 1, **cfg}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(body, f)
        path = f.name
    try:
        proc = subprocess.run(
            [binary, "config", "show", "--config", path, "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            return proc.returncode, None, proc.stderr.strip()
        rows = json.loads(proc.stdout)
        picked = {
            r["key"]: (r["value"], r["source"])
            for r in rows
            if r["key"] in ("auth.forwardInboundCredentials", "auth.blockingFunctions")
        }
        return 0, picked, ""
    finally:
        os.unlink(path)


def run_up_no_functions(binary: str, cfg: dict, only: str = "auth") -> tuple[int, str]:
    body = {"schemaVersion": 1, **cfg}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(body, f)
        path = f.name
    try:
        proc = subprocess.run(
            [binary, "up", "--config", path, "--only", only, "--project", "demo-test"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        return proc.returncode, proc.stderr.strip()
    finally:
        os.unlink(path)


def build_cfg(row: dict[str, str]) -> dict:
    auth: dict = {}
    if row["GlobalForward"] == "false":
        auth["forwardInboundCredentials"] = False
    elif row["GlobalForward"] == "true":
        auth["forwardInboundCredentials"] = True

    shape = row["BlockingShape"]
    if shape == "empty":
        auth["blockingFunctions"] = {}
    elif shape == "triggers_only":
        auth["blockingFunctions"] = {
            "triggers": {
                "beforeCreate": {"function": "onCreate"},
                "beforeSignIn": None,
            }
        }
    elif shape == "forward_false":
        auth["blockingFunctions"] = {
            "forwardInboundCredentials": {"idToken": False}
        }
    elif shape == "forward_id_token":
        auth["blockingFunctions"] = {
            "forwardInboundCredentials": {"idToken": True, "refreshToken": True}
        }
    elif shape == "full":
        auth["blockingFunctions"] = {
            "triggers": {
                "beforeCreate": {"function": "onCreate", "region": "europe-west1"},
                "beforeSignIn": {"function": "onSignIn"},
            },
            "forwardInboundCredentials": {
                "idToken": True,
                "accessToken": True,
                "refreshToken": False,
            },
        }
    return {"profile": row["Profile"], "auth": auth}


def main() -> None:
    native_bin, rust_bin = sys.argv[1], sys.argv[2]

    for name, cfg in ERROR_CASES:
        nrc, nval, nerr = run_show(native_bin, cfg)
        rrc, rval, rerr = run_show(rust_bin, cfg)
        assert nrc != 0 and rrc != 0, (name, nrc, nval, nerr, rrc, rval, rerr)

    # Startup without a Functions runtime must refuse auth.blockingFunctions (for both --only auth and --only firestore).
    no_fn_cfg = {"profile": "strict", "auth": {"blockingFunctions": {}}}
    for only in ("auth", "firestore"):
        nrc, nerr = run_up_no_functions(native_bin, no_fn_cfg, only=only)
        rrc, rerr = run_up_no_functions(rust_bin, no_fn_cfg, only=only)
        assert nrc != 0 and rrc != 0, (only, nrc, nerr, rrc, rerr)
        assert "auth.blockingFunctions requires a running Functions runtime" in nerr, (only, nerr)
        assert "auth.blockingFunctions requires a running Functions runtime" in rerr, (only, rerr)

    with open(PICT_PATH, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    assert rows, "empty PICT table"

    for row in rows:
        cfg = build_cfg(row)
        nrc, nval, nerr = run_show(native_bin, cfg)
        rrc, rval, rerr = run_show(rust_bin, cfg)
        assert nrc == 0 and rrc == 0, (row, nrc, nerr, rrc, rerr)
        assert nval == rval, (row, "\nNATIVE:", nval, "\nRUST:", rval)

    print(f"auth.forwardInboundCredentials/blockingFunctions ({len(ERROR_CASES)} error cases + startup check) and {len(rows)} PICT rows matched Rust")


if __name__ == "__main__":
    main()
