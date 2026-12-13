#!/usr/bin/env python3
"""Differential test for firestore.enforceLimits config, config show, and Standard query limits against Rust 0.79.3."""

from __future__ import annotations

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
TABLE = ROOT / "verification/pict/firestore-enforce-limits.tsv"
PROJECT = "demo-fs-limits"


def wait_ready(ready_path: Path, proc: subprocess.Popen, label: str) -> dict:
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        if ready_path.is_file():
            return json.loads(ready_path.read_text())
        if proc.poll() is not None:
            raise AssertionError(f"{label} exited early ({proc.returncode})")
        time.sleep(0.05)
    raise AssertionError(f"{label} timed out")


def http_json(port: int, method: str, path: str, body: dict) -> tuple[int, object]:
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=data,
        method=method,
        headers={"Content-Type": "application/json", "Authorization": "Bearer owner"},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8")
        try:
            return err.code, json.loads(raw)
        except json.JSONDecodeError:
            return err.code, raw


def make_query(kind: str) -> dict:
    if kind == "not_in_11":
        return {
            "structuredQuery": {
                "from": [{"collectionId": "items"}],
                "where": {
                    "fieldFilter": {
                        "field": {"fieldPath": "k"},
                        "op": "NOT_IN",
                        "value": {"arrayValue": {"values": [{"integerValue": str(i)} for i in range(11)]}},
                    }
                },
            }
        }
    if kind == "ineq_11":
        return {
            "structuredQuery": {
                "from": [{"collectionId": "items"}],
                "where": {
                    "compositeFilter": {
                        "op": "AND",
                        "filters": [
                            {
                                "fieldFilter": {
                                    "field": {"fieldPath": f"f{i:02d}"},
                                    "op": "GREATER_THAN",
                                    "value": {"integerValue": "0"},
                                }
                            }
                            for i in range(11)
                        ],
                    }
                },
            }
        }
    if kind == "components_101":
        return {
            "structuredQuery": {
                "from": [{"collectionId": "items"}],
                "where": {
                    "compositeFilter": {
                        "op": "AND",
                        "filters": [
                            {
                                "fieldFilter": {
                                    "field": {"fieldPath": f"c{i:03d}"},
                                    "op": "EQUAL",
                                    "value": {"integerValue": "1"},
                                }
                            }
                            for i in range(101)
                        ],
                    }
                },
            }
        }
    if kind == "disjunctions_31":
        return {
            "structuredQuery": {
                "from": [{"collectionId": "items"}],
                "where": {
                    "fieldFilter": {
                        "field": {"fieldPath": "k"},
                        "op": "IN",
                        "value": {"arrayValue": {"values": [{"integerValue": str(i)} for i in range(31)]}},
                    }
                },
            }
        }
    if kind == "array_contains_combo":
        return {
            "structuredQuery": {
                "from": [{"collectionId": "items"}],
                "where": {
                    "compositeFilter": {
                        "op": "AND",
                        "filters": [
                            {
                                "fieldFilter": {
                                    "field": {"fieldPath": "tags"},
                                    "op": "ARRAY_CONTAINS",
                                    "value": {"stringValue": "a"},
                                }
                            },
                            {
                                "fieldFilter": {
                                    "field": {"fieldPath": "tags"},
                                    "op": "ARRAY_CONTAINS_ANY",
                                    "value": {"arrayValue": {"values": [{"stringValue": "b"}]}},
                                }
                            },
                        ],
                    }
                },
            }
        }
    raise ValueError(kind)


def check_errors(native: Path, reference: Path, root: Path) -> None:
    cases = [
        ("str", "false"),
        ("int", 1),
        ("null", None),
        ("arr", []),
        ("obj", {}),
    ]
    for name, val in cases:
        cfg_path = root / f"err-{name}.json"
        cfg_path.write_text(json.dumps({"schemaVersion": 1, "profile": "strict", "firestore": {"enforceLimits": val}}))
        nat = subprocess.run([str(native), "config", "show", "--config", str(cfg_path), "--json", "--only", "firestore"], capture_output=True, text=True)
        ref = subprocess.run([str(reference), "config", "show", "--config", str(cfg_path), "--json", "--only", "firestore"], capture_output=True, text=True)
        assert nat.returncode != 0 and ref.returncode != 0, (name, nat.returncode, ref.returncode)
        assert nat.stderr.strip().splitlines()[-1] == ref.stderr.strip().splitlines()[-1], (name, "\nNATIVE:", nat.stderr, "\nRUST:", ref.stderr)


def normalize_reply(status: int, body: object) -> tuple[int, str | None]:
    if status == 200:
        return 200, None
    if isinstance(body, list) and body and isinstance(body[0], dict) and "error" in body[0]:
        return status, body[0]["error"].get("message")
    if isinstance(body, dict) and "error" in body:
        return status, body["error"].get("message")
    return status, str(body)


def probe_combo(binary: Path, profile: str, enforce: str, kinds: list[str], workdir: Path) -> dict:
    workdir.mkdir()
    cfg: dict = {"schemaVersion": 1, "profile": profile}
    if enforce == "true":
        cfg["firestore"] = {"enforceLimits": True}
    elif enforce == "false":
        cfg["firestore"] = {"enforceLimits": False}
    cfg_path = workdir / "fireemu.json"
    cfg_path.write_text(json.dumps(cfg))

    show = subprocess.run([str(binary), "config", "show", "--config", str(cfg_path), "--json", "--only", "firestore"], capture_output=True, text=True)
    assert show.returncode == 0, (binary.name, profile, enforce, show.stderr)
    shown = {
        r["key"]: (r["value"], r["source"])
        for r in json.loads(show.stdout)
        if r["key"] == "firestore.enforceLimits"
    }

    ready = workdir / "ready.json"
    log = workdir / "daemon.log"
    args = [
        str(binary), "up", "--only", "firestore", "--project", PROJECT,
        "--config", str(cfg_path), "--owner-stdin", "--ready-file", str(ready),
        "--http-port", "0", "--firestore-port", "0",
    ]
    out: dict = {"shown": shown, "queries": {}}
    with log.open("w") as stream:
        proc = subprocess.Popen(args, cwd=workdir, stdin=subprocess.PIPE, stdout=stream, stderr=stream)
        try:
            info = wait_ready(ready, proc, f"{binary.name} {profile}/{enforce}")
            port = int(info["environment"]["FIRESTORE_EMULATOR_HOST"].rpartition(":")[2])
            for kind in kinds:
                st, body = http_json(port, "POST", f"/v1/projects/{PROJECT}/databases/(default)/documents:runQuery", make_query(kind))
                out["queries"][kind] = normalize_reply(st, body)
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
    return out


def main() -> None:
    native = Path(sys.argv[1]).resolve()
    reference = Path(sys.argv[2]).resolve()
    with tempfile.TemporaryDirectory(prefix="fs-enforce-limits-") as tmp:
        root = Path(tmp)
        check_errors(native, reference, root)
        with TABLE.open() as handle:
            rows = list(csv.DictReader(handle, delimiter="\t"))
        grouped: dict[tuple[str, str], list[str]] = {}
        for row in rows:
            grouped.setdefault((row["Profile"], row["EnforceLimits"]), []).append(row["QueryKind"])
        for idx, ((profile, enforce), kinds) in enumerate(grouped.items()):
            got = probe_combo(native, profile, enforce, kinds, root / f"native-{idx}")
            want = probe_combo(reference, profile, enforce, kinds, root / f"rust-{idx}")
            assert got == want, ((profile, enforce, kinds), "\nNATIVE:", got, "\nRUST:", want)
        print(f"firestore.enforceLimits (5 error cases) and {len(rows)} PICT rows matched Rust")


if __name__ == "__main__":
    main()
