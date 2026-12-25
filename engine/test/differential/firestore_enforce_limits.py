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
        ("str", {"profile": "strict", "firestore": {"enforceLimits": "false"}}),
        ("int", {"profile": "strict", "firestore": {"enforceLimits": 1}}),
        ("null", {"profile": "strict", "firestore": {"enforceLimits": None}}),
        ("arr", {"profile": "strict", "firestore": {"enforceLimits": []}}),
        ("obj", {"profile": "strict", "firestore": {"enforceLimits": {}}}),
        ("order_missing_idx", {"profile": "emulator", "firestore": {"missingIndexes": "refuse", "enforceLimits": "yes"}}),
    ]
    for name, body in cases:
        cfg_path = root / f"err-{name}.json"
        cfg_path.write_text(json.dumps({"schemaVersion": 1, **body}))
        nat = subprocess.run([str(native), "config", "show", "--config", str(cfg_path), "--json", "--only", "firestore"], capture_output=True, text=True)
        ref = subprocess.run([str(reference), "config", "show", "--config", str(cfg_path), "--json", "--only", "firestore"], capture_output=True, text=True)
        assert nat.returncode != 0 and ref.returncode != 0, (name, nat.returncode, ref.returncode)
        assert nat.stderr.strip().splitlines()[-1] == ref.stderr.strip().splitlines()[-1], (name, "\nNATIVE:", nat.stderr, "\nRUST:", ref.stderr)


def check_edge_cases(native: Path, reference: Path, root: Path) -> None:
    def run_edge(binary: Path, edition: str, workdir: Path) -> dict:
        workdir.mkdir()
        cfg = {"schemaVersion": 1, "profile": "strict", "firestore": {"edition": edition}}
        cfg_path = workdir / "fireemu.json"
        cfg_path.write_text(json.dumps(cfg))
        ready = workdir / "ready.json"
        log = workdir / "daemon.log"
        args = [
            str(binary), "up", "--only", "firestore", "--project", PROJECT,
            "--config", str(cfg_path), "--owner-stdin", "--ready-file", str(ready),
            "--http-port", "0", "--firestore-port", "0",
        ]
        res: dict = {}
        with log.open("w") as stream:
            proc = subprocess.Popen(args, cwd=workdir, stdin=subprocess.PIPE, stdout=stream, stderr=stream)
            try:
                info = wait_ready(ready, proc, f"{binary.name} edge/{edition}")
                port = int(info["environment"]["FIRESTORE_EMULATOR_HOST"].rpartition(":")[2])
                rq = f"/v1/projects/{PROJECT}/databases/(default)/documents:runQuery"
                raq = f"/v1/projects/{PROJECT}/databases/(default)/documents:runAggregationQuery"

                # 1. DNF product: IN(26) AND 3 eqs = 104 filter components
                q_dnf = {
                    "structuredQuery": {
                        "from": [{"collectionId": "items"}],
                        "where": {
                            "compositeFilter": {
                                "op": "AND",
                                "filters": [
                                    {"fieldFilter": {"field": {"fieldPath": "k"}, "op": "IN", "value": {"arrayValue": {"values": [{"integerValue": str(i)} for i in range(26)]}}}},
                                    {"fieldFilter": {"field": {"fieldPath": "a"}, "op": "EQUAL", "value": {"integerValue": "1"}}},
                                    {"fieldFilter": {"field": {"fieldPath": "b"}, "op": "EQUAL", "value": {"integerValue": "2"}}},
                                    {"fieldFilter": {"field": {"fieldPath": "c"}, "op": "EQUAL", "value": {"integerValue": "3"}}},
                                ],
                            }
                        },
                    }
                }
                res["dnf_product_104"] = normalize_reply(*http_json(port, "POST", rq, q_dnf))

                # 2. 101 duplicate equalities -> deduped to 1
                q_dup = {
                    "structuredQuery": {
                        "from": [{"collectionId": "items"}],
                        "where": {
                            "compositeFilter": {
                                "op": "AND",
                                "filters": [
                                    {"fieldFilter": {"field": {"fieldPath": "x"}, "op": "EQUAL", "value": {"integerValue": "1"}}}
                                    for _ in range(101)
                                ],
                            }
                        },
                    }
                }
                res["dup_101"] = normalize_reply(*http_json(port, "POST", rq, q_dup))

                # 3. SUM aggregation with 100 distinct equalities and no explicit order -> 100 components (accepted)
                q_agg = {
                    "structuredAggregationQuery": {
                        "structuredQuery": {
                            "from": [{"collectionId": "items"}],
                            "where": {
                                "compositeFilter": {
                                    "op": "AND",
                                    "filters": [
                                        {"fieldFilter": {"field": {"fieldPath": f"f{i}"}, "op": "EQUAL", "value": {"integerValue": "1"}}}
                                        for i in range(100)
                                    ],
                                }
                            },
                        },
                        "aggregations": [{"alias": "total", "sum": {"field": {"fieldPath": "amount"}}}],
                    }
                }
                res["agg_100_sum"] = normalize_reply(*http_json(port, "POST", raq, q_agg))

                # 4. OR(AC, ACA) AND x==1 (disjoint branches -> allowed) vs AND(OR(AC, a==1), OR(ACA, b==2)) (same branch -> refused)
                q_or_ac_aca = {
                    "structuredQuery": {
                        "from": [{"collectionId": "items"}],
                        "where": {
                            "compositeFilter": {
                                "op": "AND",
                                "filters": [
                                    {
                                        "compositeFilter": {
                                            "op": "OR",
                                            "filters": [
                                                {"fieldFilter": {"field": {"fieldPath": "tags"}, "op": "ARRAY_CONTAINS", "value": {"stringValue": "a"}}},
                                                {"fieldFilter": {"field": {"fieldPath": "tags"}, "op": "ARRAY_CONTAINS_ANY", "value": {"arrayValue": {"values": [{"stringValue": "b"}]}}}},
                                            ],
                                        }
                                    },
                                    {"fieldFilter": {"field": {"fieldPath": "x"}, "op": "EQUAL", "value": {"integerValue": "1"}}},
                                ],
                            }
                        },
                    }
                }
                res["or_ac_aca_and_x"] = normalize_reply(*http_json(port, "POST", rq, q_or_ac_aca))

                q_cross_ac_aca = {
                    "structuredQuery": {
                        "from": [{"collectionId": "items"}],
                        "where": {
                            "compositeFilter": {
                                "op": "AND",
                                "filters": [
                                    {
                                        "compositeFilter": {
                                            "op": "OR",
                                            "filters": [
                                                {"fieldFilter": {"field": {"fieldPath": "tags"}, "op": "ARRAY_CONTAINS", "value": {"stringValue": "a"}}},
                                                {"fieldFilter": {"field": {"fieldPath": "a"}, "op": "EQUAL", "value": {"integerValue": "1"}}},
                                            ],
                                        }
                                    },
                                    {
                                        "compositeFilter": {
                                            "op": "OR",
                                            "filters": [
                                                {"fieldFilter": {"field": {"fieldPath": "tags"}, "op": "ARRAY_CONTAINS_ANY", "value": {"arrayValue": {"values": [{"stringValue": "b"}]}}}},
                                                {"fieldFilter": {"field": {"fieldPath": "b"}, "op": "EQUAL", "value": {"integerValue": "2"}}},
                                            ],
                                        }
                                    },
                                ],
                            }
                        },
                    }
                }
                res["cross_ac_aca"] = normalize_reply(*http_json(port, "POST", rq, q_cross_ac_aca))

                # 5. Cursor arity error before NOT_IN(11)
                q_cursor = {
                    "structuredQuery": {
                        "from": [{"collectionId": "items"}],
                        "where": {
                            "fieldFilter": {
                                "field": {"fieldPath": "x"},
                                "op": "NOT_IN",
                                "value": {"arrayValue": {"values": [{"integerValue": str(i)} for i in range(11)]}},
                            }
                        },
                        "startAt": {"values": [{"integerValue": "1"}], "before": True},
                    }
                }
                res["cursor_before_not_in"] = normalize_reply(*http_json(port, "POST", rq, q_cursor))

                # 6. Backticked simple inequality field path normalized in error message
                q_bt = {
                    "structuredQuery": {
                        "from": [{"collectionId": "items"}],
                        "where": {
                            "compositeFilter": {
                                "op": "AND",
                                "filters": [
                                    {"fieldFilter": {"field": {"fieldPath": "`f00`" if i == 0 else f"f{i:02d}"}, "op": "GREATER_THAN", "value": {"integerValue": "0"}}}
                                    for i in range(11)
                                ],
                            }
                        },
                    }
                }
                res["backtick_ineq"] = normalize_reply(*http_json(port, "POST", rq, q_bt))

                # 7. IN(31) (refused on Standard, accepted on Enterprise)
                q_in31 = {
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
                res["in_31"] = normalize_reply(*http_json(port, "POST", rq, q_in31))

                # 8. >4096 disjunctions (refused on ALL editions including Enterprise)
                q_4097 = {
                    "structuredQuery": {
                        "from": [{"collectionId": "items"}],
                        "where": {
                            "compositeFilter": {
                                "op": "AND",
                                "filters": [
                                    {"fieldFilter": {"field": {"fieldPath": f"k{j}"}, "op": "IN", "value": {"arrayValue": {"values": [{"integerValue": str(i)} for i in range(16)]}}}}
                                    for j in range(4)
                                ],
                            }
                        },
                    }
                }
                res["dnf_65536"] = normalize_reply(*http_json(port, "POST", rq, q_4097))

                # 9. Signed zero dedup: 29 positive ints + Double(+0.0) + Double(-0.0) -> 30 disjunctions (accepted)
                q_zero = {
                    "structuredQuery": {
                        "from": [{"collectionId": "items"}],
                        "where": {
                            "compositeFilter": {
                                "op": "OR",
                                "filters": [
                                    {"fieldFilter": {"field": {"fieldPath": "x"}, "op": "EQUAL", "value": {"integerValue": str(i + 1)}}}
                                    for i in range(29)
                                ] + [
                                    {"fieldFilter": {"field": {"fieldPath": "x"}, "op": "EQUAL", "value": {"doubleValue": 0.0}}},
                                    {"fieldFilter": {"field": {"fieldPath": "x"}, "op": "EQUAL", "value": {"doubleValue": -0.0}}},
                                ],
                            }
                        },
                    }
                }
                res["signed_zero_30"] = normalize_reply(*http_json(port, "POST", rq, q_zero))

                # 10. Key equality with other inequality field -> Standard structural error before limits
                q_key_eq = {
                    "structuredQuery": {
                        "from": [{"collectionId": "items"}],
                        "where": {
                            "compositeFilter": {
                                "op": "AND",
                                "filters": [
                                    {"fieldFilter": {"field": {"fieldPath": "__name__"}, "op": "EQUAL", "value": {"referenceValue": f"projects/{PROJECT}/databases/(default)/documents/items/doc1"}}},
                                    {"fieldFilter": {"field": {"fieldPath": "a"}, "op": "GREATER_THAN", "value": {"integerValue": "1"}}},
                                ],
                            }
                        },
                    }
                }
                res["key_eq_other_ineq"] = normalize_reply(*http_json(port, "POST", rq, q_key_eq))

                # 11. Read-write transaction SUM with 100 distinct equalities -> succeeds and commits
                st_bt, bt_body = http_json(port, "POST", f"/v1/projects/{PROJECT}/databases/(default)/documents:beginTransaction", {"options": {"readWrite": {}}})
                assert st_bt == 200 and "transaction" in bt_body, (binary.name, st_bt, bt_body)
                q_agg_tx = dict(q_agg)
                q_agg_tx["transaction"] = bt_body["transaction"]
                res["agg_100_sum_rw_tx"] = normalize_reply(*http_json(port, "POST", raq, q_agg_tx))
                res["agg_100_sum_rw_commit"] = normalize_reply(*http_json(port, "POST", f"/v1/projects/{PROJECT}/databases/(default)/documents:commit", {"transaction": bt_body["transaction"], "writes": []}))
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
        return res

    for edition in ("standard", "enterprise"):
        got = run_edge(native, edition, root / f"edge-native-{edition}")
        want = run_edge(reference, edition, root / f"edge-rust-{edition}")
        assert got == want, (edition, "\nNATIVE:", got, "\nRUST:", want)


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
        check_edge_cases(native, reference, root)
        with TABLE.open() as handle:
            rows = list(csv.DictReader(handle, delimiter="\t"))
        grouped: dict[tuple[str, str], list[str]] = {}
        for row in rows:
            grouped.setdefault((row["Profile"], row["EnforceLimits"]), []).append(row["QueryKind"])
        for idx, ((profile, enforce), kinds) in enumerate(grouped.items()):
            got = probe_combo(native, profile, enforce, kinds, root / f"native-{idx}")
            want = probe_combo(reference, profile, enforce, kinds, root / f"rust-{idx}")
            # firebase-tools 16.0.1 rejects 11 operands even when the historical Rust emulator permits them.
            if profile == "emulator" and "not_in_11" in kinds:
                want["queries"]["not_in_11"] = (400, "'NOT_IN' supports up to 10 comparison values.")
            assert got == want, ((profile, enforce, kinds), "\nNATIVE:", got, "\nRUST:", want)
        print(f"firestore.enforceLimits (6 error cases, 18 standard/enterprise edge cases) and {len(rows)} PICT rows matched the expected limits")


if __name__ == "__main__":
    main()
