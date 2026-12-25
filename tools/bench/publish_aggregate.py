#!/usr/bin/env python3
"""Publish gate and multi-runner aggregator for Fireemu latest benchmarks.

Validates one or more independent runner benchmark outputs (`manifest.json`,
`summary.json`, and `run-status.json`) against strict publication rules and
writes a compact JSON document for the documentation site
(`site/src/data/benchmarks/latest.json`).
"""
from __future__ import annotations

import argparse
import json
import math
import statistics
import sys
from pathlib import Path
from typing import Any

HEADLINE_METRICS = (
    "startup/sdk-usable-ms",
    "idle-empty/pss_bytes",
    "runtime/cgroup-memory-peak-through-prestop",
)

PUBLISH_SCHEMA_VERSION = 1


def _finite_pos(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value > 0


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _validate_runner(root: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    manifest_path = root / "manifest.json"
    summary_path = root / "summary.json"
    status_path = root / "run-status.json"
    if not manifest_path.is_file():
        raise ValueError(f"{root}: missing manifest.json")
    if not summary_path.is_file():
        raise ValueError(f"{root}: missing summary.json")
    if not status_path.is_file():
        raise ValueError(f"{root}: missing run-status.json")

    manifest = _load_json(manifest_path)
    summary = _load_json(summary_path)
    status = _load_json(status_path)
    if status.get("failures") != 0 or status.get("asset_hashes_unchanged") is not True:
        raise ValueError(f"{root}: run-status.json reports failures or changed asset hashes: {status}")

    if summary.get("schema_version") != 2:
        raise ValueError(f"{root}: expected official-vs-fireemu schema_version=2, got {summary.get('schema_version')!r}")
    if summary.get("synthetic") is True or manifest.get("synthetic") is True:
        raise ValueError(f"{root}: synthetic benchmark results cannot be published")
    if summary.get("eligible") is not True:
        reasons = summary.get("withholding_reasons") or []
        raise ValueError(f"{root}: benchmark is not eligible for publication: {reasons}")
    if summary.get("failed_trials", 0) != 0:
        raise ValueError(f"{root}: failed_trials={summary.get('failed_trials')} must be 0")
    if summary.get("dataset_mismatch"):
        raise ValueError(f"{root}: dataset_mismatch={summary.get('dataset_mismatch')} must be empty")
    if manifest.get("supervisor") != "systemd":
        raise ValueError(f"{root}: supervisor={manifest.get('supervisor')!r} must be 'systemd'")
    if manifest.get("tier") not in ("standard", "extended"):
        raise ValueError(f"{root}: tier={manifest.get('tier')!r} cannot be published (smoke is excluded)")

    expected_pairs = summary.get("expected_pairs")
    if not isinstance(expected_pairs, int) or expected_pairs < 3:
        raise ValueError(f"{root}: expected_pairs={expected_pairs!r} must be >= 3")

    rows_by_metric = {row["metric"]: row for row in summary.get("rows", []) if isinstance(row, dict) and "metric" in row}
    for metric in HEADLINE_METRICS:
        row = rows_by_metric.get(metric)
        if row is None:
            raise ValueError(f"{root}: missing required headline metric {metric!r}")
        if row.get("status") != "paired":
            raise ValueError(f"{root}: headline metric {metric!r} status is {row.get('status')!r}, expected 'paired'")
        if row.get("n_pairs") != expected_pairs:
            raise ValueError(f"{root}: headline metric {metric!r} n_pairs={row.get('n_pairs')} != expected_pairs={expected_pairs}")
        for field in ("official_median", "fireemu_median", "benefit_ratio", "ci95_low", "ci95_high"):
            if not _finite_pos(row.get(field)):
                raise ValueError(f"{root}: headline metric {metric!r} has invalid {field}={row.get(field)!r}")

    return manifest, summary


def _summarize_metric(metric: str, runner_rows: list[dict[str, Any]]) -> dict[str, Any]:
    first = runner_rows[0]
    unit = first["display_unit"]
    direction = first["direction"]

    scale = 1.0 / (1024.0 ** 2) if first["unit"] == "bytes" and unit == "MiB" else 1.0
    official_medians = [r["official_median"] * scale for r in runner_rows]
    fireemu_medians = [r["fireemu_median"] * scale for r in runner_rows]
    ratios = [r["benefit_ratio"] for r in runner_rows]
    ci_lows = [r["ci95_low"] for r in runner_rows]
    ci_highs = [r["ci95_high"] for r in runner_rows]

    advantage_allowed = all(r > 1.0 and lo > 1.0 for r, lo in zip(ratios, ci_lows))

    return {
        "metric": metric,
        "displayUnit": unit,
        "direction": direction,
        "officialMedian": round(statistics.median(official_medians), 2),
        "fireemuMedian": round(statistics.median(fireemu_medians), 2),
        "ratioMedian": round(statistics.median(ratios), 2),
        "ratioRange": [round(min(ratios), 2), round(max(ratios), 2)],
        "runnerIntervals": [
            {
                "ratio": round(r, 2),
                "ci95Low": round(lo, 2),
                "ci95High": round(hi, 2),
            }
            for r, lo, hi in zip(ratios, ci_lows, ci_highs)
        ],
        "advantageClaimAllowed": advantage_allowed,
    }


def aggregate(
    inputs: list[Path],
    *,
    min_runners: int = 1,
    fireemu_version: str | None = None,
    fireemu_commit: str | None = None,
    firebase_tools_version: str | None = None,
    measured_at: str | None = None,
    workflow_run_url: str | None = None,
) -> dict[str, Any]:
    if not inputs:
        raise ValueError("at least one benchmark input directory is required")
    if len(inputs) < min_runners:
        raise ValueError(f"expected at least {min_runners} runners, got {len(inputs)}")
    resolved_paths = [p.resolve() for p in inputs]
    if len(set(resolved_paths)) != len(resolved_paths):
        raise ValueError("duplicate runner input directories are not allowed")

    loaded = [_validate_runner(p) for p in inputs]
    ref_manifest, ref_summary = loaded[0]
    sizes = [manifest["binaryBytes"] for manifest, _ in loaded if "binaryBytes" in manifest]
    if any(type(size) is not int or size <= 0 for size in sizes) or len(set(sizes)) > 1:
        raise ValueError("invalid or inconsistent binaryBytes")
    binary_bytes = sizes[0] if sizes else None
    jar_sizes = [manifest["officialJarBytes"] for manifest, _ in loaded if "officialJarBytes" in manifest]
    if any(type(size) is not int or size <= 0 for size in jar_sizes) or len(set(jar_sizes)) > 1:
        raise ValueError("invalid or inconsistent officialJarBytes")
    official_jar_bytes = jar_sizes[0] if jar_sizes else None

    for idx, (manifest, summary) in enumerate(loaded[1:], start=1):
        for key in ("binary_sha256", "jars", "profile", "tier"):
            if manifest.get(key) != ref_manifest.get(key):
                raise ValueError(
                    f"runner[{idx}] {key} mismatch: {manifest.get(key)!r} != {ref_manifest.get(key)!r}"
                )
        if summary.get("expected_pairs") != ref_summary.get("expected_pairs"):
            raise ValueError(
                f"runner[{idx}] expected_pairs mismatch: {summary.get('expected_pairs')} != {ref_summary.get('expected_pairs')}"
            )

    runner_row_maps = [
        {row["metric"]: row for row in summary.get("rows", []) if isinstance(row, dict) and "metric" in row}
        for _, summary in loaded
    ]

    headline = {
        metric: _summarize_metric(metric, [m[metric] for m in runner_row_maps])
        for metric in HEADLINE_METRICS
    }

    common_workloads = sorted(
        k
        for k in runner_row_maps[0]
        if k.endswith("/throughput_rps")
        and all(
            k in m
            and m[k].get("status") == "paired"
            and _finite_pos(m[k].get("benefit_ratio"))
            and _finite_pos(m[k].get("ci95_low"))
            and _finite_pos(m[k].get("ci95_high"))
            for m in runner_row_maps
        )
    )
    workloads = [
        _summarize_metric(metric, [m[metric] for m in runner_row_maps])
        for metric in common_workloads
    ]

    throughput_summary = None
    if workloads:
        wl_ratios = [w["ratioMedian"] for w in workloads]
        throughput_summary = {
            "workloadCount": len(workloads),
            "ratioMin": round(min(wl_ratios), 2),
            "ratioMax": round(max(wl_ratios), 2),
            "advantageClaimAllowed": all(w["advantageClaimAllowed"] for w in workloads),
        }

    return {
        "schemaVersion": PUBLISH_SCHEMA_VERSION,
        "status": "measured",
        "measuredAt": measured_at or ref_manifest.get("timestamp_utc") or "",
        "fireemu": {
            "version": fireemu_version or ref_manifest.get("fireemu_version") or "",
            "commit": fireemu_commit or ref_manifest.get("commit") or "",
            **({"binaryBytes": binary_bytes} if binary_bytes else {}),
            "binarySha256": ref_manifest.get("binary_sha256") or "",
            "profile": ref_manifest.get("profile") or "emulator",
            "defaultProfile": "strict",
        },
        "official": {
            "firebaseToolsVersion": firebase_tools_version or ref_manifest.get("firebase_tools_version") or "",
            "javaVersion": ref_manifest.get("java_version") or "",
            "jars": ref_manifest.get("jars") or {},
            **({"jarBytes": official_jar_bytes} if official_jar_bytes else {}),
        },
        "environment": {
            "runner": ref_manifest.get("runner_os") or "ubuntu-24.04",
            "tier": ref_manifest.get("tier") or "standard",
            "runnerCount": len(loaded),
            "pairsPerRunner": ref_summary["expected_pairs"],
            "supervisor": ref_manifest.get("supervisor") or "systemd",
            "workflowRunUrl": workflow_run_url or "",
        },
        "headline": {
            "startupMs": headline["startup/sdk-usable-ms"],
            **({"binarySizeMiB": binary_bytes / 2**20} if binary_bytes else {}),
            **({"officialBinarySizeMiB": official_jar_bytes / 2**20} if official_jar_bytes else {}),
            "idleMemoryMiB": headline["idle-empty/pss_bytes"],
            "peakMemoryMiB": headline["runtime/cgroup-memory-peak-through-prestop"],
            "throughput": throughput_summary,
        },
        "workloads": workloads,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", action="append", required=True, help="Runner benchmark directory (repeatable)")
    parser.add_argument("--min-runners", type=int, default=1, help="Minimum distinct runner outputs required")
    parser.add_argument("--out", required=True, help="Output JSON path (e.g. site/src/data/benchmarks/latest.json)")
    parser.add_argument("--fireemu-version")
    parser.add_argument("--fireemu-commit")
    parser.add_argument("--firebase-tools-version")
    parser.add_argument("--measured-at")
    parser.add_argument("--workflow-run-url")
    args = parser.parse_args(argv)

    try:
        doc = aggregate(
            [Path(p) for p in args.input],
            min_runners=args.min_runners,
            fireemu_version=args.fireemu_version,
            fireemu_commit=args.fireemu_commit,
            firebase_tools_version=args.firebase_tools_version,
            measured_at=args.measured_at,
            workflow_run_url=args.workflow_run_url,
        )
    except (ValueError, KeyError, OSError, json.JSONDecodeError) as err:
        print(f"publish_aggregate: REJECTED: {err}", file=sys.stderr)
        return 1

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(doc, ensure_ascii=False, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
