#!/usr/bin/env python3
"""Merges per-package cargo tmt JSON reports into one summary and enforces critical-finding gates.

Exit codes:
  0  Trusted run and no blocking findings
  1  Untrusted run (missing/extra package, invalid JSON, count mismatch, baseline/runner error)
  2  New blocking findings or unstable predictions detected under --fail-on-new-critical / --fail-on-findings
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import unicodedata
from pathlib import Path

SHARD_DIR = re.compile(r"^mutants-shard-(.+)$")
MAX_TEXT = 300


def clean(value, limit: int = MAX_TEXT) -> str:
    """Sanitize untrusted strings from shard artifacts before printing or writing Markdown."""
    text = value if isinstance(value, str) else repr(value)
    out = []
    for ch in text:
        cat = unicodedata.category(ch)
        if ch == "`":
            out.append("'")
        elif cat in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp") or (cat == "Zs" and ch != " "):
            out.append(f"\\u{ord(ch):04x}" if ord(ch) <= 0xFFFF else f"\\U{ord(ch):08x}")
        else:
            out.append(ch)
    cleaned = "".join(out)
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 1] + "…"


def read_baseline(path: Path | None) -> set[str]:
    if path is None:
        return set()
    entries: set[str] = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        entries.add(line)
    return entries


def read_critical_rules(path: Path | None) -> list[tuple[str, set[str]]]:
    """Return list of (workspace_relative_file_path, allowed_function_names_or_empty)."""
    if path is None:
        return []
    rules: list[tuple[str, set[str]]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        body = raw.split("#", 1)[0].strip()
        if not body:
            continue
        file_part, _, rest = body.partition(" @ ")
        names = set(rest.split()) if rest else set()
        rules.append((file_part.strip(), names))
    return rules


def finding_workspace_path(package: str, report_file: str) -> str:
    if report_file.startswith("crates/"):
        return report_file
    return f"crates/{package}/{report_file}"


def is_critical_finding(package: str, finding: dict, critical_rules: list[tuple[str, set[str]]]) -> bool:
    if not critical_rules:
        return False
    ws_path = finding_workspace_path(package, str(finding.get("file", "")))
    item = str(finding.get("item", ""))
    item_tail = item.split("::")[-1]
    for rule_path, rule_fns in critical_rules:
        if ws_path != rule_path:
            continue
        if not rule_fns:
            return True
        if item in rule_fns or item_tail in {fn.split("::")[-1] for fn in rule_fns}:
            return True
    return False


def finding_key(package: str, finding: dict) -> str:
    fid = finding.get("id")
    if isinstance(fid, str) and fid:
        return f"{package}|{fid}"
    return f"{package}|{finding.get('kind', '')}|{finding.get('file', '')}|{finding.get('item', '')}|{finding.get('code', '')}"


def validate_report(package: str, report: dict, exit_code: int) -> list[str]:
    problems: list[str] = []
    if not isinstance(report, dict):
        return [f"{package}: report is not a JSON object"]
    if report.get("package") != package:
        problems.append(f"{package}: report package {report.get('package')!r} does not match expected {package!r}")
    for field in ("sites", "mutants_run", "mutants_killed", "mutants_survived"):
        val = report.get(field)
        if type(val) is not int or val < 0:
            problems.append(f"{package}: invalid {field}: {val!r}")
    if problems:
        return problems
    if report["mutants_run"] != report["mutants_killed"] + report["mutants_survived"]:
        problems.append(
            f"{package}: mutants_run ({report['mutants_run']}) != killed ({report['mutants_killed']}) + survived ({report['mutants_survived']})"
        )
    breakdown = report.get("survivor_breakdown")
    if not isinstance(breakdown, dict) or not all(type(v) is int and v >= 0 for v in breakdown.values()):
        problems.append(f"{package}: invalid survivor_breakdown")
    elif report["mutants_survived"] != sum(breakdown.values()):
        problems.append(
            f"{package}: mutants_survived ({report['mutants_survived']}) != sum(survivor_breakdown) ({sum(breakdown.values())})"
        )
    if not isinstance(report.get("findings"), list) or not isinstance(report.get("unstable"), list):
        problems.append(f"{package}: findings and unstable must be lists")
    if exit_code not in (0, 2, 3):
        problems.append(f"{package}: unexpected cargo tmt exit code {exit_code}")
    return problems


def summarize(
    *,
    shards_dir: Path,
    expected_packages: list[str],
    mutants_result: str,
    baseline: set[str],
    critical_rules: list[tuple[str, set[str]]],
    fail_on_new_critical: bool,
    fail_on_findings: bool,
) -> tuple[dict, str, int]:
    problems: list[str] = []
    if mutants_result != "success":
        problems.append(f"mutants job ended with {mutants_result!r}")

    found_dirs: dict[str, Path] = {}
    if shards_dir.is_dir():
        for entry in sorted(shards_dir.iterdir()):
            if not entry.is_dir():
                continue
            m = SHARD_DIR.fullmatch(entry.name)
            if not m:
                continue
            found_dirs[m.group(1)] = entry
    else:
        problems.append(f"shards directory does not exist: {shards_dir}")

    expected_set = set(expected_packages)
    for pkg in expected_packages:
        if pkg not in found_dirs:
            problems.append(f"missing shard artifact for package {pkg}")
    for pkg in sorted(found_dirs):
        if expected_packages and pkg not in expected_set:
            problems.append(f"unexpected shard artifact for package {pkg}")

    pkg_rows: list[dict] = []
    all_new_findings: list[dict] = []
    new_critical_findings: list[dict] = []
    accepted_findings: list[str] = []
    unstable_entries: list[dict] = []
    totals = {"sites": 0, "mutants_run": 0, "mutants_killed": 0, "mutants_survived": 0, "findings": 0}

    packages_to_read = expected_packages if expected_packages else sorted(found_dirs)
    for pkg in packages_to_read:
        shard = found_dirs.get(pkg)
        if shard is None:
            continue
        meta_path = shard / "meta.json"
        report_path = shard / f"{pkg}.json"
        if not meta_path.is_file():
            problems.append(f"{pkg}: missing meta.json")
            continue
        if not report_path.is_file():
            problems.append(f"{pkg}: missing {pkg}.json")
            continue
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            report = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, ValueError) as exc:
            problems.append(f"{pkg}: unreadable JSON: {exc}")
            continue
        exit_code = meta.get("exit_code")
        report_problems = validate_report(pkg, report, exit_code)
        if report_problems:
            problems.extend(report_problems)
            continue

        totals["sites"] += report["sites"]
        totals["mutants_run"] += report["mutants_run"]
        totals["mutants_killed"] += report["mutants_killed"]
        totals["mutants_survived"] += report["mutants_survived"]

        pkg_new = 0
        pkg_accepted = 0
        for finding in report["findings"]:
            totals["findings"] += 1
            key = finding_key(pkg, finding)
            if key in baseline:
                pkg_accepted += 1
                accepted_findings.append(key)
                continue
            pkg_new += 1
            entry = {
                "package": pkg,
                "key": key,
                "kind": str(finding.get("kind", "")),
                "file": str(finding.get("file", "")),
                "line": finding.get("line"),
                "item": str(finding.get("item", "")),
                "code": str(finding.get("code", "")),
                "add_tests": list(finding.get("add_tests") or []),
                "critical": is_critical_finding(pkg, finding, critical_rules),
            }
            all_new_findings.append(entry)
            if entry["critical"]:
                new_critical_findings.append(entry)

        for item in report["unstable"]:
            unstable_entries.append({"package": pkg, "detail": item})

        pkg_rows.append(
            {
                "package": pkg,
                "evaluation": report.get("evaluation") or "complete",
                "sites": report["sites"],
                "mutants_run": report["mutants_run"],
                "mutants_killed": report["mutants_killed"],
                "mutants_survived": report["mutants_survived"],
                "new_findings": pkg_new,
                "accepted_findings": pkg_accepted,
                "unstable": len(report["unstable"]),
            }
        )

    lines = [
        "# Targeted Mutation Testing Summary (`cargo tmt`)",
        "",
        "| Package | Evaluation | Sites | Run | Killed | Survived | New findings | Baseline | Unstable |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for row in pkg_rows:
        lines.append(
            f"| `{clean(row['package'])}` | `{clean(row['evaluation'])}` | {row['sites']} | {row['mutants_run']} | "
            f"{row['mutants_killed']} | {row['mutants_survived']} | {row['new_findings']} | {row['accepted_findings']} | {row['unstable']} |"
        )
    lines.append(
        f"| **Total** | — | {totals['sites']} | {totals['mutants_run']} | {totals['mutants_killed']} | "
        f"{totals['mutants_survived']} | {len(all_new_findings)} | {len(accepted_findings)} | {len(unstable_entries)} |"
    )
    lines.append("")

    if new_critical_findings:
        lines.append(f"## New critical findings ({len(new_critical_findings)})")
        lines.append("")
        for item in new_critical_findings:
            lines.append(
                f"- `{clean(item['key'])}` (`{clean(item['kind'])}` at `{clean(item['file'])}:{item['line']}` in `{clean(item['item'])}`)"
            )
        lines.append("")

    if all_new_findings and len(all_new_findings) != len(new_critical_findings):
        lines.append(f"## All new findings ({len(all_new_findings)})")
        lines.append("")
        for item in all_new_findings[:50]:
            lines.append(
                f"- `{clean(item['key'])}` (`{clean(item['kind'])}` at `{clean(item['file'])}:{item['line']}`)"
            )
        if len(all_new_findings) > 50:
            lines.append(f"- ... and {len(all_new_findings) - 50} more")
        lines.append("")

    if unstable_entries:
        lines.append(f"## Unstable predictions ({len(unstable_entries)})")
        lines.append("")
        for item in unstable_entries[:20]:
            lines.append(f"- `{clean(item['package'])}`: `{clean(item['detail'])}`")
        lines.append("")

    if problems:
        lines.append(f"## Integrity problems ({len(problems)})")
        lines.append("")
        for problem in problems:
            lines.append(f"- {clean(problem)}")
        lines.append("")

    summary_data = {
        "totals": totals,
        "packages": pkg_rows,
        "new_findings": all_new_findings,
        "new_critical_findings": new_critical_findings,
        "accepted_findings_count": len(accepted_findings),
        "unstable": unstable_entries,
        "problems": problems,
    }

    if problems:
        exit_code = 1
    elif unstable_entries and (fail_on_new_critical or fail_on_findings):
        exit_code = 2
    elif fail_on_new_critical and new_critical_findings:
        exit_code = 2
    elif fail_on_findings and all_new_findings:
        exit_code = 2
    else:
        exit_code = 0

    return summary_data, "\n".join(lines) + "\n", exit_code


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expected-packages", default="", help="space-separated expected package names")
    parser.add_argument("--mutants-result", default="success")
    parser.add_argument("--baseline", type=Path, default=None)
    parser.add_argument("--critical", type=Path, default=None)
    parser.add_argument("--fail-on-new-critical", action="store_true")
    parser.add_argument("--fail-on-findings", action="store_true")
    parser.add_argument("shards_dir", type=Path)
    parser.add_argument("out_dir", type=Path)
    args = parser.parse_args(argv)

    try:
        baseline = read_baseline(args.baseline)
        critical_rules = read_critical_rules(args.critical)
    except (OSError, UnicodeError) as exc:
        print(f"tmt-summary: cannot read baseline/critical list: {exc}", file=sys.stderr)
        return 1

    expected = [pkg for pkg in args.expected_packages.split() if pkg]
    summary_data, markdown, code = summarize(
        shards_dir=args.shards_dir,
        expected_packages=expected,
        mutants_result=args.mutants_result,
        baseline=baseline,
        critical_rules=critical_rules,
        fail_on_new_critical=args.fail_on_new_critical,
        fail_on_findings=args.fail_on_findings,
    )

    args.out_dir.mkdir(parents=True, exist_ok=True)
    (args.out_dir / "summary.json").write_text(json.dumps(summary_data, indent=2) + "\n", encoding="utf-8")
    (args.out_dir / "summary.md").write_text(markdown, encoding="utf-8")

    for problem in summary_data["problems"]:
        print(f"tmt-summary: {problem}", file=sys.stderr)
    if code == 2:
        if summary_data["new_critical_findings"]:
            keys = ", ".join(clean(item["key"]) for item in summary_data["new_critical_findings"][:10])
            print(
                f"tmt-summary: {len(summary_data['new_critical_findings'])} new critical findings: {keys}",
                file=sys.stderr,
            )
        if summary_data["unstable"]:
            print(f"tmt-summary: {len(summary_data['unstable'])} unstable predictions", file=sys.stderr)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
