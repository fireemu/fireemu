#!/usr/bin/env python3
"""Run cargo tmt for one package in heavy-verification CI and emit structured shard outputs."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

VERSION = "0.27.1"
CRITICAL_ENTRY = re.compile(r"^crates/[A-Za-z0-9_./-]+\.rs$")


def find_function_line_ranges(source_text: str, fn_names: list[str]) -> list[tuple[int, int]]:
    """Locate approximate inclusive 1-based line ranges for Rust function names in a source file."""
    lines = source_text.splitlines()
    ranges: list[tuple[int, int]] = []
    wanted = [name.split("::")[-1] for name in fn_names]
    for fn_name in wanted:
        pattern = re.compile(rf"\bfn\s+{re.escape(fn_name)}\b")
        for idx, line in enumerate(lines):
            if not pattern.search(line):
                continue
            start = idx + 1
            depth = 0
            saw_brace = False
            end = start
            for j in range(idx, len(lines)):
                for ch in lines[j]:
                    if ch == "{":
                        depth += 1
                        saw_brace = True
                    elif ch == "}":
                        depth -= 1
                end = j + 1
                if saw_brace and depth <= 0:
                    break
            ranges.append((start, end))
    return ranges


def critical_lines_for_package(critical_path: Path, package: str, repo_root: Path) -> list[str]:
    """Return `--lines` arguments for `package` derived from `tools/ci/mutation-critical.txt`."""
    prefix = f"crates/{package}/"
    line_args: list[str] = []
    for raw in critical_path.read_text(encoding="utf-8").splitlines():
        body = raw.split("#", 1)[0].strip()
        if not body:
            continue
        path_part, _, rest = body.partition(" @ ")
        path_str = path_part.strip()
        if not path_str.startswith(prefix):
            continue
        rel_path = path_str[len(prefix):]
        fn_names = rest.split() if rest else []
        if not fn_names:
            line_args.append(rel_path)
            continue
        source_file = repo_root / path_str
        ranges = find_function_line_ranges(source_file.read_text(encoding="utf-8"), fn_names)
        if not ranges:
            raise ValueError(f"{path_str}: could not locate functions {fn_names}")
        for start, end in ranges:
            line_args.append(f"{rel_path}:{start}-{end}")
    return line_args


def weekly_scope_args(package: str, files_spec: str) -> list[str]:
    """Turn a weekly rotation file token list into `--lines` and `--exclude-file` arguments."""
    prefix = f"crates/{package}/"
    args: list[str] = []
    for token in files_spec.split():
        if not token:
            continue
        if token.startswith("!"):
            pat = token[1:]
            if pat.startswith(prefix):
                pat = pat[len(prefix):]
            args.extend(["--exclude-file", pat])
        else:
            pat = token[len(prefix):] if token.startswith(prefix) else token
            args.extend(["--lines", pat])
    return args


def build_tmt_command(
    *,
    package: str,
    mode: str,
    work_dir: Path,
    base_rev: str,
    files_spec: str,
    critical_list: Path | None,
    repo_root: Path,
    copy_fixtures: list[str],
    git_index: bool,
) -> list[str]:
    cmd = [
        "cargo",
        "tmt",
        "--no-config",
        "--locked",
        "--json",
        "--no-effects",
        "--ignore-likely-equivalent",
        "--work-dir",
        str(work_dir),
        "--package",
        package,
    ]
    if git_index:
        cmd.append("--git-index")
    for fixture in copy_fixtures:
        if (repo_root / fixture).exists():
            cmd.extend(["--copy-fixture", fixture])

    if mode == "critical":
        if critical_list is None:
            raise ValueError("critical mode requires --critical")
        line_args = critical_lines_for_package(critical_list, package, repo_root)
        if not line_args:
            raise ValueError(f"no critical entries found for package {package}")
        for spec in line_args:
            cmd.extend(["--lines", spec])
    elif mode == "weekly":
        cmd.extend(weekly_scope_args(package, files_spec))
    elif mode in ("nightly", "mutants"):
        if base_rev:
            cmd.extend(["--since", base_rev])
    else:
        raise ValueError(f"unsupported mode: {mode}")
    return cmd


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", required=True)
    parser.add_argument("--mode", required=True, choices=("critical", "weekly", "nightly", "mutants"))
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--work-dir", required=True, type=Path)
    parser.add_argument("--repo-root", type=Path, default=Path("."))
    parser.add_argument("--base", default="")
    parser.add_argument("--files", default="")
    parser.add_argument("--critical", type=Path, default=None)
    parser.add_argument("--copy-fixture", action="append", default=[])
    parser.add_argument("--git-index", action="store_true")
    parser.add_argument("--skip-version-check", action="store_true")
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    if not args.skip_version_check:
        ver = subprocess.run(["cargo", "tmt", "--version"], capture_output=True, text=True, check=False)
        if ver.returncode != 0 or ver.stdout.strip() != f"cargo-tmt {VERSION}":
            print(
                f"tmt-ci-run: expected cargo-tmt {VERSION}, got {ver.stdout.strip()!r} (rc={ver.returncode})",
                file=sys.stderr,
            )
            return 1

    cmd = build_tmt_command(
        package=args.package,
        mode=args.mode,
        work_dir=args.work_dir,
        base_rev=args.base,
        files_spec=args.files,
        critical_list=args.critical,
        repo_root=repo_root,
        copy_fixtures=args.copy_fixture,
        git_index=args.git_index,
    )

    args.out_dir.mkdir(parents=True, exist_ok=True)
    report_path = args.out_dir / f"{args.package}.json"
    log_path = args.out_dir / f"{args.package}.log"
    meta_path = args.out_dir / "meta.json"

    env = {**os.environ, "PROPTEST_RNG_SEED": os.environ.get("PROPTEST_RNG_SEED") or "0"}
    with report_path.open("w", encoding="utf-8") as report, log_path.open("w", encoding="utf-8") as log:
        proc = subprocess.run(cmd, env=env, stdout=report, stderr=log, check=False)

    meta = {
        "package": args.package,
        "mode": args.mode,
        "tool_version": VERSION,
        "exit_code": proc.returncode,
        "proptest_rng_seed": env["PROPTEST_RNG_SEED"],
    }
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")

    # 0: no gaps, 2: gaps/unstable findings, 3: incomplete/no-mutants-executed.
    # All three produce JSON reports for tmt-summary.py to inspect and gate.
    # Any other code (e.g. 1: baseline test failure or CLI error) fails the shard immediately.
    if proc.returncode in (0, 2, 3):
        return 0
    print(f"tmt-ci-run: {args.package} failed with exit code {proc.returncode}", file=sys.stderr)
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
