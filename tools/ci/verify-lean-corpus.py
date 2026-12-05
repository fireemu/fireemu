#!/usr/bin/env python3
"""Verifies that Lean 4 packages regenerate byte-identical tracked .corpus fixtures."""

from __future__ import annotations

import argparse
import difflib
import pathlib
import re
import subprocess
import sys

CORPUS_CMD_RE = re.compile(r"lake exe (\S+)\s*(?:>|\|\s*cmp\s*-)\s*(\S+\.corpus)")


def parse_corpus_mapping(pkg_dir: pathlib.Path) -> tuple[str, pathlib.Path]:
    readme = pkg_dir / "README.md"
    if not readme.is_file():
        raise ValueError(f"{pkg_dir.name}: missing README.md")
    text = readme.read_text(encoding="utf-8")
    match = CORPUS_CMD_RE.search(text)
    if not match:
        raise ValueError(
            f"{pkg_dir.name}: README.md does not document a `lake exe <exe> > <path>.corpus` mapping"
        )
    exe_name, rel_target = match.groups()
    target = (pkg_dir / rel_target).resolve()
    if not target.is_file():
        raise ValueError(f"{pkg_dir.name}: mapped corpus file does not exist: {rel_target}")
    return exe_name, target


def compare_corpus_bytes(
    expected: bytes,
    actual: bytes,
    *,
    pkg_name: str,
    target_path: pathlib.Path,
) -> str | None:
    if expected == actual:
        return None
    expected_lines = expected.decode("utf-8", errors="replace").splitlines(keepends=True)
    actual_lines = actual.decode("utf-8", errors="replace").splitlines(keepends=True)
    diff = list(
        difflib.unified_diff(
            expected_lines,
            actual_lines,
            fromfile=f"tracked:{target_path.name}",
            tofile=f"generated:{pkg_name}",
            n=2,
        )
    )
    preview = "".join(diff[:40])
    return (
        f"{pkg_name}: regenerated corpus differs from tracked {target_path}\n"
        f"{preview}"
    )


def verify_package(pkg_dir: pathlib.Path) -> None:
    exe_name, target = parse_corpus_mapping(pkg_dir)
    proc = subprocess.run(
        ["lake", "exe", exe_name],
        cwd=pkg_dir,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace")
        raise RuntimeError(
            f"{pkg_dir.name}: `lake exe {exe_name}` failed (exit {proc.returncode}):\n{stderr}"
        )
    mismatch = compare_corpus_bytes(
        target.read_bytes(),
        proc.stdout,
        pkg_name=pkg_dir.name,
        target_path=target,
    )
    if mismatch is not None:
        raise RuntimeError(mismatch)


def check_all_mappings(lean_root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    packages = sorted(
        p
        for p in lean_root.iterdir()
        if p.is_dir() and ((p / "lakefile.toml").exists() or (p / "lakefile.lean").exists())
    )
    if not packages:
        return [f"no Lean packages found under {lean_root}"]
    for pkg in packages:
        try:
            parse_corpus_mapping(pkg)
        except ValueError as exc:
            errors.append(str(exc))
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--check-mappings",
        type=pathlib.Path,
        help="Verify every Lean package under this directory maps to an existing tracked .corpus file",
    )
    group.add_argument(
        "--verify-dir",
        type=pathlib.Path,
        help="Run `lake exe` in this Lean package directory and diff byte-for-byte with its tracked .corpus file",
    )
    args = parser.parse_args(argv)

    if args.check_mappings is not None:
        errors = check_all_mappings(args.check_mappings)
        if errors:
            for err in errors:
                print(f"error: {err}", file=sys.stderr)
            return 1
        print(f"lean corpus mappings: ok ({args.check_mappings})")
        return 0

    try:
        verify_package(args.verify_dir.resolve())
    except (ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"lean corpus verified: {args.verify_dir.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
