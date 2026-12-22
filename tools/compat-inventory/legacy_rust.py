"""Read the archived Rust implementation from the `legacy/rust-v0` commit.

The recorded evidence still names files of that implementation. They are read from git
objects at `LEGACY_COMMIT`, never from the working tree, so a check gives the same answer
whether or not `crates/` is still there. The JavaScript twin is
`conformance/src/legacy-rust.mjs`.
"""

from __future__ import annotations

import functools
import subprocess
from pathlib import Path

from closure_records import LEGACY_COMMIT, LEGACY_PREFIXES, LEGACY_REF

ROOT = Path(__file__).resolve().parents[2]


def is_legacy(path: str) -> bool:
    return path.startswith(LEGACY_PREFIXES)


def _git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, check=False)


@functools.lru_cache(maxsize=None)
def _require_archive() -> None:
    if _git("cat-file", "-e", f"{LEGACY_COMMIT}^{{commit}}").returncode:
        raise RuntimeError(f"the archived Rust implementation is not fetched: git fetch origin {LEGACY_REF}")


@functools.lru_cache(maxsize=None)
def read_bytes(path: str) -> bytes | None:
    """The archived file, or None where the commit has no such file."""
    if not is_legacy(path):
        raise ValueError(f"{path} is not an archived path")
    _require_archive()
    result = _git("cat-file", "blob", f"{LEGACY_COMMIT}:{path}")
    return None if result.returncode else result.stdout


def read_text(path: str) -> str:
    content = read_bytes(path)
    if content is None:
        raise FileNotFoundError(f"{path} is not in {LEGACY_REF} at {LEGACY_COMMIT}")
    return content.decode("utf-8")
