"""Check the frozen denominator v2 records without the Rust implementation in the tree.

    python denominator_v2.py --check              the denominator v2 document
    python denominator_v2.py --check --auth-time  its auth-time overlay

The two generators are frozen: each document pins the digest of the generator that wrote it. They read
every bound collector input from the commit it is bound to, but first require the same path in the working
tree, and the inputs of the Rust daemon left the tree with the Rust implementation. Importing this module
drops that one requirement for a path the `legacy/rust-v0` commit has and the tree does not; the bytes
still come from the bound commit, and every other path goes through the frozen function unchanged.
"""

from __future__ import annotations

import functools
import hashlib
import subprocess
import sys
from pathlib import Path

import legacy_rust
import production_denominator_v2 as v2
import production_denominator_v2_auth_time as overlay

_frozen_git_blob_digest = v2.git_blob_digest


# A commit never changes, so its digest of a path is computed once per process.
@functools.lru_cache(maxsize=None)
def _digest(root: Path, commit: str, path: str) -> str | None:
    result = subprocess.run(["git", "show", f"{commit}:{path}"], cwd=root, capture_output=True, check=False)
    return None if result.returncode else hashlib.sha256(result.stdout).hexdigest()


def git_blob_digest(root: Path, commit: str, relative: str) -> str:
    try:
        return _frozen_git_blob_digest(root, commit, relative)
    except v2.ValidationError as error:
        removed = str(error) == f"repository path does not exist: {relative}"
        if not removed or _digest(root, legacy_rust.LEGACY_COMMIT, relative) is None:
            raise
    digest = _digest(root, commit, relative)
    if digest is None:
        raise v2.ValidationError(f"collector input is missing at bound commit: {relative}")
    return digest


v2.git_blob_digest = git_blob_digest


if __name__ == "__main__":
    arguments = sys.argv[1:]
    if arguments not in (["--check"], ["--check", "--auth-time"]):
        raise SystemExit("usage: denominator_v2.py --check [--auth-time]")
    sys.argv[1:] = ["--check"]
    raise SystemExit(overlay.main() if "--auth-time" in arguments else v2.main())
