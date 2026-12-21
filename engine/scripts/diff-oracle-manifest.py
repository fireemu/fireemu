"""Resolve the oracle's path dependencies against the requested read-only checkout."""
import hashlib
import os
from pathlib import Path
import shutil
import tempfile


def manifest():
    root = Path(__file__).resolve().parents[1]
    oracle = root / "tools/diff-oracle"
    requested = os.environ.get("FEMU_REFERENCE_REPO")
    if not requested or Path(requested).resolve() == (root.parent / "firebase-emulator").resolve():
        return oracle / "Cargo.toml"
    reference = Path(requested).resolve(strict=True)
    if not (reference / "crates").is_dir():
        raise ValueError("FEMU_REFERENCE_REPO must contain the reference crates")
    # Both Cargo and Rust source inclusions resolve paths relative to the oracle.
    # Preserve that layout without repointing a sibling shared by other worktrees.
    key = hashlib.sha256(os.fsencode(reference))
    files = [oracle / "Cargo.toml", oracle / "Cargo.lock", *sorted((oracle / "src").rglob("*"))]
    for path in files:
        if path.is_file():
            key.update(os.fsencode(path.relative_to(oracle)) + b"\0")
            key.update(hashlib.sha256(path.read_bytes()).digest())
    base = root / "build/diff-sources"
    destination = base / key.hexdigest()
    if not destination.exists():
        base.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=base) as tmp:
            stage = Path(tmp) / "stage"
            checkout = stage / "repo"
            shutil.copytree(oracle, checkout / "tools/diff-oracle", ignore=shutil.ignore_patterns("target"))
            (stage / "firebase-emulator").symlink_to(reference, target_is_directory=True)
            for name in ("test", "verification"):
                (checkout / name).symlink_to(root / name, target_is_directory=True)
            try:
                stage.rename(destination)
            except OSError:
                if not destination.is_dir():
                    raise
    return destination / "repo/tools/diff-oracle/Cargo.toml"


if __name__ == "__main__":
    print(manifest())
