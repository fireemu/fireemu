import subprocess

import legacy_rust
import pytest


def test_an_archived_file_is_read_from_the_archived_commit():
    path = "crates/fireemu-core-firestore/src/size.rs"
    expected = subprocess.run(
        ["git", "show", f"{legacy_rust.LEGACY_COMMIT}:{path}"], cwd=legacy_rust.ROOT, capture_output=True, check=True
    ).stdout
    assert legacy_rust.read_bytes(path) == expected
    assert legacy_rust.read_text(path) == expected.decode()


def test_an_absent_archived_file_is_reported():
    assert legacy_rust.read_bytes("crates/absent.rs") is None
    with pytest.raises(FileNotFoundError, match="not in legacy/rust-v0"):
        legacy_rust.read_text("crates/absent.rs")


def test_a_directory_is_not_a_file():
    assert legacy_rust.read_bytes("crates/fireemu/src") is None


def test_a_path_outside_the_archive_is_refused():
    with pytest.raises(ValueError, match="not an archived path"):
        legacy_rust.read_bytes("engine/Makefile")
