#!/usr/bin/env python3
"""In-memory structural, CRC, and byte-parity verifier for Fireemu release archives.

Inspects every header entry of a `.tar.gz` or `.zip` archive without extracting anything to disk:
- Fully decompresses `.tar.gz` via `gzip.decompress` (validating gzip EOF, CRC-32, and ISIZE) and
  runs `ZipFile.testzip()` on `.zip` archives.
- Rejects symlinks, hardlinks, FIFOs, device nodes, or non-regular entries before reading file bytes.
- Rejects leading slashes, backslashes, drive colons, empty segments, `.` or `..` segments,
  duplicate normalized member paths, and unexpected/file-shadowed directories.
- Requires Unix `bin/fireemu` members in `.tar.gz` archives to carry executable permissions (0o111).
- Verifies that the archive's regular file set and every file's exact bytes match `pkg_dir`.
"""

import gzip
import io
import json
from pathlib import Path
import stat
import sys
import tarfile
import zipfile
import zlib


class ArchiveError(Exception):
    """Raised when an archive violates structural, safety, permission, or byte-parity invariants."""


def validate_member_path(raw_name: str, archive_name: str) -> tuple[str, bool]:
    if (
        not raw_name
        or raw_name.startswith("/")
        or "\\" in raw_name
        or ":" in raw_name
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_name)
    ):
        raise ArchiveError(f"unsafe archive member in {archive_name}: {raw_name!r}")
    trailing_slash = raw_name.endswith("/")
    norm = raw_name.rstrip("/")
    if not norm:
        raise ArchiveError(f"unsafe archive member in {archive_name}: {raw_name!r}")
    parts = norm.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ArchiveError(f"unsafe archive member in {archive_name}: {raw_name!r}")
    return norm, trailing_slash


def check_exact_set(actual: list[str], expected: list[str], label: str) -> None:
    expected_set = set(expected)
    actual_set = set(actual)
    missing = sorted(expected_set - actual_set)
    extra = sorted(actual_set - expected_set)
    if missing or extra:
        parts = []
        if missing:
            parts.append(f"missing [{', '.join(missing)}]")
        if extra:
            parts.append(f"unexpected [{', '.join(extra)}]")
        raise ArchiveError(f"{label} mismatch: {'; '.join(parts)}")


def expected_directory_set(platform_name: str, expected_files: list[str]) -> set[str]:
    dirs = {platform_name}
    for rel in expected_files:
        parts = f"{platform_name}/{rel}".split("/")[:-1]
        for idx in range(1, len(parts) + 1):
            dirs.add("/".join(parts[:idx]))
    return dirs


def inspect_tar_gz(
    archive_path: Path, archive_name: str, platform_name: str
) -> tuple[dict[str, bytes], set[str]]:
    raw_bytes = archive_path.read_bytes()
    if raw_bytes[:2] != b"\x1f\x8b":
        raise ArchiveError(f"corrupt or unreadable archive {archive_name}: missing gzip header")
    try:
        tar_bytes = gzip.decompress(raw_bytes)
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
            members = tf.getmembers()
            if not members:
                raise ArchiveError(f"empty archive {archive_name}")
            seen: set[str] = set()
            dirs: set[str] = set()
            files: dict[str, bytes] = {}
            for member in members:
                norm, trailing_slash = validate_member_path(member.name, archive_name)
                if member.issym() or member.islnk() or not (member.isfile() or member.isdir()):
                    raise ArchiveError(
                        f"non-regular archive member in {archive_name}: {member.name}"
                    )
                if trailing_slash and not member.isdir():
                    raise ArchiveError(
                        f"non-directory member with trailing slash in {archive_name}: {member.name}"
                    )
                if norm in seen:
                    raise ArchiveError(f"duplicate archive member in {archive_name}: {norm}")
                seen.add(norm)
                if norm != platform_name and not norm.startswith(f"{platform_name}/"):
                    raise ArchiveError(
                        f"archive top-level for {archive_name} mismatch: unexpected [{norm}]"
                    )
                if member.isdir():
                    dirs.add(norm)
                    continue
                if norm == platform_name:
                    raise ArchiveError(
                        f"archive root is not a directory in {archive_name}: {norm}"
                    )
                rel = norm[len(platform_name) + 1 :]
                if rel == "bin/fireemu" and (member.mode & 0o111) != 0o111:
                    raise ArchiveError(
                        f"non-executable binary in {archive_name}: {rel} has mode {oct(member.mode)}"
                    )
                handle = tf.extractfile(member)
                assert handle is not None
                files[rel] = handle.read()
            return files, dirs
    except ArchiveError:
        raise
    except (tarfile.TarError, EOFError, OSError, zlib.error) as exc:
        raise ArchiveError(f"corrupt or unreadable archive {archive_name}: {exc}") from exc


def inspect_zip(
    archive_path: Path, archive_name: str, platform_name: str
) -> tuple[dict[str, bytes], set[str]]:
    head = archive_path.read_bytes()[:2]
    if head != b"PK":
        raise ArchiveError(f"corrupt or unreadable archive {archive_name}: missing zip header")
    try:
        with zipfile.ZipFile(archive_path, mode="r") as zf:
            bad = zf.testzip()
            if bad is not None:
                raise ArchiveError(
                    f"corrupt or unreadable archive {archive_name}: CRC failed on {bad}"
                )
            infos = zf.infolist()
            if not infos:
                raise ArchiveError(f"empty archive {archive_name}")
            seen: set[str] = set()
            dirs: set[str] = set()
            files: dict[str, bytes] = {}
            for info in infos:
                norm, trailing_slash = validate_member_path(info.filename, archive_name)
                unix_mode = info.external_attr >> 16
                fmt = stat.S_IFMT(unix_mode)
                if fmt not in (0, stat.S_IFREG, stat.S_IFDIR):
                    raise ArchiveError(
                        f"non-regular archive member in {archive_name}: {info.filename}"
                    )
                is_dir = info.is_dir() or fmt == stat.S_IFDIR
                if trailing_slash and not is_dir:
                    raise ArchiveError(
                        f"non-directory member with trailing slash in {archive_name}: {info.filename}"
                    )
                if is_dir and (fmt == stat.S_IFREG or info.file_size != 0):
                    raise ArchiveError(
                        f"inconsistent directory header in {archive_name}: {info.filename}"
                    )
                if norm in seen:
                    raise ArchiveError(f"duplicate archive member in {archive_name}: {norm}")
                seen.add(norm)
                if norm != platform_name and not norm.startswith(f"{platform_name}/"):
                    raise ArchiveError(
                        f"archive top-level for {archive_name} mismatch: unexpected [{norm}]"
                    )
                if is_dir:
                    dirs.add(norm)
                    continue
                if norm == platform_name:
                    raise ArchiveError(
                        f"archive root is not a directory in {archive_name}: {norm}"
                    )
                rel = norm[len(platform_name) + 1 :]
                files[rel] = zf.read(info)
            return files, dirs
    except ArchiveError:
        raise
    except (zipfile.BadZipFile, EOFError, OSError, zlib.error) as exc:
        raise ArchiveError(f"corrupt or unreadable archive {archive_name}: {exc}") from exc


def verify_archive(
    archive_path: Path,
    kind: str,
    platform_name: str,
    pkg_dir: Path,
    expected_files: list[str],
) -> None:
    archive_name = archive_path.name
    if kind == "tar.gz":
        archive_files, archive_dirs = inspect_tar_gz(archive_path, archive_name, platform_name)
    elif kind == "zip":
        archive_files, archive_dirs = inspect_zip(archive_path, archive_name, platform_name)
    else:
        raise ArchiveError(f"unsupported archive kind: {kind}")

    unexpected_dirs = sorted(archive_dirs - expected_directory_set(platform_name, expected_files))
    if unexpected_dirs:
        raise ArchiveError(
            f"unexpected archive directory in {archive_name}: {unexpected_dirs[0]}"
        )

    check_exact_set(sorted(archive_files.keys()), expected_files, f"archive files for {archive_name}")
    for rel in expected_files:
        pkg_bytes = (pkg_dir / rel).read_bytes()
        if archive_files[rel] != pkg_bytes:
            raise ArchiveError(f"archive content mismatch for {platform_name}: {rel}")


def main(argv: list[str]) -> int:
    if len(argv) != 5:
        sys.stderr.write(
            "usage: inspect_archive.py <archive_path> <tar.gz|zip> <platform_name> <pkg_dir> <expected_files_json>\n"
        )
        return 2
    archive_path = Path(argv[0])
    kind = argv[1]
    platform_name = argv[2]
    pkg_dir = Path(argv[3])
    expected_files = json.loads(argv[4])
    try:
        verify_archive(archive_path, kind, platform_name, pkg_dir, expected_files)
    except ArchiveError as exc:
        sys.stderr.write(f"{exc}\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
