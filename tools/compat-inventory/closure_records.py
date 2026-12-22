"""Check that the records every closure cites exist and have not changed silently.

Every string in `spec/compatibility/closure/*.json` that starts with a repository path is a
reference. The path must exist; a `#fragment` must appear in the file; a sibling
`<name>Path` / `<name>Sha256` pair must match. Record files under `spec/` and
`conformance/` are pinned by SHA-256 in `spec/compatibility/closure/record-digests.json`,
so a cited record can only change together with an explicit lock update
(`--write`).

Evidence of the archived Rust implementation is not read from the working tree. A
reference under `LEGACY_PREFIXES`, or any path written as `legacy/rust-v0:<path>`, names the
file at `LEGACY_COMMIT`, the head of the `legacy/rust-v0` branch. The lock's `legacyRust`
section holds the digest and the cited fragments of each such file, so the check needs
neither the files nor the commit; where the commit is available (it is fetched in CI), the
section is compared with it.

A closure may not cite a suite that CI no longer runs (the
`RETIRED_SUITES` list in the compatibility-inventory workflow).
"""

from __future__ import annotations

import argparse
import gzip
import io
import hashlib
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[2]
CLOSURE_DIR = "spec/compatibility/closure"
LOCK = f"{CLOSURE_DIR}/record-digests.json"
WORKFLOW = ".github/workflows/compatibility-inventory.yml"
PREFIXES = ("spec/", "conformance/", "tools/", "docs/", "crates/", "verification/")
PINNED_PREFIXES = ("spec/", "conformance/")
LEGACY_REF = "legacy/rust-v0"
LEGACY_COMMIT = "e899eefd146cfe8892f2badcde6273954981388f"
LEGACY_PREFIXES = ("crates/", "verification/quint/", "verification/kani/")
REFERENCE = re.compile(
    r"^(?:(?P<legacy>legacy/rust-v0):(?=[A-Za-z0-9_])|(?=(?:spec|conformance|tools|docs|crates|verification)/))"
    r"(?P<path>[A-Za-z0-9_./()-]+)(?P<fragment>#[^\s]+)?(?::|\s|$)"
)
DIGEST = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class Reference:
    closure: str
    path: str
    fragment: str | None
    legacy: bool = False


def _closures(root: Path) -> list[Path]:
    return sorted(
        path
        for path in (root / CLOSURE_DIR).glob("*.json")
        if path.name != Path(LOCK).name
    )


def _strings(value):
    if isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)
    elif isinstance(value, str):
        yield value


def _dicts(value):
    if isinstance(value, dict):
        yield value
        for item in value.values():
            yield from _dicts(item)
    elif isinstance(value, list):
        for item in value:
            yield from _dicts(item)


def parse_reference(closure: str, text: str) -> Reference | None:
    match = REFERENCE.match(text)
    if not match:
        return None
    path = match["path"]
    fragment = match["fragment"][1:] if match["fragment"] else None
    return Reference(closure, path, fragment, bool(match["legacy"]) or path.startswith(LEGACY_PREFIXES))


def closure_references(root: Path) -> list[Reference]:
    references = []
    for closure in _closures(root):
        document = json.loads(closure.read_text())
        for text in _strings(document):
            reference = parse_reference(closure.name, text)
            if reference:
                references.append(reference)
    return references


def _markdown_anchors(text: str) -> set[str]:
    """GitHub-style heading anchors: lower case, punctuation dropped, spaces as hyphens."""
    anchors = set()
    for line in text.splitlines():
        match = re.match(r"^#{1,6}\s+(.*?)\s*#*\s*$", line)
        if match:
            slug = re.sub(r"[^\w\- ]", "", match.group(1).lower()).replace(" ", "-")
            anchors.add(slug)
    return anchors


def _fragment_present(target: Path | PurePosixPath, fragment: str, text: str | None = None) -> bool:
    if text is None:
        text = target.read_text(errors="replace")
    if target.suffix == ".md":
        return fragment in _markdown_anchors(text)
    return fragment in text


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _legacy_fragments(references: list[Reference]) -> dict[str, set[str]]:
    """The fragments cited of each archived path (an empty set where only the file is cited)."""
    cited: dict[str, set[str]] = {}
    for ref in references:
        if ref.legacy:
            cited.setdefault(ref.path, set()).update([ref.fragment] if ref.fragment else [])
    return cited


def _archive(root: Path, paths: list[str]) -> dict[str, bytes | None] | None:
    """The files at LEGACY_COMMIT (None where it has no such file), or None without the commit."""

    def git(*args: str, stdin: bytes = b"") -> subprocess.CompletedProcess:
        return subprocess.run(["git", "-C", str(root), *args], input=stdin, capture_output=True, check=False)

    try:
        if git("cat-file", "-e", f"{LEGACY_COMMIT}^{{commit}}").returncode:
            return None
    except FileNotFoundError:
        return None
    request = "".join(f"{LEGACY_COMMIT}:{path}\n" for path in paths)
    result = git("cat-file", "--batch", stdin=request.encode())
    if result.returncode:
        raise RuntimeError(f"git cat-file --batch failed: {result.stderr.decode(errors='replace')}")
    stream = io.BytesIO(result.stdout)
    files: dict[str, bytes | None] = {}
    for path in paths:
        header = stream.readline().decode().rstrip("\n")
        if header.endswith(" missing"):
            files[path] = None
            continue
        _, kind, size = header.rsplit(" ", 2)
        content = stream.read(int(size))
        stream.read(1)
        files[path] = content if kind == "blob" else None
    return files


def _legacy_records(root: Path, references: list[Reference], pinned: dict) -> dict:
    """The `legacyRust.records` of the lock: from the archive, or the pinned ones without it."""
    cited = _legacy_fragments(references)
    files = _archive(root, sorted(cited)) if cited else {}
    if files is None:
        return {path: pinned[path] for path in sorted(cited) if path in pinned}
    return {
        path: {
            "sha256": hashlib.sha256(content).hexdigest(),
            "fragments": sorted(
                fragment
                for fragment in cited[path]
                if _fragment_present(PurePosixPath(path), fragment, content.decode(errors="replace"))
            ),
        }
        for path, content in files.items()
        if content is not None
    }


def _pinned_legacy(root: Path) -> dict:
    lock_path = root / LOCK
    if not lock_path.is_file():
        return {}
    section = json.loads(lock_path.read_text()).get("legacyRust", {})
    return section if section.get("commit") == LEGACY_COMMIT else {}


def _check_legacy(root: Path, references: list[Reference], section: dict) -> list[str]:
    cited = _legacy_fragments(references)
    pinned = section.get("records", {})
    problems = []
    named = (section.get("ref"), section.get("commit"), section.get("prefixes"))
    if cited and named != (LEGACY_REF, LEGACY_COMMIT, list(LEGACY_PREFIXES)):
        problems.append(f"{LOCK} legacyRust does not name {LEGACY_REF} at {LEGACY_COMMIT} with its prefixes")
    for ref in references:
        if not ref.legacy:
            continue
        if ref.path not in pinned:
            problems.append(f"{ref.closure}: {ref.path} is not pinned as a {LEGACY_REF} record in {LOCK}")
        elif ref.fragment and ref.fragment not in pinned[ref.path]["fragments"]:
            problems.append(f"{ref.closure}: {ref.path}#{ref.fragment} names no entry in the {LEGACY_REF} record")
    for path in pinned:
        if path not in cited:
            problems.append(f"{path} is pinned as a {LEGACY_REF} record in {LOCK} but no closure cites it")
    actual = _legacy_records(root, references, pinned)
    for path in cited:
        if path in pinned and pinned[path] != actual.get(path):
            problems.append(f"{path} differs from {LEGACY_REF} at {LEGACY_COMMIT}")
    return problems


def build_lock(root: Path) -> dict:
    references = closure_references(root)
    pinned = sorted(
        {
            ref.path
            for ref in references
            if not ref.legacy and ref.path.startswith(PINNED_PREFIXES) and (root / ref.path).is_file()
        }
    )
    return {
        "schemaVersion": 1,
        "note": "Generated by tools/compat-inventory/closure_records.py --write; regenerate in the commit that changes a cited record.",
        "records": {path: _sha256(root / path) for path in pinned},
        "legacyRust": {
            "ref": LEGACY_REF,
            "commit": LEGACY_COMMIT,
            "prefixes": list(LEGACY_PREFIXES),
            "records": _legacy_records(root, references, _pinned_legacy(root).get("records", {})),
        },
    }


def retired_suites(root: Path) -> list[str]:
    workflow = (root / WORKFLOW).read_text()
    match = re.search(r"RETIRED_SUITES: \|\n((?:\s+\S.*\n)+)", workflow)
    if not match:
        return []
    return [
        line.strip()
        for line in match.group(1).splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


EVENTARC_GZIP = "spec/compatibility/closure/evidence/EVENTARC-comparison.json.gz"


def _eventarc_decoded(root: Path) -> str:
    closure = json.loads((root / CLOSURE_DIR / "EVENTARC.json").read_text())
    entry = next(item for item in closure["integratedRegression"]["comparisons"]
                 if item["path"] == EVENTARC_GZIP)
    size = entry.get("decodedBytes")
    digest = entry.get("decodedSha256")
    if type(size) is not int or size <= 0 or not isinstance(digest, str) or not DIGEST.fullmatch(digest):
        raise ValueError("EVENTARC decoded provenance is missing or malformed")
    stored = (root / EVENTARC_GZIP).read_bytes()
    if hashlib.sha256(stored).hexdigest() != entry.get("sha256"):
        raise ValueError("EVENTARC gzip storage digest mismatch")
    with gzip.GzipFile(fileobj=io.BytesIO(stored)) as stream:
        raw = stream.read(size + 1)
    if len(raw) != size or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("EVENTARC decoded identity mismatch")
    return raw.decode("utf8")


def check(root: Path) -> list[str]:
    problems = []
    references = closure_references(root)
    retired = retired_suites(root)
    decoded = None
    decoded_failed = False
    if any(ref.path == EVENTARC_GZIP for ref in references) and (root / EVENTARC_GZIP).is_file():
        try:
            decoded = _eventarc_decoded(root)
        except (OSError, EOFError, ValueError, KeyError, StopIteration) as error:
            problems.append(f"{EVENTARC_GZIP}: {error}")
            decoded_failed = True
    for ref in references:
        if ref.legacy:
            continue
        target = root / ref.path
        if not target.exists():
            problems.append(f"{ref.closure}: {ref.path} is missing")
            continue
        if (ref.fragment and target.is_file()
                and not (ref.path == EVENTARC_GZIP and decoded_failed)
                and not _fragment_present(target, ref.fragment, decoded if ref.path == EVENTARC_GZIP else None)):
            problems.append(f"{ref.closure}: {ref.path}#{ref.fragment} names no entry in the file")
        if any(ref.path == suite or ref.path.startswith(f"{suite}/") for suite in retired):
            problems.append(f"{ref.closure}: {ref.path} is in a retired suite CI no longer runs")
    lock_path = root / LOCK
    lock = json.loads(lock_path.read_text()) if lock_path.is_file() else {}
    legacy = lock.get("legacyRust", {})
    for closure in _closures(root):
        for entry in _dicts(json.loads(closure.read_text())):
            for key, value in entry.items():
                if not (key.endswith("Path") and isinstance(value, str)):
                    continue
                digest_key = f"{key[: -len('Path')]}Sha256"
                digest = entry.get(digest_key)
                if not (isinstance(digest, str) and DIGEST.match(digest)):
                    continue
                target = root / value
                reference = parse_reference(closure.name, value)
                if reference and reference.legacy:
                    actual = legacy.get("records", {}).get(reference.path, {}).get("sha256", digest)
                else:
                    actual = _sha256(target) if target.is_file() else digest
                if actual != digest:
                    problems.append(f"{closure.name}: {digest_key} differs from {value}")
    if not lock:
        return [*problems, f"{LOCK} is missing; run closure_records.py --write"]
    problems.extend(_check_legacy(root, references, legacy))
    pinned = lock.get("records", {})
    expected = build_lock(root)["records"]
    for path, digest in expected.items():
        if path not in pinned:
            problems.append(f"{path} is cited by a closure but not pinned in {LOCK}")
        elif pinned[path] != digest:
            problems.append(f"{path} digest differs from {LOCK}")
    for path in pinned:
        if path not in expected:
            problems.append(f"{path} is pinned in {LOCK} but no closure cites it")
    return list(dict.fromkeys(problems))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--write", action="store_true")
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args(argv)
    if args.write:
        (args.root / LOCK).write_text(json.dumps(build_lock(args.root), indent=2) + "\n")
        return 0
    problems = check(args.root)
    for problem in problems:
        print(problem, file=sys.stderr)
    references = closure_references(args.root)
    lock = build_lock(args.root)
    print(
        json.dumps(
            {
                "closures": len(_closures(args.root)),
                "references": len(references),
                "pinned": len(lock["records"]),
                "legacyRust": len(lock["legacyRust"]["records"]),
                "legacyArchive": "compared" if _archive(args.root, []) is not None else "commit not available",
                "problems": len(problems),
            }
        )
    )
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
