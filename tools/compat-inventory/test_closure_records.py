"""The records every closure cites must exist and must not change silently."""

import gzip
import hashlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest

import closure_records
from closure_records import build_lock, check, closure_references, retired_suites


def write(root: Path, path: str, text: str) -> Path:
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)
    return target


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


WORKFLOW = """jobs:
  compat-broad-tests:
    env:
      RETIRED_SUITES: |
        tools/compat-broad/fs-write-limits
        tools/compat-broad/auth-credential-tokens
"""


@pytest.fixture
def repo(tmp_path):
    record = '{"cases": [{"id": "batch-malformed-middle"}]}'
    write(tmp_path, "spec/compatibility/broad-runs/limits.json", record)
    write(tmp_path, "spec/compatibility/closure/evidence/X-comparison.json", '{"ok": true}')
    write(tmp_path, "docs/compatibility/goals.md", "# goals")
    write(tmp_path, "tools/compat-broad/auth-account-federation/test_corpus.py", "")
    write(tmp_path, ".github/workflows/compatibility-inventory.yml", WORKFLOW)
    closure = {
        "conditions": [
            {
                "source": "spec/compatibility/broad-runs/limits.json#batch-malformed-middle",
                "evidence": {
                    "comparisonPath": "spec/compatibility/closure/evidence/X-comparison.json",
                    "comparisonSha256": sha('{"ok": true}'),
                    "federationCorpus": "tools/compat-broad/auth-account-federation/test_corpus.py: 63 passed",
                    "doc": "docs/compatibility/goals.md",
                    "note": "not a path: spec only in prose",
                },
            }
        ]
    }
    write(tmp_path, "spec/compatibility/closure/X.json", json.dumps(closure))
    lock = build_lock(tmp_path)
    write(tmp_path, "spec/compatibility/closure/record-digests.json", json.dumps(lock))
    return tmp_path


def test_references_are_found_with_fragments_and_result_suffixes(repo):
    refs = closure_references(repo)
    assert {ref.path for ref in refs} == {
        "spec/compatibility/broad-runs/limits.json",
        "spec/compatibility/closure/evidence/X-comparison.json",
        "tools/compat-broad/auth-account-federation/test_corpus.py",
        "docs/compatibility/goals.md",
    }
    assert any(ref.fragment == "batch-malformed-middle" for ref in refs)


def test_the_lock_pins_only_spec_and_conformance_records(repo):
    lock = build_lock(repo)
    assert set(lock["records"]) == {
        "spec/compatibility/broad-runs/limits.json",
        "spec/compatibility/closure/evidence/X-comparison.json",
    }
    assert check(repo) == []


def test_a_changed_or_missing_record_fails(repo):
    write(repo, "spec/compatibility/broad-runs/limits.json", '{"cases": [{"id": "batch-malformed-middle"}], "x": 1}')
    assert any("limits.json" in problem and "digest" in problem for problem in check(repo))
    (repo / "docs/compatibility/goals.md").unlink()
    assert any("goals.md" in problem and "missing" in problem for problem in check(repo))


def test_a_missing_fragment_or_a_wrong_paired_digest_fails(repo):
    closure = json.loads((repo / "spec/compatibility/closure/X.json").read_text())
    closure["conditions"][0]["source"] = "spec/compatibility/broad-runs/limits.json#nowhere"
    closure["conditions"][0]["evidence"]["comparisonSha256"] = "0" * 64
    write(repo, "spec/compatibility/closure/X.json", json.dumps(closure))
    problems = check(repo)
    assert any("#nowhere" in problem for problem in problems)
    assert any("comparisonSha256" in problem for problem in problems)


def test_a_new_record_needs_a_lock_entry(repo):
    write(repo, "spec/compatibility/broad-runs/new.json", "{}")
    closure = json.loads((repo / "spec/compatibility/closure/X.json").read_text())
    closure["conditions"].append({"source": "spec/compatibility/broad-runs/new.json"})
    write(repo, "spec/compatibility/closure/X.json", json.dumps(closure))
    assert any("new.json" in problem and "not pinned" in problem for problem in check(repo))


def test_a_closure_may_not_cite_a_retired_suite(repo):
    assert retired_suites(repo) == [
        "tools/compat-broad/fs-write-limits",
        "tools/compat-broad/auth-credential-tokens",
    ]
    write(repo, "tools/compat-broad/fs-write-limits/test_x.py", "")
    closure = json.loads((repo / "spec/compatibility/closure/X.json").read_text())
    closure["conditions"].append({"source": "tools/compat-broad/fs-write-limits/test_x.py: 3 passed"})
    write(repo, "spec/compatibility/closure/X.json", json.dumps(closure))
    assert any("retired" in problem for problem in check(repo))


def test_markdown_fragments_are_heading_anchors(repo):
    write(repo, "docs/compatibility/goals.md", "# Goals\n\n## Feature group status\n\n### In-scope, application-facing contracts\n")
    closure = json.loads((repo / "spec/compatibility/closure/X.json").read_text())
    closure["conditions"][0]["evidence"]["doc"] = "docs/compatibility/goals.md#feature-group-status"
    closure["conditions"].append({"source": "docs/compatibility/goals.md#in-scope-application-facing-contracts"})
    write(repo, "spec/compatibility/closure/X.json", json.dumps(closure))
    assert check(repo) == []
    closure["conditions"].append({"source": "docs/compatibility/goals.md#missing-heading"})
    write(repo, "spec/compatibility/closure/X.json", json.dumps(closure))
    problems = check(repo)
    assert problems == ["X.json: docs/compatibility/goals.md#missing-heading names no entry in the file"]


@pytest.mark.parametrize("change", [None, "fragment", "decoded_hash", "decoded_size", "corruption", "storage_hash"])
def test_exact_eventarc_gzip_storage_and_original_identity(repo, change):
    path = "spec/compatibility/closure/evidence/EVENTARC-comparison.json.gz"
    raw = b'{"rows":[{"row":"eventarc/test#case"}]}\n'
    zipped = gzip.compress(raw, mtime=0)
    target = repo / path
    target.write_bytes(zipped)
    entry = {"path": path, "sha256": hashlib.sha256(zipped).hexdigest(),
             "decodedSha256": hashlib.sha256(raw).hexdigest(), "decodedBytes": len(raw)}
    closure = {"integratedRegression": {"comparisons": [entry]}, "source": path + "#eventarc/test#case"}
    if change == "fragment": closure["source"] = path + "#absent"
    if change == "decoded_hash": entry["decodedSha256"] = "0" * 64
    if change == "decoded_size": entry["decodedBytes"] = len(raw) - 1
    if change == "storage_hash": entry["sha256"] = "0" * 64
    if change == "corruption":
        target.write_bytes(zipped[:-1])
        entry["sha256"] = hashlib.sha256(zipped[:-1]).hexdigest()
    write(repo, "spec/compatibility/closure/EVENTARC.json", json.dumps(closure))
    lock = build_lock(repo)
    assert lock["records"][path] == hashlib.sha256(target.read_bytes()).hexdigest()
    write(repo, "spec/compatibility/closure/record-digests.json", json.dumps(lock))
    problems = check(repo)
    if change is None: assert problems == []
    else: assert any("EVENTARC-comparison" in problem or "decoded" in problem for problem in problems)


CLOSURE = "spec/compatibility/closure/X.json"
LOCK = "spec/compatibility/closure/record-digests.json"
RUST = "crates/core/tests/rules.rs"
RUST_TEXT = "fn denies_by_default() {}\n"


def git(root: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, text=True).stdout.strip()


def cite(root: Path, *conditions: dict) -> None:
    closure = json.loads((root / CLOSURE).read_text())
    closure["conditions"].extend(conditions)
    write(root, CLOSURE, json.dumps(closure))


@pytest.fixture
def archive(repo, monkeypatch):
    """The repository after the Rust sources left the tree; they remain only at the archived commit."""
    files = {
        RUST: RUST_TEXT,
        "verification/quint/Model.qnt": "module Model {}\n",
        "verification/kani/proof.rs": "fn proof() {}\n",
        "tools/old/check.rs": "fn check() {}\n",
    }
    for path, text in files.items():
        write(repo, path, text)
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    identity = ["-c", "user.name=test", "-c", "user.email=test@example.invalid"]
    commit = git(repo, *identity, "commit-tree", git(repo, "write-tree"), "-m", "archive")
    monkeypatch.setattr(closure_records, "LEGACY_COMMIT", commit)
    for path in files:
        (repo / path).unlink()
    cite(
        repo,
        {"source": f"{RUST}#denies_by_default"},
        {"source": "crates/core/tests/rules.rs: 3 passed"},
        {"source": "verification/quint/Model.qnt"},
        {"source": "verification/kani/proof.rs"},
        {"source": "legacy/rust-v0:tools/old/check.rs#check"},
        {"fixturePath": RUST, "fixtureSha256": sha(RUST_TEXT)},
    )
    write(repo, LOCK, json.dumps(build_lock(repo)))
    return repo


def test_archived_rust_evidence_needs_no_file_in_the_tree(archive):
    assert not (archive / "crates/core/tests/rules.rs").exists()
    section = json.loads((archive / LOCK).read_text())["legacyRust"]
    assert section["ref"] == "legacy/rust-v0"
    assert section["records"] == {
        RUST: {"sha256": sha(RUST_TEXT), "fragments": ["denies_by_default"]},
        "tools/old/check.rs": {"sha256": sha("fn check() {}\n"), "fragments": ["check"]},
        "verification/kani/proof.rs": {"sha256": sha("fn proof() {}\n"), "fragments": []},
        "verification/quint/Model.qnt": {"sha256": sha("module Model {}\n"), "fragments": []},
    }
    assert check(archive) == []


def test_archived_evidence_ignores_a_changed_file_in_the_tree(archive):
    write(archive, RUST, "fn renamed() {}\n")
    assert check(archive) == []


def test_only_rust_evidence_is_archived(archive):
    cite(archive, {"source": "tools/old/check.rs"}, {"source": "verification/tla/Model.tla"})
    problems = check(archive)
    assert "X.json: tools/old/check.rs is missing" in problems
    assert "X.json: verification/tla/Model.tla is missing" in problems
    assert len(problems) == 2


@pytest.mark.parametrize("shallow", [False, True])
def test_the_lock_guards_archived_evidence_with_and_without_the_commit(archive, shallow):
    if shallow:
        shutil.rmtree(archive / ".git")
    assert check(archive) == []
    lock = json.loads((archive / LOCK).read_text())
    assert build_lock(archive) == lock, "--write keeps the pinned records without the commit"

    cite(archive, {"source": "crates/core/src/absent.rs"}, {"source": f"{RUST}#no_such_test"})
    write(archive, LOCK, json.dumps(build_lock(archive)))
    problems = check(archive)
    assert any("absent.rs is not pinned" in problem for problem in problems)
    assert any("#no_such_test names no entry" in problem for problem in problems)
    assert len(problems) == 2


def test_a_forged_archive_record_fails_against_the_commit_and_the_paired_digest(archive):
    lock = json.loads((archive / LOCK).read_text())
    lock["legacyRust"]["records"][RUST]["sha256"] = "0" * 64
    write(archive, LOCK, json.dumps(lock))
    problems = check(archive)
    assert any(problem.startswith(f"{RUST} differs from legacy/rust-v0") for problem in problems)
    assert f"X.json: fixtureSha256 differs from {RUST}" in problems


def test_an_uncited_archive_record_or_another_commit_fails(archive):
    lock = json.loads((archive / LOCK).read_text())
    lock["legacyRust"]["records"]["crates/core/src/unused.rs"] = {"sha256": "0" * 64, "fragments": []}
    write(archive, LOCK, json.dumps(lock))
    assert check(archive) == ["crates/core/src/unused.rs is pinned as a legacy/rust-v0 record in "
                              f"{LOCK} but no closure cites it"]
    lock = build_lock(archive)
    lock["legacyRust"]["commit"] = "0" * 40
    write(archive, LOCK, json.dumps(lock))
    assert any("does not name legacy/rust-v0" in problem for problem in check(archive))


def test_the_archived_commit_is_the_one_the_repository_lock_names():
    lock = json.loads((closure_records.ROOT / closure_records.LOCK).read_text())["legacyRust"]
    assert (lock["ref"], lock["commit"]) == (closure_records.LEGACY_REF, closure_records.LEGACY_COMMIT)
    assert lock["records"]
