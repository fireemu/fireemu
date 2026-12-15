#!/usr/bin/env python3
"""Check launcher selection without building the real differential oracle."""

import csv
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parent.parent
ORACLE = r"""#!/usr/bin/env python3
import hashlib
from pathlib import Path
import os
import signal
import subprocess
import sys
assert sys.argv[1] == "diff"
if os.environ.get("FIXTURE_ORACLE_SIGNAL"):
    os.kill(os.getpid(), signal.SIGTERM)
cases = Path("corpus").read_bytes()
key = hashlib.sha256(Path(__file__).read_bytes() + cases).hexdigest()
directory = os.environ["FEMU_RTDB_RULES_CACHE_DIR"]
cache = Path(directory) / key if directory else None
if cache is not None and cache.exists():
    reference = cache.read_bytes()
    print("warm", file=sys.stderr)
else:
    reference = cases.replace(b"input", b"answer")
    if cache is not None:
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_bytes(reference)
    print("cold", file=sys.stderr)
actual = subprocess.check_output([sys.argv[2]], input=cases)
assert actual == reference, (actual, reference)
print(actual.decode(), end="")
"""

CARGO = r"""#!/usr/bin/env python3
import json
from pathlib import Path
import shlex
import sys
args = sys.argv[1:]
if args[0] == "--version":
    print("fixture cargo")
    sys.exit()
manifest = Path(args[args.index("--manifest-path") + 1])
target = Path(args[args.index("--target-dir") + 1])
source = manifest.parent / "src/main.rs"
reference = manifest.parent.parent.parent.parent / "firebase-emulator/crates/revision"
binary = target / "oracle"
binary.parent.mkdir(parents=True, exist_ok=True)
binary.write_text(
    Path(__file__).with_name("oracle-template").read_text()
    + "\n# " + source.read_text()
    + "\n# " + reference.read_text()
)
binary.chmod(0o755)
print(json.dumps({"target": {"name": "femu-diff-oracle"}, "executable": str(binary)}))
"""

RUSTC = r"""#!/usr/bin/env python3
from pathlib import Path
import sys
toolchain = Path("toolchain")
print(toolchain.read_text() if toolchain.is_file() else "fixture stable")
"""


def command(*args, cwd):
    return subprocess.run(args, cwd=cwd, text=True, capture_output=True, check=True).stdout.strip()


def make_checkout(parent):
    checkout = parent / "femu"
    (checkout / "scripts").mkdir(parents=True)
    shutil.copy2(ROOT / "scripts/run-diff-test.sh", checkout / "scripts/run-diff-test.sh")
    shutil.copy2(ROOT / "scripts/diff-oracle-manifest.py", checkout / "scripts/diff-oracle-manifest.py")
    checks = checkout / "verification/rtdb-rules"
    checks.mkdir(parents=True)
    for check in ("check_optional_concatenation.py", "check_finite_repeat.py"):
        (checks / check).write_text("import sys, pathlib\nassert sys.argv[2] == '--oracle'\n"
                                    "assert all(pathlib.Path(sys.argv[i]).is_file() for i in (1, 3))\n")
    oracle = checkout / "tools/diff-oracle"
    (oracle / "src").mkdir(parents=True)
    (oracle / "Cargo.toml").write_text("synthetic\n")
    (oracle / "Cargo.lock").write_text("synthetic\n")
    (oracle / "src/main.rs").write_text("first source")
    reference = parent / "firebase-emulator/crates"
    reference.mkdir(parents=True)
    (reference / "revision").write_text("first reference")
    command("git", "init", "-q", cwd=checkout)
    command("git", "add", ".", cwd=checkout)
    tree = command("git", "write-tree", cwd=checkout)
    revision = command("git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
                       "commit-tree", tree, "-m", "fixture", cwd=checkout)
    command("git", "update-ref", "HEAD", revision, cwd=checkout)
    return checkout


def inputs(checkout):
    (checkout / "corpus").write_text("input 1\ninput 2\n")
    (checkout / "build").mkdir()
    cli = checkout / "build/femu_cli"
    cli.write_text("#!/bin/sh\nsed 's/input/answer/g'\n")
    cli.chmod(0o755)


def launch(checkout, env):
    result = subprocess.run(["sh", "scripts/run-diff-test.sh"], cwd=checkout, env=env,
                            text=True, capture_output=True, check=True)
    return result.stdout, result.stderr


def main():
    with tempfile.TemporaryDirectory(prefix="femu-diff-launcher-") as temp:
        base = Path(temp).resolve()
        main = make_checkout(base / "original")
        inputs(main)
        fake_bin = base / "bin"
        fake_bin.mkdir()
        for name, text in (("cargo", CARGO), ("rustc", RUSTC), ("oracle-template", ORACLE)):
            file = fake_bin / name
            file.write_text(text)
            file.chmod(0o755)
        env = {"HOME": str(base), "PATH": f"{fake_bin}:/usr/bin:/bin"}
        expected, log = launch(main, env)
        assert "cold" in log and expected == "answer 1\nanswer 2\n"
        with (ROOT / "verification/pict/diff-oracle-launcher.tsv").open() as table:
            rows = list(csv.DictReader(table, delimiter="\t"))
        for index, row in enumerate(rows):
            parent = base / str(index)
            parent.mkdir()
            work = parent / "work"
            command("git", "worktree", "add", "--detach", str(work), cwd=main)
            reference = parent / "firebase-emulator"
            if row["Reference"] == "Same":
                reference.symlink_to(base / "original/firebase-emulator")
            else:
                (reference / "crates").mkdir(parents=True)
                (reference / "crates/revision").write_text("different reference")
            if row["Oracle"] == "Different":
                (work / "tools/diff-oracle/src/main.rs").write_text("different source")
            if row["Toolchain"] == "Different":
                (work / "toolchain").write_text("fixture nightly")
            inputs(work)
            actual, log = launch(work, env)
            assert expected == actual
            shares = all(value == "Same" for value in row.values())
            assert ("warm" if shares else "cold") in log, (row, log)
            assert (work / "tools/diff-oracle/target").exists() != shares, row
            if shares:
                (work / "corpus").write_text("input 2\ninput 1\n")
                actual, log = launch(work, env)
                assert actual == "answer 2\nanswer 1\n" and "cold" in log, (actual, log)
                assert "warm" in launch(work, env)[1]
                (work / "build/femu_cli").write_text("#!/bin/sh\nprintf 'wrong answer\\n'\n")
                with subprocess.Popen(["sh", "scripts/run-diff-test.sh"], cwd=work, env=env,
                                      text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
                    _, log = proc.communicate()
                    assert proc.returncode != 0 and "warm" in log and "wrong answer" in log, log
        assert rows
        fallback = base / "missing-reference" / "work"
        fallback.parent.mkdir()
        command("git", "worktree", "add", "--detach", str(fallback), cwd=main)
        inputs(fallback)
        assert "warm" in launch(fallback, env)[1]
        assert not (fallback / "tools/diff-oracle/target").exists()
        config = fallback.parent / ".cargo" / "config.toml"
        config.parent.mkdir()
        config.write_text("[build]\njobs = 1\n")
        actual, log = launch(fallback, env)
        assert expected == actual and "cold" in log
        assert (fallback / "tools/diff-oracle/target").is_dir()
        workspace = base / "workspace-override" / "work"
        workspace.parent.mkdir()
        command("git", "worktree", "add", "--detach", str(workspace), cwd=main)
        (workspace.parent / "firebase-emulator").symlink_to(base / "original/firebase-emulator")
        (workspace / "Cargo.toml").write_text('[workspace]\nmembers = ["tools/diff-oracle"]\n')
        inputs(workspace)
        actual, log = launch(workspace, env)
        assert expected == actual and "cold" in log
        assert (workspace / "tools/diff-oracle/target").is_dir()
        for name, value in (
            ("CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS", "-L native=./local"),
            ("CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER", "./local/linker"),
            ("CC", "./local/compiler"),
        ):
            overridden = base / name / "work"
            overridden.parent.mkdir()
            command("git", "worktree", "add", "--detach", str(overridden), cwd=main)
            (overridden.parent / "firebase-emulator").symlink_to(base / "original/firebase-emulator")
            inputs(overridden)
            actual, log = launch(overridden, env | {name: value})
            assert expected == actual and "cold" in log, (name, log)
            assert (overridden / "tools/diff-oracle/target").is_dir()
        pinned = base / "pinned"
        (pinned / "crates").mkdir(parents=True)
        (pinned / "crates/revision").write_text("pinned reference")
        selected = env | {"FEMU_REFERENCE_REPO": str(pinned)}
        assert "cold" in launch(main, selected)[1]
        assert "warm" in launch(main, selected)[1]
        assert (main.parent / "firebase-emulator/crates/revision").read_text() == "first reference"
        explicit = env | {"FEMU_RTDB_RULES_CACHE_DIR": str(base / "explicit")}
        assert "cold" in launch(main, explicit)[1]
        assert "warm" in launch(main, explicit)[1]
        opt_out = env | {"FEMU_RTDB_RULES_CACHE_DIR": ""}
        assert "cold" in launch(main, opt_out)[1]
        assert "cold" in launch(main, opt_out)[1]
        killed = subprocess.run(["sh", "scripts/run-diff-test.sh"], cwd=main,
                                env=env | {"FIXTURE_ORACLE_SIGNAL": "1"}, capture_output=True)
        assert killed.returncode == 143, killed.returncode
        print(f"{len(rows)} launcher cases, ordered-corpus invalidation, fallback, and overrides passed")


if __name__ == "__main__":
    main()
