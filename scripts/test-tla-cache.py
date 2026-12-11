#!/usr/bin/env python3
"""Exercise the TLC receipt path with synthetic worktrees and a synthetic JDK."""

import csv
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parent.parent
LAUNCHER = '#!/usr/bin/env bash\nexec java -jar "$HOME/.agents/tools/issue-mece-agent/jars/tla2tools.jar" "$@"\n'
JAVA = """#!/usr/bin/env python3
import os
from pathlib import Path
import shlex
import sys
import zipfile
if sys.argv[1] == "-XshowSettings:properties":
    print("    java.home = " + str(Path(sys.argv[0]).resolve().parent.parent), file=sys.stderr)
    print("4")
    sys.exit(0)
options = [arg for arg in sys.argv[1:] if arg.startswith("-Djava.io.tmpdir=")]
if not options:
    options = [arg for arg in shlex.split(os.environ["JAVA_TOOL_OPTIONS"]) if arg.startswith("-Djava.io.tmpdir=")]
assert len(options) == 1 and Path(options[0].split("=", 1)[1]).is_dir(), options
config_path = Path(sys.argv[sys.argv.index("-config") + 1])
aba = os.environ.get("FEMU_TLA_FIXTURE_RUNTIME_ABA")
if aba and config_path.name == "Top.cfg":
    link = Path(aba)
    old = link.readlink()
    link.unlink()
    link.symlink_to(link.parent / "aba-alternate")
    link.unlink()
    link.symlink_to(old)
if changed := os.environ.get("FEMU_TLA_FIXTURE_EDIT"):
    Path(changed).write_text("FAKE_FAIL\\n")
if jar_link := os.environ.get("FEMU_TLA_FIXTURE_JAR_LINK"):
    link = Path(jar_link)
    target = Path(os.environ["FEMU_TLA_FIXTURE_JAR_NEXT"])
    link.unlink()
    link.symlink_to(target)
    with zipfile.ZipFile(sys.argv[sys.argv.index("-jar") + 1]) as archive:
        assert "changed-after-capture" not in archive.namelist()
config = config_path.read_text()
if regular_aba := os.environ.get("FEMU_TLA_FIXTURE_REGULAR_ABA"):
    installed = Path(regular_aba)
    saved = installed.with_suffix(".saved")
    used = Path(sys.argv[0]).resolve().parents[1] / "lib/modules"
    installed.rename(saved)
    try:
        installed.write_text("temporarily replaced regular file")
        assert used.read_text() != installed.read_text()
    finally:
        saved.replace(installed)
if runtime_edit := os.environ.get("FEMU_TLA_FIXTURE_RUNTIME_EDIT"):
    Path(runtime_edit).write_text("changed JVM while running")
if "FAKE_FAIL" in config or (os.environ.get("FEMU_TLA_FIXTURE_REFUSE") and "FAKE_PASS" in config):
    print("Error: unexpected failure")
    sys.exit(1)
if "FAKE_VIOLATION" in config:
    invariant = "Safe"
    if "FAKE_PRINT" in config:
        print("Error: Invariant Safe is violated.")
        invariant = "Wrong"
    print("@!@!@STARTMSG 2110:1 @!@!@")
    print(f"Invariant {invariant} is violated.")
    print("@!@!@ENDMSG 2110 @!@!@")
    sys.exit(0 if "FAKE_SUCCESS" in config else 12)
print("Model checking completed. No error has been found.")
print("4 states generated, 2 distinct states found, 0 states left on queue.")
"""
REGISTRY = """schedule_tlc Top "$TLC_WORKERS_LIGHT"
schedule_tlc_violation Top negative Safe
"""
MODEL = """---- MODULE Top ----
EXTENDS Naturals, Middle
I == INSTANCE Other
Unused == "INSTANCE Missing"
\* EXTENDS DoesNotExist
(* INSTANCE (* an inner comment *) AlsoMissing *)
====
"""


def git(root, *args):
    result = subprocess.run(["git", *args], cwd=root, text=True, check=True, capture_output=True)
    return result.stdout.strip()


def write(root, name, text, executable=False):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    if executable:
        path.chmod(0o755)


def setup(base):
    env = {"HOME": str(base), "PATH": f"{base / 'bin'}:/usr/bin:/bin", "FEMU_VERIFY_JOBS": "2"}
    write(base, "jdk/bin/java", JAVA, True)
    (base / "bin").mkdir()
    (base / "bin/java").symlink_to(base / "jdk/bin/java")
    write(base, "bin/tla2tools", LAUNCHER, True)
    write(base, "jdk/release", "fixture")
    write(base, "jdk/lib/modules", "fixture java modules")
    write(base, "jdk/lib/server/libjvm.dylib", "fixture VM")
    jar = base / ".agents/tools/issue-mece-agent/jars/tla2tools.jar"
    jar.parent.mkdir(parents=True)
    with zipfile.ZipFile(jar, "w") as archive:
        archive.writestr("tla2sany/StandardModules/Naturals.tla", "fixture")
    repo = base / "repo"
    (repo / "scripts").mkdir(parents=True)
    for script in ("verify-lib.sh", "tla-cache-key.py"):
        source = ROOT / "scripts" / script
        if source.exists():
            shutil.copyfile(source, repo / "scripts" / script)
    launcher = (ROOT / "scripts/verify-tla.sh").read_text()
    start = launcher.index("\n", launcher.index("# femu-registry-begin")) + 1
    stop = launcher.index("# femu-registry-end", start)
    write(repo, "scripts/verify-tla.sh", launcher[:start] + REGISTRY + launcher[stop:])
    write(repo, "verification/tla/Top.tla", MODEL)
    write(repo, "verification/tla/Middle.tla", "---- MODULE Middle ----\nEXTENDS Bottom\n====\n")
    write(repo, "verification/tla/Bottom.tla", "---- MODULE Bottom ----\nA == 1\n====\n")
    write(repo, "verification/tla/Other.tla", "---- MODULE Other ----\nB == 1\n====\n")
    write(repo, "verification/tla/Top.cfg", "FAKE_PASS\n")
    write(repo, "verification/tla/Top.negative.cfg", "FAKE_VIOLATION\n")
    git(repo, "init", "-q")
    git(repo, "add", ".")
    tree = git(repo, "write-tree")
    commit = git(repo, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
                 "commit-tree", tree, "-m", "fixture")
    git(repo, "update-ref", "HEAD", commit)
    return env, repo, jar


def run(repo, env, *args):
    return subprocess.run(["sh", "scripts/verify-tla.sh", *args], cwd=repo, env=env,
                          text=True, capture_output=True)


def cached(result):
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout.count("(shared TLC receipt)")


def main():
    with tempfile.TemporaryDirectory(prefix="femu tla receipts-") as td:
        base = Path(td).resolve()
        env, repo, jar = setup(base)
        assert cached(run(repo, env)) == 0
        peer = base / "peer"
        git(repo, "worktree", "add", "--detach", str(peer))
        assert cached(run(peer, env)) == 2
        assert cached(run(peer, env, "--no-cache")) == 0
        positive = next((repo / "build/tla-verified-v1").glob("Top@*.ok"))
        with (ROOT / "verification/pict/tla-cache.tsv").open() as table:
            rows = list(csv.DictReader(table, delimiter="\t"))
        for i, row in enumerate(rows):
            selected = base / f"row-{i}"
            git(repo, "worktree", "add", "--detach", str(selected))
            local_env = env.copy()
            shell = selected / "scripts/verify-tla.sh"
            selection = REGISTRY.splitlines(keepends=True)[row["Result"] == "NegativeControl"]
            shell.write_text(shell.read_text().replace(REGISTRY, selection))
            expected = 1
            if row["Input"] == "Dependency":
                write(selected, "verification/tla/Bottom.tla", f"---- MODULE Bottom ----\nA == {i+2}\n====\n")
                expected = 0
            if row["Tool"] == "Workers":
                local_env["FEMU_TLC_WORKERS"] = str(i + 3)
                expected = 0
            if row["Result"] == "Failure":
                write(selected, "verification/tla/Top.cfg", "FAKE_FAIL\n")
                for _ in range(2):
                    result = run(selected, local_env)
                    assert result.returncode == 1 and "unexpected failure" in result.stdout, result.stdout
            else:
                result = run(selected, local_env)
                assert cached(result) == expected, (row, result.stdout, result.stderr)
                assert cached(run(selected, local_env)) == 1
        positive.write_text("tla-summary: damaged\n")
        assert cached(run(peer, env)) == 1
        assert cached(run(peer, env)) == 2
        write(peer, "verification/tla/Top.negative.cfg", "FAKE_VIOLATION FAKE_SUCCESS\n")
        bogus = run(peer, env)
        assert bogus.returncode == 1 and "expected Safe to be violated" in bogus.stdout
        write(peer, "verification/tla/Top.negative.cfg", "FAKE_VIOLATION FAKE_PRINT\n")
        wrong = run(peer, env)
        assert wrong.returncode == 1 and "expected Safe to be violated" in wrong.stdout
        write(peer, "verification/tla/Top.negative.cfg", "FAKE_VIOLATION\n")
        write(peer, "verification/tla/Other.tla", "---- MODULE Other ----\nB == 2\n====\n")
        assert cached(run(peer, env)) == 0
        assert cached(run(peer, env)) == 2
        with zipfile.ZipFile(jar, "a") as archive:
            archive.writestr("change", "changed toolkit")
        assert cached(run(peer, env)) == 0
        assert cached(run(peer, env)) == 2
        write(base, "jdk/lib/modules", "changed runtime")
        assert cached(run(peer, env)) == 0
        assert cached(run(peer, env | {"JAVA_TOOL_OPTIONS": "-Xmx512m"})) == 0
        assert cached(run(peer, env | {"JAVA_TOOL_OPTIONS": "-Xmx512m"})) == 0
        cfg = peer / "verification/tla/Top.cfg"
        cfg.write_text("FAKE_PASS edited while running\n")
        assert cached(run(peer, env | {"FEMU_TLA_FIXTURE_EDIT": str(cfg)})) == 1
        assert cfg.read_text() == "FAKE_FAIL\n"
        edited = run(peer, env)
        assert edited.returncode == 1 and "unexpected failure" in edited.stdout
        write(base, "bin/shasum", "#!/bin/sh\nexit 1\n", True)
        cfg.write_text("FAKE_PASS hash command unavailable\n")
        assert cached(run(peer, env)) == 1
        assert cached(run(peer, env)) == 2
        forced = run(peer, env | {"FEMU_TLA_FIXTURE_REFUSE": "1"}, "--no-cache")
        assert forced.returncode == 1 and "unexpected failure" in forced.stdout
        cfg.write_text("FAKE_FAIL new configuration\n")
        assert run(peer, env).returncode == 1

        cfg.write_text("FAKE_PASS runtime changes during proof\n")
        proof_cache = repo / "build/tla-verified-v1"
        entries_before = set(proof_cache.glob("*.ok"))
        runtime_file = base / "jdk/lib/modules"
        assert cached(run(peer, env | {"FEMU_TLA_FIXTURE_RUNTIME_EDIT": str(runtime_file)})) == 1
        assert len(set(proof_cache.glob("*.ok")) - entries_before) == 1
        assert cached(run(peer, env)) == 0
        assert cached(run(peer, env)) == 2

        old_jar = base / "original.jar"
        new_jar = base / "changed.jar"
        shutil.copyfile(jar, old_jar)
        shutil.copyfile(jar, new_jar)
        with zipfile.ZipFile(new_jar, "a") as archive:
            archive.writestr("changed-after-capture", "changed toolkit")
        jar.unlink()
        jar.symlink_to(old_jar)
        cfg.write_text("FAKE_PASS jar link changes during proof\n")
        assert cached(run(peer, env | {
            "FEMU_TLA_FIXTURE_JAR_LINK": str(jar), "FEMU_TLA_FIXTURE_JAR_NEXT": str(new_jar),
        })) == 1
        assert jar.resolve() == new_jar
        assert cached(run(peer, env)) == 0
        assert cached(run(peer, env)) == 2

        cfg.write_text("FAKE_PASS regular runtime file rebound during proof\n")
        assert cached(run(peer, env | {"FEMU_TLA_FIXTURE_REGULAR_ABA": str(runtime_file)})) == 1
        assert cached(run(peer, env)) == 2

        installed_modules = base / "jdk/lib/modules"
        baseline_modules = base / "jdk/lib/modules-original"
        installed_modules.rename(baseline_modules)
        installed_modules.symlink_to(baseline_modules)
        write(base, "jdk/lib/aba-alternate", "transient module link target")
        entries_before = set(proof_cache.glob("*.ok"))
        for _ in range(2):
            assert cached(run(peer, env | {"FEMU_TLA_FIXTURE_RUNTIME_ABA": str(installed_modules)})) == 0
        assert set(proof_cache.glob("*.ok")) == entries_before
        installed_modules.unlink()
        baseline_modules.rename(installed_modules)

        with zipfile.ZipFile(jar, "a") as archive:
            archive.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nClass-Path: \r\n extra.jar\r\n\r\n")
        assert cached(run(peer, env)) == 0
        assert cached(run(peer, env)) == 2
        extra_jar = jar.parent / "extra.jar"
        with zipfile.ZipFile(extra_jar, "w") as archive:
            archive.writestr("extra", "local dependency")
        assert cached(run(peer, env)) == 0
        assert cached(run(peer, env)) == 2
        with zipfile.ZipFile(extra_jar, "a") as archive:
            archive.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nClass-Path: file:///external.jar\n\n")
        for _ in range(2):
            assert cached(run(peer, env)) == 0
        extra_jar.unlink()
        assert cached(run(peer, env)) == 2

        (base / "bin/java").unlink()
        write(base, "bin/java", JAVA, True)
        assert cached(run(peer, env)) == 0
        assert cached(run(peer, env)) == 0
        print(f"{len(rows)} TLC receipt cases with transitive source, JAR, JVM, and force invalidation passed")


if __name__ == "__main__":
    main()
