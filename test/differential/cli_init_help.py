"""Compare CLI output and the complete directory after each invocation."""
import csv
from pathlib import Path
import subprocess
import sys
import tempfile
import time

try:
    import tomllib
except ImportError:
    try:
        import tomli as tomllib
    except ImportError:
        from pip._vendor import tomli as tomllib


def run(binary, args, existing, answer):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        if isinstance(existing, bytes):
            (root / "firebase.json").write_bytes(existing)
        elif existing == "linked":
            (root / "firebase.json").write_bytes(b"{}")
            (root / "fireemu.toml").write_bytes(b"custom")
        elif existing == "link":
            (root / "target").write_bytes(b"original")
            (root / "fireemu.toml").symlink_to("target")
        elif existing != "empty":
            names = {"toml": "fireemu.toml", "json": "fireemu.json",
                     "firebase": "firebase.json", "reference": "fireemu.reference.toml"}
            (root / names.get(existing, existing)).write_bytes(b"{}")
        result = subprocess.run([binary] + args, cwd=root, input=answer, capture_output=True, timeout=10)
        files = {p.name: (p.lstat().st_mode, p.read_bytes()) for p in root.iterdir()}
        return (result.returncode, result.stdout.replace(bytes(root), b"ROOT"),
                result.stderr.replace(bytes(root), b"ROOT"), files)


def compare(args, existing="empty", answer=b""):
    expected = run(rust, args, existing, answer)
    actual = run(cli, args, existing, answer)
    for key, a, b in zip(("status", "stdout", "stderr", "files"), actual, expected):
        if a != b:
            raise AssertionError((args, existing, key, repr(a)[:500], repr(b)[:500]))


def check_start(binary, root, command, flags, profile):
    ready = root / "ready.json"
    ready.unlink(missing_ok=True)
    args = [binary, command, "--only", "auth", "--owner-stdin", "--ready-file", ready,
            "--http-port", "0", "--ui-port", "0", *flags]
    if binary == rust:
        args.extend(["--hub-port", "0", "--logging-port", "0"])
    with subprocess.Popen(args, cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        try:
            deadline = time.monotonic() + 10
            while not ready.exists() and proc.poll() is None and time.monotonic() < deadline:
                time.sleep(0.01)
            started = ready.exists()
            out, err = proc.communicate(timeout=10)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    if not started or proc.returncode or b"profile: " + profile not in out:
        raise AssertionError((args, proc.returncode, out, err))


def discovery(binary):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        subprocess.run([binary, "init", "--profile", "emulator"], cwd=root, input=b"", capture_output=True, check=True)
        for command in ("up", "emulators:start"):
            check_start(binary, root, command, [], b"emulator")
        (root / "fireemu.json").write_text('{"schemaVersion":1,"profile":"emulator"}')
        conflict = subprocess.run([binary, "up"], cwd=root, input=b"", capture_output=True, timeout=10)
        assert conflict.returncode == 1 and b"both fireemu.toml and fireemu.json exist" in conflict.stderr
        check_start(binary, root, "up", ["--no-config-discovery"], b"strict")
        check_start(binary, root, "up", ["--config", "fireemu.toml"], b"emulator")
        (root / "project.json").write_text("{}")
        check_start(binary, root, "up", ["--firebase-json", "project.json"], b"strict")
        (root / "fireemu.toml").unlink()
        check_start(binary, root, "up", [], b"emulator")


if __name__ == "__main__":
    cli, rust = map(lambda p: Path(p).resolve(), sys.argv[1:])
    for args in ([], ["unknown"], ["unknown", "extra", "--help"]):
        compare(args)
    for data in (b"{}\\0junk", b"{}" + b" " * 8190 + b"\\0junk"):
        compare(["init"], data)
    for name in ('a"\\x07b', 'a"\\x7fb', "a'b\\x07"):
        for binary in (rust, cli):
            status, _, err, files = run(binary, ["init", "--firebase-json", name], name, b"")
            assert status == 0, err
            assert tomllib.loads(files["fireemu.toml"][1].decode())["firebaseJson"] == name
    for args in ("--help", "-h", "help", "help unknown", "help up extra",
                 "emulators:start --only invalid", "init --profile strict --yes",
                 "init --no-interactive", "init --profile -h", "init --bad",
                 "init --firebase-json missing", "init --yes --interactive"):
        compare(args.split())
    for name in "init up exec env clock ctl emulators:export doctor capabilities config emulators:start emulators:exec".split():
        compare(["help", name])
        compare([name, "--help"])
    compare(["init", "--firebase-json", "my file.json"], "my file.json")
    for data in (b"not json", b"{bad}", b'{"x":1,}', b"[]", b'{"schemaVersion":1}',
                 b'{"auth":{"enabled":true}}', b"\xff", b'{"auth":{"providers":[]}}'):
        compare(["init"], data)
    compare(["init", "--firebase-json", "firebase.json"], "firebase")
    compare(["init", "--interactive"], "empty", b"\n\nn\n")
    compare(["init", "--profile", 'a"b'])
    compare(["init", "bad\nflag"])
    compare(["init", "--force", "--force"])
    compare(["init", "--profile"])
    compare(["init", "--reference", "--profile", "strict"], "json")
    compare(["init", "--reference", "--profile", "strict"], "toml")
    compare(["version", "--help"])
    compare(["unknown", "--help"])
    compare(["init"], "linked")
    compare(["init", "--firebase-json", "--help"])
    compare(["init", "--firebase-json", 'a"b'], 'a"b')
    compare(["init", "--firebase-json", "a\\b"], "a\\b")
    compare(["init", "--reference", "--force"], "toml")
    compare(["init", "--reference", "--force"], "json")
    compare(["init"], "toml")
    compare(["init"], "json")
    compare(["init", "--interactive"], "firebase", b"bad\nemulator\nnone\nyes\n")
    with (Path(__file__).resolve().parents[2] / "verification/pict/cli_init.tsv").open() as table:
        for existing, reference, force, profile in list(csv.reader(table, delimiter="\t"))[1:]:
            args = ["init"]
            if reference == "on":
                args.append("--reference")
            if force == "on":
                args.append("--force")
            if profile != "default":
                args.extend(["--profile", profile])
            compare(args, existing)
    with open("/dev/null", "rb") as read_only:
        for args in (["--help"], ["help", "up"]):
            result = subprocess.run([cli, *args], stdout=read_only, stderr=subprocess.PIPE, timeout=10)
            assert result.returncode == 1 and result.stderr
    for binary in (rust, cli):
        discovery(binary)
    print("CLI init and help compatibility passed")
