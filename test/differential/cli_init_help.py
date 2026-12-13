"""Compare CLI output and the complete directory after each invocation."""
import csv
from pathlib import Path
import subprocess
import sys
import tempfile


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


if __name__ == "__main__":
    cli, rust = map(lambda p: Path(p).resolve(), sys.argv[1:])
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
    print("CLI init and help compatibility passed")
