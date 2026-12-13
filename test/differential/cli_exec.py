"""Compare exec parsing, plans, child routing and shutdown against fireemu 0.79.3."""
import csv
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

TABLE = Path(__file__).resolve().parents[2] / "verification/pict/cli-exec.tsv"
AUTH = ["--only", "auth", "--auth-port", "0"]
STALE = {"FIRESTORE_EMULATOR_HOST": "old.invalid:42"}
DENY = ["--deny-inherited-emulator-env"]
ALLOW = ["--allow-inherited-emulator-env", "FIRESTORE_EMULATOR_HOST"]


def observe(binary, directory, args, extra, expected):
    env = {k: v for k, v in os.environ.items() if "EMULATOR" not in k and not k.startswith("FIREEMU_")}
    result = subprocess.run([binary, *args], env={**env, **extra}, cwd=directory, stdin=subprocess.DEVNULL,
                            capture_output=True, text=True, timeout=45)
    assert result.returncode == expected, (binary, args, result.returncode, result.stderr)
    if "--plan" in args and "--json" in args:
        return json.loads(result.stdout)
    if expected == 2 or (expected == 1 and DENY[0] in args):
        return result.stderr
    if extra and ALLOW[0] not in args and "--plan" not in args and DENY[0] not in args:
        assert "FIRESTORE_EMULATOR_HOST=old.invalid:42 is inherited" in result.stderr, result.stderr
    return result.stdout


def main(native, rust, plans_only=False):
    with tempfile.TemporaryDirectory() as directory:
        def compare(args, expected=0, env=None):
            outputs = [observe(str(Path(binary).resolve()), directory, args, env or {}, expected)
                       for binary in (rust, native)]
            assert outputs[0] == outputs[1], (args, outputs)
            return outputs[0]

        for args in ([], ["--"], ["one", "two"], ["one", "--", "two"], ["--json", "true"],
                     ["--export-on-exit", "--", "true"], ["--auth-port", "invalid", "true"],
                     ["--allow-inherited-emulator-env", "UNKNOWN", "true"]):
            compare(["exec", *args], 2)
        compare(["exec", "--plan", "echo hello"])
        compare(["emulators:exec", "--plan", "--json", *AUTH, "--", "echo", "--help"], env=STALE)
        compare(["exec", "--plan", "--json", *AUTH, *DENY, "true"], 1, STALE)
        compare(["exec", *AUTH, *DENY, "true"], 1, STALE)
        compare(["exec", "--plan", "--json", "--only", "appcheck", "--", "echo", "--help"])
        compare(["exec", "--plan", "--json", *AUTH, *DENY, *ALLOW, "true"], env=STALE)
        compare(["exec", "--plan", "--json", *AUTH, "true"],
                env={"STORAGE_EMULATOR_HOST": "http://user:example@localhost:9199"})
        config = Path(directory) / "test.json"
        config.write_text(json.dumps({"schemaVersion": 1, "profile": "emulator", "daemon": {"httpPort": 1234}}))
        compare(["exec", "--config", str(config), "--plan", "--json", "true"])
        if plans_only:
            return
        with TABLE.open() as rows:
            for row in csv.DictReader(rows, delimiter="\t"):
                script, status = {"success": ("echo ok", 0), "failure": ("exit 23", 23),
                                  "signal": ("kill -TERM $$", 143)}[row["Exit"]]
                command = [script] if row["Form"] == "shell" else ["--", "/bin/sh", "-c", script]
                compare([row["Alias"], "--log-verbosity", "quiet", *AUTH, *command], status)
        probe = """import os, sys
e = os.environ
assert e['FIRESTORE_EMULATOR_HOST'] == e['FIREBASE_FIRESTORE_EMULATOR_ADDRESS']
for key in ['FIRESTORE_EMULATOR_HOST', 'FIREBASE_AUTH_EMULATOR_HOST']:
    host, port = e[key].split(':')
    assert host == '127.0.0.1' and int(port) > 0
assert e['FIREEMU_CONTROL_TOKEN'] and e['FIREEMU_CONTROL_URL'].endswith('/v1/')
print(e['GCLOUD_PROJECT'], e['GOOGLE_CLOUD_PROJECT'], sys.argv[1])"""
        compare(["exec", "--log-verbosity", "quiet", "--only", "firestore,auth", "--firestore-port", "0", "--auth-port", "0",
                 "--project", "demo-exec", *DENY, "--", sys.executable, "-c", probe, "--help"], env=STALE)
        for policy in ([], DENY + ALLOW):
            args = ["exec", *AUTH, *policy, 'echo "$FIRESTORE_EMULATOR_HOST"']
            if policy:
                assert compare(["exec", "--log-verbosity", "quiet", *AUTH, *policy, 'echo "$FIRESTORE_EMULATOR_HOST"'], env=STALE) == "old.invalid:42\n"
            else:
                for binary in (rust, native):
                    out = observe(str(Path(binary).resolve()), directory, args, STALE, 0)
                    assert out.splitlines()[-1] == "old.invalid:42", (binary, out)
        for binary in (rust, native):
            with tempfile.TemporaryDirectory() as root:
                dest = Path(root) / "export"
                observe(str(Path(binary).resolve()), root, ["exec", *AUTH, "--export-on-exit", str(dest),
                                                           "--", "true"], {}, 0)
                assert (dest / "firebase-export-metadata.json").is_file()


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], "--plans-only" in sys.argv[3:])
