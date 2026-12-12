"""Compare product selection, startup and exact --only diagnostics with fireemu."""

import csv
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import time

TABLE = Path(__file__).resolve().parents[2] / "verification/pict/cli_only.tsv"
SERVICES = ("auth", "firestore", "storage", "functions", "eventarc", "tasks", "pubsub", "database", "appcheck", "hosting")
OTHER = ("apphosting", "dataconnect", "extensions", "remoteconfig", "remote-config", "remote_config", "hub", "ui", "logging")
SPACE = "\t\n\v\f\r \x85\xa0\u1680" + "".join(map(chr, range(0x2000, 0x200b))) + "\u2028\u2029\u202f\u205f\u3000"


def cases():
    with TABLE.open(newline="") as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            token = row["Service"] + {"bare": "", "empty": ":", "demo": ":demo", "nested": ":api:v2"}[row["Qualifier"]]
            value = {"single": token, "spaced": f", auth, ,\u3000{token}\t,,", "firstBad": f"x,{token}",
                     "lastBad": f"{token},auth,hub"}[row["List"]]
            yield row["Command"], ["--only", value]
    for command in ("show", "up"):
        yield command, []
        yield command, ["--only"]
        for first, last in (("ui", "auth"), ("appcheck", "storage"), ("functions", "functions:")):
            yield command, ["--only", first, "--only", last]
        for value in (*SERVICES, *OTHER, "", ", ,", "appcheck:demo", "eventarc,tasks", "tasks,auth", "auth,hosting",
                      "storage:bucket,functions:api", "functions: ", "storage::", "storage :a", ":bad", "remote_config:x",
                      "auth,auth,firestore", f"{SPACE}storage{SPACE},\xa0functions:api ", 'foo"\\bar', "é\t中\nx",
                      "x\u200by", "a\x01b", "x" * 1200, "appcheck:" + "a" * 1000):
            yield command, ["--only", value]
    yield "show", ["--only", "auth\xa0"]
    yield "show", ["--only", "storage\u3000"]
    yield "up", ["--only", "auth", "--ready-file", "--only"]
    yield "up", ["--config", "missing.json", "--only", "bogus"]
    yield "up", ["--only", "tasks", "--tasks-port", "0"]
    rng = random.Random(793)
    for _ in range(32):
        tokens = [rng.choice(("", *SERVICES, *OTHER, "xyz")) + rng.choice(("", ":", ":a", ": b:c")) for _ in range(3)]
        yield "show", ["--only", rng.choice(SPACE).join([",", ",,".join(tokens), ","])]


def display(binary, root, flags):
    p = subprocess.run([binary, "config", "show", "--config", "settings.json", "--json", *flags],
                       cwd=root, capture_output=True, timeout=10)
    if p.returncode:
        return p.returncode, p.stdout, p.stderr
    effective, = [row["effective"] for row in json.loads(p.stdout) if row["key"] == "appCheck.enabled"]
    return 0, effective, p.stderr


def start(binary, root, flags, reference):
    ready = root / (flags[flags.index("--ready-file") + 1] if "--ready-file" in flags else "ready.json")
    ready.unlink(missing_ok=True)
    args = [binary, "up", "--owner-stdin", "--project", "demo-cli-only", "--http-port", "0",
            "--storage-port", "0", "--firestore-port", "0", "--functions-port", "0", "--database-port", "0",
            "--pubsub-port", "0", "--ui-port", "0"]
    if "--ready-file" not in flags:
        args += ["--ready-file", ready]
    if reference:
        args += ["--hub-port", "0", "--logging-port", "0"]
    with subprocess.Popen(args + flags, cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as p:
        try:
            deadline = time.monotonic() + 10
            while not ready.is_file() and p.poll() is None and time.monotonic() < deadline:
                time.sleep(0.01)
            started = ready.is_file()
            if started:
                common = {"FIREBASE_CONFIG", "FIREEMU_CONTROL_TOKEN", "FIREEMU_CONTROL_URL", "GCLOUD_PROJECT", "GOOGLE_CLOUD_PROJECT"}
                products = set(json.loads(ready.read_text())["environment"]) - common
            stdout, stderr = p.communicate(timeout=10)
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
    if started:
        assert p.returncode == 0, (flags, p.returncode, stderr)
        return 0, products
    assert p.returncode > 0, (flags, stdout, stderr)
    return p.returncode, stdout, stderr


def main():
    native, reference = (Path(arg).resolve() for arg in sys.argv[1:])
    count = 0
    failures = []
    with tempfile.TemporaryDirectory(prefix="femu-cli-only-") as directory:
        root = Path(directory)
        services = {"auth": "enforced", "storage": "enforced", "firestore": "unenforced"}
        (root / "settings.json").write_text(json.dumps({"schemaVersion": 1, "appCheck": {"enabled": True, "services": services}}))
        for command, flags in cases():
            if command == "show":
                expected = display(reference, root, flags)
                actual = display(native, root, flags)
            else:
                expected = start(reference, root, flags, True)
                actual = start(native, root, flags, False)
            if actual != expected:
                failures.append((command, flags, expected, actual))
            count += 1
    assert not failures, (len(failures), count, failures[:4])
    print(f"{count} public --only selection and diagnostic cases matched")


if __name__ == "__main__":
    main()
