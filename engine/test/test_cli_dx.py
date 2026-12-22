"""Check the hints the CLI prints when a project is set up in a way that surprises its user."""

import contextlib
import csv
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from differential.config_show_functions import RUNNER, http_function

CLI = Path("build/femu_cli").resolve()
TABLE = Path(__file__).resolve().parents[1] / "verification/pict/cli_unruled.tsv"
PORTS = [flag for name in ("http", "firestore", "storage", "database", "logging", "functions", "tasks", "eventarc")
         for flag in (f"--{name}-port", "0")] + ["--hub-port", "auto"]
REFUSED = (400, 401, 403)  # Cloud Storage answers 400 for a bucket that never had rules.
CLOCK_NOTE = 'note: Functions Date is "real"; set functions.clock.date = "virtual" to advance Date.now() inside functions.\n'
OPEN_RULES = {
    "firestore": ("firestore.rules", "rules_version = '2'; service cloud.firestore { match /databases/{db}/documents "
                  "{ match /{document=**} { allow read, write: if true; } } }"),
    "storage": ("storage.rules", "rules_version = '2'; service firebase.storage { match /b/{bucket}/o "
                "{ match /{path=**} { allow read, write: if true; } } }"),
    "database": ("database.rules.json", '{"rules": {".read": true, ".write": true}}'),
}


def call(method, url, body=None, bearer=None):
    headers = {"Content-Type": "application/json"}
    if bearer:
        headers["Authorization"] = "Bearer " + bearer
    try:
        with urlopen(Request(url, None if body is None else body.encode(), headers, method=method), timeout=10) as reply:
            return reply.status, reply.read().decode()
    except HTTPError as error:
        return error.code, error.read().decode()


class Hints(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.tmp = self.root / "tmp"
        self.tmp.mkdir(0o700)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("FIREBASE_", "FIREEMU_", "FIRESTORE_", "GCLOUD_"))}
        self.env["TMPDIR"] = str(self.tmp)

    def cli(self, *args, code=0):
        result = subprocess.run([CLI, *args], cwd=self.root, env=self.env, stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, code, (args, result.stdout, result.stderr))
        return result

    @contextlib.contextmanager
    def up(self, *args, name="up"):
        """Run `fireemu up` until the block ends; the yielded dict holds its ready file and later its stderr."""
        ready = self.root / f"{name}.ready.json"
        log = self.root / f"{name}.log"
        with log.open("wb") as sink, subprocess.Popen(
                [CLI, "up", *args, *PORTS, "--owner-stdin", "--ready-file", ready], cwd=self.root, env=self.env,
                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=sink) as proc:
            try:
                deadline = time.monotonic() + 15
                while not ready.exists():
                    self.assertTrue(proc.poll() is None and time.monotonic() < deadline, log.read_text())
                    time.sleep(.02)
                run = json.loads(ready.read_text())
                yield run
                proc.stdin.close()
                self.assertEqual(proc.wait(15), 0, log.read_text())
                run["stderr"] = log.read_text()
            finally:
                if proc.poll() is None:
                    proc.kill()

    def functions(self, clock=None):
        source = self.root / "codebase"
        source.mkdir()
        (source / "runner.py").write_text(RUNNER)
        (source / "package.json").write_text('{"name":"fixture"}')
        (source / "discovery.json").write_text(json.dumps({"functions": [http_function("probe")]}))
        settings = {"schemaVersion": 1, "functions": {"source": "codebase", "runner": [sys.executable, "runner.py"]}}
        if clock:
            settings["functions"]["clock"] = {"date": clock}
        (self.root / "settings.json").write_text(json.dumps(settings))

    def lock_database(self, locked):
        """Without rules the Realtime Database is open unless this setting locks it, in either profile."""
        access = "locked" if locked else "open"
        (self.root / "fireemu.json").write_text(json.dumps({"schemaVersion": 1, "firebaseJson": "firebase.json",
                                                            "database": {"defaultAccess": access}}))

    def test_unruled_reminder(self):
        script = self.root / "client.py"
        script.write_text(CLIENT)
        with TABLE.open(newline="") as stream:
            rows = list(csv.DictReader(stream, delimiter="\t"))
        self.assertTrue(rows)
        for row in rows:
            with self.subTest(**row):
                ruled = {"none": (), "firestore": ("firestore",), "all": tuple(OPEN_RULES)}[row["rules"]]
                for name in ruled:
                    (self.root / OPEN_RULES[name][0]).write_text(OPEN_RULES[name][1])
                (self.root / "firebase.json").write_text(json.dumps({name: {"rules": OPEN_RULES[name][0]} for name in ruled}))
                self.lock_database(row["profile"] == "strict")
                options = ["--project", "demo-dx", "--only", "firestore,storage,database", "--profile", row["profile"],
                           "--log-verbosity", row["verbosity"]]
                if row["command"] == "exec":
                    result = self.cli("exec", *options, *PORTS, "--", sys.executable, script, row["caller"])
                    statuses, stderr = json.loads(result.stdout.splitlines()[-1]), result.stderr
                else:
                    with self.up(*options) as run:
                        printed = subprocess.run([sys.executable, script, row["caller"]], capture_output=True, text=True, timeout=30,
                                                 env={**self.env, **run["environment"]}, check=True).stdout
                    statuses, stderr = json.loads(printed), run["stderr"]
                refused = {name: sum(status in REFUSED for status in codes) for name, codes in statuses.items()}
                judged = row["profile"] == "strict" and row["caller"] == "anonymous"
                expected = {name: 0 if not judged or name in ruled else len(codes) for name, codes in statuses.items()}
                self.assertEqual(refused, expected, statuses)
                reminded = row["command"] == "exec" and row["verbosity"] != "quiet" and any(expected.values())
                self.assertEqual("no Security Rules are configured" in stderr, reminded, stderr)
                for name, (file, rules) in OPEN_RULES.items():
                    count = expected[name]
                    line = f"  {count} request{'' if count == 1 else 's'} without {file};"
                    self.assertEqual(line in stderr, reminded and count > 0, (name, stderr))
                    self.assertEqual(rules in stderr, reminded and count > 0, (name, stderr))

    def test_storage_rules_in_firestore_file(self):
        """A rules file of both services decides Storage too, so a refusal there is not for want of rules."""
        (self.root / "client.py").write_text(CLIENT)
        (self.root / "firebase.json").write_text('{"firestore": {"rules": "firestore.rules"}}')
        (self.root / "firestore.rules").write_text(OPEN_RULES["firestore"][1] + "\nservice firebase.storage { match /b/{bucket}/o "
                                                   "{ match /{path=**} { allow read, write: if false; } } }\n")
        result = self.cli("exec", "--project", "demo-dx", "--only", "firestore,storage,database", "--profile", "strict", *PORTS,
                          "--", sys.executable, "client.py", "anonymous")
        self.assertEqual(json.loads(result.stdout.splitlines()[-1])["storage"], [403])
        self.assertNotIn("no Security Rules", result.stderr)

    def test_printed_rules_work(self):
        script = self.root / "client.py"
        script.write_text(CLIENT)
        (self.root / "firebase.json").write_text("{}")
        self.lock_database(True)
        options = ["exec", "--project", "demo-dx", "--only", "firestore,storage,database", "--profile", "strict", *PORTS,
                   "--", sys.executable, script, "anonymous"]
        stderr = self.cli(*options).stderr
        blocks = re.findall(r"without (\S+); firebase\.json: (.+); \1:\n    (.+)\n", stderr)
        self.assertEqual(len(blocks), 3, stderr)
        for file, _, rules in blocks:
            (self.root / file).write_text(rules + "\n")
        (self.root / "firebase.json").write_text("{" + ", ".join(entry for _, entry, _ in blocks) + "}")
        result = self.cli(*options)
        self.assertNotIn("no Security Rules", result.stderr)
        self.assertFalse(any(status in REFUSED for codes in json.loads(result.stdout.splitlines()[-1]).values() for status in codes))

    def test_functions_clock(self):
        for clock, noted in ((None, True), ("real", True), ("virtual", False)):
            with self.subTest(clock=clock):
                if (self.root / "codebase").exists():
                    for file in (self.root / "codebase").iterdir():
                        file.unlink()
                    (self.root / "codebase").rmdir()
                self.functions(clock)
                with self.up("--config", "settings.json", "--project", "demo-dx", "--only", "functions") as run:
                    for _ in range(2):
                        result = self.cli("clock", "advance", "1h", "--project", "demo-dx")
                        self.assertIn("clock", json.loads(result.stdout))
                        self.assertEqual(result.stderr, CLOCK_NOTE if noted else "")
                    self.assertEqual(self.cli("clock", "--project", "demo-dx").stderr, "")
                # Whoever drives the Control API directly reads the daemon's log, which says it once.
                self.assertEqual(run["stderr"].count(CLOCK_NOTE), int(noted), run["stderr"])

    def test_clock_without_functions(self):
        with self.up("--project", "demo-dx", "--only", "firestore") as run:
            self.assertEqual(self.cli("clock", "advance", "1h", "--project", "demo-dx").stderr, "")
        self.assertNotIn("Functions Date", run["stderr"])

    def test_plan_runtime(self):
        (self.root / "firebase.json").write_text('{"functions": {"source": "functions"}}')
        source = self.root / "functions"
        source.mkdir()
        cases = (
            (("pubspec.yaml",), "Dart (pubspec.yaml)"),
            ((), "no Node.js or Python entry file"),
            (("README.md",), "no Node.js or Python entry file"),
            (("package.json",), None),
            (("index.js",), None),
            (("index.mjs",), None),
            (("main.py",), None),
            (("requirements.txt",), None),
            (("package.json", "pubspec.yaml"), None),
        )
        for files, problem in cases:
            with self.subTest(files=files):
                for file in source.iterdir():
                    file.unlink()
                for name in files:
                    (source / name).write_text("{}" if name == "package.json" else "")
                command = ["up", "--project", "demo-dx", "--only", "functions", "--plan"]
                plans = [subprocess.run([CLI, *command, *extra], cwd=self.root, env=self.env, stdin=subprocess.DEVNULL,
                                        capture_output=True, text=True, timeout=30) for extra in ((), ("--json",))]
                text, document = plans[0].stdout, json.loads(plans[1].stdout)
                service = next(entry for entry in document["services"] if entry["name"] == "functions")
                row = next(line.split() for line in text.splitlines() if line.startswith("  functions "))
                if problem is None:
                    # Python may be missing on this machine, which is another error.
                    self.assertNotIn("unsupported runtime", text + plans[0].stderr)
                    self.assertEqual(row[1], "start")
                    self.assertTrue(service["start"])
                    continue
                self.assertEqual([plan.returncode for plan in plans], [1, 1])
                self.assertEqual(row[1], "unsupported")
                self.assertNotIn("Node.js:", text)
                self.assertIn(problem, text + plans[0].stderr)
                self.assertFalse(service["start"])
                self.assertIsNone(document["functions"][0]["language"])
                self.assertIn("unsupported runtime", document["functions"][0]["error"])

    def test_unknown_command(self):
        cases = {"start": "up", "serve": "up", "emulators": "up", "run": "exec", "test": "exec", "export": "emulators:export",
                 "ui": "up", "exce": "exec", "clok": "clock", "doctr": "doctor", "confgi": "config", "emulators:strat": "emulators:start",
                 "deploy": None, "x": None, "": None}
        for typed, command in cases.items():
            for tail in ((), ("--help",), ("extra",)):
                with self.subTest(typed=typed, tail=tail):
                    hint = f" Did you mean '{command}'?" if command else ""
                    result = self.cli(typed, *tail, code=2)
                    self.assertEqual(result.stderr, f"error: unknown command '{typed}'.{hint} Run 'fireemu --help' for usage.\n")
                    self.assertEqual(result.stdout, "")
        for args in ((), ("--bad",)):
            self.assertIn("usage: fireemu init", self.cli(*args, code=2).stderr)
        # A control character in the name must not reach the terminal.
        self.assertNotIn("\x1b", self.cli("\x1b[31mup", code=2).stderr)

    def test_hub_locator(self):
        with self.up("--project", "demo-dx", "--only", "firestore", name="first") as first:
            pid = json.loads((self.tmp / "hub-demo-dx.json").read_text())["pid"]
            with self.up("--project", "demo-dx", "--only", "firestore", name="second") as second:
                pass
            with self.up("--project", "demo-other", "--only", "firestore", name="other") as other:
                pass
        self.assertIn("note: another fireemu instance is already running for project 'demo-dx'; pass a distinct --project to run "
                      "instances in parallel.", second["stderr"])
        self.assertIn(f"(pid {pid})", second["stderr"])
        for run in (first, other):
            self.assertNotIn("another fireemu instance", run["stderr"])
            self.assertNotIn("Hub locator", run["stderr"])

    def test_hub_locator_blocked(self):
        (self.tmp / "hub-demo-dx.json").mkdir()
        with self.up("--project", "demo-dx", "--only", "firestore") as run:
            pass
        self.assertIn("cannot publish the Hub locator at", run["stderr"])
        self.assertNotIn("another fireemu instance", run["stderr"])

    def test_edition_hint(self):
        body = '{"structuredPipeline":{"pipeline":{"stages":[{"name":"collection","args":[{"referenceValue":"/c"}]}]}}}'
        replies = {}
        for verbosity, edition in (("info", "standard"), ("quiet", "standard"), ("info", "enterprise")):
            with self.subTest(verbosity=verbosity, edition=edition):
                (self.root / "settings.json").write_text(json.dumps({"schemaVersion": 1, "firestore": {"edition": edition}}))
                with self.up("--config", "settings.json", "--project", "demo-dx", "--only", "firestore", "--profile", "strict",
                             "--log-verbosity", verbosity) as run:
                    documents = f"http://{run['environment']['FIRESTORE_EMULATOR_HOST']}/v1/projects/demo-dx/databases/(default)/documents"
                    self.assertEqual(call("GET", documents + "/c", bearer="owner")[0], 200)
                    replies[verbosity, edition] = [call("POST", documents + ":executePipeline", body, "owner") for _ in range(2)]
                hinted = verbosity == "info" and edition == "standard"
                self.assertEqual(run["stderr"].count('firestore.edition = "enterprise"'), int(hinted), run["stderr"])
        refused = replies["info", "standard"]
        self.assertEqual(refused, replies["quiet", "standard"])
        self.assertEqual(refused[0], refused[1])
        self.assertEqual(refused[0][0], 400)
        self.assertNotIn("firestore.edition", refused[0][1])
        self.assertEqual(replies["info", "enterprise"][0][0], 200, replies)


CLIENT = '''
import json, os, sys
from urllib.error import HTTPError
from urllib.request import Request, urlopen

def status(method, url, body=None):
    headers = {"Content-Type": "application/json"}
    if sys.argv[1] == "owner":
        headers["Authorization"] = "Bearer owner"
    try:
        with urlopen(Request(url, body, headers, method=method), timeout=10) as reply:
            return reply.status
    except HTTPError as error:
        return error.code

firestore = "http://" + os.environ["FIRESTORE_EMULATOR_HOST"] + "/v1/projects/demo-dx/databases/(default)/documents"
storage = "http://" + os.environ["FIREBASE_STORAGE_EMULATOR_HOST"] + "/v0/b/demo-dx.appspot.com/o"
database = "http://" + os.environ["FIREBASE_DATABASE_EMULATOR_HOST"]
print(json.dumps({
    "firestore": [status("PATCH", firestore + "/c/a", b'{"fields":{}}'), status("GET", firestore + "/c/a"),
                  status("POST", firestore + ":runQuery", b'{"structuredQuery":{"from":[{"collectionId":"c"}]}}')],
    "storage": [status("POST", storage + "?name=a.txt", b"x")],
    "database": [status("PUT", database + "/a.json?ns=demo-dx-default-rtdb", b"1"),
                 status("GET", database + "/a.json?ns=demo-dx-default-rtdb"),
                 status("PATCH", database + "/a.json?ns=demo-dx-default-rtdb", b'{"b":1}')],
}))
'''

if __name__ == "__main__":
    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        CLI = Path(sys.argv.pop(1)).resolve()
    unittest.main()
