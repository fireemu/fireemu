"""Check the diagnostic bundle end to end: `exec --dump-on-failure`, `ctl diagnose`, and what neither may ever contain."""

import concurrent.futures
import csv
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

CLI = Path(__file__).resolve().parents[1] / "build/femu_cli"
COMBINATIONS = Path(__file__).resolve().parent.parent / "verification/pict/diag-dump.tsv"
PORTS = [flag for name in ("http", "firestore", "storage", "database", "logging", "functions", "tasks", "eventarc", "pubsub")
         for flag in (f"--{name}-port", "0")] + ["--hub-port", "auto"]
BUNDLE = "/v1/sessions/default/diagnostics/bundle"
PEM_LINE = "MIIEvQIBADANBgkqhkiG9w0B/QEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj"
# None of these may reach a bundle, whatever carried it into the daemon.
CANARIES = ["secret-jwt-123", "oob-secret", "AIzaSecret", "hunter2", "sess-canary", "refresh-canary", "client-canary",
            "appcheck-canary", "cookie-canary", "split-canary", PEM_LINE[:30], "short-pem-tail", "second-pem-tail", "url-canary", "YXBwOmJhc2ljLWNhbmFyeQ", "password", "controlToken", "Bearer"]
FILES = {
    "firebase.json": json.dumps({
        "firestore": {"rules": "firestore.rules", "indexes": "indexes.json"},
        "storage": {"rules": "storage.rules"},
        "database": {"rules": "database.rules.json"},
    }),
    "indexes.json": '{"indexes": [], "fieldOverrides": []}',
    "firestore.rules": "rules_version = '2'; service cloud.firestore { match /databases/{db}/documents "
                       "{ match /open/{id} { allow read, write: if true; } } }",
    "storage.rules": "rules_version = '2'; service firebase.storage { match /b/{bucket}/o { match /open/{id} { allow read; } } }",
    "database.rules.json": '{"rules": {"open": {".read": true}}}',
    "fireemu.json": json.dumps({"schemaVersion": 1, "firebaseJson": "firebase.json",
                                "functions": {"source": "codebase", "runner": [sys.executable, "runner.py"]}}),
    "codebase/.secret.local": "MULTI='line-one-7Y\n\nline-two-8X'\nEMPTY_VAR=\nSHORT=Q7Z\nPAY=Fake-Pay-3cr3t!42\nOTHER='pay\"東京'\n",
    "codebase/package.json": '{"name": "fixture"}',
}
# Speaks the worker protocol far enough to log, then writes to standard error as a crashing library would.
RUNNER = r'''
import json, sys

def frame(value):
    data = json.dumps(value).encode()
    sys.stdout.buffer.write(str(len(data)).encode() + b"\n" + data)
    sys.stdout.buffer.flush()

def log(level, message):
    frame({"type": "log", "level": level, "functionName": "charge", "invocationId": "inv-1", "message": message})

frame({"type": "hello", "runner": "fixture", "httpPort": 0,
       "appCheck": {"firebaseFunctionsVersion": "0.0.0-fixture", "instrumentation": "ok", "debugFeatures": "verified",
                    "debugMode": False, "authHeaders": ["x-callable-context-auth", "x-original-auth"]},
       "manifest": {"functions": [{"name": "charge", "generation": 2, "trigger": {"type": "http", "callable": False}}]}})
log("info", "an ordinary line")
log("error", "provider refused Fake-Pay-3cr3t!42")
log("warn", "EMPTY_VAR Q7Z")
log("warn", "second line-two-8X")
log("warn", "cut line-one-")
log("warn", 'warning ' + json.dumps('pay"東京', ensure_ascii=False))
log("error", "TypeError: card is undefined at charge (index.js:12:3)")
log("ERROR", "request failed with Authorization: Bearer secret-jwt-123")
log("error", json.dumps({"refreshToken": "refresh-canary", "client_secret": "client-canary"}))
log("error", "Set-Cookie: session=cookie-canary; X-Firebase-AppCheck: appcheck-canary")
log("error", "connect failed: postgres://app:url-canary@db/x")
log("error", "sent Basic YXBwOmJhc2ljLWNhbmFyeQ==")
log("error", "cannot load https://example.test/@scope/pkg")
log("warn", "retrying https://example.test/?oobCode=oob-secret&apiKey=AIzaSecret")
log("warning", "deprecated option")
sys.stderr.write("ReferenceError: stripe is not defined\npassword:\nsplit-canary\nafter the value\n"
                 "-----BEGIN PRIVATE KEY-----\n" + "@PEM@\n" * 3 + "short-pem-tail==\n"
                 "-----End Private Key----------begin private key-----\nsecond-pem-tail\n-----end private key-----\nafter the key\n")
sys.stderr.flush()
while header := sys.stdin.buffer.readline():
    data = sys.stdin.buffer.read(int(header))
    if not data or json.loads(data).get("type") == "shutdown":
        break
'''.replace("@PEM@", PEM_LINE)
# The command under test: it is refused by every service, then ends as argv says.
CLIENT = r'''
import json, os, signal, sys, time
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen

def call(method, url, body=None, bearer=None):
    headers = {"Content-Type": "application/json"}
    if bearer:
        headers["Authorization"] = "Bearer " + bearer
    try:
        with urlopen(Request(url, body, headers, method=method), timeout=10) as reply:
            return reply.status
    except HTTPError as error:
        error.read()
        return error.code

documents = "http://" + os.environ["FIRESTORE_EMULATOR_HOST"] + "/v1/projects/demo-diag/databases/(default)/documents"
storage = "http://" + os.environ["FIREBASE_STORAGE_EMULATOR_HOST"] + "/v0/b/demo-diag.appspot.com/o"
database = "http://" + os.environ["FIREBASE_DATABASE_EMULATOR_HOST"]
query = {"structuredQuery": {"from": [{"collectionId": "orders"}], "orderBy": [
    {"field": {"fieldPath": "total"}, "direction": "ASCENDING"}, {"field": {"fieldPath": "password"}, "direction": "DESCENDING"}]}}
seen = [
    call("GET", documents + "/orders/o1"),
    call("GET", documents + "/orders/" + quote("password=hunter2")),
    call("GET", documents + "/orders/" + quote("Bearer secret-jwt-123")),
    call("GET", documents + "/orders/" + quote("sessionInfo:sess-canary")),
    call("POST", documents + "/users/u1:runQuery", json.dumps({"structuredQuery": {"from": [{"collectionId": "notes"}]}}).encode()),
    call("GET", storage + "/private%2Fa.txt"),
    call("GET", storage + "/" + quote("t?oobCode=oob-secret&apiKey=AIzaSecret", safe="")),
    call("GET", database + "/orders.json?ns=demo-diag-default-rtdb"),
    call("PUT", database + "/orders/o1.json?ns=demo-diag-default-rtdb", b"1"),
    call("PATCH", database + "/orders.json?ns=demo-diag-default-rtdb", b'{"o2": 2}'),
    call("POST", documents + ":runQuery", json.dumps(query).encode(), "owner"),
    call("GET", documents + "/orders/" + "x" * 20000),
]
print(json.dumps(seen), flush=True)
if sys.argv[1] == "signal":
    os.kill(os.getpid(), signal.SIGTERM)
    time.sleep(10)
sys.exit(int(sys.argv[1]))
'''


def ask(url, method="GET", headers=None):
    try:
        with urlopen(Request(url, None, headers or {}, method=method), timeout=10) as reply:
            return reply.status, reply.read().decode(), reply.headers
    except HTTPError as error:
        return error.code, error.read().decode(), error.headers


class Bundle(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.tmp = self.root / "tmp"
        self.tmp.mkdir(0o700)
        self.env = {k: v for k, v in os.environ.items()
                    if not k.startswith(("FIREBASE_", "FIREEMU_", "FIRESTORE_", "GCLOUD_", "GOOGLE_"))}
        self.env["TMPDIR"] = str(self.tmp)
        (self.root / "codebase").mkdir()
        for name, text in {**FILES, "codebase/runner.py": RUNNER, "client.py": CLIENT}.items():
            (self.root / name).write_text(text)

    def exec(self, *options, command, only="firestore,storage,database,functions", profile="strict"):
        return subprocess.run([CLI, "exec", "--project", "demo-diag", "--profile", profile, "--only", only, *PORTS, *options,
                               "--", *command], cwd=self.root, env=self.env, stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, timeout=60)

    def client(self, end):
        return [sys.executable, "client.py", end]

    def assert_clean(self, text):
        for canary in CANARIES:
            self.assertNotIn(canary.lower(), text.lower())

    def check_bundle(self, text):
        self.assert_clean(text)
        bundle = json.loads(text)
        self.assertEqual(set(bundle), {"schemaVersion", "fireemuVersion", "profile", "productionExact", "edition", "uptimeMs",
                                       "services", "rulesDenials", "missingIndexes", "functionErrors", "warnings", "strictDivergences"})
        self.assertEqual((bundle["schemaVersion"], bundle["profile"], bundle["edition"]), (1, "strict", "standard"))
        self.assertEqual("fireemu " + bundle["fireemuVersion"], subprocess.check_output([CLI, "--version"], text=True).strip())
        self.assertIs(type(bundle["productionExact"]), bool)
        self.assertGreaterEqual(bundle["uptimeMs"], 0)
        self.assertLess(bundle["uptimeMs"], 60000)
        services = bundle["services"]
        for name in ("auth", "firestore", "storage", "database", "functions"):
            self.assertTrue(services[name]["enabled"] or name == "auth", (name, services))
            if services[name]["enabled"]:
                self.assertGreater(services[name]["port"], 0)
        self.assertEqual(services["hosting"], {"enabled": False})

        denials = [(d["service"], d["method"], d["path"]) for d in bundle["rulesDenials"]]
        for expected in (("firestore", "get", "orders/o1"), ("firestore", "get", "orders/[REDACTED]"),
                         ("firestore", "list", "users/u1/notes"),
                         ("storage", "get", "private/a.txt"), ("storage", "get", "t?[REDACTED]"),
                         ("database", "read", "/orders"), ("database", "write", "/orders/o1"), ("database", "update", "/orders")):
            self.assertIn(expected, denials)
        first = next(d for d in bundle["rulesDenials"] if d["path"] == "orders/o1")
        self.assertEqual({k: first[k] for k in ("database", "signedIn", "reason", "count")},
                         {"database": "(default)", "signedIn": False, "reason": "no allow rule matched", "count": 1})

        self.assertEqual(len(bundle["missingIndexes"]), 1, bundle["missingIndexes"])
        self.assertEqual([(entry["code"], entry["count"]) for entry in bundle["strictDivergences"]],
                         [("FIRESTORE_MISSING_INDEX", 1), ("HTTP_OR_FIRESTORE_LIMIT", 1)])
        missing = bundle["missingIndexes"][0]
        self.assertEqual((missing["project"], missing["index"]["collectionGroup"]), ("demo-diag", "orders"))
        self.assertEqual([f["fieldPath"] for f in missing["index"]["fields"]], ["total", "[REDACTED]", "__name__"])

        errors = [(e["source"], e["message"]) for e in bundle["functionErrors"]]
        self.assertEqual([m for s, m in errors if s == "log"], [
            "provider refused [REDACTED]", "TypeError: card is undefined at charge (index.js:12:3)", "request failed with [REDACTED]", '{"[REDACTED]',
            "Set-[REDACTED]", "connect failed: postgres[REDACTED]", "sent [REDACTED]", "cannot load https://example.test/@scope/pkg"])
        self.assertEqual([m for s, m in errors if s == "stderr"], [
            "ReferenceError: stripe is not defined", "[REDACTED]", "[REDACTED]", "after the value"] + ["[REDACTED]"] * 8
            + ["after the key"])
        self.assertEqual({e.get("function") for e in bundle["functionErrors"] if e["source"] == "log"}, {"charge"})
        notes = [w["message"] for w in bundle["warnings"]]
        self.assertIn("retrying https://example.test/?[REDACTED]", notes)
        self.assertIn("deprecated option", notes)
        self.assertIn("EMPTY_VAR [REDACTED]", notes)
        self.assertIn("second [REDACTED]", notes)
        self.assertIn("cut [REDACTED]", notes)
        self.assertIn('warning "[REDACTED]', notes)
        return bundle

    def test_supervised_node_secrets(self):
        self.env["FIREEMU_RUNNER_NODE"] = str(Path(__file__).resolve().parents[1] / "tools/runner-node/femu_runner.mjs")
        (self.root / "codebase/index.js").write_text("""
const fs = require('node:fs');
for (const line of fs.readFileSync('messages', 'utf8').trim().split('\\n')) console.error(line);
exports.charge = () => {};
exports.charge.__endpoint = {platform: 'gcfv2', httpsTrigger: {}};
""")
        self.check_reloaded_secrets({"source": "codebase", "isolation": "function"})

    def test_supervised_python_secrets(self):
        source = self.root / "codebase"
        (source / "package.json").unlink()
        (source / "requirements.txt").touch()
        python = source / "venv/bin/python"
        python.parent.mkdir(parents=True)
        python.write_text(f"""#!/bin/sh
if [ "$1" = "-I" ]; then
    printf '3.12\\n1.0\\n2.0\\n'
    exit 0
fi
exec "{sys.executable}" -B "$@"
""")
        python.chmod(0o700)
        driver = self.root / "worker.py"
        driver.write_text(f"""
import os, sys
from pathlib import Path
sys.path.insert(0, {str(Path(__file__).resolve().parents[1] / "tools/runner-python")!r})
from fireemu_runner.reload import supervise
from fireemu_runner.framing import FrameWriter, read_frame
if os.environ.pop("FIREEMU_PYTHON_WATCH", None):
    sys.exit(supervise(sys.argv[1:]))
source = Path(sys.argv[sys.argv.index("--source") + 1])
sys.stderr.write((source / "messages").read_text())
FrameWriter(sys.stdout.buffer).write({{"type": "hello", "runner": "python", "version": "3.12", "codebase": "default",
    "clock": {{"version": 1, "date": True, "timers": False}}, "httpPort": 5001,
    "manifest": {{"functions": [{{"name": "charge", "entryPoint": "charge", "region": "us-central1", "generation": 2,
                                "trigger": {{"type": "http", "callable": False}}}}], "ignored": []}}}})
while (msg := read_frame(sys.stdin.buffer)):
    if msg["type"] == "clock:set":
        FrameWriter(sys.stdout.buffer).write({{"type": "result", "invocationId": msg["invocationId"], "ok": True}})
""")
        self.env["FIREEMU_RUNNER_PYTHON"] = str(driver)
        self.check_reloaded_secrets({"source": "codebase"})

    def check_reloaded_secrets(self, functions):
        (self.root / "fireemu.json").write_text(json.dumps({"schemaVersion": 1, "functions": functions}))
        ready, log = self.root / "ready.json", self.root / "up.log"
        source = self.root / "codebase"
        messages = source / "messages"
        messages.write_text("old Fake-Pay-3cr3t!42\nfirst line-one-7Y\nsecond line-two-8X\nshort Q7Z\nempty intact\n")
        with log.open("wb") as sink, subprocess.Popen(
                [CLI, "up", "--project", "demo-diag", "--only", "functions", *PORTS, "--owner-stdin", "--ready-file", ready],
                cwd=self.root, env=self.env, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=sink) as daemon:
            try:
                deadline = time.monotonic() + 20
                while not ready.exists():
                    self.assertTrue(daemon.poll() is None and time.monotonic() < deadline, log.read_text())
                    time.sleep(.05)
                run = json.loads(ready.read_text())
                (source / ".secret.local").write_text("PAY=Updated-Pay-9X\n")
                messages.write_text("new Updated-Pay-9X\n")
                while True:
                    status, text, _ = ask(run["controlUrl"].rstrip("/") + BUNDLE, headers={"Authorization": "Bearer " + run["controlToken"]})
                    self.assertEqual(status, 200)
                    errors = [e["message"] for e in json.loads(text)["functionErrors"]]
                    if any("new " in line for line in errors):
                        break
                    self.assertTrue(daemon.poll() is None and time.monotonic() < deadline, (errors, log.read_text()))
                    time.sleep(.1)
                for value in ("Fake-Pay-3cr3t!42", "line-one-7Y", "line-two-8X", "Q7Z", "Updated-Pay-9X"):
                    self.assertNotIn(value, text)
                for label in ("old", "first", "second", "short", "new"):
                    self.assertIn(label + " [REDACTED]", errors)
                self.assertIn("empty intact", errors)
            finally:
                daemon.stdin.close()
                try:
                    daemon.wait(15)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    raise

    def test_local_port_limits_do_not_trigger_strict_reminder(self):
        script = """
import os
from http.client import HTTPConnection
from urllib.parse import urlsplit
for host in (urlsplit(os.environ['FIREEMU_CONTROL_URL']).netloc, os.environ['FIREEMU_FUNCTIONS_HOST']):
    conn = HTTPConnection(host, timeout=5)
    try:
        conn.request('POST', '/', headers={'Content-Length': '1073741824'})
        response = conn.getresponse()
        assert response.status == 413, (host, response.status)
    finally:
        conn.close()
"""
        run = self.exec(command=[sys.executable, "-c", script])
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertNotIn("strict production-parity", run.stderr)

    def test_assertion_write_reminder(self):
        script = """
import os
from urllib.request import Request, urlopen
from urllib.error import HTTPError
url = 'http://' + os.environ['FIREEMU_FIRESTORE_ASSERT_HOST'] + '/v1/projects/demo-diag/databases/(default)/documents/open/item'
try:
    urlopen(Request(url, data=b'{}', method='PATCH'), timeout=5)
except HTTPError as error:
    assert 400 <= error.code < 500
else:
    raise AssertionError('write accepted')
"""
        for profile in ("emulator", "strict"):
            run = self.exec("--firestore-assertion-port", "--firestore-assertion-env", only="firestore",
                            command=[sys.executable, "-c", script], profile=profile)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn("Firestore assertion port/token refused 1 write/transaction/Explain request(s)", run.stderr)
            self.assertNotIn("strict production-parity", run.stderr)
            self.assertNotIn("--profile emulator", run.stderr)

    def test_migration_doctor(self):
        def doctor():
            result = subprocess.run([CLI, "doctor"], cwd=self.root, env=self.env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            return result.stdout

        configured = doctor()
        self.assertIn('functions.eventConcurrency = "serial"', configured)
        self.assertNotIn("--write-missing-indexes", configured)
        self.assertNotIn("without rules", configured)
        config = json.loads(FILES["fireemu.json"])
        config["functions"]["eventConcurrency"] = "serial"
        (self.root / "fireemu.json").write_text(json.dumps(config))
        self.assertNotIn("note: functions", doctor())
        (self.root / "fireemu.json").unlink()
        (self.root / "firebase.json").write_text('{"firestore":[{"database":"(default)","rules":"firestore.rules"},{"database":"orders"}]}')
        named = doctor()
        self.assertIn('the database entry in the "firestore" array', named)
        self.assertNotIn('"firestore": {"rules"', named)
        for filename, config in (
            ("firebase.json", '{"firestore":{},"emulators":{"storage":{},"pubsub":{}}}'),
            ("fireemu.json", '{"schemaVersion":1,"firestore":{},"storage":{},"daemon":{"pubsubPort":0}}'),
            ("fireemu.toml", 'schemaVersion = 1\n[firestore]\n[storage]\n[daemon]\npubsubPort = 0'),
        ):
            path = self.root / filename
            path.write_text(config)
            result = doctor()
            path.unlink()
            if filename != "firebase.json":
                self.assertIn("rules.source", result)
                self.assertNotIn("to firebase.json.", result)
            else:
                self.assertIn('"rules": "firestore.rules"', result)
            for hint in ('storage.rules', '--write-missing-indexes',
                         'pubsub.authentication.localBearerToken = "owner"'):
                self.assertIn(hint, result)
            self.assertNotIn("eventConcurrency", result)

    def test_world_diagnostic_counts(self):
        self.env["FIREEMU_WORLD_THREADS"] = "2"
        script = """
import json, os
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from urllib.parse import urljoin

def control(env, path, method="GET", body=None):
    headers = {"Authorization": "Bearer " + env["FIREEMU_CONTROL_TOKEN"], "Content-Type": "application/json"}
    with urlopen(Request(urljoin(env["FIREEMU_CONTROL_URL"], path), body, headers, method=method), timeout=10) as reply:
        return json.load(reply)

def reject(env, path, body=None):
    url = "http://" + env["FIRESTORE_EMULATOR_HOST"] + "/v1/projects/demo-diag/databases/(default)/documents" + path
    try:
        urlopen(Request(url, body, {"Authorization": "Bearer owner", "Content-Type": "application/json"}), timeout=10)
    except HTTPError:
        return
    raise AssertionError(path)

world = control(os.environ, "/v1/worlds", "POST", b'{"functions":"none"}')
child = world["environment"]
query = {"structuredQuery": {"from": [{"collectionId": "orders"}], "orderBy": [
    {"field": {"fieldPath": "total"}, "direction": "ASCENDING"}, {"field": {"fieldPath": "password"}, "direction": "DESCENDING"}]}}
reject(child, ":runQuery", json.dumps(query).encode())
for env in (os.environ, child):
    reject(env, "/orders/" + "x" * 20000)
print(json.dumps(control(child, "/v1/sessions/default/diagnostics/bundle")))
control(os.environ, "/v1/worlds/" + world["id"], "DELETE")
print(json.dumps(control(os.environ, "/v1/sessions/default/diagnostics/bundle")))
"""
        run = self.exec(only="firestore", command=[sys.executable, "-c", script])
        self.assertEqual(run.returncode, 0, run.stderr)
        child, parent = [json.loads(line) for line in run.stdout.splitlines() if line.startswith("{")]
        for bundle, limits in ((child, 1), (parent, 2)):
            self.assertEqual({item["code"]: item["count"] for item in bundle["strictDivergences"]},
                             {"HTTP_OR_FIRESTORE_LIMIT": limits, "FIRESTORE_MISSING_INDEX": 1})
            self.assertIn("1 query(ies) refused for a missing composite index", json.dumps(bundle["warnings"]))
        self.assertIn("HTTP_OR_FIRESTORE_LIMIT=2 FIRESTORE_MISSING_INDEX=1", run.stderr)
        self.assertIn("1 query rejected for missing indexes", run.stderr)

    def test_migration_worlds(self):
        self.env["FIREEMU_WORLD_THREADS"] = "2"
        script = """
import concurrent.futures, json, os
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from urllib.parse import urljoin
hosts = [os.environ["PUBSUB_EMULATOR_HOST"]]
for _ in range(2):
    req = Request(urljoin(os.environ["FIREEMU_CONTROL_URL"], "/v1/worlds"), b'{"functions":"none"}',
                  {"Authorization":"Bearer " + os.environ["FIREEMU_CONTROL_TOKEN"], "Content-Type":"application/json"})
    hosts.append(json.load(urlopen(req))["environment"]["PUBSUB_EMULATOR_HOST"])
def refuse(host):
    url = "http://" + host + "/v1/projects/demo-diag/topics"
    try:
        urlopen(Request(url, headers={"Authorization":"Bearer owner"}))
    except HTTPError as e:
        assert e.code == 401
    else:
        raise AssertionError(host)
with concurrent.futures.ThreadPoolExecutor(3) as pool:
    list(pool.map(refuse, hosts * 2))
"""
        config = json.loads(FILES["fireemu.json"])
        config["functions"]["eventConcurrency"] = "serial"
        (self.root / "fireemu.json").write_text(json.dumps(config))
        run = self.exec(only="pubsub,functions", command=[sys.executable, "-c", script])
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("PUBSUB_OWNER_401=6", run.stderr)
        self.assertEqual(run.stderr.count("note: pubsub:"), 1)
        self.assertNotIn("eventConcurrency", run.stderr)

    def test_migration_alternate_credentials(self):
        (self.root / "fireemu.json").write_text('{"schemaVersion":1,"pubsub":{"authentication":{"localBearerToken":"owner"}}}')
        script = """
import os
from urllib.request import Request, urlopen
from urllib.error import HTTPError
url = "http://" + os.environ["PUBSUB_EMULATOR_HOST"] + "/v1/projects/demo-diag/topics"
for suffix, extra in [("?key=test", {}), ("", {"X-Goog-Api-Key":"test"})]:
    try:
        urlopen(Request(url + suffix, headers={"Authorization":"Bearer owner", **extra}))
    except HTTPError as e:
        assert e.code == 401
    else:
        raise AssertionError(suffix)
"""
        run = self.exec(only="pubsub", command=[sys.executable, "-c", script])
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertNotIn("PUBSUB_OWNER_401", run.stderr)
        self.assertNotIn("note: pubsub:", run.stderr)

    def test_migration_refusals(self):
        (self.root / "firebase.json").write_text('{}')
        script = """
import os
from urllib.request import Request, urlopen
from urllib.error import HTTPError
for host, path, method, code in [
    ('PUBSUB_EMULATOR_HOST', '/v1/projects/demo-diag/topics', 'GET', 401),
    ('FIREBASE_DATABASE_EMULATOR_HOST', '/a.json?ns=demo-diag-default-rtdb', 'PATCH', 400),
    ('FIREBASE_STORAGE_EMULATOR_HOST', '/v0/b/demo-diag.appspot.com/o/item', 'GET', 400),
]:
    headers = {} if 'STORAGE' in host else {'Authorization': 'Bearer owner', 'X-Firebase-ETag': 'true'}
    for i in range(2):
        try:
            urlopen(Request('http://' + os.environ[host] + path, b'{}' if method == 'PATCH' else None, headers, method=method))
        except HTTPError as error:
            body = error.read()
            assert error.code == code and b'note:' not in body, (host, error.code, body)
        else:
            raise AssertionError(host)
"""
        run = self.exec(only="pubsub,storage,database", command=[sys.executable, "-c", script])
        self.assertEqual(run.returncode, 0, run.stderr)
        for key, note in (("PUBSUB_OWNER_401", "pubsub: strict refused Bearer owner"),
                          ("RTDB_PATCH_ETAG", "rtdb: production"),
                          ("STORAGE_RULES_MISSING", "storage: strict")):
            self.assertEqual(run.stderr.count("note: " + note), 1, run.stderr)
            self.assertIn(key + "=2", run.stderr)
        self.assertEqual(run.stderr.count("strict production-parity refusals:"), 1)
        self.assertNotIn("eventConcurrency", run.stderr)
        for level in ("quiet", "silent"):
            run = self.exec("--log-verbosity", level, only="pubsub,storage,database,functions", command=[sys.executable, "-c", script])
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertNotIn("passthroughEnv", run.stderr)
            for product in ("pubsub", "storage", "rtdb"):
                self.assertNotIn("note: " + product, run.stderr)

    def test_migration_auth_and_buckets(self):
        (self.root / "fireemu.json").write_text('{"schemaVersion":1,"productionExact":true,"storage":{"undeclaredBuckets":"refuse"}}')
        script = """
import json, os
from urllib.request import Request, urlopen
from urllib.error import HTTPError
auth = 'http://' + os.environ['FIREBASE_AUTH_EMULATOR_HOST'] + '/identitytoolkit.googleapis.com/'
accounts = auth + 'v1/accounts:'
storage = 'http://' + os.environ['FIREBASE_STORAGE_EMULATOR_HOST'] + '/storage/v1/b/'
owner = {'Authorization':'Bearer owner', 'Content-Type':'application/json'}
urlopen(Request(auth + 'admin/v2/projects/demo-diag/config?updateMask=smsRegionConfig',
                b'{"smsRegionConfig":{"allowlistOnly":{"allowedRegions":["JP"]}}}', owner, method='PATCH')).close()
for url, data in [
    (accounts + 'signInWithCustomToken?key=k', {'token':'eyJhbGciOiJub25lIn0.eyJ1aWQiOiJ1In0.'}),
    (accounts + 'signInWithIdp?key=k', {'pendingToken':'invalid'}),
    (accounts + 'signInWithIdp?key=k', {'requestUri':'http://localhost', 'postBody':'providerId=google.com&id_token=%7B%22sub%22%3A%22u%22%7D'}),
    (accounts + 'sendVerificationCode?key=k', {'phoneNumber':'+16505550102'}),
    (storage + 'unlisted-demo-bucket/o', None),
]:
    for i in range(2):
        try:
            urlopen(Request(url, json.dumps(data).encode() if data else None, {'Content-Type':'application/json'} if data else owner))
        except HTTPError as error:
            body = error.read()
            assert error.code == (400 if data else 404) and b'note:' not in body, (url, error.code, body)
        else:
            raise AssertionError(url)
"""
        run = self.exec(only="auth,storage", command=[sys.executable, "-c", script])
        self.assertEqual(run.returncode, 0, run.stderr)
        for key, note in (("AUTH_UNSIGNED_CUSTOM_TOKEN", "auth: unsigned custom token"),
                          ("AUTH_IDP_ASSERTION", "auth: signed IdP"),
                          ("AUTH_SMS_REGION", "auth: SMS blocked"),
                          ("STORAGE_UNDECLARED_BUCKET", "storage: undeclared bucket")):
            self.assertEqual(run.stderr.count("note: " + note), 1, run.stderr)
            self.assertIn(key + ("=4" if key == "AUTH_IDP_ASSERTION" else "=2"), run.stderr)
        self.assertGreaterEqual(run.stderr.count("auth.idpSigners"), 2)

    def test_migration_soft_delete(self):
        script = """
import os
from urllib.request import Request, urlopen
from urllib.error import HTTPError
url = 'http://' + os.environ['FIREBASE_STORAGE_EMULATOR_HOST'] + '/storage/v1/b/demo-diag.appspot.com'
for i in range(2):
    try:
        urlopen(Request(url, b'{"softDeletePolicy":{"retentionDurationSeconds":"0"}}', {'Authorization':'Bearer owner'}, method='PATCH'))
    except HTTPError as error:
        assert error.code == 400 and b'unsupported bucket field' in error.read()
    else:
        raise AssertionError(url)
"""
        run = self.exec(only="storage", profile="emulator", command=[sys.executable, "-c", script])
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stderr.count("note: storage: emulator refused PATCH softDeletePolicy"), 1, run.stderr)
        self.assertNotIn("strict production-parity", run.stderr)

    def test_dump_on_failure(self):
        dump = self.root / "bundle.json"
        for end, code in (("3", 3), ("signal", 128 + signal.SIGTERM)):
            with self.subTest(end=end):
                # An older bundle is replaced, and one that anybody could read does not stay so.
                dump.write_text("stale")
                dump.chmod(0o644)
                run = self.exec("--dump-on-failure", dump, command=self.client(end))
                self.assertEqual(run.returncode, code, (run.stdout, run.stderr))
                self.assertIn(f"note: diagnostic bundle written to {dump}\n", run.stderr)
                self.assertEqual(run.stderr.count("diagnostic bundle"), 1)
                self.assertEqual(run.stderr.count("note: strict production-parity refusals: HTTP_OR_FIRESTORE_LIMIT=1 FIRESTORE_MISSING_INDEX=1\n"), 1)
                self.assertEqual(run.stderr.count("re-run with --profile emulator or inspect --dump-on-failure."), 1)
                self.assertIn('functions.eventConcurrency = "serial"', run.stderr)
                self.assertEqual(stat.S_IMODE(dump.stat().st_mode), 0o600)
                refused = json.loads(next(line for line in run.stdout.splitlines() if line.startswith("[")))
                self.assertTrue(all(code >= 400 for code in refused), refused)
                self.check_bundle(dump.read_text())
        self.assertEqual([p.name for p in self.root.glob("bundle.json*")], ["bundle.json"])

    def test_no_dump(self):
        dump = self.root / "bundle.json"
        run = self.exec("--dump-on-failure=" + str(dump), command=self.client("0"))
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertNotIn("diagnostic", run.stderr)
        self.assertFalse(dump.exists())
        run = self.exec(command=["false"], only="firestore")
        self.assertEqual(run.returncode, 1, run.stderr)
        self.assertNotIn("diagnostic", run.stderr)

    def test_dump_problems(self):
        """A bundle that cannot be written is reported and changes neither the file in the way nor the exit status."""
        other = self.root / "other"
        other.write_text("keep")
        link = self.root / "link.json"
        link.symlink_to(other)
        directory = self.root / "directory"
        directory.mkdir()
        for target in (link, directory, self.root / "absent/bundle.json"):
            with self.subTest(target=target.name):
                run = self.exec("--dump-on-failure", target, command=["sh", "-c", "exit 7"], only="firestore")
                self.assertEqual(run.returncode, 7, run.stderr)
                self.assertIn(f"error: cannot write the diagnostic bundle to {target}: ", run.stderr)
        self.assertEqual(other.read_text(), "keep")
        self.assertTrue(link.is_symlink())
        # A failed seed command is a failed run.
        dump = self.root / "seed.json"
        run = self.exec("--seed", "exit 4", "--dump-on-failure", dump, command=["true"], only="firestore")
        self.assertEqual(run.returncode, 1, run.stderr)
        self.assertEqual(json.loads(dump.read_text())["schemaVersion"], 1)

    def test_dump_combinations(self):
        """Every row of the table: how the option is written, how the run ends, what is at the target, which services run."""
        with COMBINATIONS.open(newline="") as table:
            rows = list(csv.DictReader(table, delimiter="\t"))
        self.assertGreaterEqual(len(rows), 25)

        def run(numbered):
            number, row = numbered
            home = self.root / f"row{number}"
            home.mkdir()
            target = {"orphan": home / "none/bundle.json"}.get(row["Target"], home / "bundle.json")
            if row["Target"] == "file":
                target.write_text("stale")
            elif row["Target"] == "link":
                (home / "other").write_text("keep")
                target.symlink_to(home / "other")
            elif row["Target"] == "directory":
                target.mkdir()
            before = sorted(p.name for p in home.iterdir())
            options = ["--dump-on-failure", target] if row["Form"] == "space" else [f"--dump-on-failure={target}"]
            if row["End"] == "seed":
                options += ["--seed", "exit 4"]
            script, code = {"zero": ("exit 0", 0), "one": ("exit 1", 1), "high": ("exit 200", 200), "seed": ("exit 0", 1),
                            "signal": ("kill -TERM $$", 128 + signal.SIGTERM)}[row["End"]]
            only = "firestore" if row["Services"] == "firestore" else "firestore,storage,database,functions"
            return row, home, target, before, code, self.exec(*options, command=["sh", "-c", script], only=only)

        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            for row, home, target, before, code, done in pool.map(run, enumerate(rows)):
                with self.subTest(**row):
                    self.assertEqual(done.returncode, code, done.stderr)
                    wanted, writable = row["End"] != "zero", row["Target"] in ("absent", "file")
                    self.assertEqual(done.stderr.count(f"note: diagnostic bundle written to {target}\n"), wanted and writable)
                    self.assertEqual(done.stderr.count(f"error: cannot write the diagnostic bundle to {target}: "),
                                     wanted and not writable)
                    self.assertEqual(sorted(p.name for p in home.iterdir()),
                                     ["bundle.json"] if wanted and row["Target"] == "absent" else before)
                    if wanted and writable:
                        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
                        enabled = {k for k, v in json.loads(target.read_text())["services"].items() if v["enabled"]}
                        self.assertEqual("storage" in enabled, row["Services"] == "all")
                    elif row["Target"] == "file":
                        self.assertEqual(target.read_text(), "stale")
                    elif row["Target"] == "link":
                        self.assertTrue(target.is_symlink())
                        self.assertEqual((home / "other").read_text(), "keep")

    def test_usage(self):
        for args, message in (
                (["exec", "--dump-on-failure"], "--dump-on-failure needs a file"),
                (["exec", "--dump-on-failure", "--", "true"], "--dump-on-failure needs a file"),
                (["exec", "--dump-on-failure", "", "--", "true"], "--dump-on-failure needs a file"),
                (["exec", "--dump-on-failure=", "--", "true"], "--dump-on-failure needs a non-empty value"),
                (["exec", "--attach", "--dump-on-failure", "x", "--", "true"], "exec --attach does not accept --dump-on-failure"),
                (["up", "--dump-on-failure", "x"], "--dump-on-failure"),
                (["up", "--seed", "true", "--dump-on-failure", "x"], "works with exec, not up"),
                (["ctl", "diagnose", "extra"], "ctl diagnose takes no argument")):
            with self.subTest(args=args):
                run = subprocess.run([CLI, *args], cwd=self.root, env=self.env, stdin=subprocess.DEVNULL, capture_output=True,
                                     text=True, timeout=30)
                self.assertEqual(run.returncode, 2, run.stderr)
                self.assertIn(message, run.stderr)
        for topic, text in (("exec", "--dump-on-failure <path>"), ("ctl", "diagnose")):
            self.assertIn(text, subprocess.check_output([CLI, topic, "--help"], text=True, env=self.env))

    def test_control_route(self):
        """The route wants the control token on loopback too, and `ctl diagnose` prints what it answers."""
        ready, log = self.root / "ready.json", self.root / "up.log"
        with log.open("wb") as sink, subprocess.Popen(
                [CLI, "up", "--project", "demo-diag", "--profile", "strict", "--only", "firestore,storage,database,functions",
                 *PORTS, "--owner-stdin", "--ready-file", ready], cwd=self.root, env=self.env, stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL, stderr=sink) as daemon:
            try:
                deadline = time.monotonic() + 20
                while not ready.exists():
                    self.assertTrue(daemon.poll() is None and time.monotonic() < deadline, log.read_text())
                    time.sleep(.02)
                run = json.loads(ready.read_text())
                url, token = run["controlUrl"].rstrip("/") + BUNDLE, run["controlToken"]
                for headers in ({}, {"Authorization": "Bearer owner"}, {"Authorization": "Bearer " + token[:-1]},
                                {"Authorization": token}, {"Cookie": "controlToken=" + token},
                                {"Sec-Fetch-Site": "same-origin"}, {"Origin": "http://localhost:5000"}):
                    for method in ("GET", "POST"):
                        status, body, reply = ask(url, method, headers)
                        self.assertIn(status, (401, 403), (method, headers, body))
                        self.assertNotIn("schemaVersion", body)
                self.assertEqual(ask(url + "?token=" + token)[0], 403)
                owner = {"Authorization": "Bearer " + token}
                self.assertEqual(ask(url, "POST", owner)[0], 405)
                client = subprocess.run(self.client("0"), cwd=self.root, env={**self.env, **run["environment"]},
                                        capture_output=True, text=True, timeout=30)
                self.assertEqual(client.returncode, 0, client.stderr)
                status, body, reply = ask(url, "GET", owner)
                self.assertEqual((status, reply["Cache-Control"]), (200, "no-store"))
                self.assertNotIn(token, body)
                bundle = self.check_bundle(body)
                printed = subprocess.run([CLI, "ctl", "--project", "demo-diag", "diagnose"], cwd=self.root, env=self.env,
                                         capture_output=True, text=True, timeout=30)
                self.assertEqual(printed.returncode, 0, printed.stderr)
                shown = json.loads(printed.stdout)
                self.assertGreaterEqual(shown.pop("uptimeMs"), bundle.pop("uptimeMs"))
                self.assertEqual(shown, bundle)
                daemon.stdin.close()
                self.assertEqual(daemon.wait(15), 0, log.read_text())
            finally:
                if daemon.poll() is None:
                    daemon.kill()


if __name__ == "__main__":
    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        CLI = Path(sys.argv.pop(1)).resolve()
    unittest.main()
