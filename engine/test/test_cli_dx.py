"""Check the hints the CLI prints when a project is set up in a way that surprises its user."""

import ast
import base64
import contextlib
import csv
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parent))
from differential.config_show_functions import RUNNER, http_function

CLI = Path(__file__).resolve().parents[1] / "build/femu_cli"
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
# Makes every symbolic link look like another user's: creating a real one takes a second account. The constructor leaves
# a mark, because a static or hardened binary ignores the library.
FOREIGN_LINKS = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
__attribute__((constructor)) static void loaded(void) {
  const char *mark = getenv("FOREIGN_LINKS_MARK");
  int fd = mark ? open(mark, O_CREAT | O_WRONLY, 0600) : -1;
  if (fd >= 0) close(fd);
}
static int foreign(int result, struct stat *st) {
  if (!result && S_ISLNK(st->st_mode)) st->st_uid = geteuid() + 4321;
  return result;
}
#ifdef __APPLE__
static int replaced(const char *path, struct stat *st) { return foreign(lstat(path, st), st); }
__attribute__((used, section("__DATA,__interpose"))) static const struct { const void *to, *from; } entry = {
  (const void *)replaced, (const void *)lstat};
#else
int lstat(const char *path, struct stat *st) {
  int (*real)(const char *, struct stat *) = (int (*)(const char *, struct stat *))dlsym(RTLD_NEXT, "lstat");
  return foreign(real(path, st), st);
}
#endif
"""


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

    def test_virtual_task_deadline_hint(self):
        self.env["FIREEMU_RUNNER_NODE"] = str(Path(__file__).resolve().parents[1] / "tools/runner-node/femu_runner.mjs")
        (self.root / "package.json").write_text('{"main":"index.js"}')
        (self.root / "index.js").write_text(
            "exports.work = (req, res) => setTimeout(() => res.status(500).end(), 1000);"
            "exports.work.__endpoint = {platform:'gcfv2',taskQueueTrigger:{retryConfig:{maxAttempts:2,minBackoffSeconds:2,maxBackoffSeconds:2}}};")
        (self.root / "settings.json").write_text(json.dumps({
            "schemaVersion": 1, "daemon": {"clock": "frozen", "clockStart": "2026-02-01T08:00:00Z"},
            "functions": {"source": ".", "clock": {"tasks": "virtual"}}}))
        with self.up("--only", "functions", "--project", "demo-dx", "--config", "settings.json") as run:
            queue = f"http://{run['environment']['CLOUD_TASKS_EMULATOR_HOST']}/v2/projects/demo-dx/locations/us-central1/queues/work/tasks"
            for second in ("09", "02.001"):
                task = {"scheduleTime": "2026-02-01T08:00:" + second + "Z", "httpRequest": {"body": "eyJkYXRhIjoxfQ=="}}
                status, body = call("POST", queue, json.dumps({"task": task}))
                self.assertEqual(status, 200, body)
            url = run["controlUrl"].split("/v1", 1)[0] + "/v1/sessions/default:awaitIdle"
            status, body = call("POST", url, '{"timeoutSeconds":0,"scope":"all"}', run["controlToken"])
            self.assertEqual(status, 504, body)
            message = json.loads(body)["error"]["message"]
            self.assertIn("2026-02-01T08:00:02.001", message)
            self.assertIn("advance by 3 seconds", message)
            status, body = call("POST", queue, '{"task":{"httpRequest":{"body":"eyJkYXRhIjoyfQ=="}}}')
            self.assertEqual(status, 200, body)
            task["scheduleTime"] = "2026-02-01T09:00:00Z"
            status, body = call("POST", queue, json.dumps({"task": task}))
            self.assertEqual(status, 200, body)
            status, body = call("POST", url, '{"scope":"runnable","timeoutSeconds":0}', run["controlToken"])
            self.assertEqual(status, 504, body)
            self.assertNotIn("advance by", json.loads(body)["error"]["message"])
            status, body = call("POST", url, '{"scope":"runnable","timeoutSeconds":5}', run["controlToken"])
            self.assertEqual(status, 200, body)
            self.assertEqual(json.loads(body)["tasks"]["reasons"]["retryBackoff"], 1)
            status, body = call("POST", url, '{"timeoutSeconds":0}', run["controlToken"])
            self.assertEqual(status, 504, body)
            message = json.loads(body)["error"]["message"]
            self.assertIn("2026-02-01T08:00:02", message)
            self.assertIn("advance by 2 seconds", message)

    def test_remote_config_server_hint(self):
        cases = [("app.version.matches(['^1'])", 0), ("app.customSignal['v'].matches(['x'])", 0),
                 ("app.customSignal['v'].contains(['version(x).matches(y)'])", 0), ("version(app.customSignal['v']) >= '1'", 1)]
        with self.up("--only", "auth", "--project", "demo-dx") as run:
            base = run["controlUrl"].split("/v1", 1)[0] + "/v1/projects/demo-dx/"
            headers = {"Authorization": "Bearer " + run["controlToken"], "If-Match": "*", "Content-Type": "application/json"}
            for expression, expected in cases:
                template = {"conditions": [{"name": "special", "expression": expression}],
                            "parameters": {"x": {"defaultValue": {"value": "fallback"}, "conditionalValues": {"special": {"value": "hit"}}}}}
                with urlopen(Request(base + "remoteConfig", json.dumps(template).encode(), headers, method="PUT"), timeout=5):
                    pass
                for _ in range(2):
                    status, body = call("POST", base + "namespaces/firebase:fetch", "{}", run["controlToken"])
                    self.assertEqual(status, 200, body)
                    self.assertEqual(json.loads(body)["entries"]["x"], "fallback")
                    self.assertEqual((self.root / "up.log").read_text().count("Server Template"), expected, expression)

    def test_exec_remote_config_url(self):
        key = "FIREBASE_REMOTE_CONFIG_URL_BASE"
        probe = "import json, os; print(json.dumps([os.environ['FIREEMU_CONTROL_URL'], os.environ['FIREBASE_REMOTE_CONFIG_URL_BASE']]))"
        outer = "http://127.0.0.1:12345"
        self.env["FIREEMU_CONTROL_URL"] = outer + "/v1/"
        for override in (None, "", "http://example.invalid", outer):
            with self.subTest(override=override):
                if override is not None:
                    self.env[key] = override
                result = self.cli("exec", "--only", "auth", "--project", "demo-dx", *PORTS,
                                  "--log-verbosity", "quiet", "--", sys.executable, "-c", probe)
                control, actual = json.loads(result.stdout)
                self.assertEqual(actual, control.removesuffix("/v1/") if override in (None, outer) else override)

    def test_help_matches_uncompressed_pages(self):
        source = (Path(__file__).resolve().parents[1] / "tools/femu_cli_help.c").read_text(encoding="utf-8")
        pages = dict(re.findall(r"static const char (\w+)\[\] =\n(.*?);$", source, re.M | re.S))
        topics = re.findall(r'^  \{"([^"]+)", (\w+_page),', source, re.M)
        self.assertEqual({name for _, name in topics}, {name for name in pages if name.endswith("_page")})
        for command, name in [("", "overall"), *topics]:
            with self.subTest(command=command):
                expected = ast.literal_eval("(" + pages[name] + ")")
                args = [command, "--help"] if command else ["--help"]
                output = self.cli(*args).stdout
                self.assertEqual(output, expected, "Regenerate with python3 engine/scripts/gen-cli-help.py")

    def test_exec_environment_help(self):
        page = self.cli("exec", "--help").stdout
        for key in ("FIRESTORE", "FIREBASE_AUTH", "FIREBASE_STORAGE", "FIREBASE_DATABASE", "PUBSUB"):
            self.assertIn(key + "_EMULATOR_HOST", page)
        self.assertIn("fireemu up --plan --json", page)

    def test_virtual_timer_hint(self):
        config = self.root / "settings.json"
        config.write_text(json.dumps({"schemaVersion": 1, "functions": {"source": ".", "clock": {"timers": "virtual"}}}))
        self.assertIn('functions.clock.date = "virtual"', self.cli("up", "--plan", "--config", config, code=1).stderr)

    def test_busy_port_hint(self):
        with socket.socket() as busy:
            busy.bind(("127.0.0.1", 0))
            busy.listen()
            for service, value in (("firestore", "0"), ("hub", "auto"), ("ui", "auto"), ("logging", "auto")):
                with self.subTest(service=service):
                    flags = PORTS.copy() + ["--ui-port", "auto"]
                    flag = f"--{service}-port"
                    flags[flags.index(flag) + 1] = str(busy.getsockname()[1])
                    error = self.cli("up", "--only", "firestore", *flags, code=1).stderr
                    self.assertIn(f"{flag} {value}", error)

    def test_invalid_up_before_rules(self):
        (self.root / "firebase.json").write_text('{"firestore":{"rules":"firestore.rules"}}')
        (self.root / "firestore.rules").write_text(OPEN_RULES["firestore"][1].replace("if true", "if database == 'x'"))
        self.assertIn("Rules warning", self.cli("up", "--plan").stderr)
        for args in (["--unknown-flag"], ["--http-port", "bad"]):
            self.assertNotIn("Rules warning", self.cli("up", *args, code=2).stderr)

    def test_config_sibling_hint(self):
        folder = self.root / "nested"
        folder.mkdir()
        config = folder / "settings.json"
        config.write_text('{"schemaVersion":1}')
        args = ["up", "--plan", "--config", config]
        hint = "--firebase-json <path>"
        self.assertNotIn(hint, self.cli(*args).stderr)
        sibling = folder / "firebase.json"
        sibling.write_text("{}")
        self.assertEqual(self.cli(*args).stderr.count(hint), 1)
        with self.up("--config", config, "--only", "auth") as run:
            pass
        self.assertEqual(run["stderr"].count(hint), 1)
        self.assertNotIn(hint, self.cli(*args, "--firebase-json", sibling).stderr)
        config.write_text('{"schemaVersion":1,"firebaseJson":"firebase.json"}')
        self.assertNotIn(hint, self.cli(*args).stderr)

    def test_doctor_connect_env(self):
        missing = self.cli("doctor", "--connect", code=2)
        self.assertIn("FIREEMU_CONTROL_URL", missing.stderr)
        self.assertIn("http://127.0.0.1:9099", missing.stderr)
        self.env["FIREEMU_CONTROL_URL"] = "http://127.0.0.1:1"
        self.assertIn(self.env["FIREEMU_CONTROL_URL"], self.cli("doctor", "--connect", code=1).stderr)

    def test_declared_secret_hint(self):
        self.functions()
        source = self.root / "codebase"
        funcs = [dict(http_function(name), secrets=["API_KEY"]) for name in ("one", "two")]
        (source / "discovery.json").write_text(json.dumps({"functions": funcs}))
        (source / ".env").write_text("API_KEY=never-print-this-value\n")
        for moved in (False, True):
            if moved:
                (source / ".env").rename(source / ".secret.local")
            with self.up("--config", "settings.json", "--only", "functions", name=f"secret-{moved}") as run:
                pass
            self.assertNotIn("never-print-this-value", run["stderr"])
            self.assertEqual(run["stderr"].count("API_KEY"), 0 if moved else 1, run["stderr"])
            if not moved:
                self.assertIn(".secret.local", run["stderr"])

    def test_node_declared_secret_hint(self):
        source = self.root / "functions"
        source.mkdir()
        (self.root / "firebase.json").write_text('{"functions":{"source":"functions"}}')
        (source / "package.json").write_text('{"main":"index.js"}')
        (source / "index.js").write_text("""
exports.probe = () => {};
exports.probe.__endpoint = {platform: "gcfv2", httpsTrigger: {}, secretEnvironmentVariables: [{key: "NODE_KEY"}]};
""")
        self.env["FIREEMU_RUNNER_NODE"] = str(Path(__file__).resolve().parents[1] / "tools/runner-node/femu_runner.mjs")
        (source / ".env").write_text("NODE_KEY=never-print-node-value\n")
        for overlay in (False, True):
            if overlay:
                (source / ".secret.local").write_text("NODE_KEY=never-print-secret-value\n")
            with self.up("--only", "functions", name=f"node-{overlay}") as run:
                pass
            self.assertNotIn("never-print-", run["stderr"])
            self.assertEqual(run["stderr"].count("NODE_KEY"), 0 if overlay else 1, run["stderr"])

    def test_capabilities_up_options(self):
        def manifest(*args):
            result = subprocess.run([CLI, "capabilities", *args, "--json"], cwd=self.root, env=self.env,
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(result.stdout)

        self.assertEqual(manifest("--profile", "emulator")["profile"], "emulator")
        self.assertEqual(manifest("--profile", "strict", "--plan", "--clock-start", "2026-01-01T00:00:00Z",
                                  "--firestore-port", "18080"), manifest())
        self.assertEqual(manifest(*PORTS, "--owner-stdin", "--require-control-token", "--deny-inherited-emulator-env",
                                  "--inspect-functions", "9229", "--export-on-exit", "dump", "--write-missing-indexes",
                                  "--write-missing-indexes=custom.json", "--export-on-exit=out", "--inspect-functions",
                                  "--export-on-exit", "--seed", "false"), manifest())
        (self.root / "custom.toml").write_text('schemaVersion = 1\nprofile = "emulator"\n')
        self.assertEqual(manifest("--config=custom.toml")["profile"], "emulator")
        self.assertEqual(manifest("-c", "custom.toml", "--profile=strict", "--only", "auth",
                                  "--project", "demo-test", "--auth-port=0")["profile"], "strict")
        self.assertEqual(manifest("--hub-port=auto", "--ui-port", "auto", "--logging-port=auto",
                                  "--allow-inherited-emulator-env", "FIRESTORE_EMULATOR_HOST"), manifest())
        for args in [("--firestore-port", "invalid"), ("--clock-start", "garbage"), ("--export-on-exit=",),
                     ("--log-verbosity=invalid",), ("--inspect-functions", "invalid"), ("--write-missing-indexes=",),
                     ("--allow-inherited-emulator-env", "INVALID"), ("--auth-port=auto",)]:
            result = subprocess.run([CLI, "capabilities", *args], cwd=self.root, env=self.env, capture_output=True)
            self.assertEqual(result.returncode, 2, args)
        for args in [("--profile", "other"), ("--profile=other",), ("--clock-start", "--json"),
                     ("--only", "invalid"), ("--firebase-json", "missing.json"), ("--export-on-exit", "--unknown")]:
            result = subprocess.run([CLI, "capabilities", *args], cwd=self.root, env=self.env, capture_output=True)
            self.assertNotEqual(result.returncode, 0, args)
        for flag in ("--definitely-unknown-flag", "--unknown-port", "--profile", "--clock-start"):
            result = subprocess.run([CLI, "capabilities", flag], cwd=self.root, env=self.env, capture_output=True)
            self.assertEqual(result.returncode, 2, flag)

    def test_appcheck_services(self):
        config = self.root / "fireemu.toml"
        for key in ("rtdb", "functions"):
            with self.subTest(key=key):
                config.write_text(f'schemaVersion = 1\n[appCheck]\nenabled = true\n[appCheck.services]\n{key} = "enforced"\n')
                error = self.cli("up", "--plan", "--config", str(config), code=1).stderr
                self.assertIn(f"unknown config key appCheck.services.{key}", error)
                self.assertIn("supported: auth, firestore, storage", error)
                self.assertIn("storage, database", error)
                self.assertIn("limited-use token replay protection is supported", error)

    def test_appcheck_plan(self):
        config = self.root / "fireemu.toml"
        config.write_text('schemaVersion = 1\n[appCheck]\nenabled = true\n[appCheck.services]\n'
                          'auth = "unenforced"\nfirestore = "enforced"\nstorage = "enforced"\ndatabase = "metrics"\n')
        args = ("up", "--plan", "--config", str(config))
        (self.root / "firebase.json").write_text("{}")
        plan = self.cli(*args).stdout
        self.assertIn("no firebase.json loaded", plan)
        self.assertIn("firebase.json has no hosting.public", self.cli(*args, "--firebase-json", "firebase.json").stdout)
        self.assertIn("auth=unenforced, firestore=enforced, storage=enforced, database=metrics (REST/SSE only)", plan)
        self.assertIn("limited-use token replay protection is supported", plan)
        services = json.loads(self.cli(*args, "--only", "firestore", "--json").stdout)["services"]
        note = next(item["note"] for item in services if item["name"] == "appcheck")
        self.assertIn("auth=off, firestore=enforced, storage=off", note)

    def test_appcheck_database_only(self):
        config = self.root / "fireemu.toml"
        config.write_text('schemaVersion = 1\n[appCheck]\nenabled = true\n[appCheck.services]\ndatabase = "enforced"\n')
        args = ("--config", str(config), "--project", "demo-dx", "--only", "database")
        self.assertIn("database=enforced (REST/SSE only)", self.cli("up", "--plan", *args).stdout)
        with self.up(*args) as run:
            url = f"http://{run['environment']['FIREBASE_DATABASE_EMULATOR_HOST']}/.json"
            status, body = call("GET", url)
            self.assertEqual(status, 401)
            self.assertIn("App Check", json.loads(body)["error"])
            self.assertEqual(call("GET", url, bearer="owner")[0], 200)
            self.assertEqual(call("GET", url + "?access_token=owner")[0], 200)
        with self.up(*args, "--profile", "emulator", name="emulator") as run:
            base = f"http://{run['environment']['FIREBASE_DATABASE_EMULATOR_HOST']}"
            url = base + "/.json"
            rules = json.dumps({"rules": {".read": "auth != null && auth.uid == 'u1'"}})
            self.assertEqual(call("PUT", base + "/.settings/rules.json", rules, bearer="owner")[0], 200)
            override = "auth_variable_override=%7B%22uid%22%3A%22u1%22%7D"
            for suffix, bearer in [("", "foo"), ("?access_token=foo", None), ("?" + override, "foo")]:
                status, body = call("GET", url + suffix, bearer=bearer)
                self.assertEqual(status, 401)
                self.assertIn("App Check", json.loads(body)["error"])
            self.assertEqual(call("GET", url + "?" + override, bearer="owner")[0], 200)
            self.assertEqual(call("GET", url + "?access_token=owner&" + override)[0], 200)
            status, body = call("GET", url + "?auth_variable_override=null", bearer="owner")
            self.assertEqual(status, 401)
            self.assertIn("Permission denied", json.loads(body)["error"])

    def test_export_pubsub_note(self):
        for only in ("auth", "auth,pubsub"):
            with self.subTest(only=only):
                result = self.cli("exec", "--only", only, "--http-port", "0", "--hub-port", "auto",
                                  "--logging-port", "0", "--pubsub-port", "0", "--export-on-exit", only, "--", "true")
                self.assertIn("exported to ", result.stdout)
                notes = [line for line in result.stdout.splitlines() if "Pub/Sub topics" in line]
                self.assertEqual(len(notes), int("pubsub" in only))
                if notes:
                    self.assertIn("subscriptions", notes[0])
                    self.assertIn("POST /v1/sessions/default/snapshots", notes[0])

    def test_canonical_firebase_selection(self):
        config = self.root / "fireemu.toml"
        (self.root / "firebase.json").write_text('{"emulators":{"pubsub":{"port":8765}}}')
        for link in ("none", "flag", "entry"):
            with self.subTest(link=link):
                config.write_text("schemaVersion = 1\n" + ('firebaseJson = "./firebase.json"\n' if link == "entry" else ""))
                args = ["--config", "fireemu.toml"]
                if link == "flag":
                    args.extend(["--firebase-json", "firebase.json"])
                for command, tail in (("up", ()), ("exec", ("--", "true"))):
                    plan = self.cli(command, "--plan", "--json", *args, *tail)
                    services = json.loads(plan.stdout)["services"]
                    self.assertEqual(next(x["start"] for x in services if x["name"] == "pubsub"), link != "none")
                shown = self.cli("config", "show", "--json", *args)
                port = next(row["value"] for row in json.loads(shown.stdout) if row["key"] == "daemon.pubsubPort")
                self.assertEqual(port == 8765, link != "none")
                if link == "none":
                    with self.up(*args) as ready:
                        self.assertNotIn("PUBSUB_EMULATOR_HOST", ready["environment"])
        config.write_text("schemaVersion = 1\n")
        (self.root / "firebase.json").write_text("{")
        with self.up("--config", config, name="invalid") as ready:
            self.assertNotIn("PUBSUB_EMULATOR_HOST", ready["environment"])

    def test_database_rules_selection(self):
        name, rules = OPEN_RULES["database"]
        (self.root / name).write_text(rules)
        (self.root / "firebase.json").write_text(json.dumps({"database": {"rules": name}}))
        for flags in ((), ("--only", "auth")):
            plan = self.cli("up", "--plan", "--json", *flags)
            services = json.loads(plan.stdout)["services"]
            self.assertEqual(next(x["start"] for x in services if x["name"] == "database"), not flags)

    def test_firebase_tools_global_flags(self):
        (self.root / "alternate.json").write_text('{"emulators":{"auth":{"port":9188}}}')
        options = ["--debug", "--non-interactive", "--token", "secret-value", "--account", "private@example.org"]
        child = ["true", "-c", "--token", "child", "--debug"]
        for command in ("emulators:start", "emulators:exec"):
            tail = ["--", *child] if command == "emulators:exec" else []
            for before, after in ((options, ["-c", "alternate.json"]), (["-c", "alternate.json"], options)):
                result = self.cli(*before, "--project", "demo-flags", command, *after, "--only", "auth", "--plan", "--json", *tail)
                for value in ("secret-value", "private@example.org"):
                    self.assertNotIn(value, result.stdout + result.stderr)
                plan = json.loads(result.stdout)
                self.assertEqual(plan["project"]["id"], "demo-flags")
                self.assertEqual(Path(plan["configuration"]["firebaseJson"]).resolve(), (self.root / "alternate.json").resolve())
                if tail:
                    self.assertEqual(plan["exec"]["argv"], child)
        result = self.cli("--project=demo-flags", "exec", "--token=secret-value", "--account=private@example.org",
                          "--only", "auth", "--plan", "--json", "true")
        self.assertEqual(json.loads(result.stdout)["project"]["id"], "demo-flags")
        self.assertNotIn("secret-value", result.stdout + result.stderr)
        self.assertNotIn("private@example.org", result.stdout + result.stderr)
        for option in ("--token", "--account", "-c"):
            self.cli("exec", "--plan", option, "--", "true", code=2)

    def test_initialize_server_command(self):
        for command, flags in (("up", ["--owner-stdin"]), ("exec", ["--", "true"])):
            result = self.cli(command, "--project", "bad/id", *flags, code=1)
            self.assertIn(f"femu_cli {command}: failed to initialize server", result.stderr)

    def test_ui_collision(self):
        for explicit in (False, True):
            emulators = {"hub": {"port": 4000}, "ui": {"enabled": True}}
            if explicit:
                emulators["ui"]["port"] = 4000
            (self.root / "firebase.json").write_text(json.dumps({"emulators": emulators}))
            for flags in (("--plan", "--json"), ("--owner-stdin",)):
                result = self.cli("up", "--only", "firestore", "--firestore-port", "0", "--logging-port", "0",
                                  *flags, code=int(explicit))
                self.assertIn("UI port 4000", result.stderr)
                if not explicit and "--plan" in flags:
                    services = {s["name"]: s for s in json.loads(result.stdout)["services"]}
                    self.assertFalse(services["ui"]["start"])
                    self.assertTrue(services["hub"]["start"])

    def test_init_missing_indexes(self):
        indexes = self.root / "firestore.indexes.json"
        (self.root / "firebase.json").write_text(json.dumps({"firestore": {"indexes": indexes.name}}))
        result = self.cli("init", "--firebase-json", "firebase.json")
        self.assertIn("warning:", result.stderr)
        self.assertIn(indexes.name, result.stderr)
        self.assertNotIn("up --plan passed", result.stdout)
        self.assertTrue((self.root / "fireemu.toml").exists())
        self.assertFalse(indexes.exists())
        self.cli("up", "--plan", code=1)
        indexes.write_text('{"indexes":[],"fieldOverrides":[]}')
        self.cli("up", "--plan")

    def test_strict_webchannel_restart(self):
        from differential.firestore_webchannel_document import PROJECT, STAMP, Subscription, add_target, resume_finished, target_change
        self.env["HOME"] = str(self.root)
        key = self.root / ".fireemu-wc-resume-v1"
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = str(sock.getsockname()[1])
        args = ("--only", "firestore", "--project", PROJECT, "--profile", "strict", "--clock-start", STAMP)
        for owner, number in ((True, port), (False, "0")):
            with self.up(*args, name=f"private-{number}", owner=owner, port=number):
                self.assertFalse(key.exists())
        key.write_bytes(b"short")
        key.chmod(0o600)
        with self.up(*args):
            self.assertEqual(key.read_bytes(), b"short")
        target = add_target()
        with self.up(*args, name="first", owner=False, port=port) as ready:
            repaired = key.read_bytes()
            self.assertEqual(len(repaired), 32)
            channel = Subscription(ready["environment"]["FIRESTORE_EMULATOR_HOST"], target)
            token = channel.until(resume_finished)[-1]["targetChange"]["resumeToken"]
        target["addTarget"]["resumeToken"] = token
        with self.up(*args, name="second", owner=False, port=port) as ready:
            self.assertEqual(key.read_bytes(), repaired)
            channel = Subscription(ready["environment"]["FIRESTORE_EMULATOR_HOST"], target)
            rows = channel.until(resume_finished)
            self.assertIn(("RESET", [2]), list(map(target_change, rows)))
            self.assertIn(("CURRENT", [2]), list(map(target_change, rows)))

    def test_exec_invalid_index_scope(self):
        (self.root / "firebase.json").write_text('{"firestore":{"indexes":"firestore.indexes.json"}}')
        (self.root / "firestore.indexes.json").write_text('{"indexes":[{"collectionGroup":"g","queryScope":"BAD"}]}')
        result = self.cli("exec", "--project", "demo-dx", "--only", "firestore", *PORTS, "--", "true", code=1)
        self.assertIn("firestore.indexes.json: unsupported queryScope BAD", result.stderr)

    def test_init_invalid_indexes(self):
        (self.root / "firebase.json").write_text('{"firestore":{"indexes":"broken.json"}}')
        (self.root / "broken.json").write_text('{"indexes":[{}]}')
        self.cli("init", "--firebase-json", "firebase.json", code=1)
        self.assertFalse((self.root / "fireemu.toml").exists())

    def test_ttl_docs(self):
        root = Path(__file__).resolve().parents[2]
        pages = [root / "docs/compatibility/firestore-ttl.md", *(root / "site/src/content/docs").rglob("products/firestore.mdx")]
        for page in pages:
            for term in ("86400", "24", "firestore.ttlSweepIntervalSeconds", "POST /v1/firestore/ttl:sweep", "deletedDocumentCount"):
                self.assertIn(term, page.read_text(), str(page))

    def test_index_json_comments(self):
        (self.root / "firebase.json").write_text('{"firestore":{"indexes":"firestore.indexes.json"}}')
        for marker in ("// note", "/* note */"):
            (self.root / "firestore.indexes.json").write_text("{\n  " + marker + "\n}")
            result = self.cli("up", "--plan", code=1)
            self.assertIn("line 2", result.stderr)
            self.assertIn("comments are not allowed in JSON", result.stderr)

        for marker in (b"//", b"/*", b"\\n//"):
            (self.root / "firestore.indexes.json").write_bytes(b'{"key":"' + marker + b'\xff"}')
            result = self.cli("up", "--plan", code=1)
            self.assertIn("does not parse as JSON", result.stderr)
            self.assertNotIn("comments are not allowed in JSON", result.stderr)

    def test_browser_header_diagnostic(self):
        with self.up("--only", "auth", "--project", "demo-dx") as run:
            url = run["controlUrl"].split("/v1", 1)[0] + "/v1/sessions/default:awaitIdle"
            with self.assertRaises(HTTPError) as error:
                urlopen(Request(url, b"{}", headers={"Referer": "http://localhost/private?secret=hidden"}), timeout=5)
            self.assertEqual(error.exception.code, 403)
            self.assertIn(b"CONTROL_TOKEN_REQUIRED", error.exception.read())
        self.assertIn("browser-header=referer", run["stderr"].lower())
        self.assertNotIn("secret=hidden", run["stderr"])

    def test_index_parse_location(self):
        (self.root / "firebase.json").write_text('{"firestore":{"indexes":"firestore.indexes.json"}}')
        (self.root / "firestore.indexes.json").write_text('{\n"indexes": [}\n')
        for command in (["up", "--plan"], ["doctor"]):
            result = self.cli(*command, code=1)
            self.assertEqual(result.stderr.count("firestore.indexes.json"), 1, result.stderr)
            self.assertIn("line 2", result.stderr)

    def test_index_preflight(self):
        for filename, config in (("firebase.json", {"firestore": {"indexes": "missing.json"}}),
                                 ("fireemu.json", {"schemaVersion": 1, "firestore": {"indexFile": "missing.json"}})):
            path = self.root / filename
            path.write_text(json.dumps(config))
            for command in (["up", "--plan"], ["doctor"]):
                with self.subTest(filename=filename, command=command):
                    result = self.cli(*command, code=1)
                    self.assertIn('missing.json: cannot read the index file; create {"indexes":[],"fieldOverrides":[]}', result.stderr)
                    if filename == "firebase.json":
                        self.assertIn("--write-missing-indexes", result.stderr)
            path.unlink()

    def test_cross_site_database_requests(self):
        self.env["FIREEMU_TRUSTED_REFERER_ORIGIN"] = "https://app.example:8443"
        with self.up("--only", "database", "--project", "demo-dx") as run:
            base = "http://" + run["environment"]["FIREBASE_DATABASE_EMULATOR_HOST"]
            for route in ("/.json?callback=result&access_token=owner", "/.lp?start=t", "/.lp?id=missing"):
                for headers in ({"Sec-Fetch-Site": "cross-site"}, *(
                        {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Dest": dest, "Sec-Fetch-Mode": mode, **ref}
                        for dest, mode in (("script", "no-cors"), ("image", "no-cors"), ("document", "navigate"))
                        for ref in ({}, {"Referer": "https://app.example:8444/"})),
                                {"Referer": "https://app.example.evil/", "Sec-Fetch-Site": "cross-site"}):
                    with self.assertRaises(HTTPError) as error:
                        urlopen(Request(base + route, headers=headers), timeout=5)
                    self.assertEqual(error.exception.code, 403)
                    self.assertIn(b"forbidden origin", error.exception.read())
            with urlopen(Request(base + "/.json?ns=demo-dx-default-rtdb&access_token=owner",
                                 headers={"Referer": "https://external.example/"}), timeout=5) as response:
                self.assertIsNone(json.load(response))
            headers = {"Referer": "https://app.example:8443/page", "Sec-Fetch-Site": "cross-site"}
            with urlopen(Request(base + "/.json?ns=demo-dx-default-rtdb&access_token=owner", headers=headers), timeout=5) as response:
                self.assertIsNone(json.load(response))

    def test_cross_site_storage_objects(self):
        (self.root / "storage.rules").write_text(OPEN_RULES["storage"][1])
        (self.root / "firebase.json").write_text('{"storage":{"rules":"storage.rules"}}')
        with self.up("--only", "storage", "--project", "demo-dx") as run:
            base = "http://" + run["environment"]["FIREBASE_STORAGE_EMULATOR_HOST"]
            objects = "/v0/b/demo-bucket/o"
            paths = {"xml": "/demo-bucket/file.txt", "firebase": objects + "/file.txt?alt=media", "list": objects}
            self.assertEqual(call("POST", base + objects + "?name=file.txt", "content", "owner")[0], 200)
            with TABLE.with_name("storage-browser.tsv").open() as rows:
                cases = csv.reader(rows, delimiter="\t")
                self.assertEqual(next(cases), ["Route", "Mode", "Dest"])
                for route, mode, dest in cases:
                    headers = {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": mode, "Sec-Fetch-Dest": dest}
                    # The XML API requires credentials independently of browser admission.
                    if route == "xml":
                        headers["Authorization"] = "Bearer owner"
                    allowed = route != "list" and ((mode == "navigate" and dest == "document") or
                                                   (mode == "no-cors" and dest in ("image", "video", "audio")))
                    with self.subTest(route=route, mode=mode, dest=dest):
                        request = Request(base + paths[route], headers=headers)
                        if allowed:
                            with urlopen(request, timeout=5) as response:
                                self.assertEqual(response.read(), b"content")
                        else:
                            with self.assertRaises(HTTPError) as error:
                                urlopen(request, timeout=5)
                            self.assertEqual(error.exception.code, 403)
                            self.assertIn(b"forbidden origin", error.exception.read())

    def test_cross_site_auth_navigation(self):
        with self.up("--only", "auth", "--project", "demo-dx") as run:
            base = "http://" + run["environment"]["FIREBASE_AUTH_EMULATOR_HOST"]
            api = base + "/identitytoolkit.googleapis.com/v1/accounts:"
            headers = {"Content-Type": "application/json"}
            account = {"email": "nav@example.test", "password": "example123"}
            with urlopen(Request(api + "signUp?key=fake", json.dumps(account).encode(), headers), timeout=5) as response:
                self.assertEqual(response.status, 200)
            payload = {"requestType": "PASSWORD_RESET", "email": account["email"], "returnOobLink": True}
            headers["Authorization"] = "Bearer owner"
            with urlopen(Request(api + "sendOobCode?key=fake", json.dumps(payload).encode(), headers), timeout=5) as response:
                link = json.load(response)["oobLink"]
            navigation = {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}
            paths = ("/emulator/action?" + link.split("?", 1)[1] + "&newPassword=example456",
                     "/emulator/auth/handler?apiKey=fake&providerId=google.com")
            script = {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "script"}
            for url in (base + paths[0], base + paths[1], api + "signUp?key=fake"):
                with self.assertRaises(HTTPError) as error:
                    urlopen(Request(url, headers=script), timeout=5)
                self.assertEqual(error.exception.code, 403)

            for path in paths:
                with urlopen(Request(base + path, headers=navigation), timeout=5) as response:
                    self.assertEqual(response.status, 200)

    def test_idp_fixture_credentials(self):
        for mode in ("strict", "emulator"):
            with self.up("--only", "auth", "--project", "demo-dx", "--profile", mode, name=mode) as run:
                base = "http://" + run["environment"]["FIREBASE_AUTH_EMULATOR_HOST"]
                route = base + "/identitytoolkit.googleapis.com/v1/accounts:signInWithIdp?key=fake"
                for provider in ("google.com", "github.com", "facebook.com"):
                    claims = {"sub": "user-" + provider, "email": "user@" + provider, "email_verified": True}
                    assertion = json.dumps(claims)
                    params = {"providerId": provider, "id_token": assertion, "access_token": "fixture-token", "expires_in": "08"}
                    body = {"postBody": urlencode(params), "requestUri": "http://localhost", "returnSecureToken": True}
                    for _ in range(2):
                        with urlopen(Request(route, json.dumps(body).encode(), {"Content-Type": "application/json"}), timeout=5) as response:
                            result = json.load(response)
                        self.assertEqual(result["oauthIdToken"], assertion)
                        self.assertEqual(result["oauthAccessToken"], "fixture-token")
                        self.assertEqual(result["oauthExpireIn"], 8)
                        self.assertEqual(json.loads(result["rawUserInfo"]), claims)
                        body["idToken"] = result["idToken"]

                claims = {"sub": "pending", "email": "user@google.com", "email_verified": False}
                params = {"providerId": "github.com", "id_token": json.dumps(claims), "access_token": "pending-access"}
                body = {"postBody": urlencode(params), "requestUri": "http://localhost", "returnIdpCredential": True}
                with urlopen(Request(route, json.dumps(body).encode(), {"Content-Type": "application/json"}), timeout=5) as response:
                    pending = json.load(response)
                self.assertTrue(pending["needConfirmation"])
                self.assertEqual(pending["oauthAccessToken"], "pending-access")
                self.assertEqual(json.loads(pending["rawUserInfo"]), claims)
                self.assertNotIn("idToken", pending)
                claims.update(sub="another", email_verified=True)
                params.update(providerId="google.com", id_token=json.dumps(claims))
                body.update(postBody=urlencode(params), idToken=result["idToken"])
                with urlopen(Request(route, json.dumps(body).encode(), {"Content-Type": "application/json"}), timeout=5) as response:
                    self.assertEqual(json.load(response)["errorMessage"], "EMAIL_EXISTS")
                body["returnIdpCredential"] = False
                with self.assertRaises(HTTPError) as error:
                    urlopen(Request(route, json.dumps(body).encode(), {"Content-Type": "application/json"}), timeout=5)
                self.assertEqual(json.load(error.exception)["error"]["message"], "EMAIL_EXISTS")

                config = base + "/identitytoolkit.googleapis.com/admin/v2/projects/demo-dx/config?updateMask=signIn.allowDuplicateEmails"
                with urlopen(Request(config, b'{"signIn":{"allowDuplicateEmails":true}}',
                                     {"Content-Type": "application/json", "Authorization": "Bearer owner"}, method="PATCH"), timeout=5) as response:
                    self.assertTrue(json.load(response)["signIn"]["allowDuplicateEmails"])
                with urlopen(Request(route, json.dumps(body).encode(), {"Content-Type": "application/json"}), timeout=5) as response:
                    self.assertEqual(json.load(response)["localId"], result["localId"])

                for duplicate in (True, False):
                    patch = {"signIn": {"allowDuplicateEmails": duplicate}}
                    headers = {"Content-Type": "application/json"}
                    with urlopen(Request(config, json.dumps(patch).encode(), dict(headers, Authorization="Bearer owner"),
                                         method="PATCH"), timeout=5) as response:
                        self.assertEqual(json.load(response)["signIn"].get("allowDuplicateEmails", False), duplicate)
                    email = f"first-{duplicate}@example.test"
                    signup = route.replace("signInWithIdp", "signUp")
                    account = {"email": email, "password": "example123"}
                    with urlopen(Request(signup, json.dumps(account).encode(), headers), timeout=5) as response:
                        owner = json.load(response)["localId"]
                    claims = {"sub": email, "email": email, "email_verified": True}
                    params = {"providerId": "google.com", "id_token": json.dumps(claims)}
                    body = {"postBody": urlencode(params), "requestUri": "http://localhost", "returnSecureToken": True}
                    with urlopen(Request(route, json.dumps(body).encode(), headers), timeout=5) as response:
                        uid = json.load(response)["localId"]
                    self.assertEqual(uid != owner, duplicate, (mode, duplicate))
                    if duplicate:
                        password = route.replace("signInWithIdp", "signInWithPassword")
                        with urlopen(Request(password, json.dumps(account).encode(), headers), timeout=5) as response:
                            self.assertEqual(json.load(response)["localId"], owner)

    def test_admin_revocation_uses_virtual_time(self):
        for mode in ("strict", "emulator"):
            for year in (None, 2001, 2037):
                start = f"{year}-01-01T00:00:00Z"
                with self.up("--only", "auth", "--project", "demo-dx", "--profile", mode,
                             *(() if year is None else ("--clock-start", start)), name=mode + str(year)) as run:
                    base = "http://" + run["environment"]["FIREBASE_AUTH_EMULATOR_HOST"] + "/identitytoolkit.googleapis.com/v1/"
                    def post(path, body, admin=False):
                        headers = {"Content-Type": "application/json"}
                        if admin:
                            headers["Authorization"] = "Bearer owner"
                        with urlopen(Request(base + path, json.dumps(body).encode(), headers), timeout=5) as response:
                            return json.load(response)
                    credentials = {"email": "clock@example.test", "password": "example123", "returnSecureToken": True}
                    uid = post("accounts:signUp?key=fake", credentials)["localId"]
                    if year is None:
                        for offset in (-3, 3):
                            since = str(int(time.time()) + offset)
                            post("projects/demo-dx/accounts:update", {"localId": uid, "validSince": since}, True)
                            user = post("projects/demo-dx/accounts:lookup", {"localId": [uid]}, True)["users"][0]
                            self.assertEqual(user["validSince"], since)
                        continue
                    wall = int(time.time())
                    post("projects/demo-dx/accounts:update", {"localId": uid, "validSince": str(wall)}, True)
                    elapsed = int(time.time()) - wall
                    token = post("accounts:signInWithPassword?key=fake", credentials)["idToken"]
                    self.assertEqual(post("accounts:lookup?key=fake", {"idToken": token})["users"][0]["localId"], uid)
                    user = post("projects/demo-dx/accounts:lookup", {"localId": [uid]}, True)["users"][0]
                    self.assertIn({2001: 978307200, 2037: 2114380800}[year] - int(user["validSince"]), range(elapsed + 1))

    def test_auth_export_omits_unrepresentable_settings(self):
        for mode in ("strict", "emulator"):
            output = self.root / mode
            products = ("--only", "auth,firestore", "--project", "demo-dx", "--profile", mode)
            document = "/v1/projects/demo-dx/databases/(default)/documents/items/kept"
            with self.up(*products, "--export-on-exit", output, name=mode) as run:
                base = "http://" + run["environment"]["FIREBASE_AUTH_EMULATOR_HOST"]
                route = base + "/identitytoolkit.googleapis.com/admin/v2/projects/demo-dx/config?updateMask="
                headers = {"Authorization": "Bearer owner", "Content-Type": "application/json"}
                target = "http://" + run["environment"]["FIRESTORE_EMULATOR_HOST"] + document
                data = {"fields": {"name": {"stringValue": "saved"}}}
                with urlopen(Request(target, json.dumps(data).encode(), headers, method="PATCH"), timeout=5) as response:
                    self.assertEqual(response.status, 200)
                fields = {"authorizedDomains": ["example.test"], "mfa": {"state": "ENABLED", "enabledProviders": ["PHONE_SMS"]},
                          "passwordPolicyConfig": {"passwordPolicyEnforcementState": "ENFORCE",
                                                   "passwordPolicyVersions": [{"customStrengthOptions": {"minPasswordLength": 8}}]}}
                for field, value in fields.items():
                    with urlopen(Request(route + field, json.dumps({field: value}).encode(), headers, method="PATCH"), timeout=5) as response:
                        self.assertEqual(response.status, 200)
            self.assertTrue((output / "auth_export/accounts.json").is_file())
            self.assertEqual(run["stderr"].count("omitted Auth settings from export:"), 1)
            self.assertIn("multiFactorConfig authorizedDomains passwordPolicyConfig", run["stderr"])
            with self.up(*products, "--import", output, name=mode + "-restored") as restored:
                target = "http://" + restored["environment"]["FIRESTORE_EMULATOR_HOST"] + document
                with urlopen(Request(target, headers=headers), timeout=5) as response:
                    self.assertEqual(json.load(response)["fields"], data["fields"])

    def test_rule_namespace(self):
        name, rules = OPEN_RULES["database"]
        (self.root / name).write_text(rules)
        (self.root / "firebase.json").write_text(json.dumps({"database": {"rules": name}}))
        self.lock_database(True)
        client = """import os, urllib.request, urllib.error, json
url = 'http://' + os.environ['FIREBASE_DATABASE_EMULATOR_HOST'] + '/.json?ns=demo-dx'
assert json.load(urllib.request.urlopen(url + '-default-rtdb')) is None
try:
    urllib.request.urlopen(url)
except urllib.error.HTTPError as error:
    assert json.load(error) == {'error': 'Permission denied'}
else:
    raise AssertionError()
"""
        result = self.cli("exec", "--only", "database", "--project", "demo-dx", *PORTS, "--", sys.executable, "-c", client)
        self.assertRegex(result.stdout, r"http://127\.0\.0\.1:\d+/\.json\?ns=demo-dx-default-rtdb")
        self.assertRegex(result.stderr, r"rtdb: ns=demo-dx .*demo-dx-default-rtdb")
        self.assertNotIn("rtdb: ns=demo-dx-default-rtdb ", result.stderr)

    def test_functions_codebase_owner(self):
        self.functions()
        settings = self.root / "settings.json"
        config = json.loads(settings.read_text())
        del config["functions"]["source"]
        config["firebaseJson"] = "firebase.json"
        settings.write_text(json.dumps(config))
        bases = [{"source": "codebase", "codebase": "healthy"}, {"source": "second", "codebase": "billing"}]
        (self.root / "firebase.json").write_text(json.dumps({"functions": bases}))
        second = self.root / "second"
        second.mkdir()
        (second / "runner.py").write_text(RUNNER)
        (second / "package.json").write_text("{}")
        trigger = {"type": "firestore", "eventType": "google.cloud.firestore.document.v1.created",
                   "document": "users/{name=**}/posts/{post}"}
        (second / "discovery.json").write_text(json.dumps({"functions": [
            {"name": "charge", "generation": 2, "trigger": trigger}]}))
        args = ["up", "--config", settings, "--only", "functions", *PORTS]
        self.cli(*args, "--plan")
        self.assertFalse((second / "observed.json").exists())
        error = self.cli(*args, "--owner-stdin", code=1).stderr
        self.assertIn('codebase "billing": function "charge"', error)
        self.assertIn("last segment", error)
        (second / ".env.local").write_text("KIT_KEY=hidden")
        for mode in ("--plan", "--owner-stdin"):
            error = self.cli(*args, mode, code=1).stderr
            self.assertIn('codebase "billing"', error)
            self.assertIn("KIT_KEY", error)

    def test_functions_plan_files(self):
        self.functions()
        path = self.root / "settings.json"
        config = json.loads(path.read_text())
        config["functions"]["manifest"] = "configured.json"
        path.write_text(json.dumps(config))
        data = json.dumps({"functions": [http_function("probe")]})
        (self.root / "configured.json").write_text(" " * (1024 * 1024) + data)
        args = ["up", "--config", path, "--only", "functions", *PORTS]
        self.cli(*args, "--owner-stdin")
        self.cli(*args, "--plan")
        if hasattr(os, "mkfifo"):
            os.mkfifo(self.root / "codebase/.env")
            result = subprocess.run([CLI, *args, "--plan"], cwd=self.root, env=self.env,
                                    capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 1)
            self.assertIn("failed reading .env", result.stderr)

    def test_functions_preflight(self):
        self.functions()
        config = self.root / "settings.json"
        flags = ["--config", config, "--only", "functions", *PORTS]
        env = self.root / "codebase/.env"
        for key in ("EXT_TEST", "FIREBASE_TEST"):
            env.write_text(key + "=private-value")
            for mode in ("--plan", "--owner-stdin"):
                with self.subTest(mode=mode, key=key):
                    error = self.cli("up", *flags, mode, code=1).stderr
                    self.assertIn('codebase "default"', error)
                    self.assertIn(key, error)
                    self.assertNotIn("private-value", error)
        env.unlink()
        settings = json.loads(config.read_text())
        settings["functions"]["manifest"] = "configured.json"
        config.write_text(json.dumps(settings))
        trigger = {"type": "firestore", "eventType": "google.cloud.firestore.document.v1.created",
                   "document": "users/{name=**}/posts/{post}"}
        (self.root / "configured.json").write_text(json.dumps({"functions": [
            {"name": "badPath", "generation": 2, "trigger": trigger}]}))
        for mode in ("--plan", "--owner-stdin"):
            with self.subTest(mode=mode):
                error = self.cli("up", *flags, mode, code=1).stderr
                for text in ('codebase "default"', 'badPath', 'last segment'):
                    self.assertIn(text, error)

    def test_missing_index_file(self):
        (self.root / "firebase.json").write_text('{"firestore":{"indexes":"missing.json"}}')
        for profile, extra in (("emulator", []), ("strict", []), ("strict", ["--write-missing-indexes"])):
            for flags in (["--plan"], ["--owner-stdin"]):
                refused = profile == "strict" and not extra
                result = self.cli("up", "--only", "firestore", "--profile", profile, *PORTS, *extra, *flags,
                                  code=(1 if "--plan" in flags else 2) if refused else 0)
                self.assertIn("--write-missing-indexes" if refused else "warning:", result.stderr)
                self.assertIn("missing.json", result.stderr)

    def test_extensions_hint(self):
        (self.root / "firebase.json").write_text('{"extensions":{}}')
        self.assertNotIn("extensions in firebase.json", self.cli("up", "--plan").stderr)
        (self.root / "firebase.json").write_text('{"extensions":{"example":"local"}}')
        warning = self.cli("up", "--plan").stderr
        for hint in ("extensions", "not started", "--functions <ext>/functions", "functions/.env"):
            self.assertIn(hint, warning)

    def test_empty_functions_banner(self):
        self.functions()
        (self.root / "codebase/discovery.json").write_text('{"functions":[]}')
        result = self.exec_only("--config", "settings.json", "--only", "functions", "--functions-port", "0")
        self.assertIn("  functions loaded: (none)", result.stdout.splitlines())

    @unittest.skipUnless(os.name == "posix", "POSIX process groups")
    def test_exec_killed_non_tty(self):
        mark = self.root / "command.pid"
        script = """import os, pathlib, subprocess, sys
child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(20)"])
pathlib.Path("command.pid").write_text(str(os.getpid()))
child.wait()
"""
        with subprocess.Popen([CLI, "exec", "--only", "auth", *PORTS, "--", sys.executable, "-c", script],
                              cwd=self.root, env=self.env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
            try:
                deadline = time.monotonic() + 10
                while not mark.exists() or not mark.read_text():
                    self.assertIsNone(proc.poll())
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(.02)
                child = int(mark.read_text())
                self.assertEqual(os.getpgid(child), child)
                proc.kill()
                # EOF requires the daemon, command and grandchild to release stdout.
                # A zombie can still have a group ID until the system reaps it.
                proc.communicate(timeout=5)
            except BaseException:
                if proc.poll() is None:
                    proc.kill()
                if mark.exists() and mark.read_text():
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(int(mark.read_text()), 9)
                raise

    def test_metadata_detection(self):
        name = "METADATA_SERVER_DETECTION"
        self.env.pop(name, None)
        for expected in ("none", "custom", ""):
            if expected != "none":
                self.env[name] = expected
            result = self.cli("exec", "--only", "firestore", *PORTS, "--", sys.executable, "-c",
                              f"import os; print(repr(os.getenv('{name}')))")
            self.assertIn(repr(expected), result.stdout.splitlines())

    def test_preflight_files(self):
        config = self.root / "firebase.json"
        rules = self.root / "firestore.rules"
        indexes = self.root / "firestore.indexes.json"
        config.write_text(json.dumps({"firestore": {"rules": rules.name, "indexes": indexes.name}}))
        rules.write_text(OPEN_RULES["firestore"][1])
        indexes.write_text('{"indexes":[]}')
        args = ("up", "--plan", "--json", "--firebase-json", config)
        paths = json.loads(self.cli(*args).stdout)["paths"]
        self.assertTrue({config, rules, indexes} <= {Path(p["resolved"]) for p in paths})
        for path, invalid in ((rules, "invalid"), (indexes, '{"indexes":[{}]}')):
            original = path.read_text()
            path.write_text(invalid)
            self.assertIn(path.name, self.cli(*args, code=1).stderr)
            path.write_text(original)

    def test_written_indexes(self):
        config = self.root / "firebase.json"
        entry = {"collectionGroup": "other", "queryScope": "COLLECTION",
                 "fields": [{"fieldPath": "a", "order": "ASCENDING"}, {"fieldPath": "b", "order": "DESCENDING"}]}
        (self.root / "indexes.json").write_text(json.dumps({"fieldOverrides": [], "indexes": [entry]}, sort_keys=True))
        config.write_text("{}")
        query = Path(__file__).resolve().with_name("test_cli_config_boundaries.py")
        result = self.cli("exec", "--firebase-json", config, "--only", "firestore", *PORTS,
                          "--write-missing-indexes=indexes.json", "--", sys.executable, query, "query")
        output = (self.root / "indexes.json").read_text()
        expected = {"indexes": [entry], "fieldOverrides": [{"collectionGroup": "items", "fieldPath": "score",
                    "indexes": [{"order": "ASCENDING", "queryScope": "COLLECTION"},
                                {"order": "DESCENDING", "queryScope": "COLLECTION"},
                                {"arrayConfig": "CONTAINS", "queryScope": "COLLECTION"},
                                {"order": "ASCENDING", "queryScope": "COLLECTION_GROUP"}]}]}
        self.assertEqual(output, json.dumps(expected, indent=2) + "\n")
        self.assertRegex(result.stderr, r"(note|warning): .*firestore\.indexes")
        config.write_text('{"firestore":{"indexes":"./linked.json"}}')
        (self.root / "linked.json").write_text('{"indexes":[]}')
        linked = self.cli("exec", "--firebase-json", config, "--only", "firestore", *PORTS,
                          "--write-missing-indexes=linked.json", "--", sys.executable, query, "query")
        self.assertIn("fieldOverrides", json.loads((self.root / "linked.json").read_text()))
        self.assertNotRegex(linked.stderr, r"(note|warning): .*firestore\.indexes")

    def cli(self, *args, code=0):
        result = subprocess.run([CLI, *args], cwd=self.root, env=self.env, stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, code, (args, result.stdout, result.stderr))
        return result

    @contextlib.contextmanager
    def up(self, *args, name="up", owner=True, port="0"):
        """Run `fireemu up` until the block ends; the yielded dict holds its ready file and later its stderr."""
        ready = self.root / f"{name}.ready.json"
        log = self.root / f"{name}.log"
        ports = PORTS.copy()
        ports[ports.index("--firestore-port") + 1] = port
        with log.open("wb") as sink, subprocess.Popen(
                [CLI, "up", *args, *ports, *(["--owner-stdin"] if owner else []), "--ready-file", ready], cwd=self.root, env=self.env,
                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=sink) as proc:
            try:
                deadline = time.monotonic() + 15
                while not ready.exists():
                    self.assertTrue(proc.poll() is None and time.monotonic() < deadline, log.read_text())
                    time.sleep(.02)
                run = json.loads(ready.read_text())
                yield run
                proc.stdin.close()
                if not owner:
                    proc.terminate()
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

    def test_custom_runner_credentials(self):
        self.functions()
        server = """
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps([self.headers.get(k) for k in (
            "Authorization", "X-Firebase-AppCheck", "X-Fireemu-Credential-Verified", "X-Fireemu-AppCheck-Verified")]).encode())

server = HTTPServer(("127.0.0.1", 0), Handler)
Thread(target=server.serve_forever, daemon=True).start()
"""
        (self.root / "codebase/runner.py").write_text(server + RUNNER.replace('"httpPort": 0', '"httpPort": server.server_port'))
        self.check_runner_credentials()

    @unittest.skipUnless(os.environ.get("FEMU_TEST_PYTHON_VENV"), "requires firebase-functions in a Python 3.12 venv")
    def test_python_runner_credentials(self):
        self.python_runner_credentials("venv")

    @unittest.skipUnless(os.environ.get("FEMU_TEST_PYTHON_VENV"), "requires firebase-functions in a Python 3.12 venv")
    def test_hidden_python_runner_credentials(self):
        self.python_runner_credentials(".venv")

    def python_runner_credentials(self, directory):
        source = self.root / "codebase"
        source.mkdir()
        (source / directory).symlink_to(Path(os.environ["FEMU_TEST_PYTHON_VENV"]).resolve(), target_is_directory=True)
        (source / "requirements.txt").write_text("firebase-functions\n")
        (source / "main.py").write_text("""
from firebase_functions import https_fn
import json

@https_fn.on_request()
def probe(req):
    return https_fn.Response(json.dumps([req.headers.get(k) for k in (
        "Authorization", "X-Firebase-AppCheck", "X-Fireemu-Credential-Verified", "X-Fireemu-AppCheck-Verified")]))
""")
        (self.root / "settings.json").write_text(json.dumps({"schemaVersion": 1, "functions": {"source": "codebase"}}))
        self.env["FIREEMU_RUNNER_PYTHON"] = str(Path(__file__).resolve().parents[1] / "tools/runner-python/runner.py")
        self.check_runner_credentials()
        self.assertEqual("firebase deploy" in (self.root / "up.log").read_text(), directory == ".venv")

    def check_runner_credentials(self):
        from differential.appcheck_observation_time import APP, DEBUG_TOKENS, EXCHANGE, PROJECT, SECRET
        config = self.root / "settings.json"
        settings = json.loads(config.read_text())
        settings.update(profile="strict", auth={"idTokenSigning": "session-rsa"},
                        appCheck={"enabled": True, "apps": [{"projectId": PROJECT, "projectNumber": "123",
                                                             "appId": APP, "enabled": True}]})
        config.write_text(json.dumps(settings))
        with self.up("--only", "auth,appcheck,functions", "--project", PROJECT, "--config", "settings.json") as run:
            auth = "http://" + run["environment"]["FIREBASE_AUTH_EMULATOR_HOST"]
            control = "http://" + urlsplit(run["controlUrl"]).netloc
            body = json.dumps({"debugToken": SECRET})
            self.assertEqual(call("POST", control + DEBUG_TOKENS, body, run["controlToken"])[0], 200)
            app = json.loads(call("POST", control + EXCHANGE, body)[1])["token"]
            token = json.loads(call("POST", auth + "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=fake",
                                    '{"returnSecureToken":true}')[1])["idToken"]
            headers = {"Authorization": "Bearer " + token, "X-Firebase-AppCheck": app}
            url = run["functionsUrl"].rstrip("/") + f"/{PROJECT}/us-central1/probe"
            with urlopen(Request(url, headers=headers), timeout=5) as response:
                self.assertEqual(json.load(response), ["Bearer " + token, app, None, None])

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

    def test_function_stream_and_reload_diagnostics(self):
        source = self.root / "functions"
        source.mkdir()
        (source / "package.json").write_text('{"main":"index.js"}')
        (self.root / "firebase.json").write_text('{"functions": {}}')
        entry = source / "index.js"
        code = """
exports.probe = Object.assign((req, res) => {
  res.write("first");
  setTimeout(() => res.end("last"), 800);
}, { __endpoint: { platform: "gcfv2", region: ["us-central1"], httpsTrigger: {} } });
"""
        entry.write_text(code)
        runner = Path(__file__).resolve().parents[1] / "tools/runner-node/femu_runner.mjs"
        with self.up("--only", "functions", "--project", "demo-dx", "--runner-script", runner) as run:
            host = run["environment"]["FIREEMU_FUNCTIONS_HOST"]
            url = f"http://{host}/demo-dx/us-central1/probe"
            with urlopen(Request(url, headers={"Accept": "text/event-stream"}), timeout=10) as reply:
                self.assertEqual(reply.read(5), b"first")
                first = time.monotonic()
                control = run["controlUrl"].split("/v1", 1)[0] + "/v1/sessions/default:awaitIdle"
                status, body = call("POST", control, '{"timeoutSeconds":0}', run["controlToken"])
                self.assertEqual(status, 504, body)
                self.assertIn("probe", json.loads(body)["error"]["message"])
                self.assertEqual(reply.read(), b"last")
                self.assertGreater(time.monotonic() - first, .25)
            for edit, expected in (("\nconst bad = ;", ("index.js:2", "SyntaxError", "Unexpected token")),
                                   (code.replace("probe", "changed"), ("trigger manifest changed", "restart fireemu to apply trigger changes"))):
                entry.write_text(edit)
                deadline = time.monotonic() + 10
                while True:
                    log = (self.root / "up.log").read_text()
                    if any("reload rejected" in line and all(word in line for word in expected) for line in log.splitlines()):
                        break
                    self.assertLess(time.monotonic(), deadline, log)
                    time.sleep(.05)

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

    def marked_source(self, base=None):
        """A Functions source that needs no package and leaves a mark when its code is loaded."""
        source = (base or self.root) / "functions"
        source.mkdir()
        mark = self.root / "loaded"
        (source / "package.json").write_text('{"main": "index.js"}')
        (source / "index.js").write_text(f"require('fs').writeFileSync({json.dumps(str(mark))}, '');\n"
                                         "const fn = (req, res) => res.end(); fn.__trigger = {httpsTrigger: {}}; exports.probe = fn;\n")
        return mark

    def exec_only(self, *args, code=0):
        return self.cli("exec", *args, "--project", "demo-dx", "--ui-port", "0", "--hub-port", "0", "--logging-port", "0",
                        "--", "true", code=code)

    def test_untrusted_firebase_json_runs_no_code(self):
        mark = self.marked_source()
        path = self.root / "firebase.json"
        path.write_text('{"functions": {}}')
        settings = self.root / "fireemu.json"
        only = ("--only", "functions")
        # The same tree loads the function once it is trusted.
        self.exec_only(*only, "--functions-port", "0")
        self.assertTrue(mark.exists())
        mark.unlink()
        for file_mode, dir_mode, canonical in ((0o666, 0o700, False), (0o666, 0o700, True), (0o600, 0o777, False),
                                               (0o600, 0o777, True), (0o666, 0o777, False), (0o666, 0o777, True)):
            with self.subTest(file=oct(file_mode), dir=oct(dir_mode), canonical=canonical):
                if canonical:
                    settings.write_text('{"schemaVersion": 1, "firebaseJson": "firebase.json"}')
                path.chmod(file_mode)
                self.root.chmod(dir_mode)
                try:
                    stopped = self.exec_only(*only)
                    self.assertIn("config discovery skipped", stopped.stderr)
                    self.assertIn("firebase.json", stopped.stderr)
                    plan = self.cli("exec", *only, "--project", "demo-dx", "--plan", "--json", "--", "true")
                    self.assertEqual(json.loads(plan.stdout)["functions"], [])
                    with self.up(*only, "--project", "demo-dx") as run:
                        pass
                    self.assertIn("config discovery skipped", run["stderr"])
                    self.assertFalse(mark.exists())
                    # The option names the file, so the user has judged it.
                    self.exec_only(*only, "--firebase-json", "firebase.json", "--functions-port", "0")
                    self.assertTrue(mark.exists())
                    mark.unlink()
                finally:
                    self.root.chmod(0o700)
                    path.chmod(0o600)
                    settings.unlink(missing_ok=True)

    def refused(self, mark, *args, skipped="config discovery skipped"):
        """exec, its plan and up all skip the configuration and load no Functions code."""
        only = ("--only", "functions", *args)
        self.assertIn(skipped, self.exec_only(*only).stderr)
        plan = self.cli("exec", *only, "--project", "demo-dx", "--plan", "--json", "--", "true")
        self.assertEqual(json.loads(plan.stdout)["functions"], [])
        with self.up(*only, "--project", "demo-dx") as run:
            pass
        self.assertIn(skipped, run["stderr"])
        self.assertFalse(mark.exists())

    def accepted(self, mark, *args):
        only = ("--only", "functions", *args)
        self.assertNotIn("config discovery skipped", self.exec_only(*only, "--functions-port", "0").stderr)
        self.assertTrue(mark.exists())
        mark.unlink()
        with self.up(*only, "--project", "demo-dx") as run:
            self.assertTrue(mark.exists())
        self.assertNotIn("config discovery skipped", run["stderr"])
        mark.unlink()

    def test_untrusted_linked_firebase_json_runs_no_code(self):
        """A discovered configuration does not vouch for the file that its firebaseJson names."""
        shared = self.root / "shared"
        shared.mkdir(0o755)
        mark = self.marked_source(shared)
        linked = shared / "deploy.json"
        linked.write_text('{"functions": {}}')
        toml, plain = self.root / "fireemu.toml", self.root / "fireemu.json"
        texts = ((toml, 'schemaVersion = 1\nfirebaseJson = "shared/deploy.json"\n'),
                 (plain, '{"schemaVersion": 1, "firebaseJson": "shared/deploy.json"}'))
        for settings, text in texts:
            settings.write_text(text)
            # The group may write, as it does under umask 002.
            for file_mode, dir_mode, trusted in ((0o644, 0o755, True), (0o664, 0o775, True),
                                                 (0o666, 0o755, False), (0o644, 0o777, False)):
                with self.subTest(settings=settings.name, file=oct(file_mode), dir=oct(dir_mode)):
                    linked.chmod(file_mode)
                    shared.chmod(dir_mode)
                    mark.unlink(missing_ok=True)
                    if trusted:
                        self.accepted(mark)
                        continue
                    self.refused(mark, skipped="config discovery skipped ./shared/deploy.json")
                    shown = self.cli("config", "show")
                    self.assertIn("config discovery skipped ./shared/deploy.json", shown.stderr)
                    # The user has judged a file that an option names, and what it links to.
                    self.accepted(mark, "--config", settings.name)
                    self.accepted(mark, "--firebase-json", "shared/deploy.json")
            settings.unlink()
        mark.unlink(missing_ok=True)
        # A refused link does not make the firebase.json of the working directory its substitute.
        plain.write_text(texts[1][1])
        (self.root / "functions").symlink_to(shared / "functions")
        (self.root / "firebase.json").write_text('{"functions": {}}')
        self.refused(mark, skipped="config discovery skipped ./shared/deploy.json")

    def test_link_of_another_user_runs_no_code(self):
        """A foreign link to a trusted file would run the code beside the link."""
        library, loaded = self.root / "foreign.so", self.root / "foreign.loaded"
        source = self.root / "foreign.c"
        source.write_text(FOREIGN_LINKS)
        compiler = shutil.which(os.environ.get("CC", "cc"))
        if not compiler:
            self.skipTest("no C compiler")
        subprocess.run([compiler, "-shared", "-fPIC", "-o", library, source, *([] if sys.platform == "darwin" else ["-ldl"])], check=True)
        mark = self.marked_source()
        victim = self.root / "victim"
        victim.mkdir()
        (victim / "firebase.json").write_text('{"functions": {}}')
        (victim / "fireemu.json").write_text('{"schemaVersion": 1, "functions": {"source": "functions"}}')
        firebase, settings, deploy = (self.root / name for name in ("firebase.json", "fireemu.json", "deploy.json"))
        cases = {
            "discovered": ({firebase: "firebase.json"}, None),
            "linked firebase.json": ({firebase: "firebase.json"}, '{"schemaVersion": 1, "firebaseJson": "firebase.json"}'),
            "named by a configuration": ({deploy: "firebase.json"}, '{"schemaVersion": 1, "firebaseJson": "deploy.json"}'),
            "configuration": ({settings: "fireemu.json"}, None),
        }
        trusted = dict(self.env)
        preload = "DYLD_INSERT_LIBRARIES" if sys.platform == "darwin" else "LD_PRELOAD"
        for name, (links, text) in cases.items():
            with self.subTest(link=name):
                if text:
                    settings.write_text(text)
                for link, target in links.items():
                    link.symlink_to(victim / target)
                try:
                    self.env = dict(trusted)
                    self.accepted(mark)
                    self.env.update({preload: str(library), "FOREIGN_LINKS_MARK": str(loaded)})
                    self.cli("--version")
                    if not loaded.exists():
                        self.skipTest("this binary does not load the library")
                    # exec passes over a fireemu.json it does not trust without a word, and the up it starts warns.
                    self.refused(mark)
                finally:
                    mark.unlink(missing_ok=True)
                    for link in {*links, settings}:
                        link.unlink(missing_ok=True)

    def test_trusted_firebase_json_beside_a_configuration(self):
        mark = self.marked_source()
        (self.root / "firebase.json").write_text('{"functions": {}}')
        (self.root / "fireemu.json").write_text('{"schemaVersion": 1}')
        for flags in ((), ("--config", "fireemu.json")):
            self.exec_only("--only", "functions", *flags)
            self.assertFalse(mark.exists())
            with self.up("--only", "functions", "--project", "demo-dx", *flags):
                self.assertFalse(mark.exists())
        self.accepted(mark, "--config", "fireemu.json", "--firebase-json", "firebase.json")

    def test_worker_startup_failure_names_its_cause(self):
        source = self.root / "functions"
        source.mkdir()
        (source / "package.json").write_text('{"main": "index.js"}')
        (self.root / "firebase.json").write_text('{"functions": {}}')
        # Expected texts, the exit status and whether an installation helps.
        cases = {
            "const x = ;": (["SyntaxError", "index.js:1"], 1, False),
            "throw new Error('boom at load')": (["boom at load"], 1, False),
            "require('not-installed-package')": (["Cannot find module 'not-installed-package'"], 1, True),
            "require('./not-written')": (["Cannot find module './not-written'"], 1, False),
            "process.exit(3)": ([], 3, False),
        }
        runners = Path(__file__).resolve().parents[2]
        for runner in ("tools/runner-node/index.mjs", "engine/tools/runner-node/femu_runner.mjs"):
            self.env["FIREEMU_RUNNER_NODE"] = str(runners / runner)
            for code, (texts, status, install) in cases.items():
                with self.subTest(runner=runner, code=code):
                    (source / "index.js").write_text(code)
                    stderr = self.exec_only("--only", "functions", "--functions-port", "0", "--http-port", "0", code=1).stderr
                    if status == 3 and "femu_runner" in runner:
                        # Its supervisor reports the function's process and ends with a status of its own.
                        status, texts = 1, ["Functions worker exited"]
                    self.assertIn(f"worker exited with status {status} before sending hello", stderr)
                    for text in texts:
                        self.assertIn(text, stderr)
                    self.assertEqual("hint: run npm install in " in stderr, install, stderr)
                    if install:
                        self.assertRegex(stderr, r"hint: run npm install in .*functions\n")
                        self.assertIn("--only firestore,auth", stderr)

    def node_named(self, directory, code=None, script=None):
        """An executable `node` in `directory`: a program that ends with `code`, a script, or a link to the real one."""
        directory.mkdir(parents=True)
        node = directory / "node"
        if code is not None:
            source = self.root / "ends.c"
            source.write_text(f"int main(void) {{ return {code}; }}\n")
            subprocess.run(["cc", source, "-o", node], check=True, capture_output=True)
        elif script is not None:
            node.write_text(script)
            node.chmod(0o755)
        else:
            node.symlink_to(self.real_node())
        return node

    def real_node(self):
        found = subprocess.run(["node", "-p", "process.execPath"], capture_output=True, text=True, timeout=30)
        self.assertEqual(found.returncode, 0, found.stderr)
        return found.stdout.strip()

    def test_worker_starts_on_a_node_that_works(self):
        """The worker's hello stands for the version check of the first Node. The checks run when it does not come."""
        source = self.root / "functions"
        source.mkdir()
        (source / "package.json").write_text('{"main": "index.js"}')
        (source / "index.js").write_text("")
        (self.root / "firebase.json").write_text('{"functions": {}}')
        self.env["FIREEMU_RUNNER_NODE"] = str(Path(__file__).resolve().parents[2] / "engine/tools/runner-node/femu_runner.mjs")
        real, path = self.real_node(), self.env["PATH"]
        self.node_named(self.root / "volta/tools/image/node/1/bin")
        calls = self.root / "calls"
        shim = f'#!/bin/sh\ncase "$1" in --version) kind=version;; -p) kind=probe;; *) kind=worker;; esac\necho $kind >> "{calls}"\nexec "{real}" "$@"\n'
        broken = self.node_named(self.root / "broken", code=3)
        failing = self.node_named(self.root / "failing", script="#!/bin/sh\nexit 126\n")
        working = self.node_named(self.root / "shim", script=shim)
        self.node_named(self.root / "first")
        for first in ("first", "broken", "failing", "shim"):
            with self.subTest(first=first):
                self.env["PATH"] = f"{self.root / first}{os.pathsep}{path}"
                self.env["VOLTA_HOME"] = str(self.root / "volta")
                stderr = self.exec_only("--only", "functions", "--functions-port", "0").stderr
                self.assertNotIn("before sending hello", stderr)
        # A shim is asked for its version, and runs the worker next. A slow machine may have it checked after that.
        self.assertEqual(calls.read_text().split()[:2], ["version", "worker"])
        for node in (broken, failing):
            with self.subTest(only=node.parent.name):
                self.env["FIREEMU_NODE"] = str(node)
                stderr = self.exec_only("--only", "functions", "--functions-port", "0", code=1).stderr
                self.assertIn("node executable not found in PATH", stderr)
                self.assertNotIn("before sending hello", stderr)
        # Code that fails on a Node that works is still the code's failure.
        self.env["FIREEMU_NODE"] = str(working)
        (source / "index.js").write_text("throw new Error('boom at load')")
        self.assertIn("before sending hello", self.exec_only("--only", "functions", "--functions-port", "0", code=1).stderr)

    def test_credentials_sandbox(self):
        """The Admin SDK of a function finds placeholders, never the credentials of the host."""
        source = self.root / "functions"
        source.mkdir()
        seen = self.root / "seen.json"
        (source / "package.json").write_text('{"main": "index.js"}')
        (source / "index.js").write_text(
            "const fs = require('fs'); const path = process.env.GOOGLE_APPLICATION_CREDENTIALS;\n"
            f"fs.writeFileSync({json.dumps(str(seen))}, JSON.stringify({{path, text: fs.readFileSync(path, 'utf8'),"
            " gcloud: process.env.CLOUDSDK_CONFIG, entries: fs.readdirSync(process.env.CLOUDSDK_CONFIG)}));\n")
        (self.root / "firebase.json").write_text('{"functions": {}}')
        host = self.root / "host-credentials.json"
        host.write_text('{"type": "service_account", "private_key": "host-secret"}')
        home = self.root / "gcloud"
        home.mkdir()
        (home / "application_default_credentials.json").write_text('{"refresh_token": "host-secret"}')
        self.env.update(GOOGLE_APPLICATION_CREDENTIALS=str(host), CLOUDSDK_CONFIG=str(home))
        self.exec_only("--only", "functions,firestore")
        run = json.loads(seen.read_text())
        self.assertEqual(json.loads(run["text"]), {"type": "authorized_user", "client_id": "fireemu-emulator",
                                                   "client_secret": "fireemu-emulator", "refresh_token": "fireemu-emulator"})
        self.assertNotEqual(run["path"], str(host))
        self.assertNotEqual(run["gcloud"], str(home))
        self.assertEqual(run["entries"], [])
        self.assertNotIn("host-secret", seen.read_text())

    def test_config_option_takes_firebase_json(self):
        mark = self.marked_source()
        deployment = '{\n  // The emulators of this project.\n  "functions": {}, "emulators": {"functions": {"port": 0}}\n}'
        named, other = self.root / "firebase.json", self.root / "deploy.json"
        for path in (named, other):
            path.write_text(deployment)
            with self.subTest(path=path.name):
                self.exec_only("--no-config-discovery", "--config", path.name, "--only", "functions")
                self.assertTrue(mark.exists())
                mark.unlink()
                with self.up("--config", path.name, "--only", "functions", "--project", "demo-dx"):
                    self.assertTrue(mark.exists())
                mark.unlink()
                plan = self.cli("up", "--config", path.name, "--plan", "--json", "--project", "demo-dx")
                self.assertEqual(len(json.loads(plan.stdout)["functions"]), 1)
                path.unlink()
        # A fireemu configuration stays one whatever its name, and one without its version is still refused.
        named = self.root / "work" / "firebase.json"
        named.parent.mkdir()
        named.write_text('{"schemaVersion": 1, "profile": "emulator"}')
        plan = self.cli("exec", "--config", "work/firebase.json", "--plan", "--json", "--", "true")
        self.assertEqual(json.loads(plan.stdout)["profile"], "emulator")
        other.write_text('{"profile": "emulator", "functions": {"source": "functions"}}')
        self.assertIn("schemaVersion must be 1", self.exec_only("--config", "deploy.json", code=1).stderr)
        self.assertFalse(mark.exists())

    def test_task_with_a_production_url_runs_here(self):
        source = self.root / "functions"
        source.mkdir()
        mark = self.root / "ran"
        (source / "package.json").write_text('{"main": "index.js"}')
        (source / "index.js").write_text(
            f"const work = (req, res) => {{ require('fs').writeFileSync({json.dumps(str(mark))}, JSON.stringify(req.body)); res.end(); }};\n"
            "work.__femuTrigger = {generation: 2, trigger: {type: 'tasks'}}; exports.work = work;\n")
        (self.root / "firebase.json").write_text('{"functions": {}}')
        self.env["FIREEMU_RUNNER_NODE"] = str(Path(__file__).resolve().parents[1] / "tools/runner-node/femu_runner.mjs")
        body = base64.b64encode(b'{"data": {"n": 1}}').decode()
        for profile in ("strict", "emulator"):
            with self.subTest(profile=profile), self.up("--only", "functions", "--project", "demo-dx", "--profile", profile,
                                                        name=profile) as run:
                queue = f"http://{run['environment']['CLOUD_TASKS_EMULATOR_HOST']}/v2/projects/demo-dx/locations/us-central1/queues/work/tasks"

                def create(url):
                    return call("POST", queue, json.dumps({"task": {"httpRequest": {
                        "url": url, "headers": {"Content-Type": "application/json"}, "body": body}}}))
                status, refusal = create("https://us-central1-demo-other.cloudfunctions.net/work")
                self.assertEqual((status, json.loads(refusal)["error"]["status"]), (400, "INVALID_ARGUMENT"))
                self.assertEqual(create("https://us-central1-demo-dx.cloudfunctions.net/work")[0], 200)
                deadline = time.monotonic() + 15
                while not mark.exists() and time.monotonic() < deadline:
                    time.sleep(.02)
                time.sleep(.05)
                self.assertEqual(json.loads(mark.read_text()), {"data": {"n": 1}})
                mark.unlink()

    def test_init_unbuilt_functions(self):
        source = self.root / "functions"
        source.mkdir()
        (source / "package.json").write_text('{"main":"lib/index.js"}')
        (self.root / "firebase.json").write_text('{"functions": {}, "firestore":{"indexes":"firestore.indexes.json"}}')
        result = self.cli("init", "--yes", "--firebase-json", "firebase.json")
        self.assertTrue((self.root / "fireemu.toml").is_file())
        self.assertIn("warning:", result.stderr)
        self.assertIn("npm run build", result.stderr)
        self.assertIn("firestore.indexes.json", result.stderr)

    def test_node_main_resolution(self):
        source = self.root / "functions"
        (source / "lib").mkdir(parents=True)
        (self.root / "firebase.json").write_text('{"functions": {}}')
        with TABLE.with_name("node_main.tsv").open() as cases:
            for main, ext, runner in list(csv.reader(cases, delimiter="\t"))[1:]:
                with self.subTest(main=main, ext=ext, runner=runner):
                    script = "tools/runner-node/index.mjs" if runner == "standalone" else "engine/tools/runner-node/femu_runner.mjs"
                    self.env["FIREEMU_RUNNER_NODE"] = str(Path(__file__).resolve().parents[2] / script)
                    (source / "package.json").write_text(json.dumps({"main": main}))
                    entry = (source if main == "." else source / "lib") / ("index." + ext)
                    marker = self.root / "loaded"
                    fs = 'import fs from "node:fs"' if ext == "mjs" else 'const fs = require("node:fs")'
                    entry.write_text(f'{fs}; fs.writeFileSync({json.dumps(str(marker))}, "ok")')
                    try:
                        self.cli("doctor")
                        self.cli("up", "--plan")
                        self.assertFalse(marker.exists())
                        self.exec_only("--only", "functions", "--functions-port", "0", "--http-port", "0")
                        self.assertEqual(marker.read_text(), "ok")
                    finally:
                        entry.unlink()
                        marker.unlink(missing_ok=True)

    def test_functions_entrypoint_preflight(self):
        source = self.root / "functions"
        source.mkdir()
        (self.root / "firebase.json").write_text('{"functions": {}}')
        package = source / "package.json"
        package.write_text('{"main":"lib/index.js"}')
        (source / "index.js").write_text("throw Error('do not load during plan')")
        for command in (("doctor",), ("up", "--plan"), ("up", "--plan", "--json")):
            result = self.cli(*command, code=1)
            self.assertNotIn("up --plan passed", result.stdout)
            for hint in ("lib/index.js", "npm run build", "--only firestore,auth"):
                self.assertIn(hint, result.stderr)
                if "--json" in command:
                    self.assertIn(hint, json.loads(result.stdout)["functions"][0]["error"])
        self.cli("up", "--plan", "--only", "firestore,auth")
        for runner in ("tools/runner-node/index.mjs", "engine/tools/runner-node/femu_runner.mjs"):
            self.env["FIREEMU_RUNNER_NODE"] = str(Path(__file__).resolve().parents[2] / runner)
            error = self.exec_only("--only", "functions", "--functions-port", "0", "--http-port", "0", code=1).stderr
            self.assertIn("npm run build", error)
            self.assertIn("--only firestore,auth", error)
        (source / "lib").mkdir()
        entry = source / "lib/index.js"
        entry.mkdir()
        self.cli("up", "--plan", code=1)
        entry.rmdir()
        entry.write_text("throw Error('do not load during plan')")
        self.cli("up", "--plan")
        (source / "index.js").unlink()
        package.write_text("{}")
        self.cli("up", "--plan")
        entry.unlink()
        self.assertIn("index.js", self.cli("up", "--plan", code=1).stderr)
        package.write_text('{"exports":"./entry.mjs"}')
        (source / "entry.mjs").write_text("")
        self.cli("up", "--plan")

    def test_missing_packages(self):
        source = self.root / "work" / "functions"
        source.mkdir(parents=True)
        (self.root / "firebase.json").write_text('{"functions": {"source": "work/functions"}}')
        (source / "index.js").write_text("")
        package = source / "package.json"
        warning = 'warning: the Functions codebase "default" has no node_modules; run npm install in '
        commands = (("up", "--plan"), ("up", "--plan", "--json"), ("exec", "--plan", "--", "true"), ("doctor",))

        def warned():
            found = [subprocess.run([CLI, *command], cwd=self.root, env=self.env, stdin=subprocess.DEVNULL, capture_output=True,
                                    text=True, timeout=30).stderr.count(warning) for command in commands]
            self.assertEqual(len(set(found)), 1, found)
            return found[0]

        package.write_text('{"dependencies": {"firebase-functions": "*"}}')
        self.assertEqual(warned(), 1)
        self.assertIn("--only firestore,auth", self.cli("up", "--plan").stderr)
        for ready in (source / "node_modules", self.root / "work" / "node_modules", self.root / "node_modules"):
            ready.mkdir()
            self.assertEqual(warned(), 0, ready)
            ready.rmdir()
        (self.root / "work" / ".pnp.cjs").write_text("")
        self.assertEqual(warned(), 0)
        (self.root / "work" / ".pnp.cjs").unlink()
        for text in ("{}", '{"dependencies": {}}', "not json"):
            package.write_text(text)
            self.assertEqual(warned(), 0, text)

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

    def test_mixed_database_edition(self):
        (self.root / "firebase.json").write_text(json.dumps({"firestore": [
            {"database": "(default)"}, {"database": "entdb", "edition": "enterprise"}]}))
        result = self.cli("exec", "--project", "demo-dx", "--only", "firestore", "--profile", "strict", *PORTS, "--", "true")
        self.assertIn("edition: standard", result.stdout)

    def test_ui_port_strings(self):
        for value in ("0", "7778", "65535", "", "+1", "-1", " 1", "1x", "1\x002", "65536"):
            with self.subTest(value=value):
                (self.root / "firebase.json").write_text(json.dumps({"emulators": {"ui": {"port": value}}}))
                valid = value in ("0", "7778", "65535")
                result = self.cli("exec", "--project", "demo-dx", "--ui", "--plan", "--json", "--", "true", code=0 if valid else 1)
                if not valid:
                    self.assertIn("emulators.ui.port", result.stderr)

    def test_exec_ui_configured_port(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        (self.root / "firebase.json").write_text(json.dumps({"emulators": {"ui": {"port": str(port)}}}))
        result = self.cli("exec", "--project", "demo-dx", "--only", "firestore", "--ui", *PORTS, "--", "true")
        self.assertIn(f":{port}/ui", result.stdout)

    def test_index_recording_banner(self):
        for file in (None, "custom.indexes.json"):
            if file:
                (self.root / file).write_text('{"indexes":[]}')
                (self.root / "firebase.json").write_text(json.dumps({"firestore": {"indexes": file}}))
            result = self.cli("exec", "--project", "demo-dx", "--only", "firestore", "--profile", "strict",
                              "--write-missing-indexes", *PORTS, "--", "true")
            self.assertIn(f"{file or 'firestore.indexes.json'} on exit", result.stdout)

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
from urllib.parse import urlencode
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
