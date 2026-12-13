"""Compare CLI output and Control API traffic using a deterministic loopback Hub."""
import csv
import json
import os
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path == "/emulators":
            self.server.discovery.append((self.command, self.headers.get("Authorization")))
        else:
            self.server.calls.append((self.command, self.path, self.headers.get("Authorization"),
                                      json.loads(body) if body else None))
        self.send_response(400 if self.path == "/error" else 200)
        self.end_headers()
        self.wfile.write(b'{"warnings":["sample"]}\n')

    do_POST = do_PUT = do_PATCH = do_DELETE = do_GET

    def log_message(self, *args):
        pass


cases = dict(env=[], shell=["--shell"], json=["--json"], get=["get"], freeze=["freeze"],
             advance=["advance", "5m"], set=["set", "2030-01-01T00:00:00Z", "--allow-backwards"],
             resume=["resume"], read=["GET", "/v1/sessions/default"], post=["POST", "/test", '{"a":1}'],
             export=["out", "--force"])


def compare(root, server):
    binaries = [Path(p).resolve() for p in sys.argv[1:3]]
    url = "http://127.0.0.1:%d" % (server.server_port if server else 1)
    locator = dict(origins=[url], fireemuControlUrl=url, fireemuControlToken="fixture",
                   fireemuEnvironment={"GCLOUD_PROJECT": "demo-app", "PATH": "ignored",
                                       "FIRESTORE_EMULATOR_HOST": "a'b", "FIREBASE_CONFIG": '{"a":1}'})
    (root / ".firebaserc").write_text('{"projects":{"dev":"demo-app"}}')
    if not server:
        del locator["origins"]
    file = root / "hub-demo-app.json"

    def check(args, available, expected):
        if available:
            file.write_text(json.dumps(locator))
        else:
            file.unlink(missing_ok=True)
        results = []
        for binary in binaries:
            if server:
                server.calls = []
                server.discovery = []
            run = subprocess.run([binary] + args, cwd=root, env=dict(os.environ, TMPDIR=str(root)),
                                 capture_output=True, timeout=10)
            if server and args[0] == "env" and available and expected == 0 and binary == binaries[0]:
                assert server.discovery == [("GET", None)], server.discovery
            results.append((run.returncode, run.stdout, run.stderr, list(server.calls) if server else []))
        assert results[0] == results[1] and results[0][0] == expected, (args, results)

    table = Path(__file__).resolve().parents[2] / "verification/pict/cli_hub_clients.tsv"
    with table.open() as rows:
        for key, project, suite in list(csv.reader(rows, delimiter="\t"))[1:]:
            command = ("env" if key in ("env", "json", "shell") else "ctl" if key in ("read", "post")
                       else "emulators:export" if key == "export" else "clock")
            if not server and suite == "available" and command != "env":
                continue
            flags = dict(default=[], explicit=["--project", "demo-app"], alias=["-P", "dev"])
            check([command] + cases[key] + flags[project], suite == "available", int(suite == "missing"))
    for args in (["env", "--bad"], ["ctl", "HEAD"], ["clock", "advance"], ["emulators:export"],
                 ["clock", "advance", "xyz"], ["clock", "set"], ["clock", "bad"], ["ctl", "GET", "bad"]):
        check(args, True, 2)
    for flag in ("--json", "--shell", "--export"):
        check(["env", flag, "-P", "dev"], True, 0)
    config = root / "fireemu.json"
    config.write_text('{"schemaVersion":1,"daemon":{"authProject":"from-config"}}')
    file = root / "hub-from-config.json"
    check(["env"], True, 0)
    check(["env"], False, 1)
    config.unlink()
    rc = root / ".firebaserc"
    rc.write_text('{"projects":{"default":"from-rc"}}')
    file = root / "hub-from-rc.json"
    check(["env"], True, 0)
    check(["env"], False, 1)
    rc.unlink()
    file = root / "hub-demo-app.json"
    if not server:
        return
    for args in (["ctl", "patch", "/test"], ["ctl", "PUT", "/test"], ["ctl", "DELETE", "/test"],
                 ["env", "--export"], ["clock"], ["emulators:export", "out"]):
        check(args, True, 0)
    for value in ("-2h", "500ms", "PT5M", "9223372036854775807m", "30", "0s"):
        check(["clock", "advance", value], True, 0)
    check(["ctl", "GET", "/error"], True, 1)


if __name__ == "__main__":
    if "--offline" in sys.argv:
        with tempfile.TemporaryDirectory() as directory:
            compare(Path(directory), None)
        sys.exit(0)
    with HTTPServer(("127.0.0.1", 0), Handler) as hub, tempfile.TemporaryDirectory() as directory:
        thread = threading.Thread(target=hub.serve_forever)
        thread.start()
        try:
            compare(Path(directory), hub)
        finally:
            hub.shutdown()
            thread.join()
