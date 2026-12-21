"""Compare CLI output and Control API traffic using a deterministic loopback Hub."""
import csv
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import uuid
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


def check_darwin_locator(binary, root):
    env = os.environ.copy()
    env.pop("TMPDIR", None)
    project = "demo-" + uuid.uuid4().hex[:16]
    ready = root / "ready.json"
    args = [binary, "up", "--project", project, "--only", "firestore", "--owner-stdin",
            "--ready-file", ready, "--http-port", "0", "--firestore-port", "0", "--hub-port", "auto"]
    with subprocess.Popen(args, cwd=root, env=env, stdin=subprocess.PIPE) as hub:
        try:
            deadline = time.monotonic() + 10
            while not ready.exists() and hub.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)
            if not ready.exists():
                raise AssertionError(hub.poll())
            result = subprocess.run([binary, "env", "--project", project, "--json"], cwd=root,
                                    env=env, capture_output=True, timeout=10, check=True)
            assert json.loads(result.stdout)["GCLOUD_PROJECT"] == project
        finally:
            hub.stdin.close()
            try:
                hub.wait(timeout=5)
            except subprocess.TimeoutExpired:
                hub.kill()
                raise


def compare(root, server):
    paths = [p for p in sys.argv[1:] if p != "--offline"]
    binaries = [Path(p).resolve() for p in paths] if paths else [
        Path("build/femu_cli").resolve(), Path.home() / "work/firebase-emulator/target/debug/fireemu"]
    assert len(binaries) == 2
    url = "http://127.0.0.1:%d" % (server.server_port if server else 1)
    locator = dict(origins=[url], fireemuControlUrl=url, fireemuControlToken="fixture",
                   fireemuEnvironment={"GCLOUD_PROJECT": "demo-app", "PATH": "ignored",
                                       "FIRESTORE_EMULATOR_HOST": "a'b", "FIREBASE_CONFIG": '{"a":1}'})
    (root / ".firebaserc").write_text('{"projects":{"dev":"demo-app"}}')
    if not server:
        del locator["origins"]
    file = root / "hub-demo-app.json"

    def check(args, available, expected, diagnostic=None):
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
            if server and (args[0] == "env" or (args[0] == "emulators:export" and expected == 1)):
                assert not server.discovery and not server.calls, (binary, args, server.discovery, server.calls)
            stderr = run.stderr
            if diagnostic:
                assert diagnostic in stderr, (binary, run)
                if expected:
                    assert not run.stdout, (binary, run)
                    if args[0] == "env":
                        assert b"firebase.json" in stderr, (binary, run)
                stderr = diagnostic
            results.append((run.returncode, run.stdout, stderr, list(server.calls) if server else []))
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
    for flags in ([], ["--force"]):
        check(["emulators:export", ""] + flags, True, 1)
    locator["origins"] = ["invalid"]
    check(["env", "--json"], True, 0)
    locator["origins"] = [url]
    environment = locator.pop("fireemuEnvironment")
    check(["env"], True, 1)
    locator["fireemuEnvironment"] = environment
    (root / "broken").symlink_to("absent")
    (root / "regular").touch()
    check(["emulators:export", "broken/out"], True, 1, b"symlink")
    check(["emulators:export", "regular/out"], True, 1, b"not a directory")
    shared = root / "shared"
    shared.mkdir()
    shared.chmod(0o777)
    check(["emulators:export", "shared/out"], True, 1, b"writable by other users")
    for name in ("fireemu.json", "firebase.json"):
        rejected = root / name
        rejected.write_text("{")
        rejected.chmod(0o666)
        check(["env"], True, 0, f"config discovery skipped {name}: it can be written by any user".encode())
        check(["env"], False, 1)
        rejected.unlink()
    config = root / "fireemu.json"
    config.write_text('{"schemaVersion":1,"daemon":{"authProject":"from-config"}}')
    config.chmod(0o664)
    file.unlink(missing_ok=True)
    file = root / "hub-from-config.json"
    check(["env"], True, 0)
    config.rename(root / "trusted.json")
    config.symlink_to("trusted.json")
    check(["env"], True, 0)
    check(["env"], False, 1)
    file = root / "hub-demo-app.json"
    firebase = root / "firebase.json"
    config.write_text('{"schemaVersion":1,"firebaseJson":"firebase.json"}')
    check(["env"], True, 1, b"cannot read")
    firebase.write_text("{")
    check(["env"], True, 1, b"does not parse")
    firebase.write_text('{"daemon":{}}')
    check(["env"], True, 1, b"daemon requires")
    sibling = root / "sibling"
    sibling.mkdir()
    (sibling / "firebase.json").write_text("{}")
    (sibling / ".firebaserc").write_text('{"projects":{"default":"wrong"}}')
    sibling.chmod(0o777)
    config.write_text('{"schemaVersion":1,"firebaseJson":"sibling/firebase.json"}')
    check(["env"], True, 0, b"written by any user")
    config.unlink()
    check(["env"], True, 1, b"daemon requires")
    firebase.write_text("{")
    check(["env"], True, 1, b"does not parse")
    firebase.write_text('{"auth":{"enabled":false}}')
    check(["env"], True, 1, b"auth.enabled requires")
    firebase.write_text('{"auth":{"providers":{}}}')
    check(["env"], True, 0)
    firebase.write_text("{}")
    check(["env"], True, 0)
    firebase.unlink()
    rc = root / ".firebaserc"
    rc.write_text('{"projects":{"default":"from-rc"}}')
    file = root / "hub-from-rc.json"
    check(["env"], True, 0)
    check(["env"], False, 1)
    rc.unlink()
    file = root / "hub-demo-app.json"
    if not server:
        return
    if sys.platform == "darwin":
        check_darwin_locator(binaries[0], root)
    (root / "trusted").mkdir(mode=0o700)
    (root / "link").symlink_to("trusted")
    check(["emulators:export", "link/out"], True, 0)
    assert len(server.calls) == 1 and server.calls[0][:2] == ("POST", "/_admin/export")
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
