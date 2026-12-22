"""Compare logging discovery, WebSocket policy, replay and live events with Rust 0.79.3."""
import csv
import errno
import http.client
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from fixed_ports import bind_fixed

ROOT = Path(__file__).resolve().parents[2]
NATIVE = ROOT / "build/femu_cli"
ENV = "FIREBASE_LOGGING_EMULATOR_HOST"


@contextmanager
def daemon(binary, flag=None, config=None, firebase=None, functions=False, busy=False):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        ready = root / "ready.json"
        cmd = [str(binary), "up", "--owner-stdin", "--project", "demo-log", "--http-port", "0",
               "--ui-port", "0", "--ready-file", str(ready), "--only", "auth,functions" if functions else "auth"]
        if flag is not None:
            cmd.extend(["--logging-port", str(flag)])
        if config is not None:
            (root / "fireemu.json").write_text(json.dumps({"schemaVersion": 1, "profile": "strict", "daemon": {"loggingPort": config}}))
            cmd.extend(["--config", "fireemu.json"])
        if firebase is not None:
            (root / "firebase.json").write_text(json.dumps({"emulators": {"logging": firebase}}))
            cmd.extend(["--firebase-json", "firebase.json"])
        if functions:
            fn = root / "functions"
            fn.mkdir()
            sdk = Path(os.environ.get("FEMU_FUNCTIONS_SDK", "")) if os.environ.get("FEMU_FUNCTIONS_SDK") else None
            if sdk and sdk.is_dir():
                (fn / "node_modules").symlink_to(sdk, target_is_directory=True)
            (fn / "package.json").write_text('{"main":"index.js"}')
            if sdk and sdk.is_dir():
                (fn / "index.js").write_text("""
const {onRequest} = require("firebase-functions/v2/https");
exports.probe = onRequest((req, res) => {
  console.log("logging probe");
  res.end(process.env.FIREBASE_LOGGING_EMULATOR_HOST || "missing");
});
""")
            else:
                (fn / "index.js").write_text("""
exports.probe = (req, res) => {
  console.log("logging probe");
  res.end(process.env.FIREBASE_LOGGING_EMULATOR_HOST || "missing");
};
exports.probe.__trigger = {httpsTrigger:{}};
""")
            if config is None:
                (root / "fireemu.json").write_text(json.dumps({"schemaVersion": 1, "appCheck": {"enabled": False}}))
                cmd.extend(["--config", "fireemu.json"])
            cmd.extend(["--functions", str(fn), "--functions-port", "0", "--tasks-port", "0"])
            if binary == NATIVE:
                cmd.extend(["--runner-script", str(ROOT / "tools/runner-node/femu_runner.mjs")])
        proc = subprocess.Popen(cmd, cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            for _ in range(400):
                if proc.poll() is not None:
                    if busy and proc.returncode:
                        yield None
                        return
                    raise RuntimeError((cmd, proc.stderr.read().decode()))
                if ready.exists():
                    break
                time.sleep(.05)
            if busy or not ready.exists():
                raise AssertionError(cmd)
            desc = json.loads(ready.read_text())
            addr = desc["environment"].get(ENV)
            if binary == NATIVE:
                assert desc.get("loggingAddr") == addr
                assert desc.get("loggingUrl") == ("ws://" + addr if addr else None)
            yield desc
        finally:
            try:
                proc.communicate(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
                raise


@contextmanager
def connect(addr, host="localhost", origin="absent", upgrade="websocket"):
    with socket.create_connection(("127.0.0.1", int(addr.split(":")[-1])), timeout=5) as sock:
        request = "GET / HTTP/1.1\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        if host != "absent":
            request += f"Host: {host}\r\n"
        if origin != "absent":
            request += "Origin: http://" + ("localhost" if origin == "local" else origin) + "\r\n"
        sock.sendall((request + f"Upgrade: {upgrade}\r\n\r\n").encode())
        with sock.makefile("rb") as stream:
            status = int(stream.readline().split()[1])
            headers = http.client.parse_headers(stream)
            if status == 101:
                assert headers["Sec-WebSocket-Accept"] == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
            yield status, stream


def event(stream):
    assert stream.read(1) == b"\x81"
    length = stream.read(1)[0]
    if length >= 126:
        length = int.from_bytes(stream.read(2 if length == 126 else 8), "big")
    data = json.loads(stream.read(length))
    assert isinstance(data.pop("timestamp"), int)
    return data


def observe(binary, reference=False):
    result = []
    with daemon(binary, "auto", config=0, firebase={"port": 0}) as desc:
        env = desc["environment"]
        addr = env[ENV]
        auth = env["FIREBASE_AUTH_EMULATOR_HOST"]
        with (ROOT / "verification/pict/logging.tsv").open() as table:
            for row in csv.DictReader(table, delimiter="\t"):
                with connect(addr, *row.values()) as (status, _):
                    if row["Host"] == "absent":
                        # RFC 9112 section 3.2 requires 400 even on a WebSocket handshake.
                        rust = 403 if row["Origin"] == "foreign" else 101 if row["Upgrade"] == "websocket" else 400
                        assert status == (rust if reference else 400), (row, status)
                    else:
                        result.append(status)
        endpoint = ("127.0.0.1", int(addr.rsplit(":", 1)[1]))
        with socket.create_connection(endpoint, timeout=15) as stalled:
            stalled.sendall(b"GET / HTTP/1.1\r\n")
            with socket.create_connection(endpoint, timeout=5) as oversized:
                oversized.sendall(b"x" * 8193)
                with oversized.makefile("rb") as response:
                    assert response.readline().startswith(b"HTTP/1.1 431 ")
            with stalled.makefile("rb") as response:
                assert response.readline().startswith(b"HTTP/1.1 408 ")
        with connect(addr) as (status, stream):
            assert status == 101
            startup = event(stream)
            assert startup["message"] == "auth emulator started on " + auth
            startup.pop("message")
            result.append(startup)
            conn = http.client.HTTPConnection(auth, timeout=5)
            conn.request("POST", "/identitytoolkit.googleapis.com/v1/accounts:sendVerificationCode?key=fake",
                         json.dumps({"phoneNumber": "+15550101234"}), {"Content-Type": "application/json"})
            response = conn.getresponse()
            assert response.status == 200, response.read()
            response.read()
            conn.close()
            live = event(stream)
            with connect(addr) as (_, replay):
                event(replay)
                assert event(replay) == live
            live["message"] = re.sub(r"code \d+", "code N", live["message"])
            result.append(live)
            conn = http.client.HTTPConnection(auth, timeout=5)
            conn.request("POST", "/identitytoolkit.googleapis.com/v1/accounts:sendOobCode?key=fake",
                         json.dumps({"requestType": "EMAIL_SIGNIN", "email": "test@example.com",
                                     "continueUrl": "http://localhost/finish"}), {"Content-Type": "application/json"})
            response = conn.getresponse()
            assert response.status == 200, response.read()
            response.read()
            conn.close()
            notice = event(stream)
            prefix, link = notice["message"].split("follow this link: ", 1)
            assert "oobCode=" in link
            notice["message"] = prefix
            result.append(notice)
    with daemon(binary, "auto", functions=True) as desc:
        env = desc["environment"]
        with connect(env[ENV]) as (_, stream):
            conn = http.client.HTTPConnection(env["FIREEMU_FUNCTIONS_HOST"], timeout=10)
            conn.request("GET", "/demo-log/us-central1/probe")
            response = conn.getresponse()
            body = response.read().decode()
            conn.close()
            assert body == env[ENV], (binary, body)
            for _ in range(20):
                entry = event(stream)
                if entry["message"] == "logging probe":
                    result.append(entry)
                    break
            else:
                raise AssertionError("missing function log")
    return result


def config_rows(binary, path):
    cmd = [str(binary), "config", "show", "--config", str(path), "--json"]
    rows = json.loads(subprocess.check_output(cmd))
    return next(row for row in rows if row["key"] == "daemon.loggingPort")


def compare_config(native, reference):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "settings.json"
        fb = Path(directory) / "firebase.json"
        for port in (None, 0, 4567):
            settings = {"schemaVersion": 1, "profile": "strict", "daemon": {} if port is None else {"loggingPort": port}}
            for logging in (None, {"port": 0}, {"port": 4568}, {"enabled": False},
                            {"port": 0, "enabled": True}, {"port": 4568, "enabled": False},
                            {"port": 4568, "enabled": "ignored"}):
                fb.write_text(json.dumps({"emulators": {"logging": logging}}))
                path.write_text(json.dumps(settings if logging is None else dict(settings, firebaseJson=fb.name)))
                a, b = config_rows(native, path), config_rows(reference, path)
                assert a == b, (a, b)
    print("Logging config differential passed")


def main():
    args = [arg for arg in sys.argv[1:] if arg != "--config-only"]
    if not args and not os.environ.get("FIREEMU_REFERENCE"):
        sys.exit("Pass the native and reference executables, or set FIREEMU_REFERENCE")
    native, reference = map(lambda p: Path(p).resolve(), args or (NATIVE, os.environ["FIREEMU_REFERENCE"]))
    compare_config(native, reference)
    if "--config-only" in sys.argv:
        return
    for binary in (native, reference):
        for options in ({"flag": 0}, {"config": 0}, {"firebase": {"port": 0}}, {"firebase": {"port": 0, "enabled": True}}):
            with daemon(binary, **options) as desc:
                assert ENV not in desc["environment"]
        with socket.socket() as official:
            try:
                official.bind(("127.0.0.1", 4500))
            except OSError as exc:
                if exc.errno != errno.EADDRINUSE:
                    raise
            else:
                official.listen()
            with daemon(binary) as desc:
                assert ENV not in desc["environment"]
        with socket.socket() as guard:
            port = bind_fixed(guard)
            guard.listen()
            with daemon(binary, port, busy=True):
                pass
        for options in ({"flag": port}, {"config": port}, {"firebase": {"port": port, "enabled": False}},
                        {"firebase": {"port": port, "enabled": "ignored"}}, {"config": 0, "firebase": {"host": "127.0.0.1", "port": port}}):
            with daemon(binary, **options) as desc:
                assert desc["environment"][ENV] == f"127.0.0.1:{port}"
    a, b = observe(native), observe(reference, True)
    assert a == b, (a, b)
    print("Logging differential passed")


if __name__ == "__main__":
    main()
