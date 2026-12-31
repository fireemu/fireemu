"""Verify real blocking requests with the Python worker's daemon-owned public key."""
import csv
import errno
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
from urllib.parse import urlencode

from functions_blocking_token import PROJECT, ROOT, http_json, wait_ready

WORKER = r'''
import base64, hashlib, json, os, sys, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
sys.path.insert(0, RUNNER_ROOT)
from fireemu_runner.framing import FrameWriter, read_frame
from fireemu_runner.reload import supervise
if os.environ.pop("FIREEMU_PYTHON_WATCH", None):
    sys.exit(supervise(sys.argv[1:]))

def decode(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))

def verify(token):
    key, = json.loads(os.environ["FIREEMU_AUTH_BLOCKING_JWKS"])["keys"]
    assert set(key) == {"kty", "alg", "kid", "n", "e", "use"}
    assert (key["kty"], key["alg"], key["e"], key["use"]) == ("RSA", "RS256", "AQAB", "sig")
    n = decode(key["n"])
    kid = hashlib.sha256(n).hexdigest()[:16]
    assert kid == key["kid"] and len(n) == 256
    header, body, signature = token.split(".")
    assert json.loads(decode(header)) == {"alg":"RS256", "kid":kid, "typ":"JWT"}
    digest = hashlib.sha256((header + "." + body).encode()).digest()
    tail = bytes.fromhex("3031300d060960864801650304020105000420") + digest
    sig = decode(signature)
    assert len(sig) == 256 and sig < n
    block = pow(int.from_bytes(sig, "big"), 65537, int.from_bytes(n, "big")).to_bytes(256, "big")
    assert block == b"\x00\x01" + b"\xff" * (253-len(tail)) + b"\x00" + tail
    claims = json.loads(decode(body))
    assert claims.pop("exp") - claims.pop("iat") == 300
    if claims["event_type"] in ("beforeSendEmail", "beforeSendSms"):
        assert "sub" not in claims and "user_record" not in claims
        if claims["event_type"] == "beforeSendSms":
            assert claims["phone_number"] == "+15550101234"
            assert claims["sms_type"] == "SIGN_IN_OR_SIGN_UP"
    else:
        user = claims["user_record"]
        assert claims.pop("sub") == user.pop("uid")
    # Keep only field names and hashes of fixture values. Never persist a token or credentials.
    def summary(value):
        if isinstance(value, dict):
            return {k: summary(v) for k, v in value.items()}
        if isinstance(value, list):
            return list(map(summary, value))
        return type(value).__name__ + "-" + hashlib.sha256(str(value).encode()).hexdigest()[:16]
    return [kid, claims["event_type"], summary(claims)]

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        result = verify(json.loads(self.rfile.read(int(self.headers["Content-Length"])))["data"]["jwt"])
        selector = Path(__file__).with_suffix(".mode")
        if selector.exists():
            mode = selector.read_text()
            body = b'{"result":{}}'
            head = b"HTTP/1.0 200 OK\r\n\r\n"
            if mode in ("length", "short"):
                size = len(body) + (mode == "short")
                head = f"HTTP/1.1 200 OK\r\nContent-Length: {size}\r\n\r\n".encode()
            elif mode in ("chunked", "unfinished", "missing_trailer_end"):
                head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                body = f"{len(body):x}\r\n".encode() + body + b"\r\n"
                if mode == "chunked":
                    body += b"0\r\n\r\n"
                elif mode == "missing_trailer_end":
                    body += b"0\r\n"
            elif mode in ("limit", "oversize"):
                body = body.ljust(65536 + (mode == "oversize") - len(head))
            elif mode == "broken":
                body = body[:-1]
            elif mode == "empty":
                body = b""
            elif mode == "array":
                body = b"[]"
            else:
                assert mode == "eof"
            self.wfile.write(head + body)
            self.close_connection = True
            return
        with Path(__file__).with_suffix(".results").open("a") as stream:
            print(json.dumps(result), file=stream)
        response = b'{"result":{}}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

try:
    server = HTTPServer(("127.0.0.1", 0), Handler)
except OSError as error:
    # The daemon may truncate worker stderr before the final traceback line.
    Path(__file__).with_suffix(".bind-error").write_text(str(error.errno))
    raise
threading.Thread(target=server.serve_forever, daemon=True).start()
writer = FrameWriter(sys.stdout.buffer)
specs = [{"name":event, "entryPoint":event, "region":"us-central1", "generation":2,
          "trigger":{"type":"blockingAuth", "eventType":event}} for event in ("beforeCreate", "beforeSignIn", "beforeSendEmail", "beforeSendSms")]
writer.write({"type":"hello","runner":"python","version":"3.12","codebase":"default",
              "clock":{"version":1,"date":True,"timers":False},"httpPort":server.server_port,
              "manifest":{"functions":specs,"ignored":[]}})
while True:
    msg = read_frame(sys.stdin.buffer)
    if not msg or msg["type"] == "shutdown":
        break
    if msg["type"] == "clock:set":
        writer.write({"type":"result","invocationId":msg["invocationId"],"ok":True})
'''


FRAMING = ("length", "chunked", "eof", "limit", "short", "unfinished", "broken", "empty", "array", "oversize", "missing_trailer_end")


def startup_failure(driver, diagnostic):
    # Keep daemon output private. Only return fixed stage names and recognized system errors.
    worker = driver.with_suffix(".bind-error")
    if worker.exists():
        number = worker.read_text()
        stage = "worker listener"
        reason = errno.errorcode.get(int(number), "unknown") if number.isdecimal() else "unknown"
    else:
        stages = (("error: bind ", "daemon listener"),
                  ("cannot prepare blocking key", "blocking key generation"),
                  ("App Check", "App Check initialization"),
                  ("failed starting Functions runtime", "Functions runtime"),
                  ("error: ready file:", "ready file"), ("failed to initialize server", "server initialization"))
        stage = next((name for marker, name in stages if marker in diagnostic), "before readiness")
        reason = next((errno.errorcode[n] for n in (errno.EADDRNOTAVAIL, errno.EADDRINUSE, errno.EMFILE, errno.ENFILE)
                       if os.strerror(n) in diagnostic or f"(os error {n})" in diagnostic), "unknown")
    # A separate bind samples current ephemeral port availability without retrying the failed launch.
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as check:
            check.bind(("127.0.0.1", 0))
        availability = "ok"
    except OSError as error:
        availability = errno.errorcode.get(error.errno, "unknown")
    return f"stage={stage}, error={reason}, loopback bind(0)={availability}"


def probe(binary, root, row, framing=False, *, native=False):
    seed = int(row["Seed"])
    fixture = row["Fixture"] == "yes"
    python = root / "functions/venv/bin/python"
    python.parent.mkdir(parents=True)
    (root / "functions/requirements.txt").touch()
    driver = root / "worker.py"
    driver.write_text(WORKER.replace("RUNNER_ROOT", repr(str(ROOT / "tools/runner-python"))))
    python.write_text(f"""#!/bin/sh
if [ "$1" = "-I" ]; then
    printf '3.12\\n1.0\\n2.0\\n'
    exit 0
fi
exec "{sys.executable}" -B "$@"
""")
    python.chmod(0o700)
    cfg = {"schemaVersion": 1, "profile": "strict", "productionExact": True,
           "functions": {"source": "functions", "isolation": "codebase"},
           "daemon": {"seed": seed, "clock": "frozen", "clockStart": "2026-02-01T08:00:00.123Z"}}
    if row["Mode"] == "explicit":
        cfg["productionExact"] = False
        cfg["functions"]["authBlockingToken"] = "production"
    if fixture:
        cfg["auth"] = {"idpAssertions": "fixture"}
    (root / "settings.json").write_text(json.dumps(cfg))
    ready = root / "ready.json"
    args = [binary, "up", "--only", "auth,functions", "--project", PROJECT, "--config", "settings.json",
            "--owner-stdin", "--ready-file", ready]
    for name in ("http", "functions", "tasks", "ui", "eventarc", "hub", "logging"):
        args.extend([f"--{name}-port", "0"])
    env = dict(os.environ, FIREEMU_RUNNER_PYTHON=str(driver), FIREEMU_AUTH_BLOCKING_JWKS="invalid")
    with subprocess.Popen(args, cwd=root, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True) as child:
        startup_error = None
        try:
            try:
                info = wait_ready(ready, child, binary.name)
            except RuntimeError as error:
                startup_error = error
                raise
            port = int(info["environment"]["FIREBASE_AUTH_EMULATOR_HOST"].rpartition(":")[2])
            if framing:
                statuses = {}
                for mode in FRAMING:
                    driver.with_suffix(".mode").write_text(mode)
                    status, _ = http_json(port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=k",
                                          {"email": f"{mode}@example.com", "password": "secret12"})
                    statuses[mode] = status
                return statuses
            for i in range(2):
                status, _ = http_json(port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=k",
                                      {"email": f"test{i}@example.com", "password": "secret12"})
                assert status == 200, (binary.name, status)
            status, _ = http_json(port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:sendOobCode?key=k",
                                  {"requestType": "EMAIL_SIGNIN", "email": "mail@example.com",
                                   "continueUrl": "http://localhost/finish"})
            assert status == 200, (binary.name, status)
            if fixture:
                post = urlencode({"providerId": "google.com", "id_token": json.dumps({"sub": "fixture"})})
                status, _ = http_json(port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signInWithIdp?key=k",
                                      {"requestUri": "http://localhost", "postBody": post})
                assert status == 200, (binary.name, status)
            status, _ = http_json(port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:sendVerificationCode?key=k",
                                  {"phoneNumber": "+15550101234"})
            assert status == 200, (binary.name, status)
        finally:
            try:
                output, diagnostic = child.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                child.terminate()
                child.wait(timeout=5)
                raise
            if startup_error is not None:
                raise RuntimeError(f"{startup_error}, {startup_failure(driver, diagnostic)}") from None
    kid, = re.findall(r"blocking tokens:  production \(RS256 kid ([0-9a-f]{16})\)", output)
    results = [json.loads(line) for line in driver.with_suffix(".results").read_text().splitlines()]
    signup = ["beforeCreate", "beforeSignIn"]
    events = signup * 2 + ["beforeSendEmail"]
    if fixture:
        events.extend(signup)
    # The Rust reference does not dispatch manifest-only SMS events; run SMS last so shared event_id hashes stay aligned.
    if native:
        events.append("beforeSendSms")
    assert [event for _, event, _ in results] == events, (binary.name, events)
    assert all(key == kid for key, _, _ in results)
    return [result for result in results if result[1] != "beforeSendSms"]


table = ROOT / "verification/pict/blocking_signer.tsv"
rows = list(csv.DictReader(table.read_text().splitlines(), delimiter="\t"))
assert rows
with tempfile.TemporaryDirectory() as tmp:
    expected, actual = [probe(Path(binary).resolve(), Path(tmp) / label, rows[0], framing=True)
                        for binary, label in zip((sys.argv[2], sys.argv[1]), ("rust", "native"))]
    known = json.loads((ROOT / "test/conformance/blocking_response_known_differences.json").read_text())
    differences = {mode: (expected[mode], actual[mode]) for mode in FRAMING if expected[mode] != actual[mode]}
    assert all(item["reason"].strip() for item in known.values())
    assert differences == {mode: (item["rust"], item["native"]) for mode, item in known.items()}, differences
    assert actual == {mode: 200 if mode in ("length", "chunked", "eof", "limit", "missing_trailer_end") else 503 for mode in FRAMING}, actual
print(f"{len(FRAMING)} blocking response cases, {len(known)} known differences, 0 unexpected differences")
count = 0
for row in rows:
    with tempfile.TemporaryDirectory() as tmp:
        expected, actual = [probe(Path(binary).resolve(), Path(tmp) / label, row, native=label == "native")
                            for binary, label in zip((sys.argv[2], sys.argv[1]), ("rust", "native"))]
        assert len(expected) == len(actual)
        for reference, native in zip(expected, actual):
            assert reference == native, (row, reference, native)
            count += 1
print(f"{len(rows)} PICT rows, {count} shared blocking tokens, {len(rows)} native SMS tokens, 0 unexpected differences")
