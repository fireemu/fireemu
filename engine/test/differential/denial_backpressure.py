"""Captured daemon output must never stall requests or change shared flags."""
import csv
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit

from rules_denial_log import PROJECT, wait_ready

ENGINE = Path(__file__).resolve().parents[2]


def drain(fd):
    data = bytearray()
    while True:
        try:
            part = os.read(fd, 65536)
            if not part:
                break
            data.extend(part)
        except BlockingIOError:
            break
    return data


def fill(reader, writer):
    drain(reader)
    assert os.get_blocking(writer)
    os.set_blocking(writer, False)
    try:
        for size in (4096, 1):
            try:
                while True:
                    os.write(writer, b"x" * size)
            except BlockingIOError:
                pass
    finally:
        os.set_blocking(writer, True)


def request(host, path, status, body=None):
    conn = http.client.HTTPConnection(host, timeout=3)
    try:
        conn.request("POST" if body else "GET", path, json.dumps(body) if body else None,
                     {"Content-Type": "application/json"})
        response = conn.getresponse()
        data = response.read()
        assert response.status == status, (path, response.status, data[:200])
        return data
    finally:
        conn.close()


def check(binary, quiet, root, cases):
    rules = root / "firestore.rules"
    rules.write_text("rules_version = '2'; service cloud.firestore { match /databases/{database}/documents { match /{document=**} { allow read, write: if false; } } }")
    config = root / "fireemu.json"
    config.write_text(json.dumps({"schemaVersion": 1, "profile": "strict", "rules": {"source": str(rules)},
                                  "auth": {"logActionCodes": True, "apiKeys": ["fake-api-key"]},
                                  "functions": {"source": "."}, "appCheck": {"enabled": False}}))
    (root / "package.json").write_text('{"name":"probe","main":"index.cjs"}')
    (root / "index.cjs").write_text("""
exports.probe = (req, res) => { if (req.url.includes("large")) console.log("BEGIN" + "z".repeat(65536) + "END");
  console.log("probe-output"); console.error("probe-error"); res.end("ok"); };
exports.probe.__endpoint = {platform:"gcfv2", httpsTrigger:{}};
""")
    ready = root / "ready.json"
    args = [binary, "up", "--only", "firestore,auth,functions", "--project", PROJECT, "--config", config,
            "--owner-stdin", "--ready-file", ready, "--http-port", "0", "--firestore-port", "0",
            "--functions-port", "0", "--tasks-port", "0", "--hub-port", "0", "--logging-port", "0",
            "--runner-script", ENGINE / "tools/runner-node/femu_runner.mjs"]
    if quiet == "yes":
        args.extend(["--log-verbosity", "quiet"])
    pipes = [os.pipe(), os.pipe()]
    for reader, writer in pipes:
        os.set_blocking(reader, False)
        fill(reader, writer)
    proc = subprocess.Popen(args, cwd=root, stdin=subprocess.PIPE, stdout=pipes[0][1], stderr=pipes[1][1])
    try:
        info = wait_ready(ready, proc, "diagnostics")
        env = info["environment"]
        for phase in ("full", "drained"):
            for reader, writer in pipes:
                if phase == "drained":
                    drain(reader)
            for row in cases:
                if row["Quiet"] != quiet or row["Phase"] != phase:
                    continue
                if row["Source"] == "rules":
                    request(env["FIRESTORE_EMULATOR_HOST"], f"/v1/projects/{PROJECT}/databases/(default)/documents/items/one", 403)
                elif row["Source"] == "auth":
                    request(env["FIREBASE_AUTH_EMULATOR_HOST"], "/identitytoolkit.googleapis.com/v1/accounts:sendVerificationCode?key=fake-api-key",
                            200, {"phoneNumber": "+16505550101" if phase == "full" else "+16505550102"})
                else:
                    assert request(urlsplit(info["functionsUrl"]).netloc, f"/{PROJECT}/us-central1/probe", 200) == b"ok"
                assert all(os.get_blocking(writer) for _, writer in pipes)
            if phase == "drained":
                out, err = bytearray(), bytearray()
                deadline = time.monotonic() + 1
                while time.monotonic() < deadline:
                    out.extend(drain(pipes[0][0]))
                    err.extend(drain(pipes[1][0]))
                    if b"Security Rules denied get" in err and b"auth: " in out and b"probe-output" in err and b"probe-error" in err:
                        break
                    time.sleep(.01)
                assert (b"Security Rules denied get" in err) == (quiet == "no"), err[:200]
                if quiet == "no":
                    assert b"auth: " in out
                    assert b"probe-output" in err and b"probe-error" in err, err[:200]
                    done = threading.Event()
                    def collect():
                        while not done.is_set():
                            out.extend(drain(pipes[0][0]))
                            err.extend(drain(pipes[1][0]))
                            if b"END" in err:
                                return
                            done.wait(.002)
                    reader_thread = threading.Thread(target=collect)
                    reader_thread.start()
                    try:
                        assert request(urlsplit(info["functionsUrl"]).netloc, f"/{PROJECT}/us-central1/probe?large", 200) == b"ok"
                        reader_thread.join(3)
                        assert b"BEGIN" + b"z" * 65536 + b"END" in err, (len(err), err[-120:])
                    finally:
                        done.set()
                        reader_thread.join()
            print(quiet, phase, "passed")
    except Exception:
        print(drain(pipes[1][0])[:500], file=sys.stderr)
        raise
    finally:
        proc.stdin.close()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise
        finally:
            for reader, writer in pipes:
                os.close(reader)
                os.close(writer)


if __name__ == "__main__":
    with (ENGINE / "verification/pict/diagnostic.tsv").open() as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    for mode in ("yes", "no"):
        with tempfile.TemporaryDirectory() as folder:
            check(Path(sys.argv[1]).resolve(), mode, Path(folder), rows)
