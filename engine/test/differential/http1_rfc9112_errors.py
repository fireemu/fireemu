"""Compare HTTP/1 parser refusals. Usage: http1_rfc9112_errors.py NATIVE_CLI REFERENCE_CLI."""

if not __debug__:
    raise SystemExit("This comparison requires assertions. Disable Python optimization.")


import csv
import hashlib
import http.client
import json
import os
import re
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

from functions_storage_endpoint import fixture, local_port, ROOT
from ui_service_selection import wait_ready

TABLE = ROOT / "verification/pict/http1-rfc9112-errors.tsv"
HOSTS = dict(auth="FIREBASE_AUTH_EMULATOR_HOST", firestore="FIRESTORE_EMULATOR_HOST",
             storage="FIREBASE_STORAGE_EMULATOR_HOST", functions="FIREEMU_FUNCTIONS_HOST",
             database="FIREBASE_DATABASE_EMULATOR_HOST", pubsub="PUBSUB_EMULATOR_HOST",
             hosting="FIREEMU_HOSTING_HOST", hub="FIREBASE_EMULATOR_HUB",
             eventarc="CLOUD_EVENTARC_EMULATOR_HOST", tasks="CLOUD_TASKS_EMULATOR_HOST",
             logging="FIREBASE_LOGGING_EMULATOR_HOST")


POLICY = {
    "missing": b"GET / HTTP/1.1\r\n",
    "multiple": b"GET / HTTP/1.1\r\nHost: localhost\r\nhOsT: localhost\r\n",
    "fragment": b"GET /a#b HTTP/1.1\r\nHost: localhost\r\n",
    "coding": b"GET / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: gzip, chunked\r\n",
    # Section 3.2: a Host value that is not uri-host [":" port] gets 400, like a missing or repeated one.
    "invalid": b"GET / HTTP/1.1\r\nHost: local host\r\n",
}
# A well-formed Host the policy does not admit keeps the Host guard's 403, answered as the reference answers it.
DISALLOWED = b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"


EXTRA = set(POLICY) | {"disallowed", "absolute", "forbidden", "pri", "short", "chunk_eof", "chunk", "trailer", "pipeline", "upgrade"}


def probe(port, name, case):
    end = b"Connection: close\r\n\r\n"
    get = b"GET / HTTP/1.1\r\nHost: localhost\r\n"
    post = b"POST / HTTP/1.1\r\nHost: localhost\r\n"
    chunked = post + b"Transfer-Encoding: chunked\r\n" + end
    requests = {key: value + end for key, value in POLICY.items()}
    requests["coding"] += b"0\r\n\r\n"
    requests.update(disallowed=DISALLOWED,
                    absolute=f"GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: example.com\r\n".encode() + end,
                    forbidden=b"GET http://example.com/ HTTP/1.1\r\nHost: localhost\r\n" + end,
                    pri=b"PRI" + get[3:] + end, short=post + b"Content-Length: 10\r\n" + end + b"hi",
                    chunk_eof=chunked + b"4\r\nhi", chunk=chunked + b"Z\r\n",
                    trailer=chunked + b"0\r\nBad Header: x\r\n\r\n",
                    pipeline=get + b"Connection: Upgrade\r\nUpgrade: foo\r\n\r\n" + DISALLOWED)
    path = b"/.ws?ns=demo-http&v=5" if name == "database" else b"/"
    requests["upgrade"] = (b"GET " + path + b" HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\n"
                           b"Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
                           b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n\x89\x81abcdX")
    with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
        sock.sendall(requests[case])
        if case in ("short", "chunk_eof"):
            sock.shutdown(socket.SHUT_WR)
        raw = b""
        try:
            while data := sock.recv(65536):
                raw += data
                if case == "upgrade" and b"\r\n\r\n" in raw and (not raw.startswith(b"HTTP/1.1 101") or b"\x8a\x019" in raw):
                    break
        except (TimeoutError, ConnectionResetError):
            pass
    statuses = [int(x) for x in re.findall(rb"HTTP/1\.[01] (\d{3})", raw)]
    if 101 in statuses:
        statuses.append("pong" if b"\x8a\x019" in raw else "no pong")
    return statuses[:1] if case == "upgrade" and 101 not in statuses else statuses


def request(port, section):
    path = b"/v1/sessions" if port == "control" else b"/"
    line = b"GET " + path + b" HTTP/1.1"
    # RFC 9112 sections. Field values and limits also use RFC 9110 sections 5.5 and 5.4.
    lines = {"2.3_version": line[:-3] + b"9.0", "3.1_method": b"G@T" + line[3:],
             "3_long": b"GET /" + b"a" * 65536 + b" HTTP/1.1",
             "3.2_target": b"GET /bad\tpath HTTP/1.1"}
    fields = {"2.2_cr": b"X: a\rb", "5_name": b"X@: v", "5_value": b"X: a\x01b",
              "5_del": b"X: a\x7fb",
              "5.1_space": b"X : v", "5.2_fold": b"X: a\r\n b", "5_count": b"X: v\r\n" * 255 + b"X: v",
              "6.3_length": b"Content-Length: invalid",
              "6.3_conflict": b"Content-Length: 0\r\nContent-Length: 1",
              "6.3_coding": b"Transfer-Encoding: gzip"}
    assert section in lines or section in fields
    return lines.get(section, line) + b"\r\nHost: localhost\r\n" + fields.get(section, b"") + (b"\r\n" if section in fields else b"") + b"\r\n"


def exchange(port, data):
    with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
        sock.sendall(data)
        with http.client.HTTPResponse(sock) as response:
            response.begin()
            body = response.read()
            try:
                closed = sock.recv(1) == b""
            except ConnectionResetError:
                closed = True
            except TimeoutError:
                closed = False
            return response.status, response.getheader("Content-Type"), body, closed


def routed(ports):
    """What the services answer when the authority of an absolute-form target and Host name different hosts."""
    def ask(name, method, authority, path, body=b""):
        head = (f"{method} http://{authority}{path} HTTP/1.1\r\nHost: other.localhost:1\r\nConnection: close\r\n"
                f"Authorization: Bearer owner\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n")
        status, _, data, _ = exchange(ports[name], head.encode() + body)
        return status, json.loads(data)

    database, storage = f"127.0.0.1:{ports['database']}", f"127.0.0.1:{ports['storage']}"
    written = ask("database", "PUT", f"route.localhost:{ports['database']}", "/at.json", b"1")
    upload = "/upload/storage/v1/b/demo-http.appspot.com/o?uploadType=media&name=routed"
    link = ask("storage", "POST", storage, upload, b"1")[1].get("selfLink", "").replace(storage, "AUTHORITY")
    return [written] + [ask("database", "GET", database, f"/at.json?ns={ns}") for ns in ("route", "other")] + [link]


def observe(binary, reference, profile, rows, root):
    modules = Path(os.environ.get("FEMU_REFERENCE_REPO", Path.home() / "work/firebase-emulator")) / "tools/sdk-smoke/node_modules"
    config = fixture(root, modules, dict(Profile=profile, Dotenv="absent", Environment="ordinary"))
    (root / "public").mkdir()
    project = root / "firebase.json"
    project.write_text('{"hosting":{"public":"public"}}')
    ready = root / "ready.json"
    args = [binary, "up", "--project", "demo-http", "--config", config, "--firebase-json", project,
            "--only", "auth,firestore,database,pubsub,functions,hosting,storage", "--owner-stdin",
            "--ready-file", ready, "--ui-port", "auto", "--hub-port", "auto"]
    for name in ("http", "firestore", "database", "pubsub", "functions", "tasks", "hosting", "storage"):
        args.extend([f"--{name}-port", "0"])
    args.extend(["--eventarc-port", "0", "--logging-port", "auto"])
    env = os.environ.copy()
    if reference:
        env["FIREEMU_RUNNER_NODE"] = str(modules.parents[1] / "runner-node/index.mjs")
    else:
        args.extend(["--runner-script", ROOT / "tools/runner-node/femu_runner.mjs"])
    with tempfile.NamedTemporaryFile() as log:
        child = subprocess.Popen(args, cwd=root, env=env, stdin=subprocess.PIPE, stdout=log, stderr=log)
        try:
            state, ui = wait_ready(child, ready, Path(log.name))
            ports = {key: local_port(state["environment"][name], "http://" if key == "eventarc" else "")
                     for key, name in HOSTS.items()}
            ports.update(ui=ui, control=local_port(urlsplit(state["controlUrl"]).netloc))
            answers = {(p, s): probe(ports[p], p, s) if s in EXTRA else exchange(ports[p], request(p, s)) for p, s in rows}
            for name, prefix in POLICY.items():
                raw = prefix + b"Connection: close\r\n\r\n" + (b"0\r\n\r\n" if name == "coding" else b"")
                answers[name] = exchange(ports["storage"], raw)
            answers["disallowed"] = exchange(ports["storage"], DISALLOWED)
            answers["routed"] = routed(ports)
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        assert child.returncode == 0, child.returncode
        return answers


POLICY_BODY_SHA256 = {
    "missing": "d508db4027ac7c33cca4f2fbc6070a3a87bac0b1322cbac0610e43d469e29ec9",
    "multiple": "1a475c941e2ccf68c15f528d10b8b1491081f3459abae5cd3ae22c27d523ac2d",
    "invalid": "4fea8d432f076d04e740ce8a96a64030d4684b86256dacdf4a918c5df076489c",
    "coding": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
}


PAGE = ("text/html; charset=UTF-8", b"<!DOCTYPE html><html lang=en><title>Error 400 (Bad Request)</title><p>Bad Request</p></html>")
FRONT_END = dict(auth=PAGE, control=PAGE, firestore=PAGE, pubsub=PAGE, storage=("text/plain; charset=utf-8", b"Bad Request"))


def body_digest(body):
    return hashlib.sha256(body).hexdigest()


def summary(answer):
    status, content_type, body, closed = answer
    return status, content_type, len(body), body_digest(body), closed


def check_probe(port, case, left, right):
    # Root endpoints return service-specific replies. Compare routing separately from protocol errors.
    root = dict(auth=200, control=200, firestore=200, hub=200, ui=302, database=400, storage=501).get(port, 404)
    native = rust = [400]
    if case in ("disallowed", "forbidden"):
        native = rust = [403]
        if port == "logging" and case == "forbidden":
            rust = [400]  # The reference logging handshake ignores absolute authorities.
    elif case == "absolute":
        native = rust = [root]
        if port == "logging":
            native, rust = [400], [403]
    elif case == "upgrade":
        native = rust = [101, "pong"] if port in ("database", "logging") else [root]
    elif case == "pipeline":
        if port != "logging":
            native = rust = [root, 403]
            if port in ("eventarc", "functions", "tasks"):
                rust = [root]  # These adapters close after the refused upgrade.
    elif case == "pri":
        native = rust = [dict(database=405, logging=405, storage=501).get(port, 404)]
        if port == "firestore":
            native = [400]  # The Firestore REST dispatcher rejects the unknown method.
    elif case == "coding":
        native = [400 if port == "logging" else 501]  # RFC 9112 section 6.1.
        if port == "pubsub":
            rust = [404]
    elif case in ("chunk", "chunk_eof", "short", "trailer"):
        # Some Rust routes answer before consuming the body.
        if port in ("eventarc", "functions", "hosting", "hub", "tasks"):
            rust = [404]
        elif port == "logging":
            rust = [405]
    elif case == "fragment" and port == "pubsub":
        rust = [404]
    elif (case == "invalid" and port in ("hub", "ui", "logging")) or (case == "multiple" and port == "logging"):
        rust = [403]  # RFC 9112 section 3.2 requires a syntax error before admission.
    assert (left, right) == (native, rust), (port, case, left, right, native, rust)


def main(native, reference):
    with TABLE.open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    differences = 0
    policy = {}
    policy_digests = {}
    for profile in ("emulator", "strict"):
        rows = [(r["Port"], r["Section"]) for r in cases if r["Profile"] == profile]
        results = []
        for index, binary in enumerate((native, reference)):
            with tempfile.TemporaryDirectory() as directory:
                results.append(observe(Path(binary).resolve(), index, profile, rows, Path(directory)))
        for name in POLICY:
            left, right = (result[name] for result in results)
            assert left == (501 if name == "coding" else 400, None, b"", True), (name, summary(left))
            if left != right:
                status, content_type, body, closed = right
                policy[f"{profile}/{name}"] = [status, content_type, len(body), closed]
                policy_digests[f"{profile}/{name}"] = body_digest(body)
        left, right = (result["disallowed"] for result in results)
        assert left[0] == 403 and left == right, ("disallowed", summary(left), summary(right))
        # RFC 9112 section 3.2.2: the namespace and the link come from the target, not from Host.
        want = [(200, 1), (200, 1), (200, None), "http://AUTHORITY/storage/v1/b/demo-http.appspot.com/o/routed"]
        assert all(result["routed"] == want for result in results), [result["routed"] for result in results]
        for key in rows:
            left, right = (result[key] for result in results)
            if key[1] in EXTRA:
                check_probe(*key, left, right)
                continue
            if key[0] == "logging" and key[1] in {
                    "6.3_length", "3.2_target", "5_value", "2.3_version", "6.3_coding",
                    "6.3_conflict", "3.1_method", "5_del", "5_count"}:
                # The reference checks the method and Upgrade before fully parsing the HTTP head.
                assert left == (400, "text/plain", b"malformed handshake", True), (key, left)
                status, message = ((405, b"the Logging emulator accepts GET only") if key[1] == "3.1_method"
                                   else (400, b"expected a WebSocket upgrade"))
                assert right == (status, "text/plain", message, True), (key, right)
                continue
            if profile == "strict" and key[1] == "3_long" and key[0] in FRONT_END:
                # Production's front end answers a target over 16384 bytes with 400, the reference with its own limit.
                assert left == (400, *FRONT_END[key[0]], True) and right[0] in (400, 414), (key, summary(left), summary(right))
                continue
            if left != right or right[0] < 400:
                differences += 1
                if differences <= 10:
                    print(profile, key, "native", summary(left), "reference", summary(right))
    known = json.loads(Path(__file__).with_name("http1_policy_known.json").read_text())
    expected_digests = {key: POLICY_BODY_SHA256[key.split("/")[1]] for key in policy}
    assert policy == known["reference"] and all(known["reasons"][key.split("/")[1]].strip() for key in policy), (policy, policy_digests)
    assert policy_digests == expected_digests, (policy_digests, expected_digests)
    print(f"HTTP/1 policy: {2 * (len(POLICY) + 1)} cases, {len(policy)} known differences")
    print(len(cases), "cases,", differences, "differences")
    return int(bool(differences))


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
