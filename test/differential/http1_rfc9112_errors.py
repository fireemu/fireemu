"""Compare HTTP/1 parser refusals. Usage: http1_rfc9112_errors.py NATIVE_CLI REFERENCE_CLI."""

if not __debug__:
    raise SystemExit("This comparison requires assertions. Disable Python optimization.")


import csv
import hashlib
import http.client
import json
import os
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


def request(port, section):
    path = b"/v1/sessions" if port == "control" else b"/"
    line = b"GET " + path + b" HTTP/1.1"
    # RFC 9112 sections. Field values and limits also use RFC 9110 sections 5.5 and 5.4.
    lines = {"2.3_version": line[:-3] + b"9.0", "3.1_method": b"G@T" + line[3:],
             "3_long": b"GET /" + b"a" * 65536 + b" HTTP/1.1",
             "3.2_target": b"GET /bad\tpath HTTP/1.1"}
    fields = {"2.2_cr": b"X: a\rb", "5_name": b"X@: v", "5_value": b"X: a\x01b",
              "5_del": b"X: a\x7fb",
              "5.1_space": b"X : v", "5.2_fold": b"X: a\r\n b", "5_count": b"X: v\r\n" * 99 + b"X: v",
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
            answers = {(p, s): exchange(ports[p], request(p, s)) for p, s in rows}
            for name, prefix in POLICY.items():
                raw = prefix + b"Connection: close\r\n\r\n" + (b"0\r\n\r\n" if name == "coding" else b"")
                answers[name] = exchange(ports["storage"], raw)
            answers["disallowed"] = exchange(ports["storage"], DISALLOWED)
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


def body_digest(body):
    return hashlib.sha256(body).hexdigest()


def summary(answer):
    status, content_type, body, closed = answer
    return status, content_type, len(body), body_digest(body), closed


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
        for key in rows:
            left, right = (result[key] for result in results)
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
