"""Compare Remote Config HTTP and UI transactions with fireemu 0.79.3."""

import csv
import gzip
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from ui_service_selection import wait_ready

ROOT = Path(__file__).resolve().parents[2]
BASE = "/v1/projects/demo-remote/"
ADMIN = "remoteConfig"
FETCH = "namespaces/firebase:fetch"
TEMPLATE = {"conditions": [{"name": "vip", "expression": "app.customSignal['tier'].exactlyMatches(['gold']) && percent <= 100"}],
            "parameters": {"offer": {"defaultValue": {"value": "<basic&"}, "conditionalValues": {"vip": {"value": "premium"}}}}}


def exercise(state, port):
    results = []

    def call(path=ADMIN, method="GET", data=None, match=None, ui=False, encoding="gzip"):
        url = (f"http://127.0.0.1:{port}/ui/api/remoteconfig" if ui else state["controlUrl"].split("/v1", 1)[0].rstrip("/")) + BASE + path
        headers = {"Authorization": "Bearer " + state["controlToken"], "Content-Type": "application/json",
                   "Accept-Encoding": encoding}
        if match:
            headers["If-None-Match" if path == FETCH else "If-Match"] = match
        try:
            res = urlopen(Request(url, None if data is None else json.dumps(data).encode(), headers, method=method), timeout=5)
        except HTTPError as error:
            res = error
        with res:
            tag = res.headers.get("etag")
            body = res.read()
            if res.headers.get("content-encoding") == "gzip":
                body = gzip.decompress(body)
            if "downloadDefaults" not in path or res.status >= 400:
                body = json.loads(body)
            wire = () if ui else tuple(res.headers.get(k) for k in ("content-encoding", "access-control-expose-headers", "content-type"))
            results.append((path, res.status, wire, re.sub(r"etag-fireemu-[a-f0-9]{32}-", "store-", tag or ""), body))
            return tag

    def snapshot(action, data):
        url = state["controlUrl"].split("/v1", 1)[0].rstrip("/") + "/v1/sessions/default/snapshots" + action
        headers = {"Authorization": "Bearer " + state["controlToken"], "Content-Type": "application/json"}
        with urlopen(Request(url, json.dumps(data).encode(), headers), timeout=5) as res:
            assert res.status == 200

    call()
    call(ADMIN + ":downloadDefaults?format=JSON")
    server = "namespaces/firebase-server/"
    call(server + "serverRemoteConfig")
    server_first = call(server + ADMIN, "PUT", TEMPLATE, "*")
    call(server + "serverRemoteConfig")
    call(FETCH, "POST", {})
    call(ADMIN + "?validateOnly=true", "PUT", TEMPLATE, "*")
    first = call(ADMIN, "PUT", TEMPLATE, "*")
    call(encoding="identity")
    call(encoding="*, gzip;q=0")
    call(ADMIN + ":downloadDefaults?format=JSON", encoding="identity")
    for suffix in ("", "?validateOnly=true"):
        for match in (None, "stale", first):
            call(ADMIN + suffix, "PUT", {"parameters": {"flag": {"conditionalValues": []}}}, match)
    snapshot("", {"name": "saved"})
    numeric = dict(TEMPLATE, conditions=[{"name": "vip", "expression": "app.customSignal['age'] >= 5"}])
    call(ADMIN, "PUT", numeric, "*")
    call(server + ADMIN, "PUT", {}, "*")
    for age in (" 5 ", "5", 5):
        call(FETCH, "POST", {"customSignals": {"age": age}})
    snapshot("/saved:restore", {})
    for path, saved_tag in ((ADMIN, first), (server + ADMIN, server_first)):
        restored_tag = call(path)
        assert saved_tag and restored_tag == saved_tag
        call(path + ":listVersions")
    call(ui=True)
    fetch = {"customSignals": {"tier": "gold"}, "appInstanceId": "id"}
    tag = call(FETCH, "POST", fetch)
    call(FETCH, "POST", fetch, tag)
    call(FETCH, "POST", {})
    for fmt in ("XML", "PLIST", "JSON"):
        call(ADMIN + ":downloadDefaults?format=" + fmt)
    call(ADMIN, "PUT", {}, first, True)
    call(FETCH, "POST", {"app_id": "1:123:web:demo"})
    call(ADMIN + ":rollback", "POST", {"versionNumber": "1"})
    call(ADMIN + ":listVersions?startTime=2026-02-01T08:00:00Z&endTime=2026-02-01T08:01:00Z&endVersionNumber=2")
    call(ADMIN + ":listVersions?pageSize=1")
    call(ADMIN + ":listVersions?pageToken=2", ui=True)
    call(ADMIN + "?versionNumber=1")
    call(ADMIN, "PUT", {"parameters": {"1bad": {}}}, "*")
    with (ROOT / "verification/pict/remote-config.tsv").open() as table:
        for row in csv.DictReader(table, delimiter="\t"):
            path = "namespaces/" + row["Namespace"] + "/" + ADMIN
            current = call(path)
            match = {"wildcard": "*", "exact": current, "stale": "stale", "missing": None}[row["Match"]]
            call(path + "?validateOnly=" + row["Validate"], "PUT", TEMPLATE, match)
    return results


def framing(state, _port):
    from http.client import HTTPResponse
    from itertools import product
    from socket import create_connection
    from urllib.parse import urlsplit

    url = urlsplit(state["controlUrl"])
    body = b"{}".ljust(4 * 1024 * 1024)
    namespaces = ("", "namespaces/firebase/", "namespaces/firebase-server/")
    for absolute, namespace, over, validate in product((False, True), namespaces, (0, 1), (False, True)):
        target = BASE + namespace + ADMIN
        if absolute:
            target = f"http://{url.netloc}" + target
        if validate:
            target += "?validateOnly=true"
        leading = "\r\n\r\n" if validate else ""
        head = (f"{leading}PUT {target} HTTP/1.1\r\nHost: {url.netloc}\r\n"
                f"Authorization: Bearer {state['controlToken']}\r\nIf-Match: *\r\n"
                f"Content-Length: {len(body) + over}\r\nConnection: close\r\n\r\n")
        with create_connection((url.hostname, url.port), timeout=10) as sock:
            sock.sendall(head.encode("ascii"))
            # An over-limit Content-Length must be refused before the body arrives.
            if not over:
                sock.sendall(body)
            with HTTPResponse(sock) as response:
                response.begin()
                assert response.status == (413 if over else 200), (target, over, response.status, response.read(512))
    print("24 Remote Config HTTP/1.1 framing cases passed")


def sample(binary, reference, run=exercise):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        ready, log, config = root / "ready", root / "log", root / "config.json"
        config.write_text(json.dumps({
            "schemaVersion": 1, "appCheck": {"enabled": False},
            "daemon": {"clock": "frozen", "clockStart": "2026-02-01T08:00:00Z"},
            "remoteConfig": {"updateUser": {"email": "test@example.org", "name": "Fixture"}}
        }))
        args = [binary, "up", "--project", "demo-remote", "--config", config, "--owner-stdin",
                "--ready-file", ready, "--ui-port", "auto", "--http-port", "0", "--firestore-port", "0", "--storage-port", "0"]
        if reference:
            args += ["--auth-port", "0", "--eventarc-port", "0", "--hub-port", "auto", "--logging-port", "0"]
        with log.open("wb") as output:
            child = subprocess.Popen(args, cwd=root, stdin=subprocess.PIPE, stdout=output, stderr=subprocess.STDOUT)
            try:
                return run(*wait_ready(child, ready, log))
            except Exception:
                print(log.read_text(), file=sys.stderr)
                raise
            finally:
                child.stdin.close()
                try:
                    child.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()


if __name__ == "__main__":
    if sys.argv[1:2] == ["--framing"]:
        sample(Path(sys.argv[2]).resolve(), False, framing)
        sys.exit(0)
    reference = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("FIREEMU_REFERENCE")
    if not reference:
        sys.exit("Pass the reference executable as the second argument, or set FIREEMU_REFERENCE")
    expected = sample(Path(reference).resolve(), True)
    actual = sample(Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "build/femu_cli", False)
    assert len(expected) == len(actual), (len(expected), len(actual))
    for a, b in zip(expected, actual):
        assert a == b, (a, b)
    print(len(actual), "Remote Config comparisons passed")
