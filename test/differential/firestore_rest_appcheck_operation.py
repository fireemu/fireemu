"""Compare public App Check observations for Firestore REST operations."""

import csv
import json
from collections import defaultdict
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

PROJECT = "demo-appcheck-firestore"
DOCUMENTS = f"/v1/projects/{PROJECT}/databases/(default)/documents"
ROUTES = {
    "get": ("GET", "/items/item", None, "get"),
    "list": ("GET", "/items", None, "get"),
    "create": ("POST", "/items?documentId=created", {"fields": {}}, "create"),
    "patch": ("PATCH", "/items/patched", {"fields": {}}, "patch"),
    "delete": ("DELETE", "/items/item", None, "delete"),
    "request": ("PUT", "/items/item", {}, "request"),
    "beginTransaction": ("POST", ":beginTransaction", {}, "beginTransaction"),
    "encodedColon": ("GET", "/items/with%3Acolon", None, "get"),
}


def request(base, path, method, body=None, token=None):
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    data = json.dumps(body).encode() if body is not None else None
    try:
        with urlopen(Request(base + path, data, headers, method=method), timeout=10) as response:
            return response.status, response.read()
    except HTTPError as response:
        return response.code, response.read()


def sample(binary, reference, profile, mode, routes):
    with tempfile.TemporaryDirectory(prefix="femu-firestore-appcheck-") as tmp:
        root = Path(tmp)
        ready, config = root / "ready", root / "config.json"
        config.write_text(json.dumps({
            "schemaVersion": 1,
            "profile": profile,
            "daemon": {"clockStart": "2026-02-01T08:00:00Z"},
            "appCheck": {"enabled": True, "services": {"firestore": mode}},
        }))
        args = [binary, "up", "--only", "firestore,appcheck", "--project", PROJECT, "--http-port", "0",
                "--firestore-port", "0", "--ready-file", ready, "--owner-stdin", "--config", config]
        if reference:
            args.extend(["--auth-port", "0", "--ui-port", "0", "--eventarc-port", "0"])
        with (root / "daemon.log").open("w+") as log:
            child = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 30
                while not ready.is_file():
                    if child.poll() is not None or time.monotonic() >= deadline:
                        raise AssertionError(binary)
                    time.sleep(.02)
                started = json.loads(ready.read_text())
                data = "http://" + started["environment"]["FIRESTORE_EMULATOR_HOST"]
                control = "http://" + urlsplit(started["controlUrl"]).netloc
                path = "/v1/sessions/default/appCheck/observations"
                token = started["controlToken"]
                before, raw = request(control, path, "GET", token=token)
                assert before == 200 and not json.loads(raw)["observations"], raw
                statuses = []
                for route in routes:
                    method, suffix, body, _ = ROUTES[route]
                    status, _ = request(data, DOCUMENTS + suffix, method, body)
                    statuses.append(status)
                status, raw = request(control, path, "GET", token=token)
                assert status == 200, raw
                observations = json.loads(raw)
                assert len(observations["observations"]) == len(routes), observations
                return statuses, observations
            finally:
                child.stdin.close()
                try:
                    child.wait(8)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(5)


def main():
    native, reference = (Path(arg).resolve() for arg in sys.argv[1:])
    table = Path(__file__).resolve().parents[2] / "verification/pict/firestore-rest-appcheck-operation.tsv"
    cases = defaultdict(list)
    with table.open(newline="") as fixture:
        for row in csv.DictReader(fixture, delimiter="\t"):
            cases[row["Profile"], row["Mode"]].append(row["Route"])
    failures = []
    for (profile, mode), routes in cases.items():
        expected = sample(reference, True, profile, mode, routes)
        actual = sample(native, False, profile, mode, routes)
        assert [record["operation"] for record in expected[1]["observations"]] == [
            ROUTES[route][3] for route in routes
        ], expected
        print(json.dumps({"profile": profile, "mode": mode, "routes": routes,
                          "rust": expected, "c": actual}), flush=True)
        if actual != expected:
            failures.append((profile, mode))
    assert not failures, failures


if __name__ == "__main__":
    main()
