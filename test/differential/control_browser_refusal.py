"""Compare control-plane browser refusals through loopback HTTP."""

import argparse
import csv
import json
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


PATHS = {
    "observations": "/v1/sessions/default/appCheck/observations",
    "nestedObservations": "/v1/sessions/default/nested/appCheck/observations",
    "defaultSnapshots": "/v1/sessions/default/snapshots",
    "namedSnapshots": "/v1/sessions/named/snapshots",
    "defaultRestore": "/v1/sessions/default/snapshots/missing:restore",
    "namedRestore": "/v1/sessions/named/snapshots/missing:restore",
}
METADATA = {
    "origin": {"Origin": "http://localhost:5000"},
    "fetchSite": {"Sec-Fetch-Site": "same-origin"},
    "foreignOrigin": {"Origin": "https://outside.invalid"},
    "absent": {},
}


@contextmanager
def daemon(binary, reference):
    with tempfile.TemporaryDirectory(prefix="femu-control-browser-") as directory:
        root = Path(directory)
        ready, config = root / "ready", root / "config.json"
        config.write_text(json.dumps({
            "schemaVersion": 1, "profile": "emulator", "appCheck": {"enabled": True, "apps": [
                {"projectId": "demo-browser-control", "projectNumber": "123", "appId": "1:123:web:fixture"},
            ]},
        }))
        command = [
            binary.resolve(), "up", "--only", "firestore,appcheck", "--project", "demo-browser-control",
            "--owner-stdin", "--config", config, "--ready-file", ready, "--http-port", "0", "--firestore-port", "0",
        ]
        if reference:
            command.extend(["--auth-port", "0", "--eventarc-port", "0", "--ui-port", "0",
                            "--hub-port", "auto", "--logging-port", "0"])
        with (root / "startup.log").open("w+") as log:
            child = subprocess.Popen(command, cwd=root, stdin=subprocess.PIPE, stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 20
                while not ready.is_file():
                    if child.poll() is not None or time.monotonic() >= deadline:
                        raise AssertionError(log.name)
                    time.sleep(.02)
                descriptor = json.loads(ready.read_text())
                base = "http://" + urlsplit(descriptor["controlUrl"]).netloc

                def request(path, *, method="POST", browser="absent", credential="missing", body=None):
                    headers = {"Content-Type": "application/json", **METADATA[browser]}
                    if credential != "missing":
                        token = descriptor["controlToken"] if credential == "valid" else "0" * 64
                        headers["Authorization"] = "Bearer " + token
                    payload = json.dumps(body if body is not None else {}).encode() if method == "POST" else None
                    try:
                        response = urlopen(Request(base + path, payload, headers, method=method), timeout=5)
                    except HTTPError as error:
                        response = error
                    with response:
                        raw = response.read().decode()
                        return response.code, response.headers.get("Cache-Control"), (
                            json.loads(raw) if raw.startswith("{") else raw
                        )

                assert request("/v1/sessions", credential="valid",
                               body={"name": "named", "project": "demo-browser-named"})[0] == 200
                yield request
            finally:
                child.stdin.close()
                try:
                    child.wait(8)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(5)


def sample(binary, reference, rows):
    with daemon(binary, reference) as request:
        results = []
        for row in rows:
            endpoint, browser, credential = row["Endpoint"], row["Browser"], row["Credential"]
            status, cache, body = request(PATHS[endpoint] + "?fixture=1", browser=browser, credential=credential)
            if (status == 400 and endpoint.endswith("Snapshots")) or (status == 404 and endpoint.endswith("Restore")):
                # These admitted requests reach the snapshot body validator or lookup.
                body = None
            results.append((status, cache, body))
        return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    args = parser.parse_args()
    table = Path(__file__).resolve().parents[2] / "verification/pict/control-browser-refusal.tsv"
    with table.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    expected = sample(args.reference, True, rows)
    actual = sample(args.native, False, rows)
    failures = [(row, rust, native) for row, rust, native in zip(rows, expected, actual) if rust != native]
    assert not failures, failures
    print(f"{len(rows)} control-plane browser cases match")


if __name__ == "__main__":
    main()
