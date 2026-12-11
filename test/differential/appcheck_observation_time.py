"""Compare App Check metadata through public exchange and management routes."""
import argparse
import json
import pathlib
import subprocess
import tempfile
import time
import urllib.request
from contextlib import contextmanager
from urllib.error import HTTPError
from urllib.parse import urlsplit


PROJECT = "demo-appcheck-metadata"
APP = "1:123:web:abc"
SECRET = "abcdef01-2345-4678-9abc-def012345678"
DEBUG_TOKENS = f"/emulator/v1/projects/{PROJECT}/apps/{APP}/debugTokens"
EXCHANGE = f"/v1/projects/{PROJECT}/apps/{APP}:exchangeDebugToken"
OBSERVATIONS = "/v1/sessions/default/appCheck/observations"


@contextmanager
def daemon(binary, stamp, reference, *, enabled=True):
    with tempfile.TemporaryDirectory() as tmp:
        ready = pathlib.Path(tmp, "ready")
        config = pathlib.Path(tmp, "config.json")
        config.write_text(json.dumps({
            "schemaVersion": 1,
            "profile": "emulator",
            "daemon": {"clockStart": stamp},
            "appCheck": {"enabled": enabled, "apps": [
                {"projectId": PROJECT, "projectNumber": "123", "appId": APP, "enabled": True}
            ] if enabled else []},
        }))
        args = [binary, "up", "--only", "appcheck", "--project", PROJECT, "--http-port", "0",
                "--firestore-port", "0", "--ready-file", ready, "--owner-stdin", "--config", config]
        if reference:
            args.extend(["--auth-port", "0", "--ui-port", "0", "--eventarc-port", "0"])
        child = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
        try:
            for _ in range(300):
                if ready.exists():
                    break
                assert child.poll() is None, child.returncode
                time.sleep(.02)
            startup = json.loads(ready.read_text())
            base = "http://" + urlsplit(startup["controlUrl"]).netloc

            def request(path, *, body=None, control=False, method=None):
                headers = {"Content-Type": "application/json"}
                if control:
                    headers["Authorization"] = "Bearer " + startup["controlToken"]
                data = json.dumps(body).encode() if body is not None else None
                req = urllib.request.Request(base + path, data, headers, method=method)
                try:
                    with urllib.request.urlopen(req, timeout=10) as response:
                        return response.status, json.load(response)
                except HTTPError as response:
                    return response.code, json.load(response)

            yield request
        finally:
            child.stdin.close()
            try:
                child.wait(6)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(6)


def exercise(binary, stamp, reference):
    with daemon(binary, stamp, reference) as request:
        status, created = request(DEBUG_TOKENS, body={"debugToken": SECRET}, control=True)
        assert status == 200
        status, exchange = request(EXCHANGE, body={"debugToken": SECRET})
        assert status == 200 and exchange["token"]
        status, body = request(OBSERVATIONS, control=True)
        assert status == 200
        observations = body["observations"]
        assert len(observations) == 1, observations
        observation = observations[0]
        assert (observation["operation"], observation["appId"], observation["admitted"]) == (
            "exchangeDebugToken", APP, True
        ), observation
        return observation["at"], created["createdAt"]


def management(binary, reference):
    stamp = "2026-02-01T08:00:00Z"
    with daemon(binary, stamp, reference) as request:
        registration = request(DEBUG_TOKENS, body={"debugToken": SECRET, "displayName": "Local testing"}, control=True)
        status, entry = registration
        assert status == 200, entry
        listed = request(DEBUG_TOKENS, control=True)
        metadata = {key: value for key, value in entry.items() if key != "debugToken"}
        assert listed == (200, {"debugTokens": [metadata]}), listed
        status, exchange = request(EXCHANGE, body={"debugToken": SECRET})
        assert status == 200 and exchange["token"]
        observations = request(OBSERVATIONS, control=True)
        assert observations[0] == 200 and len(observations[1]["observations"]) == 1, observations
        token_id = entry["tokenId"]
        deleted = request(f"{DEBUG_TOKENS}/{token_id}", method="DELETE", control=True)
        assert deleted == (200, {"deleted": True, "tokenId": token_id}), deleted
        remaining = request(DEBUG_TOKENS, control=True)
        assert remaining == (200, {"debugTokens": []}), remaining
    with daemon(binary, stamp, reference, enabled=False) as request:
        assert request(OBSERVATIONS)[0] == 403
        disabled = request(OBSERVATIONS, control=True)
    return {
        "registration": registration, "listing": listed, "observations": observations,
        "delete": deleted, "listing after delete": remaining, "observations when disabled": disabled,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=pathlib.Path)
    parser.add_argument("reference", type=pathlib.Path)
    parser.add_argument("--management", action="store_true", help="compare management lifecycle metadata")
    args = parser.parse_args()
    if args.management:
        rust = management(args.reference.resolve(), True)
        native = management(args.native.resolve(), False)
        failures = [(name, expected, native[name]) for name, expected in rust.items() if native[name] != expected]
        assert not failures, ("route, Rust, C", failures)
        print(f"{len(rust)} App Check management responses match")
        return
    failures = []
    for fraction in ("", ".125000000", ".000000001"):
        stamp = f"2026-02-01T08:00:00{fraction}Z"
        rust = exercise(args.reference.resolve(), stamp, True)
        native = exercise(args.native.resolve(), stamp, False)
        assert rust == (stamp, stamp), ("Rust", rust, stamp)
        if native != rust:
            failures.append((stamp, rust, native))
        else:
            print(f"{stamp}: observation at and debug token createdAt match")
    assert not failures, ("clockStart, Rust (at, createdAt), C (at, createdAt)", failures)


if __name__ == "__main__":
    main()
