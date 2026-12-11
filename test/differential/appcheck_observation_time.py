"""Compare App Check timestamps through public exchange and management routes."""
import argparse
import json
import pathlib
import subprocess
import tempfile
import time
import urllib.request
from urllib.parse import urlsplit


def exercise(binary, stamp, reference):
    project = "demo-observation-time"
    app = "1:123:web:abc"
    secret = "abcdef01-2345-4678-9abc-def012345678"
    with tempfile.TemporaryDirectory() as tmp:
        ready = pathlib.Path(tmp, "ready")
        config = pathlib.Path(tmp, "config.json")
        config.write_text(json.dumps({
            "schemaVersion": 1,
            "profile": "emulator",
            "daemon": {"clockStart": stamp},
            "appCheck": {"enabled": True, "apps": [
                {"projectId": project, "projectNumber": "123", "appId": app, "enabled": True}
            ]},
        }))
        args = [binary, "up", "--only", "appcheck", "--project", project, "--http-port", "0",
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

            def request(path, *, body=None, control=False):
                headers = {"Content-Type": "application/json"}
                if control:
                    headers["Authorization"] = "Bearer " + startup["controlToken"]
                data = json.dumps(body).encode() if body is not None else None
                with urllib.request.urlopen(urllib.request.Request(base + path, data, headers), timeout=10) as response:
                    return json.load(response)

            created = request(f"/emulator/v1/projects/{project}/apps/{app}/debugTokens",
                              body={"debugToken": secret}, control=True)
            exchange = request(f"/v1/projects/{project}/apps/{app}:exchangeDebugToken",
                               body={"debugToken": secret})
            assert exchange["token"]
            body = request("/v1/sessions/default/appCheck/observations", control=True)
            observations = body["observations"]
            assert len(observations) == 1, observations
            observation = observations[0]
            assert (observation["operation"], observation["appId"], observation["admitted"]) == (
                "exchangeDebugToken", app, True
            ), observation
            return observation["at"], created["createdAt"]
        finally:
            child.stdin.close()
            try:
                child.wait(6)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(6)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=pathlib.Path)
    parser.add_argument("reference", type=pathlib.Path)
    args = parser.parse_args()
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
