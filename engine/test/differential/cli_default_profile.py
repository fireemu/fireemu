#!/usr/bin/env python3
"""Compare CLI profile selection with the Rust reference at actual daemon startup."""

import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from urllib.request import Request, urlopen


def write_config(directory, source, profile, exact):
    if source == "None":
        return []
    settings = {"schemaVersion": 1}
    if profile != "Omitted":
        settings["profile"] = profile.lower()
    if exact != "Omitted":
        settings["productionExact"] = exact == "True"
    path = directory / ("config." + source.lower())
    if source == "JSON":
        path.write_text(json.dumps(settings))
    else:
        path.write_text("".join(f"{key} = {json.dumps(value)}\n" for key, value in settings.items()))
    return ["--config", str(path)]


def reference(binary, directory, options):
    result = subprocess.run([str(binary), "up", "--plan", "--json", "--only", "auth", *options],
                            cwd=directory, capture_output=True, text=True, timeout=10)
    if result.returncode:
        assert "productionExact requires the strict profile" in result.stderr, result.stderr
        return False, None, None
    output = json.loads(result.stdout)
    return True, output["profile"], output["productionExact"]


def daemon(binary, directory, options, product=False):
    ready = directory / "ready.json"
    log = directory / "startup.log"
    with log.open("wb") as output:
        with subprocess.Popen([str(binary), "up", "--http-port", "0", "--firestore-port", "0", "--only", "auth",
                               "--ready-file", str(ready), "--owner-stdin", *options],
                              cwd=directory, stdin=subprocess.PIPE, stdout=output, stderr=subprocess.STDOUT) as process:
            try:
                deadline = time.monotonic() + 8
                while not ready.exists():
                    if process.poll() is not None:
                        message = log.read_text()
                        assert "productionExact requires the strict profile" in message, message
                        return False, None, None
                    if time.monotonic() >= deadline:
                        raise AssertionError(log.read_text())
                    time.sleep(0.02)
                discovery = json.loads(ready.read_text())
                if product:
                    return auth_account_refresh(discovery)
                url = discovery["controlUrl"]
                with urlopen(url.rstrip("/") + "/v1/capabilities", timeout=2) as response:
                    report = json.load(response)
                return True, report["profile"], report["productionExact"]
            finally:
                process.stdin.close()
                try:
                    process.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    process.terminate()
                    process.wait(timeout=4)


def auth_account_refresh(discovery):
    base = "http://" + discovery["environment"]["FIREBASE_AUTH_EMULATOR_HOST"]

    def request(path, body, owner=False):
        headers = {"Content-Type": "application/json"}
        if owner:
            headers["Authorization"] = "Bearer owner"
        with urlopen(Request(base + path, json.dumps(body).encode(), headers), timeout=5) as response:
            return response.status, json.load(response)

    status, result = request("/identitytoolkit.googleapis.com/v1/accounts:signUp?key=local-fixture", {
        "email": "profile-fixture@example.test",
        "password": "only-a-fixture-password",
        "returnSecureToken": True,
    })
    status_lookup, users = request("/identitytoolkit.googleapis.com/v1/projects/demo-profile-product/accounts:lookup",
                                   {"localId": [result["localId"]]}, owner=True)
    assert len(users["users"]) == 1
    return status, status_lookup, users["users"][0]["lastRefreshAt"]


def compare_auth_profiles(c_binary, rust_binary):
    for profile, expected in ((None, "2026-08-29T12:05:00Z"), ("strict", "2026-08-29T12:05:00Z"),
                              ("emulator", "2026-08-29T12:05:00.000Z")):
        with tempfile.TemporaryDirectory(prefix="femu-cli-auth-profile-") as scratch:
            directory = Path(scratch)
            config = directory / "config.json"
            document = {"schemaVersion": 1, "daemon": {"clock": "frozen", "clockStart": "2026-08-29T12:05:00Z"}}
            if profile is not None:
                document["profile"] = profile
            config.write_text(json.dumps(document))
            options = ["--config", str(config), "--project", "demo-profile-product"]
            rust = daemon(rust_binary, directory, options + ["--hub-port", "0", "--ui-port", "0", "--logging-port", "0"], product=True)
            c = daemon(c_binary, directory, options, product=True)
            print(json.dumps({"product": "auth", "profile": profile, "rust": rust, "c": c}), flush=True)
            assert c == rust == (200, 200, expected)


def main():
    c_binary, rust_binary = (Path(value).resolve() for value in sys.argv[1:])
    table = Path(__file__).resolve().parents[2] / "verification/pict/cli-default-profile.tsv"
    with table.open() as file:
        for row in csv.DictReader(file, delimiter="\t"):
            with tempfile.TemporaryDirectory(prefix="femu-cli-profiles-") as scratch:
                directory = Path(scratch)
                options = write_config(directory, row["Source"], row["Profile"], row["Exact"])
                wanted = reference(rust_binary, directory, options)
                actual = daemon(c_binary, directory, options)
                print(json.dumps({"case": row, "rust": wanted, "c": actual}), flush=True)
                assert actual == wanted
    compare_auth_profiles(c_binary, rust_binary)


if __name__ == "__main__":
    main()
