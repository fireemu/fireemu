import argparse
import csv
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

ROOT = Path(__file__).resolve().parents[2]
PROJECT = "demo-import-metadata"
ROUTE = f"/identitytoolkit.googleapis.com/v1/projects/{PROJECT}/accounts"
PERSISTED = "2024-02-29T01:02:03.123Z"
TIMESTAMPS = {
    "Null": None,
    "Number": 1741064767890,
    "Invalid": "not a timestamp",
    "Utc": "2025-03-04T05:06:07.890Z",
    "Offset": "2025-03-04T14:06:07.890+09:00",
    "Whole": "2025-03-04T05:06:07Z",
    "Precise": "2025-03-04T05:06:07.890123Z",
    "PreEpoch": "1969-12-31T23:59:59.999999999Z",
    "BelowDisplay": "0000-01-01T00:00:00+00:01",
    "AboveDisplay": "9999-12-31T23:59:00-00:01",
    "LowestDisplay": "0000-01-01T00:01:00+00:01",
    "HighestDisplay": "9999-12-31T23:58:59.999-00:01",
}


def request(address, method, operation, body=None, base=ROUTE, owner=True):
    conn = http.client.HTTPConnection(address, timeout=8)
    try:
        headers = {"Content-Type": "application/json"}
        if owner:
            headers["Authorization"] = "Bearer owner"
        conn.request(method, base + operation, None if body is None else json.dumps(body), headers)
        res = conn.getresponse()
        return res.status, json.loads(res.read())
    finally:
        conn.close()


def selected(user):
    keys = ("localId", "displayName", "lastRefreshAt")
    return {key: user[key] for key in keys if key in user}


def wait_ready(proc, ready, log):
    deadline = time.monotonic() + 15
    while not ready.exists():
        if proc.poll() is not None or time.monotonic() >= deadline:
            raise RuntimeError(log.read_text())
        time.sleep(.02)
    address = json.loads(ready.read_text())["environment"]["FIREBASE_AUTH_EMULATOR_HOST"]
    host, sep, port = address.rpartition(":")
    if not sep or host != "127.0.0.1" or not port.isascii() or not port.isdecimal() or not 0 < int(port) < 65536:
        raise RuntimeError(f"Expected an Auth loopback address, got {address!r}")
    return address


def regular_display(address):
    status, signed_up = request(address, "POST", ":signUp?key=k", {"returnSecureToken": True},
                                base="/identitytoolkit.googleapis.com/v1/accounts", owner=False)
    assert status == 200, status
    uid = signed_up["localId"]
    return refresh_views(address, uid)


def refresh_views(address, uid):
    lookup_status, lookup = request(address, "POST", ":lookup", {"localId": [uid]})
    list_status, listed = request(address, "GET", ":batchGet")
    assert lookup_status == list_status == 200, (lookup_status, list_status)
    return {"lookup": lookup["users"][0].get("lastRefreshAt"),
            "batchGet": next(u.get("lastRefreshAt") for u in listed["users"] if u["localId"] == uid)}


def boundary_issuance(address, label):
    uid = f"refresh-{label}"
    email = f"{uid.lower()}@example.com"
    password = "local-import-fixture"
    status, batch = request(address, "POST", ":batchCreate", {
        "users": [{"localId": uid, "email": email, "lastRefreshAt": TIMESTAMPS[label]}],
    })
    assert status == 200 and not batch.get("error"), status
    before = refresh_views(address, uid)
    update_status, _ = request(address, "POST", ":update", {"localId": uid, "displayName": "Reserialized", "password": password})
    assert update_status == 200, update_status
    after_update = refresh_views(address, uid)
    signin_status, _ = request(address, "POST", ":signInWithPassword?key=k",
                               {"email": email, "password": password, "returnSecureToken": True},
                               base="/identitytoolkit.googleapis.com/v1/accounts", owner=False)
    assert signin_status == 200, signin_status
    return {"imported": before, "updated": after_update, "issued": refresh_views(address, uid)}


def run(binary, profile, cases, rust, portctl, regular_clock=None):
    with TemporaryDirectory(prefix="auth-import-last-refresh-") as temp_dir:
        temp = Path(temp_dir)
        ready = temp / "ready.json"
        config = temp / "fireemu.json"
        config.write_text(json.dumps({"schemaVersion": 1, "profile": profile.lower(),
                                      "daemon": {"clockStart": regular_clock or "2026-02-01T08:00:00Z"}}))
        port = "$PORT" if portctl else "0"
        command = [str(binary), "up", "--only", "auth", "--project", PROJECT, "--http-port", port,
                   "--firestore-port", "0", "--ui-port", "0", "--config", str(config),
                   "--owner-stdin", "--ready-file", str(ready)]
        if rust:
            command += ["--auth-port", "0", "--eventarc-port", "0", "--hub-port", "0", "--logging-port", "0"]
        if portctl:
            launcher = ("import os,sys; args=[os.environ['PORT'] if arg=='$PORT' else arg for arg in sys.argv[1:]];"
                        " os.execv(args[0],args)")
            command = [sys.executable, str(portctl), "run", "--service", "auth-import-last-refresh",
                       "--range", "24100-24299", "--random", "--", sys.executable, "-c", launcher, *command]
        log = temp / "daemon.log"
        with log.open("wb") as diagnostic:
            proc = subprocess.Popen(command, cwd=temp, stdin=subprocess.PIPE, stdout=diagnostic,
                                    stderr=subprocess.STDOUT)
            try:
                address = wait_ready(proc, ready, log)
                if regular_clock is not None:
                    return regular_display(address)
                outcomes = {}
                for number, case in enumerate(cases, 1):
                    if profile != case["Profile"]:
                        continue
                    uid = f"row-{number}"
                    if case["Operation"] != "New":
                        status, body = request(address, "POST", ":batchCreate", {
                            "users": [{"localId": uid, "displayName": "Prior", "lastRefreshAt": PERSISTED}],
                        })
                        assert status == 200 and not body.get("error"), (status, body)
                    row = {"localId": uid, "displayName": "Incoming"}
                    if case["Timestamp"] != "Missing":
                        row["lastRefreshAt"] = TIMESTAMPS[case["Timestamp"]]
                    status, upload = request(address, "POST", ":batchCreate", {
                        "users": [row], "allowOverwrite": case["Operation"] == "Overwrite",
                    })
                    lookup_status, lookup = request(address, "POST", ":lookup", {"localId": [uid]})
                    assert lookup_status == 200, (lookup_status, lookup)
                    outcomes[number] = {"status": status, "rowRefused": bool(upload.get("error")),
                                        "lookup": [selected(u) for u in lookup.get("users", [])]}

                status, listed = request(address, "GET", ":batchGet")
                assert status == 200, (status, listed)
                by_id = {u["localId"]: selected(u) for u in listed.get("users", [])}
                for number, outcome in outcomes.items():
                    user = by_id.get(f"row-{number}")
                    outcome["batchGet"] = [] if user is None else [user]
                for label in ("BelowDisplay", "AboveDisplay"):
                    outcomes[f"issued-{profile}-{label}"] = boundary_issuance(address, label)
                return outcomes
            finally:
                proc.stdin.close()
                try:
                    proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=3)
                if ready.exists() or proc.returncode != 0:
                    raise AssertionError(log.read_text())


def main():
    parser = argparse.ArgumentParser(description="Compare Auth import lastRefreshAt over the public HTTP API.")
    parser.add_argument("--reference", type=Path, required=True, help="Rust fireemu executable")
    parser.add_argument("--native", type=Path, default=ROOT / "build/femu_cli", help="C femu_cli executable")
    parser.add_argument("--portctl", type=Path, help="Optional portctl.py used to reserve the HTTP port")
    parser.add_argument("--output", type=Path, help="Write all comparisons to this JSON file")
    args = parser.parse_args()
    for binary in (args.reference, args.native):
        if not binary.is_file() or not os.access(binary, os.X_OK):
            parser.error(f"not an executable file: {binary}")
    portctl = args.portctl.resolve() if args.portctl else None
    with (ROOT / "verification/pict/auth-import-last-refresh.tsv").open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    rust, native = {}, {}
    for profile in ("Strict", "Emulator"):
        rust.update(run(args.reference.resolve(), profile, cases, True, portctl))
        native.update(run(args.native.resolve(), profile, cases, False, portctl))
    results = []
    for number, row in enumerate(cases, 1):
        expected, actual = rust[number], native[number]
        results.append({"row": number, **row, "rust": expected, "native": actual, "matches": expected == actual})
    for profile in ("Strict", "Emulator"):
        for label, instant in (("Whole", "2025-03-04T05:06:07Z"), ("Precise", "2025-03-04T05:06:07.125678901Z")):
            expected = run(args.reference.resolve(), profile, [], True, portctl, regular_clock=instant)
            actual = run(args.native.resolve(), profile, [], False, portctl, regular_clock=instant)
            results.append({"row": f"ordinary-{profile}-{label}", "rust": expected, "native": actual,
                            "matches": expected == actual})
    for profile in ("Strict", "Emulator"):
        for label in ("BelowDisplay", "AboveDisplay"):
            key = f"issued-{profile}-{label}"
            results.append({"row": key, "rust": rust[key], "native": native[key], "matches": rust[key] == native[key]})
    for result in results:
        if not result["matches"]:
            print(json.dumps(result))
    mismatches = sum(not row["matches"] for row in results)
    print(f"{mismatches} mismatches across {len(cases)} PICT rows and eight account lifecycle cases.")
    if args.output:
        args.output.write_text(json.dumps(results, indent=2) + "\n")
    return int(mismatches > 0)


if __name__ == "__main__":
    raise SystemExit(main())
