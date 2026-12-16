"""Compare ordinary TOTP import and public account metadata with the Rust emulator."""

import argparse
import csv
import http.client
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

ROOT = Path(__file__).resolve().parents[2]
PROJECT = "demo-factor-metadata"
ROUTE = f"/identitytoolkit.googleapis.com/v1/projects/{PROJECT}/accounts"
HEADERS = {"Content-Type": "application/json", "Authorization": "Bearer owner"}
PUBLIC_FACTOR_FIELDS = {"mfaEnrollmentId", "displayName", "enrolledAt", "phoneInfo", "totpInfo"}


def request(address, method, action, data=None):
    connection = http.client.HTTPConnection(address, timeout=8)
    try:
        connection.request(method, ROUTE + action, None if data is None else json.dumps(data), HEADERS)
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    finally:
        connection.close()


def metadata(row, index):
    case = row["Metadata"]
    if case == "Omitted":
        return {}
    if case == "Empty":
        return {"displayName": "", "enrolledAt": ""}
    if case == "Null":
        return {"displayName": None, "enrolledAt": None}
    fractions = ["123456780", "123456781", "123456789"]
    if row["Order"] == "Tied":
        fractions[1] = fractions[0]
    stamp = fractions[2 - index if row["Order"] == "Chronological" else index]
    time_text = f"2020-01-02T12:04:05.{stamp}+09:00" if case == "Offset" else f"2020-01-02T03:04:05.{stamp}Z"
    return {"displayName": f"Factor {index}", "enrolledAt": time_text}


def factors(row):
    kind = row["Factor"]
    if row["Order"] == "Single":
        kinds = [kind]
    elif kind == "Mixed":
        kinds = ["Phone", "Totp", "Phone"]
    else:
        kinds = [kind] * 3
    secrets = {"Totp": "A" * 16, "TotpLower": "my======", "TotpBad": "0!", "TotpPhone": "A" * 16}
    body = []
    for index, factor in enumerate(kinds):
        item = {"mfaEnrollmentId": f"factor-{index}", **metadata(row, index)}
        if factor in {"Phone", "TotpPhone"}:
            item["phoneInfo"] = f"+1650555010{index}"
        if factor in secrets:
            item["totpInfo"] = {"sharedSecretKey": secrets[factor]}
        elif factor == "TotpPublic":
            item["totpInfo"] = {}
        body.append(item)
    return body


def factor_views(response):
    users = {}
    for user in response.get("users", []):
        entries = user.get("mfaInfo", [])
        for factor in entries:
            if factor.keys() - PUBLIC_FACTOR_FIELDS or ("totpInfo" in factor and factor["totpInfo"] != {}):
                raise RuntimeError("Public MFA response contains unexpected factor data")
        users[user["localId"]] = entries
    return users


def import_factors(address, uid, entries):
    status, body = request(address, "POST", ":batchCreate", {
        "users": [{"localId": uid, "email": f"{uid}@example.com", "emailVerified": True, "mfaInfo": entries}],
    })
    errors = [entry["message"] for entry in body.get("error", [])] if status == 200 else []
    return {"status": status, "errors": errors}


def lookup(address, uid):
    status, response = request(address, "POST", ":lookup", {"localId": [uid]})
    assert status == 200, status
    return factor_views(response).get(uid)


def compare_views(address, profile, cases):
    rows = {}
    for number, row in enumerate(cases, 1):
        if row["Profile"] == profile:
            uid = f"factor-meta-{number}"
            rows[number] = {"import": import_factors(address, uid, factors(row)), "lookup": lookup(address, uid)}
    status, listed = request(address, "GET", ":batchGet")
    assert status == 200, status
    exported = factor_views(listed)
    for number, row in rows.items():
        entries = exported.get(f"factor-meta-{number}")
        row["batchGet"] = entries
        if entries is not None:
            clone = f"round-trip-{number}"
            row["reimport"] = {"import": import_factors(address, clone, entries), "lookup": lookup(address, clone)}
    return rows


def run(binary, profile, cases, reference, portctl):
    with TemporaryDirectory(prefix="mfa-metadata-") as scratch:
        directory = Path(scratch)
        ready, config = directory / "ready.json", directory / "fireemu.json"
        config.write_text(json.dumps({"schemaVersion": 1, "profile": profile.lower(),
                                      "daemon": {"clockStart": "2026-02-01T08:00:00.123456789Z"}}))
        command = [str(binary), "up", "--only", "auth", "--project", PROJECT,
                   "--http-port", "$PORT" if portctl else "0", "--firestore-port", "0", "--ui-port", "0",
                   "--config", str(config), "--ready-file", str(ready), "--owner-stdin"]
        if reference:
            command += ["--auth-port", "0", "--eventarc-port", "0", "--hub-port", "0", "--logging-port", "0"]
        if portctl:
            replace = ("import os,sys; args=[os.environ['PORT'] if a=='$PORT' else a for a in sys.argv[1:]];"
                       " os.execv(args[0],args)")
            command = [sys.executable, str(portctl), "run", "--service", "auth-factor-meta-probe",
                       "--range", "24100-24299", "--random", "--", sys.executable, "-c", replace, *command]
        log = directory / "daemon.log"
        with log.open("wb") as diagnostic:
            proc = subprocess.Popen(command, cwd=directory, stdin=subprocess.PIPE, stdout=diagnostic,
                                    stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + 15
                while not ready.exists():
                    if proc.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError(log.read_text())
                    time.sleep(0.02)
                address = json.loads(ready.read_text())["environment"]["FIREBASE_AUTH_EMULATOR_HOST"]
                host, separator, port = address.rpartition(":")
                if not separator or host != "127.0.0.1" or not port.isdecimal() or not 0 < int(port) < 65536:
                    raise RuntimeError("Expected an Auth loopback address")
                return compare_views(address, profile, cases)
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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True, help="Rust fireemu executable")
    parser.add_argument("--native", type=Path, default=ROOT / "build/femu_cli", help="C femu_cli executable")
    parser.add_argument("--portctl", type=Path, help="Optional portctl.py launcher for HTTP port reservation")
    parser.add_argument("--output", type=Path, help="Write all comparisons to this JSON file")
    args = parser.parse_args()
    with (ROOT / "verification/pict/auth-mfa-totp-import.tsv").open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    ref, native = {}, {}
    portctl = args.portctl.resolve() if args.portctl else None
    for profile in ("Strict", "Emulator"):
        ref.update(run(args.reference.resolve(), profile, cases, True, portctl))
        native.update(run(args.native.resolve(), profile, cases, False, portctl))
    rows = [{"row": number, **row, "matches": ref[number] == native[number], "rust": ref[number], "native": native[number]}
            for number, row in enumerate(cases, 1)]
    if args.output is not None:
        args.output.write_text(json.dumps(rows, indent=2) + "\n")
    for row in rows:
        if not row["matches"]:
            print(json.dumps(row))
    print(f"{sum(not row['matches'] for row in rows)}/{len(rows)} differences")
    return any(not row["matches"] for row in rows)


if __name__ == "__main__":
    raise SystemExit(main())
