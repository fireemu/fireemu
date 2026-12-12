"""Compare configured MFA metadata and enrollment behavior with the Rust daemon."""

import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import urllib.request
import urllib.error

ROOT = Path(__file__).resolve().parents[2]
DECLARATIONS = {
    "absent": None,
    "null": None,
    "empty": {},
    "disabled": {"state": "DISABLED"},
    "sms": {"state": "ENABLED", "enabledProviders": ["PHONE_SMS"]},
    "totp": {"state": "ENABLED", "providerConfigs": [{"state": "ENABLED", "totpProviderConfig": {"adjacentIntervals": 2}}]},
    "totp_mandatory": {"state": "ENABLED", "providerConfigs": [{"state": "MANDATORY", "totpProviderConfig": {}}]},
    "window_one": {"state": "ENABLED", "providerConfigs": [{"state": "ENABLED", "totpProviderConfig": {"adjacentIntervals": 1}}]},
    "both": {"state": "ENABLED", "enabledProviders": ["PHONE_SMS"], "providerConfigs": [{"state": "ENABLED", "totpProviderConfig": {}}]},
}


def inspect(binary, path):
    result = subprocess.run([str(binary), "config", "show", "--config", str(path), "--json"], capture_output=True, text=True, check=True)
    return {row["key"]: row for row in json.loads(result.stdout) if row["key"].startswith("auth.mfa.")}


def enrollment(binary, path, reference, kind, lifecycle=False):
    ready = path.parent / "ready.json"
    ready.unlink(missing_ok=True)
    args = [str(binary.resolve()), "up", "--only", "auth", "--project", "demo-mfa-config", "--http-port", "$PORT",
            "--firestore-port", "0", "--ui-port", "0", "--config", str(path), "--ready-file", str(ready), "--owner-stdin"]
    if reference:
        args += ["--auth-port", "0", "--eventarc-port", "0", "--hub-port", "0", "--logging-port", "0"]
    portctl = Path.home() / ".agents/skills/port-registry/scripts/portctl.py"
    wrapper = "import os,sys;os.execv(sys.argv[1], [os.environ['PORT'] if a=='$PORT' else a for a in sys.argv[1:]])"
    log = path.parent / "daemon.log"
    with log.open("w+") as output:
        process = subprocess.Popen([sys.executable, str(portctl), "run", "--service", "mfa-config-diff", "--range", "24100-24299",
                                    "--random", "--", sys.executable, "-c", wrapper, *args],
                                   stdin=subprocess.PIPE, stdout=output, stderr=output)
        try:
            for _ in range(300):
                if ready.exists():
                    break
                if process.poll() is not None:
                    raise RuntimeError(log.read_text())
                time.sleep(.05)
            if not ready.exists():
                raise RuntimeError(log.read_text())
            startup = json.loads(ready.read_text())
            address = startup["environment"]["FIREBASE_AUTH_EMULATOR_HOST"]
            def request(method, route, data, owner=True):
                headers = {"Content-Type": "application/json"}
                if owner:
                    headers["Authorization"] = "Bearer owner"
                req = urllib.request.Request("http://" + address + "/identitytoolkit.googleapis.com" + route,
                                             None if data is None else json.dumps(data).encode(), headers, method=method)
                try:
                    with urllib.request.urlopen(req, timeout=5) as response:
                        return response.status, json.load(response)
                except urllib.error.HTTPError as error:
                    return error.code, json.load(error)
            project = "/v1/projects/demo-mfa-config"
            status, body = request("PATCH", "/admin/v2/projects/demo-mfa-config/config?updateMask=signIn.phoneNumber",
                                   {"signIn": {"phoneNumber": {"enabled": True, "testPhoneNumbers": {"+16505550100": "123456"}}}})
            assert status == 200, body
            status, body = request("POST", project + "/accounts", {"localId": "u", "email": "u@example.test", "password": "password123", "emailVerified": True})
            assert status == 200, body
            status, body = request("POST", "/v1/accounts:signInWithPassword?key=fake-api-key", {"email": "u@example.test", "password": "password123", "returnSecureToken": True}, False)
            assert status == 200, body
            token = body["idToken"]
            info = {"phoneEnrollmentInfo": {"phoneNumber": "+16505550100"}} if kind == "phone" else {"totpEnrollmentInfo": {}}
            status, body = request("POST", "/v2/accounts/mfaEnrollment:start?key=fake-api-key", {"idToken": token, **info}, False)
            result = (status, body.get("error", {}).get("message"))
            if lifecycle:
                from urllib.parse import urlsplit
                control = "http://" + urlsplit(startup["controlUrl"]).netloc
                def control_post(route, data):
                    req = urllib.request.Request(control + route, json.dumps(data).encode(),
                                                 {"Content-Type": "application/json", "Authorization": "Bearer " + startup["controlToken"]}, method="POST")
                    with urllib.request.urlopen(req, timeout=5) as response:
                        return response.status
                first = "/admin/v2/projects/demo-mfa-config/config"
                second = "/admin/v2/projects/demo-mfa-second/config"
                def mfa(route):
                    st, value = request("GET", route, None)
                    assert st == 200, value
                    return value.get("mfa")
                initial = mfa(first)
                st, combined = request("GET", first, None)
                assert st == 200 and combined["signIn"]["allowDuplicateEmails"] is True
                assert combined["client"]["permissions"]["disabledUserSignup"] is True
                assert combined["client"]["permissions"]["disabledUserDeletion"] is True
                assert control_post("/v1/sessions", {"name": "second", "project": "demo-mfa-second"}) == 200
                second_initial = mfa(second)
                st, _ = request("PATCH", second + "?updateMask=mfa", {"mfa": {"state": "DISABLED"}})
                assert st == 200 and mfa(first) == initial
                st, _ = request("PATCH", first + "?updateMask=mfa", {"mfa": {"state": "MANDATORY", "enabledProviders": ["PHONE_SMS"]}})
                assert st == 200
                saved = mfa(first)
                assert control_post("/v1/sessions/default/snapshots", {"name": "mfa"}) == 200
                st, _ = request("PATCH", first + "?updateMask=mfa", {"mfa": {"state": "DISABLED"}})
                assert st == 200 and mfa(first) != saved
                assert control_post("/v1/sessions/default/snapshots/mfa:restore", {}) == 200
                restored = mfa(first)
                assert restored == saved and mfa(second).get("state") == "DISABLED"
                assert control_post("/v1/sessions/default/reset", {}) == 200
                reset = mfa(first)
                assert reset == initial
                st, after_reset = request("GET", first, None)
                assert st == 200 and after_reset["signIn"]["allowDuplicateEmails"] is True
                assert after_reset["client"]["permissions"]["disabledUserSignup"] is True
                assert after_reset["client"]["permissions"]["disabledUserDeletion"] is True
                result = (result, initial, second_initial, saved, restored, reset)
            # The Admin API retains proto JSON acceptance independently of file validation.
            if json.loads(path.read_text()).get("profile") == "strict":
                patched, document = request("PATCH", "/admin/v2/projects/demo-mfa-config/config?updateMask=mfa",
                                            {"mfa": {"state": 2, "providerConfigs": [{"state": 2, "totpProviderConfig": {"adjacentIntervals": "2"}}]}})
                assert patched == 200 and document["mfa"]["state"] == "ENABLED", document
                assert document["mfa"]["providerConfigs"][0]["totpProviderConfig"]["adjacentIntervals"] == 2, document
            return result
        finally:
            process.stdin.close()
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                process.terminate()
                process.wait(timeout=5)


def main():
    native, rust = map(Path, sys.argv[1:3])
    show_only = sys.argv[3:] == ["--show-only"]
    if sys.argv[3:] and not show_only:
        raise SystemExit("expected two binaries and optionally --show-only")
    with (ROOT / "verification/pict/auth-mfa-config-show.tsv").open() as table:
        rows = list(csv.DictReader(table, delimiter="\t"))
    with (ROOT / "verification/pict/auth-mfa-window.tsv").open() as table:
        for index, case in enumerate(csv.DictReader(table, delimiter="\t")):
            window = {"missing": {}, "zero": {"adjacentIntervals": 0}, "one": {"adjacentIntervals": 1},
                      "ten": {"adjacentIntervals": 10}}[case["Window"]]
            providers = [{"state": "ENABLED", "totpProviderConfig": window}]
            if case["Extra"] != "none":
                providers.insert(int(case["Extra"] == "after"), {"state": "ENABLED"})
            name = f"window_case_{index}"
            DECLARATIONS[name] = {"state": case["State"], "providerConfigs": providers}
            rows.append({"Profile": case["Profile"], "Declaration": name, "Surface": "show"})
    failures = []
    with tempfile.TemporaryDirectory(prefix="mfa-config-show-") as scratch:
        path = Path(scratch) / "config.json"
        for row in rows:
            config = {"schemaVersion": 1, "profile": "strict" if row["Profile"] == "exact" else row["Profile"]}
            if row["Profile"] == "exact":
                config["productionExact"] = True
            if row["Declaration"] != "absent":
                config["auth"] = {"mfa": DECLARATIONS[row["Declaration"]]}
            if row == {"Profile": "strict", "Declaration": "sms", "Surface": "phone"}:
                config["auth"]["signIn"] = {"allowDuplicateEmails": True}
                config["auth"]["client"] = {"permissions": {"disabledUserSignup": True, "disabledUserDeletion": True}}
            path.write_text(json.dumps(config))
            expected, actual = inspect(rust, path), inspect(native, path)
            if actual != expected:
                failures.append({"case": row, "rust": expected, "native": actual})
            if not show_only and row["Surface"] != "show":
                life = row == {"Profile": "strict", "Declaration": "sms", "Surface": "phone"}
                expected_enrollment = enrollment(rust, path, True, row["Surface"], life)
                actual_enrollment = enrollment(native, path, False, row["Surface"], life)
                if expected_enrollment != actual_enrollment:
                    failures.append({"case": row, "rust": expected_enrollment, "native": actual_enrollment})
        for bad in (True, {"state": "ON"}, {"state": 2}, {"enabledProviders": ["SMS_TEXT"]},
                    {"state": "ENABLED", "providerConfigs": [{"state": "ENABLED", "totpProviderConfig": {"adjacentIntervals": "2"}}]},
                    {"providerConfigs": [{"state": "ENABLED", "totpProviderConfig": {"adjacentIntervals": 11}}]}):
            path.write_text(json.dumps({"schemaVersion": 1, "auth": {"mfa": bad}}))
            def refusal(binary):
                result = subprocess.run([str(binary), "config", "show", "--config", str(path), "--json"], capture_output=True, text=True)
                return result.returncode, result.stderr
            expected, actual = refusal(rust), refusal(native)
            if actual != expected:
                failures.append({"invalid": bad, "rust": expected, "native": actual})
    for failure in failures:
        print(json.dumps(failure))
    print(f"{len(failures)}/{len(rows)} metadata comparisons differ")
    return bool(failures)


if __name__ == "__main__":
    raise SystemExit(main())
