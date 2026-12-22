"""Exercise action links and restarting the native CLI with a large account export."""

import argparse
import csv
import http.client
import json
from pathlib import Path
import tempfile
from urllib.parse import parse_qs, urlencode, urlsplit

from cli_auth_file_roundtrip import ROOT, PROJECT, running


def run(root, table, portctl):
    config = root / "fireemu.json"
    config.write_text(json.dumps({"schemaVersion": 1, "profile": "emulator"}))
    binary = ROOT / "build/femu_cli"
    dest = root / "data"
    flags = ["--export-on-exit", str(dest)]
    with running(binary, False, config, flags, portctl) as address:
        def request(path, body=None, owner=False, expected=200):
            client = http.client.HTTPConnection(address, timeout=5)
            try:
                headers = {"Content-Type": "application/json"}
                if owner:
                    headers["Authorization"] = "Bearer owner"
                if body is not None and not path.startswith("/"):
                    path = "/identitytoolkit.googleapis.com/v1/accounts:" + path + "?key=fake-api-key"
                client.request("GET" if body is None else "POST", path, None if body is None else json.dumps(body), headers)
                response = client.getresponse()
                data = response.read()
                assert response.status == expected, (response.status, expected, data[:160])
                return response.getheader("Location") if expected == 302 else json.loads(data)
            finally:
                client.close()

        email = "link@example.com"
        token = request("signUp", dict(email=email, password="password123", returnSecureToken=True))["idToken"]
        request("sendOobCode", dict(requestType="VERIFY_EMAIL", idToken=token))
        codes = f"/emulator/v1/projects/{PROJECT}/oobCodes"
        link = urlsplit(request(codes, owner=True)["oobCodes"][0]["oobLink"])
        assert link.netloc == address
        target = link.path + "?" + link.query
        request(target.replace("verifyEmail", "verifyAndChangeEmail"), expected=400)
        if table:
            code = parse_qs(link.query)["oobCode"][0]
            with open(table) as rows:
                for row in csv.DictReader(rows, delimiter="\t"):
                    params = dict(mode=row["Mode"])
                    if row["Key"] == "yes":
                        params["apiKey"] = "fake-api-key"
                    if row["Code"] == "yes":
                        params["oobCode"] = code
                    if params != dict(mode="verifyEmail", apiKey="fake-api-key", oobCode=code):
                        request(link.path + "?" + urlencode(params), expected=400)
        request(target)
        assert request("lookup", dict(idToken=token))["users"][0]["emailVerified"]
        request(target, expected=400)
        reset = request("sendOobCode", dict(requestType="PASSWORD_RESET", email=email, returnOobLink=True), True)
        target = link.path + "?" + urlsplit(reset["oobLink"]).query
        request(target, expected=400)
        request(target + "&newPassword=NEW_PASSWORD_HERE", expected=400)
        request(target + "&newPassword=second123")
        assert request("signInWithPassword", dict(email=email, password="second123"))["localId"]
        signin = request("sendOobCode", dict(requestType="EMAIL_SIGNIN", email=email, returnOobLink=True,
                                             continueUrl="http://localhost/app?mode=old&mode=older&keep=yes#end"), True)
        target = link.path + "?" + urlsplit(signin["oobLink"]).query
        redirect = urlsplit(request(target, expected=302))
        params = parse_qs(redirect.query)
        assert redirect.fragment == "end" and params["mode"] == ["signIn"] and params["keep"] == ["yes"]
        assert params["oobCode"] == [signin["oobCode"]] and "continueUrl" not in params
        request(target, expected=302)
        request(target.replace("signIn", "recoverEmail"), expected=400)
        changed = "changed@example.com"
        change = request("sendOobCode", dict(requestType="VERIFY_AND_CHANGE_EMAIL", email=email,
                                             newEmail=changed, returnOobLink=True), True)
        assert request(link.path + "?" + urlsplit(change["oobLink"]).query)["newEmail"] == changed
        request("sendOobCode", dict(requestType="PASSWORD_RESET", email=changed))
        request(f"/identitytoolkit.googleapis.com/v2/projects/{PROJECT}/tenants", dict(displayName="example-org"), True)

    assert "omits Auth tenants" in (root / "daemon.log").read_text()

    path = dest / "auth_export/accounts.json"
    doc = json.loads(path.read_text())
    account = doc["users"][0]
    account.update(initialEmail="old@example.com", emailLinkSignin=True, displayName="User",
                   photoUrl="https://example.com/photo", phoneNumber="+16505550101", customAuth=True,
                   customAttributes='{"role":"reader"}', passwordUpdatedAt=1000,
                   lastLoginAt="1000", lastRefreshAt="2020-01-02T03:04:05Z",
                   mfaInfo=[dict(phoneInfo="+16505550102", mfaEnrollmentId="mobile", enrolledAt="2020-01-02T03:04:05Z")])
    doc["users"].extend(dict(localId=str(i), displayName="a" * 200) for i in range(650))
    path.write_text(json.dumps(doc))
    flags = ["--import", str(dest), "--export-on-exit", str(dest)]
    for attempt in range(2):
        assert path.stat().st_size > 128 * 1024
        with running(binary, False, config, flags, portctl):
            pass
        saved = json.loads(path.read_text())
        if attempt == 0:
            first = saved
            assert saved["users"][0].keys() == {
                "createdAt", "customAttributes", "customAuth", "disabled", "displayName", "email", "emailLinkSignin",
                "emailVerified", "initialEmail", "lastLoginAt", "lastRefreshAt", "localId", "mfaInfo", "passwordHash",
                "passwordUpdatedAt", "phoneNumber", "photoUrl", "providerUserInfo", "salt", "validSince", "version",
            }
            assert saved["users"][0]["initialEmail"] == account["initialEmail"]
            assert saved["users"][0]["emailLinkSignin"] is True
        else:
            assert first == saved


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--portctl", type=Path)
    parser.add_argument("--table", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        run(Path(directory), args.table, args.portctl)
