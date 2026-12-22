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
        def request(path, body=None, owner=False, expected=200, method=None):
            client = http.client.HTTPConnection(address, timeout=5)
            try:
                headers = {"Content-Type": "application/json"}
                if owner:
                    headers["Authorization"] = "Bearer owner"
                if body is not None and not path.startswith("/"):
                    path = "/identitytoolkit.googleapis.com/v1/accounts:" + path + "?key=fake-api-key"
                client.request(method or ("GET" if body is None else "POST"), path, None if body is None else json.dumps(body), headers)
                response = client.getresponse()
                data = response.read()
                assert response.status == expected, (response.status, expected, data[:160])
                return response.getheader("Location") if expected == 303 else json.loads(data or b"{}")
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
        redirect = urlsplit(request(target, expected=303))
        params = parse_qs(redirect.query)
        assert redirect.fragment == "end" and params["mode"] == ["signIn"] and params["keep"] == ["yes"]
        assert params["oobCode"] == [signin["oobCode"]] and "continueUrl" not in params
        request(target, expected=303)
        request(target.replace("signIn", "recoverEmail"), expected=400)
        changed = "changed@example.com"
        change = request("sendOobCode", dict(requestType="VERIFY_AND_CHANGE_EMAIL", email=email,
                                             newEmail=changed, returnOobLink=True), True)
        assert request(link.path + "?" + urlsplit(change["oobLink"]).query)["newEmail"] == changed
        request("sendOobCode", dict(requestType="PASSWORD_RESET", email=changed))
        tenants = f"/identitytoolkit.googleapis.com/v2/projects/{PROJECT}/tenants"

        def create(name):
            result = request(tenants, dict(displayName=name, allowPasswordSignup=True, enableEmailLinkSignin=True), True)
            return result["name"].split("/")[-1]

        tenant, other = create("first"), create("second")
        types = {"verifyEmail": "VERIFY_EMAIL", "resetPassword": "PASSWORD_RESET",
                 "verifyAndChangeEmail": "VERIFY_AND_CHANGE_EMAIL", "signIn": "EMAIL_SIGNIN"}
        with (ROOT / "verification/pict/tenant-action.tsv").open() as rows:
            for index, row in enumerate(csv.DictReader(rows, delimiter="\t")):
                mode = row["Mode"]
                user = f"user{index}@example.com"
                account = dict(email=user, password="password123", tenantId=tenant, returnSecureToken=True)
                token = request("signUp", account)["idToken"]
                payload = dict(requestType=types[mode], tenantId=tenant, email=user, returnOobLink=True)
                if mode == "verifyAndChangeEmail":
                    payload["newEmail"] = f"new{index}@example.com"
                if row["Redirect"] == "yes":
                    payload["continueUrl"] = "http://localhost/app"
                sent = request("sendOobCode", payload, True)
                action = urlsplit(sent["oobLink"])
                params = parse_qs(action.query)
                assert params["tenantId"] == [tenant] and params["mode"] == [mode]
                if mode == "resetPassword":
                    params["newPassword"] = ["second123"]
                wrong = dict(params)
                if row["Selector"] == "missing":
                    del wrong["tenantId"]
                else:
                    wrong["tenantId"] = [other if row["Selector"] == "other" else "unknown"]
                request(action.path + "?" + urlencode(wrong, doseq=True), expected=400)
                target = action.path + "?" + urlencode(params, doseq=True)
                if "continueUrl" in payload:
                    dest_url = request(target, expected=303)
                    if mode == "signIn":
                        query = parse_qs(urlsplit(dest_url).query)
                        assert query["tenantId"] == [tenant] and query["oobCode"] == [sent["oobCode"]]
                        request("signInWithEmailLink", dict(email=user, tenantId=tenant, oobCode=sent["oobCode"]))
                    else:
                        assert dest_url == payload["continueUrl"]
                else:
                    request(target)
                request(target, expected=400)
                if mode == "verifyEmail":
                    assert request("lookup", dict(idToken=token, tenantId=tenant))["users"][0]["emailVerified"]
                elif mode in ("resetPassword", "verifyAndChangeEmail"):
                    account.update(email=payload.get("newEmail", user))
                    if mode == "resetPassword":
                        account.update(password="second123")
                    assert request("signInWithPassword", account)["localId"]

    assert "omits Auth tenants" in (root / "daemon.log").read_text()
    with running(binary, False, config, ["--export-on-exit", str(root / "empty")], portctl) as address:
        request(tenants + "/" + create("removed"), owner=True, method="DELETE")
    assert "omits Auth tenants" not in (root / "daemon.log").read_text()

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
