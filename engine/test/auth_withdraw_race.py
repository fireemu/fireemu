"""Exercise strict factor replacement and simultaneous withdrawals on independent sockets."""

import base64
import concurrent.futures
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading

ADMIN = "/identitytoolkit.googleapis.com/v1/projects/demo-pressure/accounts:"
CLIENT = "/identitytoolkit.googleapis.com/v1/accounts:"
WITHDRAW = "/identitytoolkit.googleapis.com/v2/accounts/mfaEnrollment:withdraw"


def post(path, body, admin=False, barrier=None, expected_error=None):
    client = http.client.HTTPConnection(os.environ["FIREBASE_AUTH_EMULATOR_HOST"], timeout=5)
    try:
        client.connect()
        if barrier:
            barrier.wait(timeout=5)
        headers = {"Content-Type": "application/json"}
        if admin:
            headers["Authorization"] = "Bearer owner"
        client.request("POST", path + "?key=fake-api-key", json.dumps(body), headers)
        reply = client.getresponse()
        data = json.loads(reply.read())
        if barrier:
            return reply.status, data.get("error", {}).get("message"), data.get("idToken")
        if expected_error:
            assert reply.status == 400 and data["error"]["message"] == expected_error
            return
        assert reply.status == 200, (path, reply.status, data.get("error"))
        return data
    finally:
        client.close()


def run():
    account = dict(email="member@example.com", password="password123", returnSecureToken=True)
    project = "demo-other"
    def check_target(token):
        claims = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "=="))
        assert claims["aud"] == project
        assert claims["iss"] == "https://securetoken.google.com/" + project

    alternate = dict(account, email="other@example.com")
    issued = post(ADMIN.replace("demo-pressure", project) + "signUp", alternate, True)
    check_target(issued["idToken"])
    signed = post(CLIENT + "signInWithPassword", dict(alternate, targetProjectId=project), True)
    check_target(signed["idToken"])
    refreshed = post("/securetoken.googleapis.com/v1/token",
                     dict(grant_type="refresh_token", refresh_token=signed["refreshToken"],
                          targetProjectId=project), True)
    check_target(refreshed["id_token"])

    user = post(CLIENT + "signUp", account)
    uid = user["localId"]

    def replace(phones):
        factors = [{"phoneInfo": phone} for phone in phones]
        post(ADMIN + "update", dict(localId=uid, mfa=dict(enrollments=factors)), True)
        stored = post(ADMIN + "lookup", dict(localId=[uid]), True)["users"][0].get("mfaInfo", [])
        assert [entry["phoneInfo"] for entry in stored] == phones
        return stored

    phones = ["+15555550111", "+15555550112"]
    stamp = "2021-03-04T05:06:07Z"
    factors = [dict(phoneInfo=phones[0], mfaEnrollmentId="stable", enrolledAt=""),
               dict(phoneInfo=phones[1], mfaEnrollmentId="", enrolledAt=stamp)]
    post(ADMIN + "update", dict(localId=uid, mfa=dict(enrollments=factors)), True)
    def lookup():
        return post(ADMIN + "lookup", dict(localId=[uid]), True)["users"][0].get("mfaInfo", [])

    stored = {f["phoneInfo"]: f for f in lookup()}
    assert stored[phones[0]]["mfaEnrollmentId"] == "stable"
    assert stored[phones[0]]["enrolledAt"] and stored[phones[0]]["enrolledAt"] != stamp
    assert stored[phones[1]]["enrolledAt"] == stamp and stored[phones[1]]["mfaEnrollmentId"]
    for item, message in [(dict(enrolledAt="invalid"), "invalid enrolledAt"),
                          (dict(mfaEnrollmentId="stable"), "duplicate mfaEnrollmentId")]:
        bad = [factors[0], dict(factors[1], **item)]
        post(ADMIN + "update", dict(localId=uid, mfa=dict(enrollments=bad)), True,
             expected_error="INVALID_ARGUMENT : " + message)
        assert {f["phoneInfo"]: f for f in lookup()} == stored
    replace(phones)
    replace(phones[1:])
    replace([])
    fresh = post(CLIENT + "signInWithPassword", account)
    factor, other = replace(phones)
    token = fresh["idToken"]
    for target, remaining in [(factor, [other]), (other, [])]:
        body = dict(idToken=token, mfaEnrollmentId=target["mfaEnrollmentId"])
        post(WITHDRAW, dict(body, mfaEnrollmentId=""), expected_error="MFA_ENROLLMENT_NOT_FOUND")
        barrier = threading.Barrier(2)
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            results = sorted(pool.map(lambda _: post(WITHDRAW, body, barrier=barrier), range(2)))
        assert results[0][0] == 200 and results[1][0] == 400
        assert results[1][1] in ("TOKEN_EXPIRED", "MFA_ENROLLMENT_NOT_FOUND")
        token = results[0][2]
        assert token and lookup() == remaining
        assert post(CLIENT + "lookup", dict(idToken=token))["users"][0]["localId"] == uid
    assert post(CLIENT + "signInWithPassword", account)["idToken"]


if __name__ == "__main__":
    if sys.argv[1:] == ["session"]:
        run()
    else:
        script = Path(__file__).resolve()
        with tempfile.TemporaryDirectory() as root:
            config = Path(root, "config.json")
            config.write_text(json.dumps(dict(schemaVersion=1, profile="strict", auth=dict(apiKeys=["fake-api-key"]))))
            subprocess.run([script.parents[1] / "build/femu_cli", "exec", "--config", config,
                            "--only", "auth", "--project", "demo-pressure", "--http-port", "0",
                            "--hub-port", "0", "--logging-port", "0", "--", sys.executable, script,
                            "session"], check=True, cwd=root)
