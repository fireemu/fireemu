"""Exercise native Rules through the CLI's ephemeral listeners."""
import base64
import csv
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ENV = "FIREEMU_AUTH_ALLOW_CROSS_PROJECT_ID_TOKENS"
CLI = Path(__file__).resolve().parents[1] / "build/femu_cli"


def request(service, method, path, body=None, token=None):
    conn = http.client.HTTPConnection(os.environ[service + "_EMULATOR_HOST"], timeout=5)
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    try:
        conn.request(method, path, body, headers)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def exercise(enabled):
    status, data = request("FIREBASE_DATABASE", "PUT", "/.settings/rules.json?ns=project-b-default-rtdb",
                           Path("database.rules").read_text(), "owner")
    assert status == 200, data
    status, data = request("FIREBASE_AUTH", "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=test",
                           '{"returnSecureToken":true}')
    assert status == 200, data
    user = json.loads(data)
    uid, token = user["localId"], user["idToken"]
    head, payload, sig = token.split(".")
    cases = [(uid, token, enabled), (uid, token, enabled), ("other", token, False)]
    if sig:
        bad = ".".join([head, payload, ("A" if sig[0] != "A" else "B") + sig[1:]])
        cases.append((uid, bad, False))
    else:
        claims = json.loads(base64.urlsafe_b64decode(payload + "=="))
        assert claims["aud"] == "project-a"
        for changes in [{"exp": 1}, {"iss": "https://securetoken.google.com/project-b"}, {"aud": ""}, {"sub": ""}]:
            raw = json.dumps({**claims, **changes}).encode()
            cases.append((uid, head + "." + base64.urlsafe_b64encode(raw).decode().rstrip("=") + ".", False))
    if enabled:
        cases.append((uid, token, False))
    for index, (name, jwt, allow) in enumerate(cases):
        if enabled and index == len(cases) - 1:
            change = {"disableUser": True} if sig else {"validSince": "2100000000"}
            status, data = request("FIREBASE_AUTH", "POST", "/identitytoolkit.googleapis.com/v1/projects/project-a/accounts:update",
                                   json.dumps({"localId": uid, **change}), "owner")
            assert status == 200, data
        for service, method, path, body in [
            ("FIRESTORE", "PATCH", "/v1/projects/project-b/databases/(default)/documents/users/" + name, '{"fields":{}}'),
            ("FIREBASE_STORAGE", "POST", "/v0/b/project-b.appspot.com/o?uploadType=media&name=" + name, "data"),
            ("FIREBASE_DATABASE", "PUT", "/" + name + ".json?ns=project-b-default-rtdb&auth=" + jwt, "1"),
        ]:
            status, data = request(service, method, path, body, None if service == "FIREBASE_DATABASE" else jwt)
            expected = (200,) if allow else (403,) if not enabled and jwt == token else (401, 403)
            assert status in expected, (service, enabled, name, status, data)


def run(root, value, env, invalid=None, unsigned=False):
    config = root / "fireemu.toml"
    config.write_text('schemaVersion = 1\nfirebaseJson = "firebase.json"\n[auth]\nidTokenSigning = "session-rsa"\n'
                      + ("" if value is None else f"allowCrossProjectIdTokens = {value}\n"))
    if unsigned:
        config.unlink()
        config = root / "fireemu.json"
        config.write_text(json.dumps({"schemaVersion": 1, "firebaseJson": "firebase.json",
                                     "auth": {"idTokenSigning": "unsigned-emulator", "allowCrossProjectIdTokens": True}}))
    options = os.environ.copy()
    options.pop(ENV, None)
    if env is not None:
        options[ENV] = env
    enabled = value == "true" if env is None else env.lower() in ("true", "1")
    cmd = [CLI, "exec", "--project", "project-a", "--profile", "strict", "--config", config,
           "--only", "auth,firestore,storage,database", "--http-port", "0", "--firestore-port", "0",
           "--database-port", "0", "--storage-port", "0", "--ui-port", "0", "--",
           sys.executable, Path(__file__).resolve(), str(enabled)]
    result = subprocess.run(cmd, cwd=root, env=options, capture_output=True, text=True, timeout=30)
    if invalid:
        assert result.returncode and invalid in result.stderr, result.stderr
    else:
        assert result.returncode == 0, result.stderr
        assert result.stderr.count("auth.allowCrossProjectIdTokens = true") == int(not enabled), result.stderr


def main(root):
    (root / "firebase.json").write_text(json.dumps({key: {"rules": key + ".rules"}
                                                    for key in ("firestore", "storage", "database")}))
    for service, prefix in [("firestore", "cloud.firestore { match /databases/{db}/documents/users"),
                            ("storage", "firebase.storage { match /b/{bucket}/o")]:
        (root / (service + ".rules")).write_text("service " + prefix + "/{id} { allow write: if request.auth.uid == id; } }")
    (root / "database.rules").write_text('{"rules":{"$id":{".write":"auth != null && auth.uid == $id"}}}')
    run(root, '"true"', None, "auth.allowCrossProjectIdTokens must be a boolean")
    run(root, None, "invalid", ENV)
    table = CLI.parents[1] / "verification/pict/cross-project-tokens.tsv"
    with table.open() as rows:
        # Each daemon exercises both token variants, so group rows by configuration.
        pairs = dict.fromkeys((row["Config"], row["Env"]) for row in csv.DictReader(rows, delimiter="\t"))
    for value, env in pairs:
        run(root, {"default": None, "on": "true", "off": "false"}[value], None if env == "unset" else env)
    for env in ["1", "0", "FaLsE", "TRUE"]:
        run(root, None, env)
    run(root, "true", None, unsigned=True)


if __name__ == "__main__":
    if len(sys.argv) == 2:
        exercise(sys.argv[1] == "True")
    else:
        with tempfile.TemporaryDirectory() as folder:
            main(Path(folder))
