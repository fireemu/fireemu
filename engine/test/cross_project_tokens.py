"""Exercise native Rules through the CLI's ephemeral listeners."""
import base64
from concurrent.futures import ThreadPoolExecutor
import csv
import http.client
import itertools
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

ENV = "FIREEMU_AUTH_ALLOW_CROSS_PROJECT_ID_TOKENS"
CLI = Path(__file__).resolve().parents[1] / "build/femu_cli"


def request(service, method, path, body=None, token=None, extra=None):
    conn = http.client.HTTPConnection(os.environ[service + "_EMULATOR_HOST"], timeout=5)
    headers = {"Content-Type": "application/json", **(extra or {})}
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
    if enabled and not sig:
        sdk_mock = ".".join(
            base64.urlsafe_b64encode(json.dumps(part, separators=(",", ":")).encode()).decode().rstrip("=")
            for part in ({"alg": "none", "type": "JWT"},
                         {"aud": "project-a", "sub": "mock-user", "iat": 0, "exp": 3600,
                          "iss": "https://securetoken.google.com/project-a"})
        ) + "."
        for service, method, path, body, expected_status in [
            ("FIRESTORE", "PATCH", "/v1/projects/project-b/databases/(default)/documents/users/mock-user", '{"fields":{}}', 200),
            ("FIRESTORE", "PATCH", "/v1/projects/project-b/databases/(default)/documents/users/other-user", '{"fields":{}}', 403),
            ("FIREBASE_STORAGE", "POST", "/v0/b/project-b.appspot.com/o?uploadType=media&name=mock-user", "data", 200),
            ("FIREBASE_STORAGE", "POST", "/v0/b/project-b.appspot.com/o?uploadType=media&name=other-user", "data", 403),
            ("FIREBASE_STORAGE", "GET", "/v0/b/project-b.appspot.com/o/x?pad=" + "a" * (16383 - 36), "", 403),
            ("FIREBASE_STORAGE", "GET", "/v0/b/project-b.appspot.com/o/x?pad=" + "a" * (16384 - 36), "", 400),
            ("FIREBASE_STORAGE", "GET", "/v0/b/project-b.appspot.com/o/" + "a" * (16383 - 30) + "?", "", 400),
            ("FIREBASE_STORAGE", "GET", "/v0/b/project-b.appspot.com/o/x?pad=" + "a" * 35000, "", 400),
        ]:
            status, data = request(service, method, path, body, sdk_mock)
            assert status == expected_status, (service, "sdk_mock", path, status, data)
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


def mock_token(**claims):
    """An unsigned token with only the given claims. Database rules see a user only with an `iat`."""
    return ".".join(base64.urlsafe_b64encode(json.dumps(part).encode()).decode().rstrip("=")
                    for part in ({"alg": "none", "type": "JWT"}, claims)) + "."


def admissions():
    """The status of every token on every target of the emulator profile."""
    namespaces = ["project-a-default-rtdb", "project-b-default-rtdb", "plain"]
    for namespace in namespaces:
        status, data = request("FIREBASE_DATABASE", "PUT", "/.settings/rules.json?ns=" + namespace,
                               Path("database.rules").read_text(), "owner")
        assert status == 200, data
    status, data = request("FIREBASE_AUTH", "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=test",
                           '{"returnSecureToken":true}')
    assert status == 200, data
    user = json.loads(data)
    uid, token = user["localId"], user["idToken"]
    head, payload, sig = token.split(".")
    tokens = {"account": token, "garbage": "x.y.z", "long": "a" * 9000}
    if sig:
        tokens["bad-signature"] = ".".join([head, payload, ("A" if sig[0] != "A" else "B") + sig[1:]])
    for project in ["project-a", "project-b", "plain"]:
        tokens["minimal:" + project] = mock_token(aud=project, sub=uid, iat=0)
        tokens["expired:" + project] = mock_token(aud=project, sub=uid, iat=0, exp=1, iss="https://securetoken.google.com/" + project)
        tokens["tenant:" + project] = mock_token(aud=project, sub=uid, iat=0, firebase={"tenant": "missing"})
    tokens["no-audience"] = mock_token(sub=uid, iat=0)
    tokens["empty-audience"] = mock_token(aud="", sub=uid, iat=0)
    tokens["no-subject"] = mock_token(aud="project-a", iat=0)
    result = {}
    # A revoked token is still read by an emulator that does not look at the account.
    for state in ["live", "revoked"]:
        if state == "revoked":
            status, data = request("FIREBASE_AUTH", "POST", "/identitytoolkit.googleapis.com/v1/projects/project-a/accounts:update",
                                   json.dumps({"localId": uid, "validSince": "2100000000"}), "owner")
            assert status == 200, data
            tokens = {"account": token}
        for name, jwt in tokens.items():
            for project in ["project-a", "project-b"]:
                document = f"/v1/projects/{project}/databases/(default)/documents/users/{uid}"
                upload = f"/v0/b/{project}.appspot.com/o?uploadType=media&name={uid}"
                result[f"{state} {name} firestore {project}"] = request("FIRESTORE", "PATCH", document, '{"fields":{}}', jwt)[0]
                result[f"{state} {name} storage {project}"] = request("FIREBASE_STORAGE", "POST", upload, "data", jwt)[0]
                result[f"{state} {name} shared {project}"] = request("FIRESTORE", "POST", upload, "data", jwt)[0]
            for namespace in namespaces:
                result[f"{state} {name} database {namespace}"] = request(
                    "FIREBASE_DATABASE", "PUT", f"/{uid}.json?ns={namespace}&auth={jwt}", "1")[0]
    Path("admissions.json").write_text(json.dumps(result))


def named_project(enabled):
    """A token of a named session's project on the default project's bucket, on both listeners that serve Storage."""
    status, data = request("FIREBASE_AUTH", "POST", "/v1/sessions", '{"project":"project-b","apiKeys":["key-b"]}',
                           os.environ["FIREEMU_CONTROL_TOKEN"])
    assert status == 200, data
    status, data = request("FIREBASE_AUTH", "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=key-b",
                           '{"returnSecureToken":true}')
    assert status == 200, data
    user = json.loads(data)
    uid, token = user["localId"], user["idToken"]
    upload = "/v0/b/project-a.appspot.com/o?name=" + uid
    for revoked in [False, True]:
        if revoked:
            status, data = request("FIREBASE_AUTH", "POST", "/identitytoolkit.googleapis.com/v1/projects/project-b/accounts:update",
                                   json.dumps({"localId": uid, "disableUser": True}), "owner")
            assert status == 200, data
        status, data = request("FIRESTORE", "POST", upload, "data", token)
        assert status == (200 if enabled and not revoked else 401), (enabled, revoked, status, data)
    if not enabled:
        return
    # Only the start of a resumable upload carries the credential; the last command reads it again.
    status, data = request("FIREBASE_AUTH", "POST", "/identitytoolkit.googleapis.com/v1/projects/project-b/accounts:update",
                           json.dumps({"localId": uid, "disableUser": False}), "owner")
    assert status == 200, data
    connection = http.client.HTTPConnection(os.environ["FIRESTORE_EMULATOR_HOST"], timeout=5)
    try:
        connection.request("POST", upload, "{}", {"Authorization": "Bearer " + token, "X-Goog-Upload-Protocol": "resumable",
                                                  "X-Goog-Upload-Command": "start", "Content-Type": "application/json"})
        response = connection.getresponse()
        data = response.read()
        assert response.status == 200, (response.status, data)
        location = urlsplit(response.getheader("X-Goog-Upload-URL"))
    finally:
        connection.close()
    status, data = request("FIRESTORE", "POST", location.path + "?" + location.query, "data", None,
                           {"X-Goog-Upload-Command": "upload, finalize", "X-Goog-Upload-Offset": "0"})
    assert status == 200, (status, data)


def check_named(profile, signing, enabled):
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        write_rules(root)
        (root / "fireemu.json").write_text(json.dumps({"schemaVersion": 1, "firebaseJson": "firebase.json", "projects": {
            "requireDemoPrefix": False}, "auth": {
            "idTokenSigning": signing, "allowCrossProjectIdTokens": enabled}}))
        result = launch(root, root / "fireemu.json", profile, "named-on" if enabled else "named-off")
        assert result.returncode == 0, (profile, signing, enabled, result.stderr)


def emulator_admissions(signing, allow_unsigned, enabled):
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        write_rules(root)
        (root / "fireemu.json").write_text(json.dumps({"schemaVersion": 1, "firebaseJson": "firebase.json", "auth": {
            "idTokenSigning": signing, "allowUnsignedIdTokens": allow_unsigned, "allowCrossProjectIdTokens": enabled}}))
        result = launch(root, root / "fireemu.json", "emulator", "admissions")
        assert result.returncode == 0, result.stderr
        return {key for key, status in json.loads((root / "admissions.json").read_text()).items() if status == 200}


def check_profiles():
    """Allowing cross-project tokens only adds callers to the emulator profile, and reaches the shared listener in both."""
    variants = [("unsigned-emulator", True), ("unsigned-emulator", False), ("session-rsa", True)]
    with ThreadPoolExecutor(4) as pool:
        named = [pool.submit(check_named, *case) for case in
                 itertools.product(("strict", "emulator"), ("session-rsa", "unsigned-emulator"), (False, True))]
        pairs = [[pool.submit(emulator_admissions, *variant, enabled) for enabled in (False, True)] for variant in variants]
        results = [[future.result() for future in pair] for pair in pairs]
        for case in named:
            case.result()
    foreign = {"live account " + target for target in
               ["firestore project-b", "storage project-b", "shared project-b", "database project-b-default-rtdb"]}
    own = {f"{state} account {target}" for state in ("live", "revoked") for target in
           ["firestore project-a", "storage project-a", "shared project-a", "database project-a-default-rtdb"]}
    for variant, (off, on) in zip(variants, results):
        assert off <= on, (variant, "refused only when cross-project tokens are allowed", sorted(off - on))
        assert foreign <= on, (variant, sorted(foreign - on))
        assert not {key for key in on if "garbage" in key or "bad-signature" in key or "no-subject" in key}, (variant, sorted(on))
        assert "live account database plain" in on, (variant, sorted(on))
        assert "live account firestore project-b" not in off, (variant, sorted(off))
        assert "revoked account firestore project-b" not in on, (variant, sorted(on))
        if variant == ("unsigned-emulator", True):
            mocks = {f"live {kind}:{target}" for kind in ("minimal", "expired") for target in
                     ["project-a firestore project-a", "project-a storage project-a", "project-a shared project-a",
                      "project-a database project-a-default-rtdb", "project-b firestore project-b",
                      "project-b database project-b-default-rtdb", "plain database plain"]}
            assert own | mocks <= off, (variant, sorted((own | mocks) - off))
            assert "live minimal:project-a database plain" in on, sorted(on)
            assert "live minimal:project-a firestore project-b" not in on, sorted(on)


def launch(root, config, profile, mode, options=None):
    cmd = [CLI, "exec", "--project", "project-a", "--profile", profile, "--config", config,
           "--only", "auth,firestore,storage,database", "--http-port", "0", "--firestore-port", "0",
           "--database-port", "0", "--storage-port", "0", "--ui-port", "0", "--",
           sys.executable, Path(__file__).resolve(), mode]
    if options is None:
        options = {key: value for key, value in os.environ.items() if key != ENV}
    return subprocess.run(cmd, cwd=root, env=options, capture_output=True, text=True, timeout=30)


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
    result = launch(root, config, "strict", str(enabled), options)
    if invalid:
        assert result.returncode and invalid in result.stderr, result.stderr
    else:
        assert result.returncode == 0, result.stderr
        assert result.stderr.count("auth.allowCrossProjectIdTokens = true") == int(not enabled), result.stderr


def write_rules(root):
    (root / "firebase.json").write_text(json.dumps({key: {"rules": key + ".rules"}
                                                    for key in ("firestore", "storage", "database")}))
    for service, prefix in [("firestore", "cloud.firestore { match /databases/{db}/documents/users"),
                            ("storage", "firebase.storage { match /b/{bucket}/o")]:
        (root / (service + ".rules")).write_text("service " + prefix + "/{id} { allow write: if request.auth.uid == id; } }")
    (root / "database.rules").write_text('{"rules":{"$id":{".write":"auth != null && auth.uid == $id"}}}')


def main(root):
    write_rules(root)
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
    check_profiles()


if __name__ == "__main__":
    if sys.argv[1:] == ["admissions"]:
        admissions()
    elif sys.argv[1:] in (["named-on"], ["named-off"]):
        named_project(sys.argv[1] == "named-on")
    elif len(sys.argv) == 2:
        exercise(sys.argv[1] == "True")
    else:
        with tempfile.TemporaryDirectory() as folder:
            main(Path(folder))
