"""モバイルSDKとAdmin SDKが送るRESTとネイティブgRPCの回帰検査。"""
import base64
import csv
import datetime
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ENGINE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ENGINE / "test"))
from differential.firestore_read_floor import decode_pb_fields, grpc_call, pb_field as field

PROJECT = "demo-sdk"
DB = f"projects/{PROJECT}/databases/(default)"
PARENT = DB + "/documents"
ROOT = "/v1/" + PARENT
AUTH = "/identitytoolkit.googleapis.com/v1"
TENANTS = f"/identitytoolkit.googleapis.com/v2/projects/{PROJECT}/tenants/"


def request(path, body=None, owner=True, method="POST"):
    key = "FIRESTORE_EMULATOR_HOST" if path.startswith("/v1/") else "FIREBASE_AUTH_EMULATOR_HOST"
    conn = http.client.HTTPConnection(os.environ[key], timeout=6)
    try:
        headers = {"Content-Type": "application/json"}
        if owner:
            headers["Authorization"] = "Bearer owner"
        conn.request(method, path, None if body is None else json.dumps(body), headers)
        reply = conn.getresponse()
        raw = reply.read()
        return reply.status, json.loads(raw) if raw else {}
    finally:
        conn.close()


def client(method, **body):
    return request(AUTH + "/accounts:" + method + "?key=fake-api-key", body, False)


def claims(response):
    return json.loads(base64.urlsafe_b64decode(response["idToken"].split(".")[1] + "==="))


def auth(profile):
    user = dict(email="rich@example.com", password="password123", returnSecureToken=True)
    status, result = client("signUp", **user, clientType=2, recaptchaVersion=1)
    assert status == 200, result
    token = result["idToken"]
    cases = ["PASSWORD_RESET", "OLD_EMAIL_AGREE", "NEW_EMAIL_ACCEPT", "VERIFY_EMAIL",
             "RECOVER_EMAIL", "EMAIL_SIGNIN", "VERIFY_AND_CHANGE_EMAIL", "REVERT_SECOND_FACTOR_ADDITION"]
    for number, label in enumerate(cases, 1):
        args = dict(email=user["email"], continueUrl="http://localhost/link", canHandleCodeInApp=True)
        if number in (4, 7):
            args["idToken"] = token
        if number == 7:
            args["newEmail"] = "next@example.com"
        expected = client("sendOobCode", requestType=label, **args)
        actual = client("sendOobCode", requestType=number, **args)
        assert actual == expected, (number, actual, expected)
        if number in (1, 4):
            assert actual[0] == 200, actual
    for invalid in (0, -1, 99, 1.5, None, True, 2**40):
        status, reply = client("sendOobCode", requestType=invalid)
        assert status == 400 and reply["error"]["message"] == "MISSING_REQ_TYPE", (invalid, reply)
    assert claims(result)["firebase"]["identities"] == {"email": [user["email"]]}
    assert claims(client("signUp", returnSecureToken=True)[1])["firebase"]["identities"] == {}
    status, updated = client("update", idToken=token, displayName="Rich", photoUrl="https://example.org/p", returnSecureToken=True)
    assert status == 200, updated
    phone = "+16505550106"
    status, linked = request(AUTH + f"/projects/{PROJECT}/accounts:update", {"localId": result["localId"], "phoneNumber": phone})
    assert status == 200, linked
    updated = client("signInWithPassword", **user)[1]
    payload = claims(updated)
    assert payload["firebase"]["identities"]["phone"] == [phone], payload
    assert (payload["name"], payload["picture"]) == ("Rich", "https://example.org/p")
    status, cleared = client("update", idToken=updated["idToken"], deleteAttribute=[2, 4], returnSecureToken=True)
    assert status == 200, cleared
    assert not {"name", "picture"}.intersection(claims(client("signInWithPassword", **user)[1]))
    captcha = "/identitytoolkit.googleapis.com/v2/recaptchaConfig?key=fake-api-key&version=RECAPTCHA_ENTERPRISE&clientType="
    for i, kind in enumerate(("UNSPECIFIED", "WEB", "ANDROID", "IOS")):
        assert request(captcha + str(i), owner=False, method="GET") == request(captcha + "CLIENT_TYPE_" + kind, owner=False, method="GET")
    if profile == "strict":
        assert client("signUp", tenantId="undeclared", **user)[0] == 400
        path = AUTH + f"/projects/{PROJECT}/accounts:query"
        for i, attr in enumerate(("SORT_BY_FIELD_UNSPECIFIED", "USER_ID", "NAME", "CREATED_AT", "LAST_LOGIN_AT", "USER_EMAIL")):
            for j, order in enumerate(("ORDER_UNSPECIFIED", "ASC", "DESC")):
                expected = request(path, {"sortBy": attr, "order": order})
                assert expected[0] == 200 and request(path, {"sortBy": i, "order": j}) == expected, (attr, order, expected)
        return
    assert request(AUTH + "/accounts:signUp", dict(user, tenantId="no-key"), False)[0] == 400
    assert request(TENANTS.rstrip("/"), method="GET")[1].get("tenants", []) == []
    status, providers = request(TENANTS + "provider-new/oauthIdpConfigs", method="GET")
    assert status == 200, providers
    status, tenant_user = client("signUp", tenantId="undeclared", **user)
    assert status == 200 and claims(tenant_user)["firebase"]["tenant"] == "undeclared", tenant_user
    path = AUTH + f"/projects/{PROJECT}/tenants/admin-new/accounts"
    assert request(path, {"localId": "demo", "email": user["email"]})[0] == 200
    assert request(path + ":lookup", {"localId": ["demo"]})[1]["users"][0]["email"] == user["email"]
    path = TENANTS + "undeclared"
    status, updated = request(path + "?updateMask=enableEmailLinkSignin", {"enableEmailLinkSignin": False}, method="PATCH")
    assert status == 200 and updated["enableEmailLinkSignin"] is False, updated
    for kind in (6, "EMAIL_SIGNIN"):
        assert client("sendOobCode", requestType=kind, email=user["email"], tenantId="undeclared")[1]["error"]["message"] == "OPERATION_NOT_ALLOWED"
    assert request(path, method="DELETE")[0] == 200
    assert client("lookup", idToken=tenant_user["idToken"])[0] == 400
    assert request(path, method="GET")[0] == 404
    assert client("signUp", tenantId="undeclared", **user)[1]["error"]["message"] == "TENANT_DELETED"


def collection_history(profile):
    parent = PARENT + "/groups/history"
    status, saved = request(f"/v1/{parent}/before/key", {"fields": {}}, method="PATCH")
    assert status == 200, saved
    read_time = saved["updateTime"]
    assert request(f"/v1/{parent}/later/key", {"fields": {}}, method="PATCH")[0] == 200
    path = f"/v1/{parent}:listCollectionIds"
    assert request(path, {"parent": parent}) == (200, {"collectionIds": ["before", "later"]})
    for key in (("readTime", "read_time") if profile == "strict" else ("readTime",)):
        result = request(path, {"parent": parent, key: read_time})
        assert result == (200, {"collectionIds": ["before"]}), (profile, key, result)


def resources(profile):
    query = {"from": [{"collectionId": "items"}]}
    bodies = {
        "batchGet": {"documents": [PARENT + "/items/key"]},
        "batchWrite": {"writes": [{"delete": PARENT + "/items/key"}]},
        "runQuery": {"structuredQuery": query},
        "runAggregationQuery": {"structuredAggregationQuery": {"structuredQuery": query, "aggregations": [{"count": {}}]}},
        "listCollectionIds": {},
        "partitionQuery": {"structuredQuery": {"from": [{"collectionId": "items", "allDescendants": True}]}, "partitionCount": "2"},
    }
    with (ENGINE / "verification/pict/firestore-body-resource.tsv").open() as source:
        for row in csv.DictReader(source, delimiter="\t"):
            if row["Profile"] != profile:
                continue
            name, variant = row["Method"], row["Body"]
            body = bodies[name].copy()
            key, resource = ("database", DB) if name.startswith("batch") else ("parent", PARENT)
            if variant != "omitted":
                body[key] = {"match": resource, "mismatch": resource + "/other", "number": 4, "null": None}[variant]
            status, reply = request(ROOT + ":" + name, body)
            if variant in ("match", "omitted") or (profile == "strict" and variant == "null"):
                assert status == 200, (row, reply)
            else:
                error = reply[0] if isinstance(reply, list) else reply
                assert status == 400 and error["error"]["status"] == "INVALID_ARGUMENT", (row, reply)
                if profile == "strict" and variant == "number":
                    violation = error["error"]["details"][0]["fieldViolations"][0]
                    assert violation["field"] == key and "TYPE_STRING" in violation["description"], (row, reply)
    if profile == "strict":
        status, reply = request(ROOT + ":listCollectionIds", {"parent": PARENT + "/other", "pageSize": []})
        assert status == 400 and reply["error"]["details"][0]["fieldViolations"][0]["field"] == "page_size", reply
    assert request(ROOT + "/groups/a:runQuery", {"structuredQuery": query, "parent": PARENT + "/groups/a"})[0] == 200
    assert request(ROOT + "/groups/a:runQuery", {"structuredQuery": query, "parent": PARENT})[0] == 400
    for method, field_name in (("batchGet", "badField"), ("batchGet", "badField"), ("batchWrite", "anotherField")):
        status, reply = request(ROOT + ":" + method, {field_name: 1})
        error = reply[0] if method == "batchGet" else reply
        assert status == 400 and error["error"]["message"] == "Payload isn't valid for request.", reply


def delete_update():
    message = "Cannot delete then update an entity in the same request."
    key = PARENT + "/items/original"
    other = PARENT + "/items/other"
    for grpc in (False, True):
        for transactional in (False, True):
            for case in ("same", "gap", "other"):
                status, saved = request("/v1/" + key, {"fields": {}}, method="PATCH")
                assert status == 200
                token = None
                if transactional:
                    token = request(ROOT + ":beginTransaction", {})[1]["transaction"]
                deletes = [key, other] if case == "gap" else [key]
                target = other if case == "other" else key
                if grpc:
                    payload = field(1, DB) + b"".join(field(2, field(2, d)) for d in deletes)
                    payload += field(2, field(1, field(1, target)))
                    if token:
                        payload += field(3, base64.b64decode(token))
                    code, detail, _ = grpc_call(os.environ["FIRESTORE_EMULATOR_HOST"], "Commit", payload, ".")
                    assert code == ("0" if case == "other" else "3"), (code, detail)
                    if case != "other":
                        assert detail == message, detail
                else:
                    body = {"writes": [{"delete": d} for d in deletes] + [{"update": {"name": target}}]}
                    if token:
                        body["transaction"] = token
                    code, reply = request(ROOT + ":commit", body)
                    assert code == (200 if case == "other" else 400), reply
                    if case != "other":
                        assert reply["error"]["status"] == "INVALID_ARGUMENT" and reply["error"]["message"] == message, reply
                if case != "other":
                    assert request("/v1/" + key, method="GET")[1]["updateTime"] == saved["updateTime"]
                    if token:
                        retry, _ = request(ROOT + ":commit", {"transaction": token, "writes": []})
                        assert retry == 409, retry


def transactions(profile):
    if profile == "strict":
        for _ in range(2):
            assert request(ROOT + ":beginTransaction", {"options": {"readWrite": {}}}, False)[0] == 403
        status, reply = request(ROOT.replace("(default)", "absent-db") + "/items/key", method="GET")
        assert status == 404 and "absent-db" in reply["error"]["message"], reply
        missing = "/v1/" + DB.replace("(default)", "absent-db")
        for method, suffix in (("GET", ""), ("PATCH", "?updateMask=deleteProtectionState"), ("DELETE", "")):
            status, reply = request(missing + suffix, {} if method == "PATCH" else None, method=method)
            if method == "GET":
                assert status == 404 and "absent-db" in reply["error"]["message"], (method, reply)
            else:
                assert status == 404 and reply["error"]["message"] == "Requested database was not found.", (method, reply)
    key = PARENT + "/items/stale"
    status, saved = request("/v1/" + key, {"fields": {}}, method="PATCH")
    assert status == 200, saved
    instant = datetime.datetime.fromisoformat(saved["updateTime"].replace("Z", "+00:00"))
    micros = int(instant.timestamp()) * 1000000 + instant.microsecond
    for method in ("PATCH", "DELETE"):
        path = "/v1/" + key + "?currentDocument.updateTime=2020-01-01T00%3A00%3A00.123456Z"
        status, reply = request(path, {"fields": {}} if method == "PATCH" else None, method=method)
        assert status == 400 and reply["error"]["status"] == "FAILED_PRECONDITION", reply
        assert reply["error"]["message"] == f"the stored version ({micros}) does not match the required base version (1577836800123456)", reply
    for tx in (False, True):
        for op in ({"update": {"name": key, "fields": {}}}, {"delete": key}, {"delete": key + "-missing"}):
            body = {"writes": [dict(op, currentDocument={"updateTime": "2020-01-01T00:00:00Z"})]}
            if tx:
                body["transaction"] = request(ROOT + ":beginTransaction", {})[1]["transaction"]
            status, reply = request(ROOT + ":commit", body)
            stored = 0 if op.get("delete") == key + "-missing" else micros
            assert status == 400 and reply["error"]["status"] == "FAILED_PRECONDITION", reply
            assert reply["error"]["message"] == f"the stored version ({stored}) does not match the required base version (1577836800000000)", reply


def listen(mode):
    sq = field(2, field(2, "items"))
    for name in ("score", "title"):
        sq += field(4, field(1, field(2, name)) + field(2, 1))
    def listen_request(db):
        return field(1, db) + field(2, field(2, field(1, db + "/documents") + field(2, sq)) + field(5, 1))

    if mode == "strict":
        missing = listen_request(DB.replace("(default)", "absent-db"))
        status, reason, frames = grpc_call(os.environ["FIRESTORE_EMULATOR_HOST"], "Listen", missing, ".")
        assert status == "5" and "absent-db" in reason, (status, reason, frames)
    payload = listen_request(DB)
    if mode == "enterprise":
        metadata = request("/v1/" + DB, method="GET")[1]
        assert metadata["databaseEdition"] == "ENTERPRISE" and metadata["realtimeUpdatesMode"] == "REALTIME_UPDATES_MODE_ENABLED", metadata
        # Explicitly disable realtimeUpdatesMode via Admin API and verify Listen is refused + emits one-time note.
        st, _ = request("/v1/" + DB + "?updateMask=realtimeUpdatesMode", method="PATCH",
                        body={"realtimeUpdatesMode": "REALTIME_UPDATES_MODE_DISABLED"})
        assert st == 200, st
        for _ in range(2):
            status, reason, frames = grpc_call(os.environ["FIRESTORE_EMULATOR_HOST"], "Listen", payload, ".")
            assert status == "9" and "disabled" in reason, (status, reason, frames)
        return
    status, reason, frames = grpc_call(os.environ["FIRESTORE_EMULATOR_HOST"], "Listen", payload, ".")
    assert status == "0" and frames, (status, reason, frames)
    change = dict(decode_pb_fields(dict(decode_pb_fields(frames[0]))[2]))
    if mode == "strict":
        assert change[1] == 2 and dict(decode_pb_fields(change[3]))[1] == 9, change
    else:
        assert change[1] == 1 and all(3 not in dict(decode_pb_fields(dict(decode_pb_fields(frame))[2])) for frame in frames), frames


def run(cli):
    for mode in ("emulator", "strict", "record", "enterprise"):
        profile = mode if mode in ("emulator", "strict") else "strict"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            args = [cli, "exec", "--profile", profile, "--project", PROJECT, "--only", "auth,firestore",
                    "--http-port", "0", "--firestore-port", "0", "--hub-port", "0", "--logging-port", "0"]
            if mode == "record":
                args.append("--write-missing-indexes=indexes.json")
            if mode == "enterprise":
                (root / "fireemu.json").write_text('{"schemaVersion":1,"firestore":{"edition":"enterprise"}}')
                args.extend(["--config", "fireemu.json"])
            child = subprocess.run([*args, "--", sys.executable, "-B", Path(__file__).resolve(), "--probe", mode],
                                   cwd=root, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, timeout=45)
            log = child.stderr
            assert child.returncode == 0, log
            if mode in ("emulator", "strict"):
                notes = [line for line in log.splitlines() if "note: firestore: unknown request field" in line]
                assert len(notes) == 1 and "badField" in notes[0], log
            if mode == "strict":
                assert sum("note:" in line and "beginTransaction" in line for line in log.splitlines()) == 1, log
            if mode == "enterprise":
                assert sum("note:" in line and "realtimeUpdatesMode" in line and "(default)" in line for line in log.splitlines()) == 1, log
            if mode == "record":
                indexes = json.loads((root / "indexes.json").read_text())["indexes"]
                assert any(i["collectionGroup"] == "items" and [f["fieldPath"] for f in i["fields"]][:2] == ["score", "title"] for i in indexes), indexes
            print(mode, "OK")


if __name__ == "__main__":
    if sys.argv[1] == "--probe":
        mode = sys.argv[2]
        if mode in ("strict", "emulator"):
            auth(mode)
            collection_history(mode)
            resources(mode)
            transactions(mode)
            delete_update()
        listen(mode)
    else:
        run(Path(sys.argv[1]).resolve())
