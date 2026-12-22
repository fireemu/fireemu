"""Exercise the ownership boundary through the public daemon ports."""

import base64
from contextlib import closing
import csv
import http.client
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

from storage_large_objects import wait_ready
import world_products

PROJECTS = ["demo-main", "demo-one", "demo-two"]
TABLE = Path(__file__).resolve().parents[2] / "verification/pict/worlds.tsv"


def exercise(desc, action, target, namespace):
    host = desc["environment"]["FIREBASE_DATABASE_EMULATOR_HOST"]
    control = urlsplit(desc["controlUrl"]).netloc

    def call(addr, method, path, body=None, token=None, expected=(200,)):
        conn = http.client.HTTPConnection(addr, timeout=5)
        try:
            headers = {"Content-Type": "application/json"}
            if token:
                headers["Authorization"] = "Bearer " + token
            conn.request(method, path, json.dumps(body) if body is not None else None, headers)
            response = conn.getresponse()
            raw = response.read()
            assert response.status in expected, (action, target, method, path, response.status, raw)
            return json.loads(raw) if raw else None
        finally:
            conn.close()

    def ctl(path, body=None, method="POST"):
        return call(control, method, "/v1/sessions" + path, body, desc["controlToken"])

    if action == "Strict":
        fs = desc["environment"]["FIRESTORE_EMULATOR_HOST"]
        auth = desc["environment"]["FIREBASE_AUTH_EMULATOR_HOST"]
        world = {"name": "w1", "project": "demo-w1", "apiKeys": ["key-w1"]}

        def rules(project, expression):
            source = ("service cloud.firestore { match /databases/{d}/documents { match /{x=**} { "
                      "allow read: if " + expression + "; } } }")
            for db in ("", "/databases/other"):
                call(fs, "PUT", "/emulator/v1/projects/" + project + db + ":securityRules",
                     {"rules": {"files": [{"name": "rules", "content": source}]}}, desc["controlToken"])

        def check(project, status):
            for db in ("(default)", "other"):
                call(fs, "GET", f"/v1/projects/{project}/databases/{db}/documents/items/missing", expected=(status,))

        def signup(user):
            return call(auth, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=key-w1",
                        {"email": user + "@example.com", "password": "password1", "returnSecureToken": True})["idToken"]

        def create_db(project):
            call(fs, "POST", f"/v1/projects/{project}/databases?databaseId=other",
                 {"locationId": "us-central1", "type": "FIRESTORE_NATIVE"}, "owner")

        ctl("", world)
        ctl("", {"name": "w2", "project": "demo-w2"})
        for project in ("demo-w1", "demo-w2", "demo-main"):
            create_db(project)
        if target == "Delete":
            rules("demo-w1", "true")
            check("demo-w1", 404)
            ctl("/w1", method="DELETE")
            create_db("demo-w1")
            check("demo-w1", 403)
            rules("demo-w1", "true")
            ctl("", world)
            create_db("demo-w1")
            check("demo-w1", 403)
            return
        ctl("/w1/snapshots", {"name": "empty"})
        doc = "/v1/projects/demo-w1/databases/(default)/documents/items/a"
        call(fs, "PATCH", doc, {"fields": {}}, "owner")
        rules("demo-w1", "request.auth != null" if target == "Token" else "true")
        before = signup("before")
        call(fs, "GET", doc, token=before)
        ctl("/w1/snapshots", {"name": "s"})
        after = signup("after")
        call(fs, "GET", doc, token=after)
        if target == "Rules":
            rules("demo-w1", "false")
            check("demo-w1", 403)
            for project in ("demo-w2", "demo-main"):
                rules(project, "true")
        ctl("/w1/snapshots/s:restore")
        if target == "Rules":
            for project in ("demo-w1", "demo-w2", "demo-main"):
                check(project, 404)
            ctl("/w1/snapshots/empty:restore")
            check("demo-w1", 403)
            check("demo-w2", 404)
        else:
            call(fs, "GET", doc, token=before)
            call(fs, "GET", doc, token=after, expected=(403,))
            ctl("/w1/reset")
            ctl("/w1/snapshots/s:restore")
            call(fs, "GET", doc, token=before)
            call(fs, "GET", doc, token=after, expected=(403,))
        return

    suffix = "-default-rtdb" if namespace == "Suffix" else ""
    paths = ["/item.json?ns=" + project + suffix for project in PROJECTS]
    if action == "Restore" and target == "Default":
        call(host, "PUT", paths[1], 42, "owner")
        ctl("/default/snapshots", {"name": "unclaimed"})
    for i in (2, 1):
        if i == 1 and action == "Create":
            continue
        ctl("", {"name": f"s{i}", "project": PROJECTS[i]})
    named_rules = "/.settings/rules.json?ns=" + PROJECTS[1] + suffix
    call(host, "PUT", named_rules, {"rules": {".read": False, ".write": False}}, "owner")
    fs = desc["environment"]["FIRESTORE_EMULATOR_HOST"]
    storage = desc["environment"]["FIREBASE_STORAGE_EMULATOR_HOST"]
    ps = desc["environment"]["PUBSUB_EMULATOR_HOST"]
    catalogs = [f"/v1/projects/{project}/databases" for project in PROJECTS]
    for catalog in catalogs:
        call(fs, "POST", catalog + "?databaseId=sample", {"locationId": "us-central1", "type": "FIRESTORE_NATIVE"}, "owner")

    def set_rules(allow):
        def payload(source):
            return {"rules": {"files": [{"name": "rules", "content": source.replace("ALLOW", allow)}]}}
        for db in ("", "/databases/other"):
            call(fs, "PUT", "/emulator/v1/projects/demo-main" + db + ":securityRules",
                 payload("service cloud.firestore { match /databases/{d}/documents { match /{x=**} { allow read: if ALLOW; } } }"),
                 desc["controlToken"])
        call(storage, "PUT", "/internal/setRules",
             payload("service firebase.storage { match /b/{b}/o { match /{p=**} { allow read: if ALLOW; } } }"))

    def check_rules(allowed):
        for db in ("(default)", "other"):
            call(fs, "GET", catalogs[0] + "/" + db + "/documents/items/absent", expected=(404,) if allowed else (403,))
        call(storage, "GET", "/v0/b/demo-main.appspot.com/o/absent", expected=(404,) if allowed else (403,))

    topic = "/v1/projects/demo-main/topics/input"
    sub = "/v1/projects/demo-main/subscriptions/queue"
    if action == "Restore" and target == "Default":
        set_rules("false")
        check_rules(False)
        call(ps, "PUT", topic, {})
        call(ps, "PUT", sub, {"topic": topic[4:]})
        call(ps, "POST", topic + ":publish", {"messages": [{"data": "YQ=="}]})
    index = int(target == "Named")
    session = "/s1" if index else "/default"
    if action == "Restore":
        ctl(session + "/snapshots", {"name": "base"})
        if not index:
            set_rules("true")
            check_rules(True)
            call(ps, "DELETE", sub)
    values = [1, 2, 3]
    for path, value in zip(paths, values):
        call(host, "PUT", path, value, "owner")
    documents = [catalog + "/(default)/documents/items/record" for catalog in catalogs]
    topics = [f"/v1/projects/{project}/topics/sentinel" for project in PROJECTS]
    for doc, sentinel in zip(documents, topics):
        call(fs, "PATCH", doc, {"fields": {"value": {"stringValue": "live"}}}, "owner")
        call(ps, "PUT", sentinel, {})
    with closing(http.client.HTTPConnection(host, timeout=3)) as stream:
        stream.request("GET", paths[2], headers={"Accept": "text/event-stream", "Authorization": "Bearer owner"})
        with stream.getresponse() as events:
            def expect_value(value):
                assert events.readline().strip() == b"event: put"
                assert json.loads(events.readline().removeprefix(b"data: "))["data"] == value
                assert events.readline().strip() == b""

            expect_value(values[2])
            if action == "Create":
                ctl("", {"name": "s1", "project": PROJECTS[1]})
            elif action == "Delete":
                ctl(session, method="DELETE")
            elif action == "Restore":
                ctl(session + "/snapshots/base:restore")
            elif not index and not suffix:
                call(control, "POST", "/reset", token=desc["controlToken"])
            else:
                ctl(session + "/reset")
            values[2] = 8
            call(host, "PUT", paths[2], values[2], "owner")
            expect_value(values[2])
    if action == "Restore" and not index:
        check_rules(False)
        pulled = call(ps, "POST", sub + ":pull", {"maxMessages": 1, "returnImmediately": True})
        assert pulled["receivedMessages"][0]["message"]["data"] == "YQ=="
    for i, catalog in enumerate(catalogs):
        result = call(fs, "GET", catalog, token="owner")
        present = any(db["name"].endswith("/sample") for db in result.get("databases", []))
        assert present == (i != index or action == "Restore"), (action, target, catalog, result)
        expected = (404,) if i == index else (200,)
        call(fs, "GET", documents[i], token="owner", expected=expected)
        call(ps, "GET", topics[i], expected=expected)
    call(host, "GET", paths[1], expected=(200,) if action == "Delete" else (401, 403))
    values[index] = None
    for path, value in zip(paths, values):
        actual = call(host, "GET", path, token="owner")
        assert actual == value, (action, target, path, actual, value)
    if namespace == "Suffix":
        for method in ("GET", "PUT"):
            call(host, method, paths[0], 9 if method == "PUT" else None, expected=(401, 403))

    if action == "Restore" and not index:
        ctl("/default/snapshots/unclaimed:restore")
        assert call(host, "GET", paths[1], token="owner") == values[1]

    def segment(data):
        return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")

    if action == "Reset" and not index:
        call(host, "PUT", "/.settings/rules.json?ns=demo-other", {"rules": {".read": "auth != null"}}, "owner")
        for audience, expected in (("demo-other", (200,)), ("demo-main", (401, 403))):
            token = segment({"alg": "none", "typ": "JWT"}) + "." + segment({"aud": audience, "sub": "alice", "iat": 1}) + "."
            call(host, "GET", "/item.json?ns=demo-other&auth=" + token, expected=expected)


def run(binary, row):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        ready, log = root / "ready.json", root / "daemon.log"
        (root / "database.rules.json").write_text(json.dumps({"rules": {".read": False, ".write": False, ".indexOn": "rank"}}))
        (root / "firebase.json").write_text(json.dumps({"database": {"rules": "database.rules.json"}}))
        (root / "fireemu.json").write_text(json.dumps({"schemaVersion": 1, "profile": "strict" if row[0] == "Strict" else "emulator"}))
        args = [binary, "up", "--config", "fireemu.json", "--only", "auth,database,firestore,pubsub,storage", "--project", PROJECTS[0],
                "--firebase-json", "firebase.json", "--owner-stdin", "--ready-file", ready]
        for port in ("http", "firestore", "database", "pubsub", "storage", "ui"):
            args.extend(["--" + port + "-port", "0"])
        with log.open("wb") as output, subprocess.Popen(args, cwd=root, stdin=subprocess.PIPE, stdout=output, stderr=output) as child:
            try:
                exercise(wait_ready(child, ready, log), *row)
            finally:
                child.stdin.close()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()


if __name__ == "__main__":
    for case in ("Delete", "Rules", "Token"):
        run(Path(sys.argv[1]).resolve(), ("Strict", case, "Bare"))
        print("Strict", case)
    with TABLE.open() as table:
        for row in list(csv.reader(table, delimiter="\t"))[1:]:
            run(Path(sys.argv[1]).resolve(), row)
            print(*row)
    world_products.run_all(Path(sys.argv[1]).resolve())
