"""Run with the native CLI and conformance/node_modules as arguments.

Functions written with the real Firebase SDKs reach the Realtime Database through the default app, answer in every
region they declare, and receive complete blocking Auth events.
"""

import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from functions_blocking_token import ROOT, http_json, wait_ready

PROJECT = "demo-sdk-runtime"
REGIONS = ("us-west1", "us-east1")
SOURCE = r"""
const v1 = require("firebase-functions/v1");
const {onRequest, onCall} = require("firebase-functions/v2/https");
const {onValueWritten} = require("firebase-functions/v2/database");
const identity = require("firebase-functions/v2/identity");
const {initializeApp} = require("firebase-admin/app");
const {getDatabase} = require("firebase-admin/database");
const {appendFileSync} = require("node:fs");
initializeApp();
const region = ["us-west1", "us-east1"];
const record = (name, value) => appendFileSync(process.env.EVENTS_FILE, JSON.stringify([name, value]) + "\n");

exports.config = onRequest((req, res) => { res.json(JSON.parse(process.env.FIREBASE_CONFIG)); });
exports.store = onRequest(async (req, res) => {
  const ref = getDatabase().ref("stored");
  await ref.set({n: 1});
  res.json((await ref.get()).val());
});
exports.http2 = onRequest({region}, (req, res) => { res.json("http2"); });
exports.call2 = onCall({region}, () => "call2");
exports.http1 = v1.region(...region).https.onRequest((req, res) => { res.json("http1"); });
exports.call1 = v1.region(...region).https.onCall(() => "call1");
exports.written1 = v1.database.ref("/items/{id}").onWrite((change) => record("written1", change.after.val()));
exports.written2 = onValueWritten("/items/{id}", (event) => record("written2", event.data.after.val()));
exports.created = identity.beforeUserCreated((event) => {
  record("created", [event.eventType, event.additionalUserInfo, event.data.email]);
});
exports.emailed = identity.beforeEmailSent((event) => {
  if (!event.additionalUserInfo?.email) throw new identity.HttpsError("invalid-argument", "No email was found");
  record("emailed", [event.eventType, event.emailType, event.additionalUserInfo]);
});
"""


CODEBASE_SOURCE = r"""
const {onRequest, onCall} = require("firebase-functions/v2/https");
const {beforeUserCreated} = require("firebase-functions/v2/identity");
const {writeFileSync} = require("node:fs");
const greeting = require("firebase-functions/params").defineString("GREETING", {default: "hello"}).value();
exports.form = onRequest((req, res) => res.json({greeting, body: req.body}));
exports.identityCheck = onCall(req => ({
  uid: req.auth.token.uid,
  bearer: req.auth.rawToken === req.rawRequest.headers.authorization.slice(7)
}));
exports.created = beforeUserCreated(event => {
  writeFileSync(process.env.EVENTS_FILE, JSON.stringify([
    event.authType, event.resource.service, event.resource.name, Boolean(event.timestamp)
  ]));
});
"""


def call(port, region, name, body=None, *, token=None, form=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    try:
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if form:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        conn.request("POST", f"/{PROJECT}/{region}/{name}", form or json.dumps(body or {"data": None}), headers)
        response = conn.getresponse()
        raw = response.read()
        return response.status, json.loads(raw) if response.status == 200 else raw
    finally:
        conn.close()


def check(binary, modules, root, node_dir, profile, products, isolation):
    src = root / "functions"
    src.mkdir()
    (src / "node_modules").symlink_to(modules)
    (src / "package.json").write_text('{"main":"index.cjs"}')
    codebase = isolation == "firebase-json"
    (src / "index.cjs").write_text(CODEBASE_SOURCE if codebase else SOURCE)
    events = root / "events"
    events.touch()
    (src / ".env").write_text(f"EVENTS_FILE={events}\n")
    settings = {"schemaVersion": 1, "profile": profile}
    if codebase:
        (root / "firebase.json").write_text(json.dumps({"functions": [{"source": "functions", "codebase": "api"}]}))
        runner = ["--firebase-json", "firebase.json", "--hub-port", "auto", "--logging-port", "0", "--eventarc-port", "0"]
    else:
        settings["functions"] = {"source": "functions", "isolation": isolation}
        runner = ["--runner-script", ROOT / "tools/runner-node/femu_runner.mjs"]
    (root / "config.json").write_text(json.dumps(settings))
    env = {"HOME": str(root), "TMPDIR": str(root), "PATH": node_dir + os.pathsep + os.environ["PATH"]}
    ports = [arg for name in ("http", "functions", "tasks") for arg in (f"--{name}-port", "0")]
    if "database" in products:
        ports += ["--database-port", "0"]
    args = [binary, "up", "--project", PROJECT, "--config", "config.json", "--only", products, *runner, "--owner-stdin", "--ready-file", "ready.json", *ports]
    with subprocess.Popen(args, cwd=root, env=env, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL) as child:
        try:
            info = wait_ready(root / "ready.json", child, "sdk runtime")
            hosts = info["environment"]
            port = int(hosts["FIREEMU_FUNCTIONS_HOST"].split(":")[-1])

            if codebase:
                form = call(port, "us-central1", "form", form="a=1&a=2&user[name]=Ann")
                assert form == (200, {"greeting": "hello", "body": {"a": ["1", "2"], "user": {"name": "Ann"}}}), form
                auth = int(hosts["FIREBASE_AUTH_EMULATOR_HOST"].split(":")[-1])
                status, user = http_json(auth, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=fake",
                                         {"email": "a@example.com", "password": "secret123", "returnSecureToken": True})
                assert status == 200, status
                assert json.loads(events.read_text()) == [
                    "USER", "identitytoolkit.googleapis.com", f"projects/{PROJECT}", True]
                result = call(port, "us-central1", "identityCheck", token=user["idToken"])
                assert result == (200, {"result": {"uid": user["localId"], "bearer": True}}), result
                return

            for region in REGIONS:
                assert call(port, region, "http2") == (200, "http2"), region
                assert call(port, region, "http1") == (200, "http1"), region
                assert call(port, region, "call2") == (200, {"result": "call2"}), region
                assert call(port, region, "call1") == (200, {"result": "call1"}), region
            for name in ("http1", "http2", "call1", "call2"):
                assert call(port, "us-central1", name)[0] == 404, name

            url = call(port, "us-central1", "config")[1]["databaseURL"]
            if "database" in products:
                database = hosts["FIREBASE_DATABASE_EMULATOR_HOST"]
                namespace = f"{PROJECT}-default-rtdb"
                assert url == f"http://{database}/?ns={namespace}", url
                assert call(port, "us-central1", "store") == (200, {"n": 1})
                conn = http.client.HTTPConnection(database, timeout=10)
                conn.request("GET", f"/stored.json?ns={namespace}", headers={"Authorization": "Bearer owner"})
                assert json.load(conn.getresponse()) == {"n": 1}
                conn.request("PUT", f"/items/a.json?ns={namespace}", "7", {"Authorization": "Bearer owner"})
                conn.getresponse().read()
                conn.close()
                control = http.client.HTTPConnection(info["controlUrl"].split("/")[2], timeout=20)
                control.request("POST", "/v1/sessions/default:awaitIdle", json.dumps({"timeoutSeconds": 15}),
                                {"Authorization": f"Bearer {info['controlToken']}", "Content-Type": "application/json"})
                idle = control.getresponse()
                assert idle.status == 200, idle.read()
                idle.read()
                control.close()
            else:
                assert url == f"http://127.0.0.1:1/?ns={PROJECT}-default-rtdb", url

            if "auth" in products:
                auth = int(hosts["FIREBASE_AUTH_EMULATOR_HOST"].split(":")[-1])
                base = "/identitytoolkit.googleapis.com/v1/accounts:"
                status, body = http_json(auth, "POST", base + "signUp?key=fake",
                                         {"email": "a@example.com", "password": "secret123"})
                assert status == 200, body
                status, body = http_json(auth, "POST", base + "sendOobCode?key=fake",
                                         {"requestType": "PASSWORD_RESET", "email": "a@example.com"})
                assert status == 200, body
        finally:
            child.stdin.close()
            try:
                child.wait(10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(5)
                raise
    seen = sorted(json.loads(line) for line in events.read_text().splitlines())
    expected = []
    if "auth" in products:
        prefix = "providers/cloud.auth/eventTypes/user."
        expected.append(["created", [prefix + "beforeCreate:password", {"providerId": "password", "isNewUser": True},
                                     "a@example.com"]])
        if profile == "strict":
            # Only the strict profile runs the email hook, as Identity Platform does.
            expected.append(["emailed", [prefix + "beforeSendEmail", "PASSWORD_RESET",
                                         {"isNewUser": False, "email": "a@example.com"}]])
    if "database" in products:
        expected += [["written1", 7], ["written2", 7]]
    assert seen == expected, (seen, expected)


if __name__ == "__main__":
    # Resolve Node before replacing HOME. A version manager shim may need the caller's configuration.
    node = subprocess.check_output(["node", "-p", "process.execPath"], text=True, timeout=10).strip()
    cases = (
        ("emulator", "functions,database", "codebase"),
        ("emulator", "auth,functions,database", "function"),
        ("strict", "auth,functions", "codebase"),
    )
    if sys.argv[3:] == ["--firebase-json"]:
        cases = (("emulator", "auth,functions", "firebase-json"),)
    for case in cases:
        with tempfile.TemporaryDirectory() as directory:
            check(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(directory), os.path.dirname(node), *case)
            print("PASS", *case)
