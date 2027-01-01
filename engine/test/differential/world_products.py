"""Named sessions get the default project's protection on every product: Rules, accounts and connections."""

import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import http.client
import itertools
import json
import os
from pathlib import Path
import resource
import socket
import struct
import subprocess
import tempfile
import time
from urllib.parse import quote, urlsplit

from storage_large_objects import wait_ready

MAIN, WORLD = "demo-main", "demo-w1"
DENY = {"rules": {".read": False, ".write": False, "items": {".indexOn": "rank"}}}
OPEN = {"rules": {".read": True, ".write": True}}
OWN = {"rules": {"$uid": {".read": "auth != null && auth.uid == $uid", ".write": "auth != null && auth.uid == $uid"}}}
STORAGE_RULES = """rules_version = '2';
service firebase.storage { match /b/{bucket}/o {
  match /exists/{name=**} { allow read, write: if firestore.exists(/databases/(default)/documents/gate/door); }
  match /get/{name=**} { allow read, write: if firestore.get(/databases/(default)/documents/gate/door).data.open == true; }
} }"""


class Daemon:
    def __init__(self, ready, log):
        env = ready["environment"]
        self.log = log
        self.env = env
        self.control, self.token = urlsplit(ready["controlUrl"]).netloc, ready["controlToken"]
        self.database = env.get("FIREBASE_DATABASE_EMULATOR_HOST")
        self.firestore = env.get("FIRESTORE_EMULATOR_HOST")
        self.storage = env.get("FIREBASE_STORAGE_EMULATOR_HOST")

    def call(self, addr, method, path, body=None, token=None):
        conn = http.client.HTTPConnection(addr, timeout=10)
        try:
            headers = {"Content-Type": "application/json"}
            if token:
                headers["Authorization"] = "Bearer " + token
            conn.request(method, path, body if body is None or isinstance(body, str) else json.dumps(body), headers)
            response = conn.getresponse()
            raw = response.read()
            return response.status, json.loads(raw) if raw[:1] in (b"{", b"[") else raw
        finally:
            conn.close()

    def session(self, method="POST", path="", body=None):
        status, data = self.call(self.control, method, "/v1/sessions" + path, body, self.token)
        assert status == 200, (method, path, status, data)
        return data

    def create(self, **extra):
        return self.session(body={"project": WORLD, "name": "w1", **extra})

    def rtdb(self, method, path, namespace, body=None, token=None, query=""):
        return self.call(self.database, method, f"{path}?ns={namespace}{query}", body, token)


@contextmanager
def daemon(binary, profile="strict", rules=None, config=None, database=None, only="auth,database,firestore,storage", limit=None):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        firebase = {}
        if "storage" in only:
            (root / "storage.rules").write_text(STORAGE_RULES)
            firebase["storage"] = {"rules": "storage.rules"}
        for name, source in (rules or {}).items():
            (root / name).write_text(json.dumps(source))
        if rules:
            firebase["database"] = database or {"rules": "database.rules.json"}
        (root / "firebase.json").write_text(json.dumps(firebase))
        (root / "fireemu.json").write_text(json.dumps({"schemaVersion": 1, "profile": profile, **(config or {})}))
        ready, log = root / "ready.json", root / "daemon.log"
        args = [binary, "up", "--config", "fireemu.json", "--only", only, "--project", MAIN, "--firebase-json", "firebase.json",
                "--owner-stdin", "--ready-file", ready]
        for port in ("http", "firestore", "database", "storage", "ui"):
            args.extend(["--" + port + "-port", "0"])
        env = {key: value for key, value in os.environ.items() if not key.startswith("FIREEMU_")}
        with log.open("wb") as output, subprocess.Popen(args, cwd=root, env=env, stdin=subprocess.PIPE, stdout=output,
                                                        stderr=output) as child:
            try:
                yield Daemon(wait_ready(child, ready, log), log)
            finally:
                child.stdin.close()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()


class Socket:
    """One Realtime Database WebSocket. `alive` is False when the port closed the connection instead of upgrading it."""

    def __init__(self, addr, namespace):
        host, port = addr.rsplit(":", 1)
        self.sock = socket.create_connection((host, int(port)), timeout=5)
        self.buffer, self.alive = b"", False
        try:
            self.sock.sendall((f"GET /.ws?v=5&ns={namespace} HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                               "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").encode())
            while b"\r\n\r\n" not in self.buffer:
                data = self.sock.recv(4096)
                if not data:
                    return
                self.buffer += data
        except (ConnectionResetError, BrokenPipeError):
            return
        head, self.buffer = self.buffer.split(b"\r\n\r\n", 1)
        assert head.startswith(b"HTTP/1.1 101"), head
        self.alive = True

    def _take(self, count):
        while len(self.buffer) < count:
            data = self.sock.recv(4096)
            assert data, "the WebSocket closed"
            self.buffer += data
        taken, self.buffer = self.buffer[:count], self.buffer[count:]
        return taken

    def ask(self, number, action, body):
        payload = json.dumps({"t": "d", "d": {"r": number, "a": action, "b": body}}).encode()
        size = bytes([0x80 | len(payload)]) if len(payload) < 126 else b"\xfe" + struct.pack(">H", len(payload))
        self.sock.sendall(b"\x81" + size + b"\0\0\0\0" + payload)
        while True:
            _, length = self._take(2)
            length &= 0x7F
            if length == 126:
                length, = struct.unpack(">H", self._take(2))
            message = json.loads(self._take(length))
            if message.get("t") == "d" and message["d"].get("r") == number:
                return message["d"]["b"]["s"]

    def close(self):
        self.sock.close()


def segment(value):
    return base64.urlsafe_b64encode(json.dumps(value, separators=(",", ":")).encode()).decode().rstrip("=")


def sdk_mock(project, uid):
    """What `createMockUserToken` of the client SDK writes."""
    return ".".join([segment({"alg": "none", "type": "JWT"}),
                     segment({"iss": "https://securetoken.google.com/" + project, "aud": project, "iat": 0, "exp": 3600,
                              "auth_time": 0, "sub": uid, "user_id": uid,
                              "firebase": {"sign_in_provider": "custom", "identities": {}}})]) + "."


def storage_rules_read_the_owner(binary, profile):
    """`firestore.get()` and `firestore.exists()` in Storage rules read the project that owns the bucket."""
    buckets = {MAIN: [MAIN + ".appspot.com"], WORLD: [WORLD + ".appspot.com", "w1-files"]}
    with daemon(binary, profile, only="auth,firestore,storage") as d:
        d.create(buckets=buckets[WORLD])
        d.session(body={"project": "demo-w2", "name": "w2", "buckets": ["demo-w2.appspot.com"]})
        buckets["demo-w2"] = ["demo-w2.appspot.com"]
        for bucket in itertools.chain(*buckets.values()):
            for folder in ("exists", "get"):
                status, data = d.call(d.storage, "POST", f"/v0/b/{bucket}/o?uploadType=media&name={folder}/kept", "x", "owner")
                assert status == 200, (bucket, status, data)
        gate = "/v1/projects/{}/databases/(default)/documents/gate/door"
        for holder in (WORLD, MAIN, None):
            if holder:
                status, data = d.call(d.firestore, "PATCH", gate.format(holder), {"fields": {"open": {"booleanValue": True}}}, "owner")
                assert status == 200, data
            for project, names in buckets.items():
                for bucket, folder in itertools.product(names, ("exists", "get")):
                    base = f"/v0/b/{bucket}/o"
                    kept, made = f"{base}/{folder}%2Fkept", f"{base}/{folder}%2Fmade"
                    # Both listeners that serve Storage.
                    for host in (d.storage, d.firestore):
                        requests = [("POST", f"{base}?uploadType=media&name={folder}/made", "x"), ("GET", kept, None),
                                    ("GET", kept + "?alt=media", None), ("GET", f"{base}?prefix={folder}/", None),
                                    ("PATCH", kept, {"contentType": "text/plain"}), ("DELETE", made, None)]
                        for method, path, body in requests:
                            status, data = d.call(host, method, path, body)
                            assert status in ((200, 204) if project == holder else (403,)), (profile, holder, method, path, status, data)
            if holder:
                assert d.call(d.firestore, "DELETE", gate.format(holder), token="owner")[0] == 200


def sessions_inherit_database_rules(binary, profile):
    """A named session's default instance starts with the rules and indexes of `database.rules.json`."""
    main, world = MAIN + "-default-rtdb", WORLD + "-default-rtdb"

    def protected(d, namespace):
        for method, body in (("PUT", 1), ("GET", None)):
            status, data = d.rtdb(method, "/items/a.json", namespace, body)
            assert status == 401, (profile, namespace, method, status, data)
        status, data = d.rtdb("GET", "/.settings/rules.json", namespace, token="owner")
        assert status == 200 and data == DENY, (namespace, status, data)

    indexed = "&orderBy=" + quote('"rank"') + "&startAt=1"
    with daemon(binary, profile, {"database.rules.json": DENY}, only="database,firestore") as d:
        protected(d, main)
        # The rules a run changes on the default instance are not the startup rules.
        assert d.rtdb("PUT", "/.settings/rules.json", main, OPEN, "owner")[0] == 200
        d.create()
        protected(d, world)
        assert d.rtdb("PUT", "/items/a.json", world, {"rank": 2}, "owner")[0] == 200
        assert d.rtdb("GET", "/items.json", world, token="owner", query=indexed) == (200, {"a": {"rank": 2}})
        d.session(path="/w1/snapshots", body={"name": "base"})
        d.session(path="/w1/snapshots/base:restore")
        protected(d, world)
        d.session(path="/w1/reset")
        protected(d, world)
        # Runtime rules are part of the snapshot. Reset returns to the inherited rules.
        assert d.rtdb("PUT", "/.settings/rules.json", world, OPEN, "owner")[0] == 200
        assert d.rtdb("PUT", "/items/a.json", world, 1)[0] == 200
        d.session(path="/w1/snapshots", body={"name": "open"})
        d.session(path="/w1/snapshots/base:restore")
        protected(d, world)
        d.session(path="/w1/snapshots/open:restore")
        assert d.rtdb("PUT", "/items/a.json", world, 1)[0] == 200
        d.session(path="/w1/reset")
        protected(d, world)
        assert d.rtdb("PUT", "/items/a.json", main, 1)[0] == 200
        d.session("DELETE", "/w1")
        d.create()
        protected(d, world)
        d.session("DELETE", "/w1")
        # Rules loaded for the instance before the session exists are deliberate and win.
        assert d.rtdb("PUT", "/.settings/rules.json", world, OPEN, "owner")[0] == 200
        d.create()
        assert d.rtdb("PUT", "/items/a.json", world, 1)[0] == 200

        d.session(path="/w1/reset")
        protected(d, world)

    with daemon(binary, profile, {"database.rules.json": DENY}, only="database,firestore") as d:
        assert d.rtdb("PUT", "/.settings/rules.json", main, OPEN, "owner")[0] == 200
        d.create()
        # Capture a runtime binding before the first data write. Its text distinguishes
        # restoration from simply dropping the override and falling back to DENY.
        settings = "/.settings/rules.json"
        saved = {"rules": {".read": True, ".write": False}}
        assert d.rtdb("PUT", settings, world, saved, "owner")[0] == 200
        d.session(path="/w1/snapshots", body={"name": "rulesOnly"})
        for operations in itertools.product(("reset", "snapshots/rulesOnly:restore"), repeat=2):
            for operation in operations:
                assert d.rtdb("PUT", settings, world, OPEN, "owner")[0] == 200
                assert d.rtdb("PUT", "/items/a.json", world, 1)[0] == 200
                d.session(path="/w1/" + operation)
                expected = DENY if operation == "reset" else saved
                assert d.rtdb("GET", settings, world, token="owner") == (200, expected)
                assert d.rtdb("PUT", "/items/a.json", world, 2)[0] == 401
                if operation == "reset":
                    assert d.rtdb("GET", "/items/a.json", world)[0] == 401
                else:
                    assert d.rtdb("GET", "/items/a.json", world) == (200, None)
                assert d.rtdb("GET", "/items/a.json", world, token="owner") == (200, None)
                assert d.rtdb("PUT", "/items/a.json", main, 3)[0] == 200

    # An instance that `firebase.json` binds to its own file keeps that file.
    with daemon(binary, profile, {"deny.json": DENY, "open.json": OPEN}, only="database,firestore",
                database=[{"instance": main, "rules": "deny.json"}, {"instance": world, "rules": "open.json"}]) as d:
        d.create()
        protected(d, main)
        assert d.rtdb("PUT", "/items/a.json", world, 1)[0] == 200
    # Without a rules file for the default instance there is nothing to inherit.
    with daemon(binary, profile, {"deny.json": DENY}, only="database,firestore",
                database=[{"instance": "demo-other", "rules": "deny.json"}]) as d:
        d.create()
        assert d.rtdb("PUT", "/items/a.json", world, 1)[0] == 200


def database_rules_reload(binary, profile):
    main = MAIN + "-default-rtdb"
    other = "demo-other"
    bindings = [{"instance": main, "rules": "main.json"}, {"instance": other, "rules": "other.json"}]
    with daemon(binary, profile, {"main.json": OPEN, "other.json": OPEN}, database=bindings, only="database,firestore") as d:
        d.session(path="/default/snapshots", body={"name": "initial"})
        for name, ns in (("other.json", other), ("main.json", main)):
            path = d.log.parent / name
            assert d.rtdb("GET", "/a.json", ns)[0] == 200
            for source, marker in ((json.dumps(DENY), "rules reloaded"), ("{", "rules reload failed")):
                offset = len(d.log.read_text())
                path.write_text(source)
                deadline = time.monotonic() + 10
                while "Realtime Database " + marker not in d.log.read_text()[offset:]:
                    assert time.monotonic() < deadline, d.log.read_text()
                    time.sleep(0.05)
                assert d.rtdb("GET", "/a.json", ns)[0] == 401
        # A saved file version can be restored without changing the baseline used by reset.
        d.session(path="/default/snapshots/initial:restore")
        assert d.rtdb("GET", "/a.json", main)[0] == 200
        d.session(path="/default/reset")
        assert d.rtdb("GET", "/a.json", main)[0] == 401
        d.create()
        assert d.rtdb("GET", "/a.json", WORLD + "-default-rtdb")[0] == 401


def database_accounts_follow_the_session(binary, profile, signing, cross):
    """Every kind of token on every spelling of an instance, over REST and WebSocket."""
    signs = signing == "session-rsa"
    config = {"auth": {"idTokenSigning": signing, "allowCrossProjectIdTokens": cross}}
    with daemon(binary, profile, {"database.rules.json": OWN}, config, only="auth,database,firestore") as d:
        namespaces = {MAIN + "-default-rtdb": MAIN, WORLD + "-default-rtdb": WORLD, WORLD: WORLD}
        for namespace in namespaces:
            assert d.rtdb("PUT", "/.settings/rules.json", namespace, OWN, "owner")[0] == 200
        tokens = {}
        for project, key in ((MAIN, "key-main"), (WORLD, "key-w1")):
            # Once a session exists, only registered keys sign anyone up.
            if project == WORLD:
                d.create(apiKeys=[key])
            status, data = d.call(d.firestore, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=" + key,
                                  {"returnSecureToken": True})
            assert status == 200, data
            tokens[project, "account"] = data["localId"], data["idToken"]
            tokens[project, "mock"] = "mock-user", sdk_mock(project, "mock-user")

        def answer(namespace, owner, issuer, kind):
            if kind == "mock":
                # The emulator profile also reads the daemon's mock users on a bare instance, when that is asked for.
                asked = profile == "emulator" and cross and namespace == WORLD and issuer == MAIN
                return 200 if not signs and (issuer == owner or asked) else 401
            if issuer == owner or cross:
                return 200
            # Strict tells a good token of another project of this daemon from one that names nobody.
            return 403 if profile == "strict" else 401

        def check(expected=answer):
            for (namespace, owner), ((issuer, kind), (uid, token)) in itertools.product(namespaces.items(), tokens.items()):
                case = (profile, signing, cross, namespace, issuer, kind)
                status = expected(namespace, owner, issuer, kind)
                want = status == 200
                for child, refused in ((uid, status), ("someone-else", 401 if want else status)):
                    actual, data = d.rtdb("PUT", f"/{child}.json", namespace, 1, query="&auth=" + token)
                    assert actual == refused, (case, child, actual, data)
                ws = Socket(d.database, namespace)
                try:
                    assert ws.alive
                    assert (ws.ask(1, "auth", {"cred": token}) == "ok") == want, case
                    assert (ws.ask(2, "p", {"p": "/" + uid, "d": 2}) == "ok") == want, case
                    assert ws.ask(3, "p", {"p": "/someone-else", "d": 2}) == "permission_denied", case
                finally:
                    ws.close()

        check()
        if profile == "strict":
            # Disabling the session's account refuses its token, while the default project's account goes on.
            uid = tokens[WORLD, "account"][0]
            status, data = d.call(d.firestore, "POST", f"/identitytoolkit.googleapis.com/v1/projects/{WORLD}/accounts:update",
                                  {"localId": uid, "disableUser": True}, "owner")
            assert status == 200, data
            check(lambda namespace, owner, issuer, kind:
                  401 if (issuer, kind) == (WORLD, "account") else answer(namespace, owner, issuer, kind))


def database_connections(binary, configured, opened, refused):
    """The port holds `opened` WebSockets, refuses the next ones, and says so once."""
    config = {} if configured is None else {"daemon": {"maxConnections": configured}}
    with daemon(binary, "strict", {"database.rules.json": OPEN}, config, only="database,firestore") as d:
        namespace, sockets = MAIN + "-default-rtdb", []
        try:
            for index in range(opened):
                sockets.append(Socket(d.database, namespace))
                assert sockets[-1].alive, (configured, "refused WebSocket", index + 1)
            for index in (0, opened - 1):
                assert sockets[index].ask(1, "p", {"p": f"/s{index}", "d": index}) == "ok"
            if not refused:
                assert d.rtdb("GET", "/s0.json", namespace)[0] == 200
                assert "the port holds its limit" not in d.log.read_text()
                return
            for _ in range(refused):
                extra = Socket(d.database, namespace)
                extra.close()
                assert not extra.alive, configured
            # The other ports have their own quota.
            assert d.call(d.firestore, "GET", "/")[0] == 200
            deadline = time.monotonic() + 5
            note = f"warning: database: the port holds its limit of {opened} connections and refused 1 more"
            while note not in d.log.read_text() and time.monotonic() < deadline:
                time.sleep(.02)
            log = d.log.read_text()
            assert log.count(note) == 1 and log.count("the port holds its limit") == 1, log
            assert "daemon.maxConnections" in log
            # A client that leaves makes room.
            sockets.pop().close()
            deadline = time.monotonic() + 5
            while True:
                again = Socket(d.database, namespace)
                sockets.append(again)
                if again.alive or time.monotonic() >= deadline:
                    break
                time.sleep(.02)
            assert again.alive
        finally:
            for ws in sockets:
                ws.close()


def auth_certificates(binary, signing):
    with daemon(binary, config={"auth": {"idTokenSigning": signing}}, only="auth") as d:
        addr = d.env["FIREBASE_AUTH_EMULATOR_HOST"]
        url = d.env.get("FIREEMU_AUTH_JWKS_URL")
        path = "/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com"
        conn = http.client.HTTPConnection(addr, timeout=10)
        try:
            conn.request("GET", path)
            reply = conn.getresponse()
            assert reply.getheader("Content-Type") == "application/json"
            assert reply.getheader("Cache-Control") == "public, max-age=3600"
            status, certs = reply.status, json.loads(reply.read())
        finally:
            conn.close()
        assert status == 200, (status, certs)
        if signing == "unsigned-emulator":
            assert url is None and certs == {}
            return
        assert d.call(addr, "GET", "/identitytoolkit/v3/relyingparty/publicKeys") == (200, certs)
        assert url == "http://" + addr + "/v1/jwks"
        status, keys = d.call(addr, "GET", "/v1/jwks")
        assert status == 200
        kid, = certs
        assert any(key["kid"] == kid for key in keys["keys"])
        status, data = d.call(addr, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=fake",
                              {"returnSecureToken": True})
        assert status == 200, data
        message, signature = data["idToken"].rsplit(".", 1)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cert = root / "cert.pem"
            cert.write_text(certs[kid])
            subprocess.run(["openssl", "verify", "-check_ss_sig", "-CAfile", cert, cert], check=True)
            public = subprocess.check_output(["openssl", "x509", "-in", cert, "-pubkey", "-noout"])
            (root / "public").write_bytes(public)
            (root / "sig").write_bytes(base64.urlsafe_b64decode(signature + "=="))
            subprocess.run(["openssl", "dgst", "-sha256", "-verify", "public", "-signature", "sig"],
                           cwd=root, input=message.encode(), check=True)


def shared_auth_keys(binary):
    config = {"auth": {"idTokenSigning": "session-rsa"}, "appCheck": {"enabled": True}}
    with daemon(binary, config=config, only="firestore,appcheck") as d:
        assert "FIREBASE_AUTH_EMULATOR_HOST" not in d.env
        assert d.env["FIREEMU_AUTH_JWKS_URL"] == "http://" + d.control + "/v1/jwks"
        status, shared = d.call(d.control, "GET", "/v1/jwks")
        assert status == 200
        status, app = d.call(d.control, "GET", "/v1beta/jwks")
        assert status == 200 and len(app["keys"]) == 1
        assert len(shared["keys"]) == 2 and app["keys"][0] in shared["keys"]


def scenarios():
    yield shared_auth_keys,
    for signing in ("unsigned-emulator", "session-rsa"):
        yield auth_certificates, signing
    for profile in ("strict", "emulator"):
        yield storage_rules_read_the_owner, profile
        yield sessions_inherit_database_rules, profile
        yield database_rules_reload, profile
        for signing, cross in itertools.product(("unsigned-emulator", "session-rsa"), (False, True)):
            yield database_accounts_follow_the_session, profile, signing, cross
    yield database_connections, None, 320, 0
    yield database_connections, 300, 300, 3
    yield database_connections, 5, 5, 3


def run_all(binary):
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft < 2048:
        resource.setrlimit(resource.RLIMIT_NOFILE, (2048 if hard == resource.RLIM_INFINITY else min(2048, hard), hard))
    failures = []
    with ThreadPoolExecutor(4) as pool:
        cases = [(scenario, args, pool.submit(scenario, binary, *args)) for scenario, *args in scenarios()]
        for scenario, args, future in cases:
            error = future.exception()
            print(scenario.__name__, *args, "OK" if error is None else f"FAILED {type(error).__name__}: {str(error)[:400]}")
            if error is not None:
                failures.append(error)
    if failures:
        raise failures[0]
