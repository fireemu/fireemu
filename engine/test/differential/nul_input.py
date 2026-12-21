#!/usr/bin/env python3
"""A U+0000, another control character, or a CR LF, wherever something outside reaches the daemon: no crash, no value that
counts as the one before the NUL, no header or output line of the sender's making. The status of every answer is compared
with the reference; `known` holds the answers that differ, with the reason.

    python3 -B nul_input.py build/femu_cli REFERENCE [node_modules]

With a sanitizer build as the first argument, its reports fail the run too. `--print` shows every answer."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse

import firestore_webchannel_document as webchannel
import nul_input_cases as cases
import rtdb_ws

ROOT = Path(__file__).resolve().parents[2]
DATABASE = cases.DATABASE
OWNER = ((b"authorization", b"Bearer owner"),)
ALL = "auth,firestore,storage,pubsub,database,functions,hosting,tasks,eventarc,appcheck"
BAD_LOG = re.compile(r"^(?:FORGED|forged|.*(?:Sanitizer|runtime error:))", re.M)



def known():
    """name: (status here, status of the reference, why). A status of None is an answer that did not come."""
    admin = f"firestore POST /v1/{DATABASE}"
    query = {"structuredQuery": {"from": [{"collectionId": "items"}]}}
    out = {"rtdb: callback": (400, 200, "the reference writes the NUL into the script"),
           "storage GET /demo-nul.appspot.com%00x?uploads ": (403, 501, "the XML API names the bucket before the subresource"),
           admin + f"/documents:batchGet {{'documents': ['{DATABASE}\\x00/documents/items/x']}}": (400, 404, "refused as a name, not looked up"),
           admin + f"%00/documents:runQuery {query}": (400, 404, "refused as a path, not looked up"),
           admin + "%00x/documents:listCollectionIds {}": (400, 404, "refused as a path, not looked up"),
           "grpc adm export NUL": (3, 13, "the argument is the caller's fault"),
           "function badhead": (502, None, "the reference waits for a worker that sent a malformed head")}
    for prefix, ids in (("e", ["items\0z", "items"]), ("e\0z", ["items"])):
        body = {"outputUriPrefix": "gs://demo-nul.appspot.com/" + prefix, "collectionIds": ids}
        out[admin + f":exportDocuments {body}"] = (400, 500, "the argument is the caller's fault")
    for email in ("z@example.com\nFORGED", "\"a\nFORGED\"@example.com"):
        out[f"email {email!r}"] = (400, 200, "the reference prints the line feed to its output")
    for path, status in (("/a.html%00", 404), ("/a%00.html", 404), ("/a.html%00x", 404), ("/r/b%00c", 301), ("/fn/x%00y", 200), ("/..%00/a.html", 404)):
        out["hosting " + path] = (400, status, "a NUL in a path is a malformed URL")
    for root in ("/sto", "/dow", "/v0"):
        for name in ("NUL first %s %%00%%0A", "NUL first %s aaaaaa", "CR first %s %%0D%%0A"):
            out["storage: " + name % root] = (400, 404, "a line feed or a long name does not hide the NUL; not observed in production")
    for name in ("restore", "snapshot delete"):
        out[f"control {name} NUL"] = (400, 404, "refused as a name, not looked up")
    return out


KNOWN = known()


def send(port, method, path, body=None, headers=()):
    raw = body if isinstance(body, bytes) else b"" if body is None else json.dumps(body).encode()
    names = [h[0].lower() for h in headers]
    head = method.encode() + b" " + (path if isinstance(path, bytes) else path.encode())
    head += b" HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\nContent-Length: %d\r\n" % (port, len(raw))
    if b"content-type" not in names:
        head += b"Content-Type: application/json\r\n"
    if b"authorization" not in names:
        head += b"Authorization: Bearer owner\r\n"
    for name, value in headers:
        if value or name != b"authorization":
            head += name + b": " + value + b"\r\n"
    out = b""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=15) as client:
            client.sendall(head + b"\r\n" + raw)
            while data := client.recv(65536):
                out += data
    except OSError:
        pass
    top, _, rest = out.partition(b"\r\n\r\n")
    lines = top.decode("latin1").split("\r\n")
    words = lines[0].split()
    return int(words[1]) if len(words) > 1 else None, lines[1:], rest


def grpc(port, path, message, headers):
    done = subprocess.run(
        ["curl", "-sS", "--max-time", "8", "--http2-prior-knowledge", "-D", "-", "-o", os.devnull, "-H", "content-type: application/grpc",
         "-H", "te: trailers", *headers, "--data-binary", "@-", f"http://127.0.0.1:{port}/{path}"],
        input=struct.pack(">BI", 0, len(message)) + message, capture_output=True, check=False).stdout.decode("latin1")
    status = re.search(r"^grpc-status: *(\d+)", done, re.M | re.I)
    text = re.search(r"^grpc-message: *(.*)", done, re.M | re.I)
    return int(status[1]) if status else None, [], (text[1].strip() if text else "").encode()


class Daemon:
    def __init__(self, binary, home, reference, only, firebase=None, extra=(), modules=None, profile=None):
        self.home = home
        self.log_path = home / "log"
        (home / "fireemu.json").write_text(json.dumps({"schemaVersion": 1, **({"profile": profile} if profile else {})}))
        args = [str(binary), "up", "--project", cases.PROJECT, "--config", str(home / "fireemu.json"), "--only", only,
                "--ready-file", str(home / "ready"), "--hub-port", "auto", "--ui-port", "auto", *map(str, extra)]
        for product in ("http", "firestore", "storage", "pubsub", "database", "functions", "tasks", "eventarc", "hosting", "logging"):
            args += [f"--{product}-port", "0"]
        env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:abort_on_error=1", UBSAN_OPTIONS="print_stacktrace=1", TMPDIR=str(home))
        if firebase is not None:
            (home / "firebase.json").write_text(json.dumps(firebase))
            args += ["--firebase-json", str(home / "firebase.json")]
        if modules:
            if not reference:
                args += ["--runner-script", str(ROOT / "tools/runner-node/femu_runner.mjs")]
            env.setdefault("FIREEMU_RUNNER_NODE", str(Path(modules).parents[1] / "tools/runner-node/index.mjs"))
        with open(self.log_path, "wb") as log:
            self.child = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=env, cwd=home)
        ready, end = home / "ready", time.monotonic() + 60
        while self.child.poll() is None and not (ready.exists() and ready.stat().st_size) and time.monotonic() < end:
            time.sleep(0.03)
        self.up = self.child.poll() is None and ready.exists()
        self.ready = json.loads(ready.read_text()) if self.up else {}
        self.env = self.ready.get("environment", {})
        self.token = ((b"authorization", b"Bearer " + self.env.get("FIREEMU_CONTROL_TOKEN", "").encode()),)

    def port(self, name):
        return int(self.env[name].rstrip("/").rsplit(":", 1)[1].split("/")[0])

    def log(self):
        return self.log_path.read_text(errors="replace")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        if self.child.poll() is None:
            self.child.terminate()
        try:
            self.child.wait(20)
        except subprocess.TimeoutExpired:
            self.child.kill()
            self.child.wait()


PORTS = {"auth": "FIREBASE_AUTH_EMULATOR_HOST", "firestore": "FIRESTORE_EMULATOR_HOST", "storage": "FIREBASE_STORAGE_EMULATOR_HOST",
         "pubsub": "PUBSUB_EMULATOR_HOST", "rtdb": "FIREBASE_DATABASE_EMULATOR_HOST"}


def service_answers(daemon):
    """Firestore, Auth, Storage, Pub/Sub and RTDB over REST, the streams, and the values the daemon prints."""
    out = {}
    for service, rows in cases.rest_rows():
        for name, *row in rows:
            if service == "pubsub":
                row = [*row[:2], row[2] if len(row) > 2 else None, ((b"authorization", b""),)]
            out[f"{service}: {name}"] = send(daemon.port(PORTS[service]), *row)
    for service, *row in cases.resource_rows():
        out[f"{service} {row[0]} {row[1]} {row[2] if len(row) > 2 else ''}"] = send(daemon.port(PORTS[service]), *row)
    for name, *row in cases.log_rows():
        out[name] = send(daemon.port(PORTS["auth"]), *row)
    out.update(websocket_answers(daemon))
    out.update(channel_answers(daemon))
    return out


def websocket_answers(daemon):
    namespace = "demo-nul-default-rtdb"
    rtdb_ws.PROJECT = namespace
    address = daemon.env[PORTS["rtdb"]]
    rows = [("p", {"p": "/a", "d": "v"}), ("p", {"p": "/a\0b", "d": "w"}), ("p", {"p": "/c\n", "d": "w"}), ("p", {"p": "/s", "d": "x\0y"}),
            ("p", {"p": "/k", "d": {"k\0z": 1}}), ("q", {"p": "/a", "h": ""}), ("q", {"p": "/a\0b", "h": ""}), ("g", {"p": "/a\0", "q": {}}),
            ("q", {"p": "/", "h": "", "q": {"i": "a\0b", "sp": "x"}, "t": 1}), ("m", {"p": "/a\0", "d": {"x": 1}}), ("auth", {"cred": "owner\0x"}),
            ("gauth", {"cred": "owner\0x"}), ("o", {"p": "/a\0", "d": 1}), ("s", {"c": {"sdk\0x": 1}}), ("p\0x", {"p": "/a", "d": "z"})]
    out = {}
    for action, body in rows:
        with rtdb_ws.connect(address) as (client, _):
            client.sock.settimeout(1.5)
            client.send(json.dumps({"t": "d", "d": {"r": 17, "a": action, "b": body}}))
            got = []
            try:
                while not got or got[-1].get("t") == "d" and "r" not in got[-1]["d"]:
                    got.append(client.receive())
            except OSError:
                got.append({"t": "none"})
        last = got[-1]
        status = last["d"]["b"]["s"] if last["t"] == "d" else last["t"]
        out[f"ws {action!r} {body!r}"] = (status, [], json.dumps(got).encode())
    key = ((b"sec-websocket-key", b"dGhlIHNhbXBsZSBub25jZQ=="), (b"upgrade", b"websocket"), (b"sec-websocket-version", b"13"))
    port = daemon.port(PORTS["rtdb"])
    out["ws namespace NUL"] = send(port, "GET", f"/.ws?v=5&ns={namespace}%00x", None, key)
    out["lp namespace NUL"] = send(port, "GET", f"/.lp?start=t&ser=1&cb=1&v=5&ns={namespace}%00")
    state = send(port, "GET", f"/.json?ns={namespace}")
    out["ws state"] = state
    assert json.loads(dechunk(state)) == {"a": "v", "s": "x\0y"}, state
    return out


def dechunk(answer):
    _, headers, body = answer
    if not any(h.lower().replace(" ", "") == "transfer-encoding:chunked" for h in headers):
        return body
    out = b""
    while body:
        size, _, body = body.partition(b"\r\n")
        out, body = out + body[:int(size, 16)], body[int(size, 16) + 2:]
    return out


def channel_answers(daemon):
    """Firestore Listen over WebChannel. The status is the kind of each message."""
    address = daemon.env[PORTS["firestore"]]
    document, parent = DATABASE + "/documents/items/wc", DATABASE + "/documents"
    send(daemon.port(PORTS["firestore"]), "PATCH", "/v1/" + document, {"fields": {"a": {"stringValue": "v\0w"}}})

    def query(collection="items", at=parent, path="a", value="v"):
        where = {"fieldFilter": {"field": {"fieldPath": path}, "op": "EQUAL", "value": {"stringValue": value}}}
        return {"query": {"parent": at, "structuredQuery": {"from": [{"collectionId": collection}], "where": where}}}

    one = {"documents": {"documents": [document]}}
    out = {}
    for name, database, target in (
            ("document", DATABASE, one), ("document NUL", DATABASE, {"documents": {"documents": [document + "\0z"]}}),
            ("collection NUL", DATABASE, query(collection="items\0")), ("parent NUL", DATABASE, query(at=parent + "\0")),
            ("field NUL", DATABASE, query(path="a\0b")), ("value NUL", DATABASE, query(value="v\0w")), ("value cut", DATABASE, query()),
            ("database NUL", DATABASE + "\0z", one), ("token NUL", DATABASE, {**one, "resumeToken": "AAAA\0"})):
        stream = webchannel.Subscription(address, {"database": database, "addTarget": {"targetId": 2, **target}}, database=database)
        got = stream.poll()
        kinds = [m["error"]["status"] if "error" in m else m.get("targetChange", {}).get("targetChangeType", "document" if "documentChange" in m else "") for m in got]
        out["channel " + name] = ("/".join(k for k in kinds if k), [], json.dumps(got).encode())
    return out


def product_answers(daemon):
    """gRPC, Functions, Cloud Tasks, Hosting, the Control API, the Hub and the UI."""
    out = {}
    auth, fs, st = (daemon.port(PORTS[k]) for k in ("auth", "firestore", "storage"))
    for name, service, path, message in cases.grpc_rows():
        out[name] = grpc(daemon.port(PORTS[service]), path, message, ["-H", "authorization: Bearer owner"] if service == "firestore" else [])

    def ask(name, port, *row):
        out[name] = send(port, *row)

    functions, base = daemon.port("FIREEMU_FUNCTIONS_HOST"), "/demo-nul/us-central1/"
    for path in ("echo", "echo%00", "echo%00x", "ech%6f", "echo/a%00b", "echo?a=%00b", "echo?h=a%00b", "echo?h=a%0d%0aX-Inj:1", "badhead", "call%00", "task%00"):
        ask("function " + path, functions, "GET", base + path)
    ask("function region NUL", functions, "GET", "/demo-nul/us-central1%00/echo")
    ask("function project NUL", functions, "GET", "/demo-nul%00/us-central1/echo")
    ask("callable", functions, "POST", base + "call", {"data": "a\0b"})
    ask("callable token", functions, "POST", base + "call", {"data": 1}, ((b"authorization", b"Bearer a.b.c"),))
    ask("callable raw NUL", functions, "POST", base + "call", b'{"data":"a\0b"}')

    tasks, queues = daemon.port("CLOUD_TASKS_EMULATOR_HOST"), "/projects/demo-nul/locations/us-central1/queues/"
    target = f"http://127.0.0.1:{functions}{base}task"

    def task(url=target, **more):
        return {"task": {"httpRequest": {"url": url, "body": "eyJkYXRhIjoxfQ==", **more.pop("http", {})}, **more}}

    for prefix in ("", "/v2"):
        ask("task" + prefix, tasks, "POST", prefix + queues + "task/tasks", task())
        ask("task queue NUL" + prefix, tasks, "POST", prefix + queues + "task%00/tasks", task())
        ask("task name NUL" + prefix, tasks, "POST", prefix + queues + "task/tasks", task(name=queues[1:] + "task/tasks/a\0b"))
    ask("task url NUL", tasks, "POST", queues + "task/tasks", task(target + "\0x", http={"headers": {"X-A": "a\r\nX-Inj: 1", "X-B\0": "1"}}))
    ask("task delete NUL", tasks, "DELETE", queues + "task/tasks/a%00")

    hosting = urllib.parse.urlsplit(daemon.ready["hostingUrl"]).port
    for path in ("/a.html", "/a.html%00", "/a%00.html", "/a.html%00x", "/r/b%0d%0aX-Inj:%201", "/r/b%00c", "/r/q", "/rc",
                 "/fn/x", "/fn/x%00y", "/i18n/fr/a.html%01", "/zz%01", "/..%00/a.html"):
        ask("hosting " + path, hosting, "GET", path)
    for name, value in (("cookie", b"firebase-language-override=fr"), ("cookie", b"firebase-language-override=fr%00"), ("accept-language", b"fr\0")):
        ask(f"hosting {name} {value!r}", hosting, "GET", "/a.html", None, ((name.encode(), value),))

    sessions = "/v1/sessions"
    default = sessions + "/default"

    def control(name, *row):
        ask("control " + name, auth, *row, *([None] if len(row) == 2 else []), daemon.token)

    control("session", "POST", sessions, {"name": "one", "project": "demo-one"})
    control("session NUL", "POST", sessions, {"name": "one\0x", "project": "demo-two"})
    control("session project NUL", "POST", sessions, {"name": "two", "project": "demo-one\0x"})
    control("get NUL", "GET", sessions + "/one%00")
    control("delete NUL", "DELETE", sessions + "/one%00x")
    control("get", "GET", sessions + "/one")
    control("snapshot", "POST", default + "/snapshots", {"name": "s1"})
    control("snapshot NUL", "POST", default + "/snapshots", {"name": "s1\0x"})
    control("restore NUL", "POST", default + "/snapshots/s1%00:restore", {})
    control("snapshot delete NUL", "DELETE", default + "/snapshots/s1%00")
    control("clock NUL", "POST", default + "/clock:set", {"time": "2026-01-01T00:00:00Z\0x"})
    control("advance NUL", "POST", default + "/clock:advance", {"duration": "10s\0x"})
    control("preview NUL", "POST", default + "/clock:preview", {"schedule": "* * * * *\0x"})

    def fault(operation="firestore.commit", code="ABORTED"):
        return {"rules": [{"match": {"operation": operation}, "action": {"type": "returnError", "code": code}}]}

    control("fault operation NUL", "PUT", default + "/faultPlan", fault(operation="firestore.commit\0x"))
    control("fault code NUL", "PUT", default + "/faultPlan", fault(code="ABORTED\0x"))
    ask("faulted commit", fs, "POST", f"/v1/{DATABASE}/documents:commit", {"writes": []})
    control("fault clear", "PUT", default + "/faultPlan", {"rules": []})
    control("rules NUL", "PUT", "/v1/rules", {"source": "rules_version='2';\0service"})
    control("storage rules NUL", "PUT", "/v1/storage/rules", {"source": "rules_version='2';\0service"})
    control("pubsub NUL", "GET", default + "/pubsub%00")
    control("limits NUL", "GET", "/v1/limits%00")

    hub = daemon.port("FIREBASE_EMULATOR_HUB")
    for path in ("/nonexistent-dir/a\0b", "/\0b", "/nonexistent-dir/a\r\nb"):
        ask(f"hub export {path!r}", hub, "POST", "/_admin/export", {"path": path}, daemon.token)
    ask("hub emulators NUL", hub, "GET", "/emulators%00", None, daemon.token)

    ui = urllib.parse.urlsplit(daemon.ready["uiUrl"]).port
    data = "database/data?session=default&project=demo-nul&namespace=demo-nul-default-rtdb"
    for path in ("config", "database/instances?session=default&project=demo-nul", "database/instances?session=default%00&project=demo-nul",
                 data + "%00x&path=/a", data + "&path=/a%00b", "pubsub/v1/projects/demo-nul/topics/topic1%00", f"firestore/v1/{DATABASE}/documents/items/x%00",
                 f"firestore/v1/{DATABASE}/documents/items/x", "storage/storage/v1/b/demo-nul.appspot.com/o/f%00?project=demo-nul%00", "auth/accounts%00",
                 "control/sessions/default%00", "functions"):
        ask("ui " + path, ui, "GET", "/ui/api/" + path, None, daemon.token)
    for name in ("echo", "echo%00x"):
        ask("ui invoke " + name, ui, "POST", f"/ui/api/functions/{name}:invoke", {"data": 1, "method": "GET", "path": "/a\0b", "headers": {"x-a": "b\r\nX-Inj: 1"}}, daemon.token)
    ask("ui enqueue", ui, "POST", "/ui/api/functions/task:enqueue", {"data": "a\0b"}, daemon.token)

    for name, value in (("t1", {"a\0b": {"stringValue": "1"}}), ("t2", {"a": {"stringValue": "1\0b"}})):
        ask("document event " + name, fs, "PATCH", f"/v1/{DATABASE}/documents/items/{name}", {"fields": value})
    upload = ((b"content-type", b"text/plain"),)
    ask("object event", st, "POST", "/upload" + cases.BUCKET + "/o?uploadType=media&name=o1", b"x", upload)
    ask("object event bucket NUL", st, "POST", "/upload" + cases.BUCKET + "%00z/o?uploadType=media&name=o2", b"x", upload)
    wanted, end = {"t2", "o1", "msg", "task"}, time.monotonic() + 15
    seen = None
    while time.monotonic() < end:
        answer = send(functions, "GET", base + "seen")
        seen = json.loads(dechunk(answer))
        if wanted <= {e[1] if e[0] in ("doc", "obj") else e[0] for e in seen}:
            break
        time.sleep(0.2)
    out["events seen"] = answer
    documents = {e[1]: e[2] for e in seen if e[0] == "doc"}
    # What a function receives is whole, and the object of the bucket with the NUL is no event of this bucket.
    assert documents == {"x": {"a": "v"}, "t2": {"a": "1\0b"}} and ["task", "a\0b"] in seen, seen
    assert ["obj", "o1"] in seen and ["obj", "o2"] not in seen, seen
    control("alive", "GET", default)
    return out


def remote_config_answers(daemon):
    """Templates whose texts end at a NUL in a C string: the zone `UTC` and a name that another has too."""
    out = {}
    headers = daemon.token + ((b"if-match", b"*"), (b"content-type", b"application/json"))

    def put(name, template):
        out["remote config " + name] = send(daemon.port("FIREBASE_AUTH_EMULATOR_HOST"), "PUT", f"/v1/projects/{cases.PROJECT}/remoteConfig?validateOnly=true",
                                            template, headers)

    for tail in ("", "\0x"):
        for name, expression in (("zone", f"dateTime < dateTime('2026-01-01T00:00:00', 'UTC{tail}')"), ("country", f"device.country in ['JP{tail}']"),
                                 ("regex", f"app.version.matches(['1{tail}'])")):
            put(f"{name}{tail!r}", {"conditions": [{"name": "c", "expression": expression}]})
        put(f"names{tail!r}", {"conditions": [{"name": "c" + tail, "expression": "percent <= 10"}, {"name": "d", "expression": "percent <= 10"}]})
        put(f"parameter{tail!r}", {"parameters": {"a" + tail: {"defaultValue": {"value": "v"}}}})
        put(f"value{tail!r}", {"parameters": {"a": {"defaultValue": {"value": "v" + tail}}}})
        put(f"group{tail!r}", {"parameterGroups": {"g" + tail: {"parameters": {"a": {"defaultValue": {"value": "v"}}}}}})
    return out


def observe(binary, reference, modules):
    out, logs = {}, []
    for collect, only, firebase in ((service_answers, "auth,firestore,storage,pubsub,database,appcheck", None), (remote_config_answers, "auth", None),
                                    (product_answers, ALL, cases.FIREBASE_JSON)):
        if collect is product_answers and not modules:
            continue
        with tempfile.TemporaryDirectory(prefix="nul-") as directory:
            home = Path(directory).resolve()
            if firebase is not None:
                write_project(home, modules)
            with Daemon(binary, home, reference, only, firebase, modules=modules if firebase else None,
                        profile="strict" if collect is remote_config_answers else None) as daemon:
                assert daemon.up, daemon.log()[-3000:]
                out.update(collect(daemon))
                assert daemon.child.poll() is None, daemon.log()[-3000:]
            logs.append(daemon.log())
    return out, "\n".join(logs)


def write_project(home, modules, source=cases.FUNCTIONS, files=()):
    (home / "functions").mkdir()
    (home / "functions/node_modules").symlink_to(modules)
    (home / "functions/index.js").write_text(source)
    (home / "functions/package.json").write_text('{"name":"x","main":"index.js","engines":{"node":"22"}}')
    (home / "pub/i18n/fr").mkdir(parents=True)
    for name in ("a.html", "index.html", "404.html", "i18n/fr/a.html"):
        (home / "pub" / name).write_text(name)
    for name, data in files:
        (home / "functions" / name).write_bytes(data)


def check_environment_files(binary, modules):
    """A dotenv or secrets file with a NUL is refused; a text that only looks like one is kept."""
    source = ('const {onRequest}=require("firebase-functions/v2/https");'
              'exports.echo=onRequest((q,r)=>r.json({A:process.env.AAA,B:process.env.BBB}));')
    rows = [(name, data, want) for name in (".env", ".env.demo-nul", ".env.local") for data, want in (
        (b"AAA=v\nBBB=w\n", {"A": "v", "B": "w"}), (b"AAA=v\0x\nBBB=w\n", None), (b"AAA\0x=v\nBBB=w\n", None), (b'AAA="v\0x"\nBBB=w\n', None))]
    rows += [(".secret.local", b"AAA=v\n", {}), (".secret.local", b"AAA=v\0x\n", None)]
    rows += [(".env", b'AAA="v\\0x"\n', {"A": "v\\0x"})]

    def check(row):
        name, data, want = row
        with tempfile.TemporaryDirectory(prefix="nul-env-") as directory:
            home = Path(directory).resolve()
            write_project(home, modules, source, [(name, data)])
            with Daemon(binary, home, False, "functions", {"functions": {"source": "functions"}}, modules=modules) as daemon:
                if want is None:
                    assert not daemon.up and "NUL" in daemon.log(), (row, daemon.log()[-1000:])
                else:
                    assert daemon.up, (row, daemon.log()[-1000:])
                    got = json.loads(dechunk(send(daemon.port("FIREEMU_FUNCTIONS_HOST"), "GET", "/demo-nul/us-central1/echo")))
                    assert got == want, (row, got)
            assert not BAD_LOG.search(daemon.log()), daemon.log()

    with ThreadPoolExecutor(4) as pool:
        return len(list(pool.map(check, rows)))


def leaves(root, schema, path, make, depth=0):
    """(path, function that puts a value at the path, a value the schema takes) of every text setting."""
    while "$ref" in schema:
        at = root
        for key in schema["$ref"].lstrip("#/").split("/"):
            at = at[key]
        schema = at
    if depth > 14:
        return
    for key in ("oneOf", "anyOf", "allOf"):
        for part in schema.get(key, []):
            yield from leaves(root, part, path, make, depth + 1)
    kinds = schema.get("type") if isinstance(schema.get("type"), list) else [schema.get("type")]
    plain = schema.get("const") or (schema.get("enum") or schema.get("examples") or [schema.get("default")])[0]
    if "string" in kinds or isinstance(plain, str):
        yield path, make, plain if isinstance(plain, str) and plain else "abc1"

    def member(key):
        def put(value):
            out = {name: filler(root, schema.get("properties", {}).get(name, {})) for name in schema.get("required", []) if name != key}
            out[key] = value
            return make(out)
        return put

    for key, part in schema.get("properties", {}).items():
        yield from leaves(root, part, f"{path}.{key}", member(key), depth + 1)
    other = schema.get("additionalProperties")
    if isinstance(other, dict):
        yield from leaves(root, other, path + ".*", member("abc1"), depth + 1)
        yield path + ".<key>", lambda key: make({key: filler(root, other)}), "abc1"
    if isinstance(schema.get("items"), dict):
        yield from leaves(root, schema["items"], path + "[]", lambda value: make([value]), depth + 1)


def filler(root, schema):
    while "$ref" in schema:
        at = root
        for key in schema["$ref"].lstrip("#/").split("/"):
            at = at[key]
        schema = at
    if "const" in schema or "enum" in schema:
        return schema.get("const") or schema["enum"][0]
    for key in ("oneOf", "anyOf"):
        if key in schema:
            return filler(root, schema[key][0])
    kind = schema.get("type")
    kind = kind[0] if isinstance(kind, list) else kind
    if kind == "object":
        return {name: filler(root, schema["properties"].get(name, {})) for name in schema.get("required", [])}
    return {"integer": 1, "number": 1, "boolean": True, "array": []}.get(kind, "abc1")


def check_settings(binary, reference, repository):
    """Every text setting of fireemu.json and firebase.json, with a NUL or a line of its own behind a valid value: a NUL is
    refused wherever it stands, what the reference refuses is refused, and no output line starts with the forged one."""
    jobs = []
    for file, schema, base in (("fireemu.json", "fireemu.schema.json", {"schemaVersion": 1}), ("firebase.json", "firebase-json.schema.json", {})):
        root = json.loads((repository / "spec/config" / schema).read_text())
        seen = set()
        for path, make, value in leaves(root, root, "", lambda v: v):
            if (path, value) in seen:
                continue
            seen.add((path, value))
            for tail in ("\0x", "\0", "\nFORGED: x"):
                document = make(value + tail)
                jobs.append((file, path, tail, {**base, **document} if isinstance(document, dict) else document))

    def check(job):
        file, path, tail, document = job
        with tempfile.TemporaryDirectory(prefix="nul-config-") as directory:
            home = Path(directory)
            (home / "fireemu.json").write_text('{"schemaVersion":1}')
            (home / file).write_text(json.dumps(document))
            args = ["config", "show", "--json", "--config", str(home / "fireemu.json")]
            if file == "firebase.json":
                args += ["--firebase-json", str(home / file)]
            env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:abort_on_error=1")
            ours, theirs = (subprocess.run([str(b), *args], capture_output=True, text=True, errors="replace", stdin=subprocess.DEVNULL, env=env,
                                           timeout=60, check=False) for b in (binary, reference))
        problems = []
        if ours.returncode not in (0, 1) or BAD_LOG.search(ours.stderr) or BAD_LOG.search(ours.stdout):
            problems.append("output or exit")
        if ours.returncode == 0 and theirs.returncode != 0:
            problems.append("accepted here only")
        if "\0" in tail and isinstance(document, dict) and ours.returncode != 1:
            problems.append("a NUL was accepted")
        return [(file, path, tail, p, ours.stderr[-300:], theirs.stderr[-300:]) for p in problems]

    assert {".pubsub.authentication.localBearerToken", ".hosting.public"} <= {path for _, path, _, _ in jobs}
    with ThreadPoolExecutor(8) as pool:
        problems = [p for found in pool.map(check, jobs) for p in found]
    assert not problems, "\n".join(map(str, problems))
    return len(jobs)


def check_banner(binary):
    """The start banner prints the site name of firebase.json."""
    with tempfile.TemporaryDirectory(prefix="nul-banner-") as directory:
        home = Path(directory).resolve()
        (home / "pub").mkdir()
        with Daemon(binary, home, False, "hosting", {"hosting": [{"site": "abc\nFORGED\0\x1b[31m", "public": "pub"}]}) as daemon:
            pass
        log = daemon.log()
        assert not BAD_LOG.search(log) and "\x1b" not in log and "\0" not in log, log


def crc32c(data):
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = crc >> 1 ^ (0x82F63B78 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF


def reseal(raw):
    """The checksums of a LevelDB log (a Firestore export file) after an edit that keeps lengths."""
    out, at = bytearray(raw), 0
    while at + 7 <= len(out):
        size, kind = struct.unpack_from("<HB", out, at + 4)
        if not size and not kind:
            break
        crc = crc32c(out[at + 6:at + 7 + size])
        struct.pack_into("<I", out, at, ((crc >> 15 | crc << 17 & 0xFFFFFFFF) + 0xA282EAD8) & 0xFFFFFFFF)
        at += 7 + size
        if 32768 - at % 32768 < 7:
            at += 32768 - at % 32768
    return bytes(out)


def check_imports(binary):
    """An export of this build, with a NUL or a line feed put into each name and value of it: refused, or restored whole. Only
    this build reads it, as the reference refuses the Firestore part of it (partition byte count)."""
    products = "auth,firestore,storage,database"
    tokens = (b"userZ", b"z@example.com", b"dispZ", b"collZ", b"itemZ", b"fieldZ", b"valuZ", b"objZ", b"keyZ", b"strZ", b"demo-nul.appspot.com", b"_export")

    def state(daemon):
        rows = (("auth", "POST", "/identitytoolkit.googleapis.com/v1/projects/demo-nul/accounts:query", {}),
                ("firestore", "POST", f"/v1/{DATABASE}/documents:runQuery", {"structuredQuery": {"from": [{"allDescendants": True}]}}),
                ("storage", "GET", cases.BUCKET + "/o"), ("rtdb", "GET", "/.json?ns=demo-nul-default-rtdb"))
        return b"\n".join(dechunk(send(daemon.port(PORTS[s]), *row)) for s, *row in rows)

    with tempfile.TemporaryDirectory(prefix="nul-export-") as directory:
        root = Path(directory).resolve()
        (root / "seed").mkdir()
        with Daemon(binary, root / "seed", False, products) as daemon:
            assert daemon.up, daemon.log()
            for service, *row in (
                    ("auth", "POST", "/identitytoolkit.googleapis.com/v1/projects/demo-nul/accounts", {"localId": "userZ", "email": "z@example.com", "displayName": "dispZ"}),
                    ("firestore", "PATCH", f"/v1/{DATABASE}/documents/collZ/itemZ", {"fields": {"fieldZ": {"stringValue": "valuZ"}}}),
                    ("storage", "POST", "/upload" + cases.BUCKET + "/o?uploadType=media&name=objZ", b"x"),
                    ("rtdb", "PUT", "/keyZ.json?ns=demo-nul-default-rtdb", {"a": "strZ"})):
                assert send(daemon.port(PORTS[service]), *row)[0] == 200, row
            assert send(daemon.port("FIREBASE_EMULATOR_HUB"), "POST", "/_admin/export", {"path": str(root / "export")}, daemon.token)[0] == 200
        jobs = [(None, b"", b"")]
        for file in sorted(p for p in (root / "export").rglob("*") if p.is_file()):
            raw, text = file.read_bytes(), file.suffix == ".json"
            for token in tokens:
                for char in ((b"\\u0000", b"\\n") if text else (b"\0", b"\n")):
                    if token in raw:
                        jobs.append((file.relative_to(root / "export"), token, token + char + b"x" if text else token[:-1] + char))

        def check(numbered):
            number, (file, token, changed) = numbered
            home = root / str(number)
            home.mkdir()
            shutil.copytree(root / "export", home / "import")
            if file is not None:
                raw = (home / "import" / file).read_bytes().replace(token, changed)
                (home / "import" / file).write_bytes(raw if file.suffix == ".json" else reseal(raw))
            with Daemon(binary, home, False, products, extra=("--import", home / "import")) as daemon:
                got = state(daemon) if daemon.up else None
            log = daemon.log()
            assert not BAD_LOG.search(log) and daemon.child.returncode in (0, 1, 2, -15), (file, token, log)
            if file is None:
                assert got is not None and all(t in got for t in (b"userZ", b"valuZ", b"objZ", b"strZ")), (got, log)
            elif got is not None:
                assert token in (b"strZ", b"valuZ") and (b"\\u0000" if b"\0" in changed or b"u0000" in changed else b"\\n") in got, (file, token, got)
            return got is None

        with ThreadPoolExecutor(4) as pool:
            refused = sum(pool.map(check, enumerate(jobs)))
        return len(jobs), refused


def main():
    args = [a for a in sys.argv[1:] if a != "--print"]
    binary, reference = Path(args[0]).resolve(), Path(args[1]).resolve()
    modules = Path(args[2]).absolute() if len(args) > 2 else None
    with ThreadPoolExecutor(2) as pool:
        (ours, log), (theirs, _) = pool.map(lambda b: observe(b, b == reference, modules), (binary, reference))
    failures = []
    for name in ours:
        mine, other = ours[name][0], theirs[name][0]
        if "--print" in sys.argv:
            print(f"# {name}\n  here      {mine} {ours[name][2][:300]!r}\n  reference {other} {theirs[name][2][:300]!r}")
        if (mine, other) != KNOWN.get(name, (mine, mine))[:2]:
            failures.append(f"{name}: {mine} {ours[name][2][:200]!r}, the reference {other} {theirs[name][2][:200]!r}")
        if any(h.lower().startswith(("x-inj", "forged")) for h in ours[name][1]):
            failures.append(f"{name}: an injected header {ours[name][1]}")
    failures += [f"log: {line}" for line in log.splitlines() if BAD_LOG.search(line)]
    assert ours.keys() == theirs.keys()
    unused = KNOWN.keys() - ours.keys() if modules else ()
    assert not unused, unused
    assert not failures, f"{len(failures)} of {len(ours)}\n" + "\n".join(failures)
    check_banner(binary)
    imports, refused = check_imports(binary)
    done = [f"{len(ours)} requests", f"{imports} imports ({refused} refused)"]
    if modules:
        done.append(f"{check_environment_files(binary, modules)} environment files")
        done.append(f"{check_settings(binary, reference, modules.parents[1])} settings")
    print("nul_input: " + ", ".join(done))


if __name__ == "__main__":
    main()
