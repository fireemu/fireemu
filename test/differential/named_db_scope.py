"""Check database ownership of transactions and Listen resume points across named replacements."""
import base64
import csv
import json
import sys
from contextlib import ExitStack, contextmanager
from pathlib import Path
from urllib.parse import quote, urlsplit

from firestore_grpc_kindless_list import fields, lf, one, vf
from firestore_listen_filter import Grpc, listen
from firestore_rules_compile_errors import load, PREFIX, SUFFIX
from firestore_webchannel_document import DATABASE, Subscription, daemon, request, resume_finished, target_change
from named_listen import NAMED, PROJECT

TABLE = Path(__file__).resolve().parents[2] / "verification/pict/named-db-scope.tsv"


@contextmanager
def watch(host, transport, db, token=None, guest=False):
    name = db + "/documents/items/a"
    with listen(host, transport) as stream:
        if isinstance(stream, Grpc):
            target = lf(3, lf(2, name)) + vf(5, 2) + (lf(4, token) if token else b"")
            stream.process.stdin.write(base64.b64encode(lf(1, db) + lf(2, target)) + b"\n")
            stream.process.stdin.flush()
        else:
            target = {"targetId": 2, "documents": {"documents": [name]}}
            if token:
                target["resumeToken"] = token
            stream = Subscription(host, {"database": db, "addTarget": target}, db, None if guest else "owner")
        yield stream


def snapshot(stream):
    events, tokens = [], []
    if isinstance(stream, Grpc):
        while True:
            line = stream.process.stdout.readline()
            assert line, events
            (tag, event), = fields(base64.b64decode(line.strip(), validate=True))
            if tag != 2:
                events.append({3: "change", 5: "filter"}[tag])
                continue
            kind = ("NO_CHANGE", "ADD", "REMOVE", "CURRENT", "RESET")[one(event, 1) or 0]
            cause = one(event, 3)
            events.append((kind, one(cause, 1)) if cause else kind)
            if kind == "REMOVE":
                break
            if kind in ("CURRENT", "NO_CHANGE"):
                tokens.append(one(event, 4))
            if kind == "NO_CHANGE" and "CURRENT" in events:
                break
    else:
        rows = stream.until(lambda rows: resume_finished(rows) or any(target_change(r) == ("REMOVE", [2]) for r in rows))
        for row in rows:
            if "documentChange" in row:
                events.append("change")
                continue
            item = row["targetChange"]
            kind, _ = target_change(row)
            events.append((kind, item["cause"]["code"]) if "cause" in item else kind)
            if kind in ("CURRENT", "NO_CHANGE"):
                tokens.append(item["resumeToken"])
    return events, tokens


def run(binary, reference, case):
    transport = case["Transport"]
    with daemon(str(Path(binary).resolve()), case["Profile"], reference) as ready, ExitStack() as stack:
        host = ready["environment"]["FIRESTORE_EMULATOR_HOST"]

        def command(path, body=None):
            status, _, data = request(urlsplit(ready["controlUrl"]).netloc, "DELETE" if path == "/owned" else "POST",
                                      "/v1/sessions" + path, json.dumps(body or {}), ready["controlToken"])
            assert status == 200, data

        def fs(db, method, path, body=None):
            status, _, data = request(host, method, "/v1/" + db + "/documents" + path,
                                      json.dumps(body) if body is not None else None)
            return status, json.loads(data)

        command("", {"name": "owned", "project": PROJECT})
        sibling = DATABASE
        if case["Sibling"] == "named":
            command("", {"name": "sibling", "project": "demo-sibling"})
            sibling = "projects/demo-sibling/databases/(default)"
        if transport == "webchannel":
            source = PREFIX + "allow read: if resource.data.n == 1;" + SUFFIX
            assert load(host, "/emulator/v1/projects/" + PROJECT + ":securityRules", ready["controlToken"], source) == (200, {})
        active = {}
        for db in (NAMED, sibling):
            for path in ("/items/a", "/items/b"):
                assert fs(db, "PATCH", path, {"fields": {"n": {"integerValue": "1"}}})[0] == 200
            tx = [fs(db, "POST", ":beginTransaction", {})[1]["transaction"] for _ in range(3)]
            page = fs(db, "GET", "/items?pageSize=1")[1]["nextPageToken"]
            stream = stack.enter_context(watch(host, transport, db))
            initial, tokens = snapshot(stream)
            assert initial == ["ADD", "change", "CURRENT", "NO_CHANGE"] and len(tokens) == 2
            active[db] = stream, tokens, tx, page
        result = []
        if transport == "webchannel":
            guest = stack.enter_context(watch(host, transport, NAMED, guest=True))
            assert snapshot(guest)[0] == ["ADD", "change", "CURRENT", "NO_CHANGE"]

        if case["Action"] == "restore":
            command("/owned/snapshots", {"name": "saved"})
            command("/owned/snapshots/saved:restore")
        else:
            command("/owned/reset" if case["Action"] == "reset" else "/owned")
        if transport == "webchannel":
            result.append(snapshot(guest)[0])

        for db, (stream, tokens, tx, page) in active.items():
            result.append([fs(db, "GET", "/items/a?transaction=" + quote(tx[0], safe=""))[0],
                           fs(db, "POST", ":rollback", {"transaction": tx[1]})[0],
                           fs(db, "POST", ":commit", {"transaction": tx[2], "writes": []})[0],
                           fs(db, "GET", "/items?pageSize=1&pageToken=" + quote(page, safe=""))[0]])
            if db == NAMED:
                replay, refreshed = snapshot(stream)
                assert len(refreshed) == 2
                result.append(replay)
                tokens.extend(refreshed)
            for token in tokens:
                assert token
                with watch(host, transport, db, token) as resumed:
                    result.append(snapshot(resumed)[0])
        return result


if __name__ == "__main__":
    with TABLE.open() as source:
        for case in csv.DictReader(source, delimiter="\t"):
            print(case, flush=True)
            expected = run(sys.argv[2], True, case)
            actual = run(sys.argv[1], False, case)
            assert actual == expected, (case, expected, actual)
