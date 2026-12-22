"""Compare public Firestore WebChannel subscriptions and write streams in both delivery modes."""

if not __debug__:
    raise SystemExit("This comparison requires assertions. Disable Python optimization.")

import argparse
import base64
import csv
import http.client
import json
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlencode, urlsplit

PROJECT = "demo-webchannel-document"
DATABASE = f"projects/{PROJECT}/databases/(default)"
DOCUMENT = f"{DATABASE}/documents/items/a"
CHANNEL = "/google.firestore.v1.Firestore/Listen/channel"
STAMP = "2026-02-01T08:00:00Z"


@contextmanager
def daemon(binary, profile, reference):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        config = root / "config.json"
        ready = root / "ready.json"
        config.write_text(json.dumps({
            "schemaVersion": 1, "profile": profile, "daemon": {"clockStart": STAMP},
        }))
        argv = [binary, "up", "--only", "firestore", "--project", PROJECT, "--http-port", "0",
                "--firestore-port", "0", "--owner-stdin", "--ready-file", ready, "--config", config]
        if reference:
            argv += ["--ui-port", "0", "--hub-port", "0", "--logging-port", "0"]
        with (root / "daemon.log").open("w+") as log:
            process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 10
                while not ready.is_file():
                    if process.poll() is not None or time.monotonic() >= deadline:
                        log.seek(0)
                        raise AssertionError(log.read())
                    time.sleep(0.02)
                yield json.loads(ready.read_text())
            finally:
                process.stdin.close()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()


def request_raw(host, method, path, body=None, token="owner", content_type="application/json", origin=None):
    owned = not isinstance(host, http.client.HTTPConnection)
    connection = http.client.HTTPConnection(host, timeout=5) if owned else host
    try:
        headers = {"Content-Type": content_type}
        if origin:
            headers["Origin"] = origin
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        connection.request(method, path, body, headers)
        response = connection.getresponse()
        return response.status, response.getheaders(), response.read()
    finally:
        if owned:
            connection.close()


def request(host, method, path, body=None, token="owner", content_type="application/json", origin=None):
    status, raw_headers, body = request_raw(host, method, path, body, token, content_type, origin)
    return status, dict((key.lower(), val) for key, val in raw_headers), body


def frames(body):
    while body:
        line, separator, rest = body.partition(b"\n")
        assert separator and line.isdigit(), body
        # All fields in this fixture are ASCII, so bytes and UTF-16 code units coincide.
        size = int(line)
        encoded = rest[:size]
        assert len(encoded) == size and encoded.isascii(), encoded
        yield from json.loads(encoded)
        body = rest[size:]


class Subscription:
    def __init__(self, host, target, database=DATABASE, token="owner", rpc="Listen", origin=None):
        self.origin = origin
        self.channel = CHANNEL.replace("Listen", rpc)
        self.token = token
        self.host = host
        self.aid = 0
        self.offset = 1
        self.poll_headers = []
        status, headers, body = self.http("POST", {"database": database, "VER": 8, "RID": 1}, target, 0)
        assert status == 200, (status, body)
        self.sid = headers["x-http-session-id"]
        handshake, = frames(body)
        assert handshake[0] == 0 and handshake[1][:2] == ["c", self.sid], handshake

    def http(self, method, params, target=None, offset=None):
        form = None if target is None else urlencode({
            "count": 1, "ofs": offset, "req0___data__": json.dumps(target, separators=(",", ":")),
        })
        return request(self.host, method, self.channel + "?" + urlencode(params), form,
                       token=self.token, origin=self.origin, content_type="application/x-www-form-urlencoded")

    def forward(self, target):
        status, _, body = self.http("POST", {"VER": 8, "RID": self.offset + 1, "SID": self.sid, "AID": self.aid},
                                    target, self.offset)
        assert status == 200, (status, body)
        self.offset += 1

    def poll(self):
        path = self.channel + "?" + urlencode({"SID": self.sid, "RID": "rpc", "AID": self.aid,
                                               "CI": 1, "TYPE": "xmlhttp", "TO": 100})
        status, raw_headers, body = request_raw(
            self.host, "GET", path, None,
            token=self.token, origin=self.origin, content_type="application/x-www-form-urlencoded",
        )
        assert status == 200, (status, body)
        self.poll_headers.append(normalize_headers(raw_headers, polling=True))
        out = []
        for aid, payload in frames(body):
            message, = payload
            if message == "noop":
                assert aid == self.aid, (aid, self.aid)
                continue
            assert aid == self.aid + 1, (aid, self.aid, message)
            self.aid = aid
            out.append(message)
        return out

    def until(self, condition):
        out = []
        deadline = time.monotonic() + 5
        while not condition(out):
            if time.monotonic() >= deadline:
                raise AssertionError(out)
            out.extend(self.poll())
        return out


def add_target(target_id=2, document=DOCUMENT):
    return {"database": DATABASE, "addTarget": {"targetId": target_id, "documents": {"documents": [document]}}}


def target_change(message):
    change = message.get("targetChange")
    if change is None:
        return None
    return change.get("targetChangeType", "NO_CHANGE"), change.get("targetIds", [])


def boundary(message):
    return target_change(message) == ("NO_CHANGE", []) and "readTime" in message["targetChange"]


def documents(messages, kind):
    return [row[kind] for row in messages if kind in row]


def event_sequence(messages):
    return [target_change(row) or next(iter(row)) for row in messages]


def value(document):
    return document["fields"]["n"]["integerValue"]


def exercise(binary, profile, reference):
    with daemon(binary, profile, reference) as ready:
        host = ready["environment"]["FIRESTORE_EMULATOR_HOST"]
        subscription = Subscription(host, add_target())
        first = subscription.until(lambda rows: any(boundary(row) for row in rows))
        assert target_change(first[0]) == ("ADD", [2]), first
        assert target_change(first[-2]) == ("CURRENT", [2]), first
        assert documents(first, "documentChange") == [], first
        assert first[-1]["targetChange"]["readTime"] == STAMP, first
        decoded = base64.b64decode(first[-1]["targetChange"]["resumeToken"], validate=True)
        assert decoded, first

        content = {}
        for n in (1, 7):
            status, _, body = request(host, "PATCH", "/v1/" + DOCUMENT,
                                      json.dumps({"fields": {"n": {"integerValue": str(n)}}}))
            assert status == 200, (status, body)
            changed = subscription.until(lambda rows: any(boundary(row) for row in rows))
            change, = documents(changed, "documentChange")
            assert change["document"]["name"] == DOCUMENT and change["targetIds"] == [2], change
            assert value(change["document"]) == str(n), change
            content[n] = event_sequence(changed)

        status, _, body = request(host, "DELETE", "/v1/" + DOCUMENT)
        assert status == 200, (status, body)
        removed_document = subscription.until(lambda rows: any(boundary(row) for row in rows))
        deletion, = documents(removed_document, "documentDelete")
        assert deletion["document"] == DOCUMENT and deletion["removedTargetIds"] == [2], deletion

        subscription.forward({"removeTarget": 2})
        removed = subscription.until(lambda rows: any(target_change(row) == ("REMOVE", [2]) for row in rows))
        assert event_sequence(removed) == [("REMOVE", [2])], removed
        status, _, body = request(host, "PATCH", "/v1/" + DOCUMENT,
                                  json.dumps({"fields": {"n": {"integerValue": "9"}}}))
        assert status == 200 and not subscription.poll(), (status, body)
        subscription.forward(add_target())
        replacement = subscription.until(lambda rows: any(boundary(row) for row in rows))
        change, = documents(replacement, "documentChange")
        assert change["document"]["name"] == DOCUMENT and value(change["document"]) == "9", replacement

        control = urlsplit(ready["controlUrl"])
        status, _, body = request(control.netloc, "POST",
                                  "/v1/sessions/default/reset", "{}", token=ready["controlToken"])
        assert status == 200, (status, body)
        reset = subscription.until(lambda rows: any("error" in row for row in rows))
        assert reset[-1]["error"]["status"] == "ABORTED", reset
        assert documents(reset, "documentChange") == [] and documents(reset, "documentDelete") == [], reset
        assert all(target_change(row) == ("REMOVE", [2]) and row["targetChange"]["cause"]["code"] == 10
                   for row in reset[:-1]), reset
        status, _, body = subscription.http("GET", {
            "SID": subscription.sid, "RID": "rpc", "AID": subscription.aid, "CI": 1, "TYPE": "xmlhttp",
        })
        assert status == 200 and not any(payload and isinstance(payload[0], dict) for _, payload in frames(body)), (status, body)
        return {
            "initial": event_sequence(first),
            "create": content[1],
            "update": content[7],
            "delete": event_sequence(removed_document),
            "removeTarget": event_sequence(removed),
            "readd": event_sequence(replacement),
            "reset": reset[-1]["error"]["status"],
        }


def set_value(host, n):
    status, _, body = request(host, "PATCH", "/v1/" + DOCUMENT,
                              json.dumps({"fields": {"n": {"integerValue": str(n)}}}))
    assert status == 200, (status, body)


def resume_finished(rows):
    if any("error" in row for row in rows):
        return True
    return any(target_change(row) == ("CURRENT", [2]) for row in rows) and boundary(rows[-1])


def exercise_resume(binary, profile, reference, document, source):
    with daemon(binary, profile, reference) as ready:
        host = ready["environment"]["FIRESTORE_EMULATOR_HOST"]
        if document == "existing":
            set_value(host, 1)
        original = Subscription(host, add_target())
        initial = original.until(lambda rows: any(boundary(row) for row in rows))
        if source == "update-global":
            set_value(host, 2)
            issued = original.until(lambda rows: any(boundary(row) for row in rows))[-1]["targetChange"]
        else:
            issued = initial[-2 if source == "initial-current" else -1]["targetChange"]
        prior_global = (issued if source == "update-global" else initial[-1]["targetChange"])["resumeToken"]
        prior_token = issued["resumeToken"]
        assert base64.b64decode(prior_token, validate=True), issued

        control = urlsplit(ready["controlUrl"])
        status, _, body = request(control.netloc, "POST", "/v1/sessions/default/clock:advance",
                                  '{"seconds":2}', token=ready["controlToken"])
        assert status == 200, (status, body)

        target = add_target()
        target["addTarget"]["resumeToken"] = prior_token
        resumed = Subscription(host, target)
        rows = resumed.until(resume_finished)
        sequence = event_sequence(rows)
        assert sequence == [("ADD", [2]), ("NO_CHANGE", []), ("CURRENT", [2]), ("NO_CHANGE", [])], rows
        opening, current, closing = (row["targetChange"] for row in rows[1:])
        assert current["readTime"] == closing["readTime"] == "2026-02-01T08:00:02Z", rows
        if profile == "strict":
            assert opening["resumeToken"] == prior_token and opening["readTime"] == issued["readTime"], rows
            assert current["resumeToken"] == closing["resumeToken"] != prior_token, rows
        else:
            assert opening["resumeToken"] == closing["resumeToken"] == prior_global, rows
            assert current["resumeToken"] != closing["resumeToken"], rows
            assert opening["readTime"] == current["readTime"], rows

        set_value(host, 3)
        update = resumed.until(lambda messages: any(boundary(row) for row in messages))
        change, = documents(update, "documentChange")
        assert change["document"]["name"] == DOCUMENT and change["targetIds"] == [2], update
        assert value(change["document"]) == "3", update
        return sequence, event_sequence(update)


def check_resume(native, reference):
    table = Path(__file__).resolve().parents[2] / "verification/pict/fs-webchannel-document-token.tsv"
    with table.open(newline="") as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            profile, document, source = (row[key] for key in ("Profile", "Document", "Source"))
            actual = exercise_resume(native, profile, False, document, source)
            if reference is not None:
                expected = exercise_resume(reference, profile, True, document, source)
                assert actual == expected, (row, actual, expected)
            print(f"{profile} {document} {source}: resume and live update matched")


def check_resume_refusals(binary, profile, reference):
    with daemon(binary, profile, reference) as ready:
        host = ready["environment"]["FIRESTORE_EMULATOR_HOST"]
        set_value(host, 1)
        original = Subscription(host, add_target())
        initial = original.until(lambda rows: any(boundary(row) for row in rows))
        issued = initial[-1]["targetChange"]["resumeToken"]
        set_value(host, 2)
        for token in ("!", "YmFk", "") if reference else ("!", "YmFk", "", issued):
            target = add_target()
            target["addTarget"]["resumeToken"] = token
            resumed = Subscription(host, target)
            rows = resumed.until(lambda messages: resume_finished(messages) or
                                 any(target_change(row) == ("REMOVE", [2]) for row in messages))
            if token == "!":
                assert len(rows) == 1 and rows[0]["error"]["status"] == "INVALID_ARGUMENT", rows
            elif profile == "strict" and token == "YmFk":
                assert event_sequence(rows) == [("REMOVE", [2])], rows
                assert rows[0]["targetChange"]["cause"]["code"] == 3, rows
            else:
                assert event_sequence(rows) == [
                    ("ADD", [2]), ("RESET", [2]), "documentChange", ("CURRENT", [2]), ("NO_CHANGE", []),
                ], rows
                assert value(documents(rows, "documentChange")[0]["document"]) == "2", rows


def check_listen_targets(binary):
    with daemon(binary, "emulator", False) as ready:
        host = ready["environment"]["FIRESTORE_EMULATOR_HOST"]
        parent = DATABASE + "/documents"

        def name(key):
            return parent + "/items/" + key

        def integer(n):
            return {"integerValue": str(n)}

        def put(key, n, is_null=True):
            fields = {"n": integer(n), "flag": {"nullValue": None} if is_null else {"booleanValue": True}}
            status, _, body = request(host, "PATCH", "/v1/" + name(key), json.dumps({"fields": fields}))
            assert status == 200, body

        def field(op, n):
            return {"fieldFilter": {"field": {"fieldPath": "n"}, "op": op, "value": integer(n)}}

        def composite(op, filters):
            return {"compositeFilter": {"op": op, "filters": filters}}

        def query(**clauses):
            return {"query": {"parent": parent, "structuredQuery": {"from": [{"collectionId": "items"}], **clauses}}}

        def changes(rows):
            return {row["document"]["name"]: row["document"]["fields"] for row in documents(rows, "documentChange")}

        for n in range(1, 6):
            put(str(n), n, n != 3)
        both = composite("AND", [field("GREATER_THAN_OR_EQUAL", 2), field("LESS_THAN_OR_EQUAL", 3),
                                 {"unaryFilter": {"field": {"fieldPath": "flag"}, "op": "IS_NULL"}}])
        either = composite("OR", [field("EQUAL", 1), both])
        targets = {
            "docs": {"documents": {"documents": [name("1"), name("3")]}, "readTime": STAMP, "expectedCount": 2},
            "and": query(where=both),
            "or": query(where=either),
            "range": query(select={"fields": [{"fieldPath": "n"}]},
                           orderBy=[{"field": {"fieldPath": "n"}, "direction": "ASCENDING"}],
                           startAt={"values": [integer(2)], "before": True},
                           endAt={"values": [integer(4)], "before": True}, offset=1, limit=1),
        }
        expected = {"docs": "13", "and": "2", "or": "12", "range": "3"}
        with Path(__file__).with_name("listen_targets.tsv").open() as table:
            for case in csv.DictReader(table, delimiter="\t"):
                kind, once = case["Target"], case["Once"] == "yes"
                payload = {"database": DATABASE, "addTarget": {"targetId": 2, "once": once, **targets[kind]}}
                if case["Labels"] == "yes":
                    payload["labels"] = {"goog-listen-rts": "default"}
                sub = Subscription(host, payload)
                rows = sub.until(lambda rows: any(target_change(r) == ("REMOVE", [2]) if once else boundary(r) for r in rows))
                assert ("CURRENT", [2]) in event_sequence(rows), rows
                assert set(changes(rows)) == {name(k) for k in expected[kind]}, (case, rows)
                if kind == "range":
                    assert changes(rows)[name("3")] == {"n": integer(3)}, rows
                if kind == "or" and not once:
                    for n in (1, 2):
                        put("live", n)
                        rows = sub.until(lambda rows: any(map(boundary, rows)))
                        assert set(changes(rows)) == {name("live")} and changes(rows)[name("live")]["n"] == integer(n), rows
                    assert request(host, "DELETE", "/v1/" + name("live"))[0] == 200
                    rows = sub.until(lambda rows: any(map(boundary, rows)))
                    deletion, = documents(rows, "documentDelete")
                    assert deletion["document"] == name("live") and deletion["removedTargetIds"] == [2], rows
                if not once:
                    sub.forward({"removeTarget": 2})
                    sub.until(lambda rows: ("REMOVE", [2]) in event_sequence(rows))

        for end_before, limit, keys in [(True, 5, "3"), (False, 5, "34"), (False, 1, "3")]:
            clauses = dict(targets["range"]["query"]["structuredQuery"])
            clauses["endAt"] = {"values": [integer(4)], "before": end_before}
            clauses["limit"] = limit
            sub = Subscription(host, {"database": DATABASE, "addTarget": {"targetId": 2, "once": True, **query(**clauses)}})
            rows = sub.until(lambda rows: ("REMOVE", [2]) in event_sequence(rows))
            assert set(changes(rows)) == {name(k) for k in keys}, rows

        deep = field("EQUAL", 1)
        for _ in range(17):
            deep = composite(1, [deep])
        for where in (composite("XOR", [both]), composite(3, [both]), composite("OR", {}), deep):
            sub = Subscription(host, {"database": DATABASE, "addTarget": {"targetId": 2, **query(where=where)}})
            rows = sub.poll()
            assert rows[0]["error"]["status"] == "INVALID_ARGUMENT", rows


def check_unsupported(binary):
    with daemon(binary, "emulator", False) as ready:
        host = ready["environment"]["FIRESTORE_EMULATOR_HOST"]
        status, _, body = request(host, "PATCH", "/v1/" + DOCUMENT,
                                  json.dumps({"fields": {"n": {"integerValue": "17"}}}))
        assert status == 200, (status, body)
        subscription = Subscription(host, add_target())
        subscription.forward({"database": DATABASE, "requestOptions": {}, "removeTarget": 2})
        messages = subscription.poll()
        assert len(messages) == 1 and messages[0]["error"]["status"] == "UNIMPLEMENTED", messages


def malformed_maps(binary, profile, reference):
    with daemon(binary, profile, reference) as ready:
        host = ready["environment"]["FIRESTORE_EMULATOR_HOST"]
        path = CHANNEL + "?" + urlencode({"database": DATABASE, "VER": 8, "RID": 1})
        results = []
        for raw in ("not-json", "{", "[1,]", '{\n"a" 0}'):
            form = urlencode({"count": 1, "ofs": 0, "req0___data__": raw})
            status, _, body = request(host, "POST", path, form, content_type="application/x-www-form-urlencoded")
            assert status == 400, (status, body)
            results.append(body)
        return results


@contextmanager
def backchannel(sub, ci):
    if ci == "1":
        yield None
        return
    conn = http.client.HTTPConnection(sub.host, timeout=5)
    try:
        headers = {"Authorization": "Bearer owner"}
        if sub.origin:
            headers["Origin"] = sub.origin
        conn.request("GET", sub.channel + "?" + urlencode({
            "SID": sub.sid, "RID": "rpc", "AID": sub.aid, "CI": ci, "TYPE": "xmlhttp",
        }), headers=headers)
        response = conn.getresponse()
        assert response.status == 200 and response.chunked
        yield response
    finally:
        conn.close()


def receive(sub, response):
    if response is None:
        return sub.poll()
    size = int(response.readline())
    messages = []
    for aid, (item,) in json.loads(response.read(size)):
        if item == "noop":
            assert aid == sub.aid
        else:
            assert aid == sub.aid + 1
            sub.aid = aid
            messages.append(item)
    return messages


def snapshot(sub, response):
    rows = []
    deadline = time.monotonic() + 5
    while not any(map(boundary, rows)):
        if time.monotonic() >= deadline:
            raise AssertionError("Timed out waiting for the expected event")
        rows.extend(receive(sub, response))
    return rows


def normalize_headers(raw_headers, polling=False):
    # Hyper adds a wall-clock Date. For CI=1 finite polls, C frames with Content-Length + Connection: keep-alive
    # while hyper frames with Transfer-Encoding: chunked; preserve all application/CORS headers and duplicates.
    skip = {"date", "content-length", "transfer-encoding", "connection"} if polling else {"date"}
    return sorted((name.lower(), value) for name, value in raw_headers if name.lower() not in skip)


def stream_headers(response):
    if response is None:
        return []
    return normalize_headers(response.getheaders())


def poll_headers_summary(sub):
    assert sub.poll_headers, "expected at least one CI=1 poll response"
    unique = {tuple(h) for h in sub.poll_headers}
    assert len(unique) == 1, f"inconsistent CI=1 poll headers: {sub.poll_headers}"
    return sub.poll_headers[0]


def delivered_change(rows):
    change, = documents(rows, "documentChange")
    doc = change["document"]
    assert change["targetIds"] == [2] and doc["name"] == DOCUMENT
    assert doc["fields"] == {"n": {"integerValue": "42"}}
    return event_sequence(rows), change


def stream_case(binary, reference, profile, ci, rpc, origin):
    with daemon(binary, profile, reference) as ready:
        host = ready["environment"]["FIRESTORE_EMULATOR_HOST"]
        sub = Subscription(host, add_target() if rpc == "Listen" else {"database": DATABASE}, rpc=rpc, origin=origin)
        with backchannel(sub, ci) as response:
            headers = stream_headers(response)
            if rpc == "Listen":
                initial = event_sequence(snapshot(sub, response))
                set_value(host, 42)
                change = delivered_change(snapshot(sub, response))
                if ci == "1":
                    headers = poll_headers_summary(sub)
                return headers, initial, change
            watcher = Subscription(host, add_target(), origin=origin)
            with backchannel(watcher, "0") as watch:
                watch_headers = stream_headers(watch)
                snapshot(watcher, watch)
                first, = receive(sub, response)
                assert first["streamId"] and first["writeResults"] == []
                sub.forward({"streamToken": first["streamToken"], "writes": [{"update": {
                    "name": DOCUMENT, "fields": {"n": {"integerValue": "42"}}}}]})
                changes = delivered_change(snapshot(watcher, watch))
                second, = receive(sub, response)
                assert second["streamToken"] != first["streamToken"]
            status, _, body = request(host, "GET", "/v1/" + DOCUMENT)
            assert status == 200
            # Replace the reader without acknowledging the last array. Replay must keep its token.
            sub.aid -= 1
            replay, = sub.poll()
            assert replay == second
            if ci == "0":
                assert response.read() == b""
            raw = base64.b64decode(second["streamToken"])
            alternate = base64.urlsafe_b64encode(raw).decode().rstrip("=")
            sub.forward({"streamToken": alternate})
            ack, = sub.poll()
            assert "streamToken" in ack and ack["writeResults"] == []
            invalid = base64.b64encode(base64.b64decode(ack["streamToken"]) + b"extra").decode()
            sub.forward({"streamToken": invalid})
            failure, = sub.poll()
            assert failure["error"]["status"] == "FAILED_PRECONDITION"
            return (headers, poll_headers_summary(sub), watch_headers, changes, sorted(first), sorted(second), second["writeResults"], second["commitTime"],
                    json.loads(body)["fields"], failure)


def write_errors(binary, reference, profile):
    with daemon(binary, profile, reference) as ready:
        host = ready["environment"]["FIRESTORE_EMULATOR_HOST"]
        sub = Subscription(host, {}, rpc="Write")
        with backchannel(sub, "0") as response:
            (aid, (error,)), = json.loads(response.read(int(response.readline())))
            assert aid == 1 and error["error"]["status"] == "INVALID_ARGUMENT"
            status, _, data = sub.http("POST", {"SID": sub.sid, "RID": 2, "AID": 0}, {}, 1)
            assert status == 200 and list(frames(data)) == [1, 1, 0]
            assert sub.poll() == [error] and response.read() == b""
        errors = [error]
        for message in ({"writes": "invalid"}, {"streamToken": "!"}, {"streamId": "resume"}):
            sub = Subscription(host, {"database": DATABASE, **message}, rpc="Write")
            errors.extend(sub.poll())
        sub = Subscription(host, {"database": DATABASE}, rpc="Write")
        opening, = sub.poll()
        sub.forward({"streamToken": opening["streamToken"], "writes": [{}]})
        errors.extend(sub.poll())
        assert len(errors) == 5 and all("error" in item for item in errors)
        return stream_headers(response), errors


def check_streams(native, reference):
    for profile in ("emulator", "strict"):
        errors = write_errors(native, False, profile)
        if reference:
            assert errors == write_errors(reference, True, profile), profile
    with (Path(__file__).resolve().parents[2] / "verification/pict/wc_stream.tsv").open() as table:
        rows = list(csv.DictReader(table, delimiter="\t"))
        if len(rows) != 8 or len({tuple(row.values()) for row in rows}) != 8:
            raise ValueError("Expected eight distinct WebChannel streaming cases")
        for row in rows:
            origin = {"absent": None, "loopback": "http://localhost:3000"}[row["Origin"]]
            case = row["Profile"], row["CI"], row["RPC"], origin
            actual = stream_case(native, False, *case)
            if reference:
                assert actual == stream_case(reference, True, *case), case
            print("WebChannel", *case, "passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path, nargs="?")
    args = parser.parse_args()
    for profile in ("emulator", "strict"):
        actual = exercise(args.native.resolve(), profile, False)
        if args.reference is not None:
            got = malformed_maps(args.native.resolve(), profile, False)
            want = malformed_maps(args.reference.resolve(), profile, True)
            assert got == want, (profile, got, want)
            expected = exercise(args.reference.resolve(), profile, True)
            assert actual == expected, (profile, actual, expected)
        print(f"{profile}: {json.dumps(actual, separators=(',', ':'))}")
        check_resume_refusals(args.native.resolve(), profile, False)
        if args.reference is not None:
            check_resume_refusals(args.reference.resolve(), profile, True)
    check_streams(args.native.resolve(), args.reference.resolve() if args.reference else None)
    check_unsupported(args.native.resolve())
    check_listen_targets(args.native.resolve())
    check_resume(args.native.resolve(), args.reference.resolve() if args.reference is not None else None)


if __name__ == "__main__":
    main()
