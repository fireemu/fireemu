"""Compare a single Firestore document subscription over public CI=1 WebChannel."""
import argparse
import base64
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


def request(host, method, path, body=None, token="owner", content_type="application/json"):
    connection = http.client.HTTPConnection(host, timeout=5)
    try:
        headers = {"Authorization": f"Bearer {token}", "Content-Type": content_type}
        connection.request(method, path, body, headers)
        response = connection.getresponse()
        return response.status, dict((key.lower(), val) for key, val in response.getheaders()), response.read()
    finally:
        connection.close()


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
    def __init__(self, host, target):
        self.host = host
        self.aid = 0
        self.offset = 1
        status, headers, body = self.http("POST", {"database": DATABASE, "VER": 8, "RID": 1}, target, 0)
        assert status == 200, (status, body)
        self.sid = headers["x-http-session-id"]
        handshake, = frames(body)
        assert handshake[0] == 0 and handshake[1][:2] == ["c", self.sid], handshake

    def http(self, method, params, target=None, offset=None):
        form = None if target is None else urlencode({
            "count": 1, "ofs": offset, "req0___data__": json.dumps(target, separators=(",", ":")),
        })
        return request(self.host, method, CHANNEL + "?" + urlencode(params), form,
                       content_type="application/x-www-form-urlencoded")

    def forward(self, target):
        status, _, body = self.http("POST", {"VER": 8, "RID": self.offset + 1, "SID": self.sid, "AID": self.aid},
                                    target, self.offset)
        assert status == 200, (status, body)
        self.offset += 1

    def poll(self):
        status, _, body = self.http("GET", {"SID": self.sid, "RID": "rpc", "AID": self.aid,
                                            "CI": 1, "TYPE": "xmlhttp", "TO": 100})
        assert status == 200, (status, body)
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
            assert time.monotonic() < deadline, out
            out.extend(self.poll())
        return out


def add_target():
    return {"database": DATABASE, "addTarget": {"targetId": 2, "documents": {"documents": [DOCUMENT]}}}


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


def check_unsupported(binary):
    with daemon(binary, "emulator", False) as ready:
        host = ready["environment"]["FIRESTORE_EMULATOR_HOST"]
        subscription = Subscription(host, add_target())
        status, _, body = subscription.http("GET", {
            "SID": subscription.sid, "RID": "rpc", "AID": 0, "CI": 0, "TYPE": "xmlhttp",
        })
        assert status == 200, (status, body)
        [(_, [message])] = frames(body)
        assert message["error"]["status"] == "UNIMPLEMENTED", message

        status, _, body = request(host, "PATCH", "/v1/" + DOCUMENT,
                                  json.dumps({"fields": {"n": {"integerValue": "17"}}}))
        assert status == 200, (status, body)
        subscription = Subscription(host, add_target())
        subscription.forward({"database": DATABASE, "addTarget": {
            "targetId": 3, "query": {"parent": DATABASE + "/documents", "structuredQuery": {}},
        }})
        messages = subscription.poll()
        assert len(messages) == 1 and messages[0]["error"]["status"] == "UNIMPLEMENTED", messages


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path, nargs="?")
    args = parser.parse_args()
    for profile in ("emulator", "strict"):
        actual = exercise(args.native.resolve(), profile, False)
        if args.reference is not None:
            expected = exercise(args.reference.resolve(), profile, True)
            assert actual == expected, (profile, actual, expected)
        print(f"{profile}: {json.dumps(actual, separators=(',', ':'))}")
    check_unsupported(args.native.resolve())


if __name__ == "__main__":
    main()
