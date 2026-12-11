import argparse
import csv
import http.client
import json
import pathlib
import struct
import subprocess
import tempfile
import time
import urllib.parse

START = 1769932800
DATABASE = b"projects/demo-read-time/databases/(default)"
PARENT = DATABASE + b"/documents"
DOCUMENT = PARENT + b"/items/one"


def varint(value):
    octets = []
    while value >= 128:
        octets.append((value & 127) | 128)
        value >>= 7
    return bytes(octets + [value])


def field(tag, value):
    if isinstance(value, int):
        return varint(tag << 3) + varint(value)
    return varint((tag << 3) | 2) + varint(len(value)) + value


def read_request(method, seconds, nanos):
    stamp = field(1, seconds) + field(2, nanos)
    query = field(2, field(2, b"items"))
    if method == "GetDocument":
        return field(1, DOCUMENT) + field(5, stamp)
    if method == "BatchGetDocuments":
        return field(1, DATABASE) + field(2, DOCUMENT) + field(7, stamp)
    if method == "ListDocuments":
        return field(1, PARENT) + field(2, b"items") + field(10, stamp)
    if method == "ListCollectionIds":
        return field(1, PARENT) + field(4, stamp)
    if method == "RunQuery":
        return field(1, PARENT) + field(2, query) + field(7, stamp)
    assert method == "RunAggregationQuery"
    aggregate = field(1, query) + field(3, field(1, b"") + field(7, b"total"))
    return field(1, PARENT) + field(2, aggregate) + field(6, stamp)


def rpc(host, method, request, root):
    bodyfile = root / "body"
    frame = struct.pack(">BI", 0, len(request)) + request
    raw = subprocess.check_output(
        ["curl", "-sS", "--max-time", "4", "--http2-prior-knowledge", "-D", "-", "-o", bodyfile,
         "-H", "content-type: application/grpc", "-H", "te: trailers", "-H", "authorization: Bearer owner",
         "--data-binary", "@-", f"http://{host}/google.firestore.v1.Firestore/{method}"],
        input=frame,
    ).decode()
    status = {}
    for line in raw.splitlines():
        key, sep, value = line.partition(": ")
        if sep and key in {"grpc-status", "grpc-message"}:
            status[key] = urllib.parse.unquote(value)
    assert "grpc-status" in status, raw
    return status, bodyfile.read_bytes()


def probe(binary, reference, profile, rows, configured_creation=False):
    with tempfile.TemporaryDirectory() as directory:
        root = pathlib.Path(directory)
        ready, config = root / "ready", root / "fireemu.json"
        settings = {"schemaVersion": 1, "profile": profile, "daemon": {"clockStart": "2026-02-01T08:00:00Z"}}
        if configured_creation:
            settings["firestore"] = {"databaseCreateTime": "2026-02-01T07:59:59Z"}
        config.write_text(json.dumps(settings))
        args = [binary, "up", "--only", "firestore", "--project", "demo-read-time", "--http-port", "0",
                "--firestore-port", "0", "--ready-file", ready, "--config", config, "--owner-stdin"]
        if reference:
            args += ["--ui-port", "0", "--eventarc-port", "0"]
        child = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
        try:
            for _ in range(250):
                if ready.exists():
                    break
                assert child.poll() is None, child.returncode
                time.sleep(.02)
            started = json.loads(ready.read_text())
            host = started["environment"]["FIRESTORE_EMULATOR_HOST"]
            control = urllib.parse.urlsplit(started["controlUrl"])

            def request(target, method, path, payload, token="owner"):
                conn = http.client.HTTPConnection(target, timeout=4)
                try:
                    conn.request(method, path, json.dumps(payload), {
                        "Content-Type": "application/json", "Authorization": f"Bearer {token}"
                    })
                    response = conn.getresponse()
                    body = response.read()
                    assert response.status == 200, (response.status, body)
                finally:
                    conn.close()

            def advance(seconds):
                request(control.netloc, "POST", "/v1/sessions/default/clock:advance",
                        {"seconds": seconds}, started["controlToken"])

            def update(value):
                request(host, "PATCH", f"/v1/{DOCUMENT.decode()}",
                        {"fields": {"v": {"integerValue": str(value)}}})

            if configured_creation:
                at_creation, _ = rpc(host, "ListCollectionIds", read_request("ListCollectionIds", START - 1, 0), root)
                before_creation, _ = rpc(host, "ListCollectionIds",
                                         read_request("ListCollectionIds", START - 2, 999999000), root)
                return at_creation, before_creation

            advance(1)
            status, _ = rpc(host, "ListCollectionIds", read_request("ListCollectionIds", START, 0), root)
            assert status["grpc-status"] == "0", status
            update(1)
            advance(1)
            update(2)
            advance(1)
            update(3)
            advance(3599)
            instants = {
                "current": (START + 3602, 0), "before-creation": (START - 1, 999999000),
                "future": (START + 3602, 1000), "submicrosecond": (START + 3601, 1),
                "invalid-nanos": (START + 3601, 1000000000), "oldest": (START + 2, 0),
                "older": (START + 1, 999999000), "inside": (START + 2, 1000),
            }
            statuses = []
            for method, label in rows:
                status, body = rpc(host, method, read_request(method, *instants[label]), root)
                value = {"current": 3, "oldest": 2, "inside": 2}.get(label)
                if method == "GetDocument" and value is not None:
                    document_field = field(2, field(1, b"v") + field(2, field(2, value)))
                    assert status["grpc-status"] == "0" and document_field in body, (label, status, body)
                statuses.append(status)
            return statuses
        finally:
            child.stdin.close()
            try:
                child.wait(6)
            except subprocess.TimeoutExpired:
                child.terminate()
                child.wait(6)


parser = argparse.ArgumentParser(description="Compare direct Firestore gRPC read_time selectors.")
parser.add_argument("native", type=pathlib.Path)
parser.add_argument("reference", type=pathlib.Path)
args = parser.parse_args()
table = pathlib.Path(__file__).resolve().parents[2] / "verification/pict/firestore-grpc-readtime.tsv"
with table.open(newline="") as source:
    rows = list(csv.DictReader(source, delimiter="\t"))
differences = 0
for profile in ("emulator", "strict"):
    cases = [(row["Method"], row["Instant"]) for row in rows if row["Profile"] == profile]
    expected = probe(args.reference.resolve(), True, profile, cases)
    actual = probe(args.native.resolve(), False, profile, cases)
    for case, reference, native in zip(cases, expected, actual):
        if reference != native:
            differences += 1
            print(profile, case, "Rust", reference, "C", native)
    reference = probe(args.reference.resolve(), True, profile, (), configured_creation=True)
    native = probe(args.native.resolve(), False, profile, (), configured_creation=True)
    assert reference == native and [result["grpc-status"] for result in native] == ["0", "3"], (profile, reference, native)
    print(f"{profile}: configured creation boundary matches")
print(f"{len(rows) - differences} matching rows, {differences} differences")
raise SystemExit(1 if differences else 0)
