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


def probe(binary, reference, profile, rows, creation_offset=None, epoch_realtime=False):
    with tempfile.TemporaryDirectory() as directory:
        root = pathlib.Path(directory)
        ready, config = root / "ready", root / "fireemu.json"
        settings = {"schemaVersion": 1, "profile": profile, "daemon": {"clockStart": "2026-02-01T08:00:00Z"}}
        if epoch_realtime:
            settings["daemon"] = {"clockStart": "1970-01-01T00:00:00Z", "clock": "realtime"}
        if creation_offset is not None:
            creation = {-1: "2026-02-01T07:59:59Z", 0: "2026-02-01T08:00:00Z"}[creation_offset]
            settings["firestore"] = {"databaseCreateTime": creation}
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
                if child.poll() is not None:
                    raise AssertionError(child.returncode)
                time.sleep(.02)
            started = json.loads(ready.read_text())
            host = started["environment"]["FIRESTORE_EMULATOR_HOST"]
            control = urllib.parse.urlsplit(started["controlUrl"])

            def request(target, method, path, payload, token="owner"):
                conn = http.client.HTTPConnection(target, timeout=4)
                try:
                    body = None if payload is None else json.dumps(payload)
                    conn.request(method, path, body, {
                        "Content-Type": "application/json", "Authorization": f"Bearer {token}"
                    })
                    response = conn.getresponse()
                    body = response.read()
                    assert response.status == 200, (response.status, body)
                    return json.loads(body)
                finally:
                    conn.close()

            def advance(seconds):
                request(control.netloc, "POST", "/v1/sessions/default/clock:advance",
                        {"seconds": seconds}, started["controlToken"])

            def update(value):
                request(host, "PATCH", f"/v1/{DOCUMENT.decode()}",
                        {"fields": {"v": {"integerValue": str(value)}}})

            if epoch_realtime:
                clock = request(control.netloc, "GET", "/v1/sessions/default", None, started["controlToken"])["clock"]
                return clock["running"], clock["clock"].startswith("1970-01-01T00:00:")

            if creation_offset is not None:
                creation_seconds = START + creation_offset
                at_creation, _ = rpc(host, "ListCollectionIds", read_request("ListCollectionIds", creation_seconds, 0), root)
                before_creation, _ = rpc(host, "ListCollectionIds",
                                         read_request("ListCollectionIds", creation_seconds - 1, 999999000), root)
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


def startup_refusal(binary, reference, profile, creation, epoch_realtime=False):
    with tempfile.TemporaryDirectory() as directory:
        config = pathlib.Path(directory) / "fireemu.json"
        ready = pathlib.Path(directory) / "ready"
        daemon = ({"clockStart": "1970-01-01T00:00:00Z", "clock": "realtime"} if epoch_realtime
                  else {"clockStart": "2026-02-01T08:00:00Z"})
        config.write_text(json.dumps({
            "schemaVersion": 1, "profile": profile, "daemon": daemon,
            "firestore": {"databaseCreateTime": creation},
        }))
        args = [binary, "up", "--config", config, "--only", "firestore", "--owner-stdin",
                "--ready-file", ready, "--http-port", "0", "--firestore-port", "0"]
        if reference:
            args += ["--ui-port", "0", "--eventarc-port", "0"]
        child = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=6)
        diagnostic = next((line[line.index("firestore.databaseCreateTime"):] for line in child.stderr.splitlines()
                           if "firestore.databaseCreateTime" in line), "")
        return child.returncode != 0, ready.exists(), diagnostic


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
    for creation_offset in (-1, 0):
        reference = probe(args.reference.resolve(), True, profile, (), creation_offset=creation_offset)
        native = probe(args.native.resolve(), False, profile, (), creation_offset=creation_offset)
        assert reference == native and [result["grpc-status"] for result in native] == ["0", "3"], (profile, reference, native)
    print(f"{profile}: configured creation before and at startup matches")
    invalid_creation = (
        "2026-02-01T08:00:00.000001Z", "invalid", "2026-02-31T08:00:00Z", "2026-02-01T08:00:00",
        "2026-02-01T08:00:00.Z", "2026-02-01T08:00:00+24:00", True,
    )
    for creation in invalid_creation:
        expected = startup_refusal(args.reference.resolve(), True, profile, creation)
        actual = startup_refusal(args.native.resolve(), False, profile, creation)
        assert expected[0] and not expected[1] and expected[2]
        if expected != actual:
            differences += 1
            print(profile, repr(creation), "Rust", expected, "C", actual)
    reference_clock = probe(args.reference.resolve(), True, profile, (), epoch_realtime=True)
    native_clock = probe(args.native.resolve(), False, profile, (), epoch_realtime=True)
    assert reference_clock == (True, True), reference_clock
    if reference_clock != native_clock:
        differences += 1
        print(profile, "realtime epoch clock", "Rust", reference_clock, "C", native_clock)
    future_epoch = "1970-01-01T00:00:00.000001Z"
    expected = startup_refusal(args.reference.resolve(), True, profile, future_epoch, epoch_realtime=True)
    actual = startup_refusal(args.native.resolve(), False, profile, future_epoch, epoch_realtime=True)
    assert expected[0] and not expected[1] and expected[2]
    if expected != actual:
        differences += 1
        print(profile, "realtime epoch refusal", "Rust", expected, "C", actual)
    print(f"{profile}: compared the realtime epoch clock and {len(invalid_creation) + 1} startup refusals")
print(f"Compared {len(rows)} PICT rows, {differences} differences across the matrix and startup refusals")
raise SystemExit(1 if differences else 0)
