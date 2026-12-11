"""Control the HTTP/2 END_STREAM flag and DATA boundaries on a local Firestore listener."""
import csv
import json
import socket
import struct
import sys
import time
from collections import deque
from pathlib import Path

from h2.connection import H2Connection
from h2.events import DataReceived, ResponseReceived, TrailersReceived


def frame(payload):
    return struct.pack(">BI", 0, len(payload)) + payload


def terminal(endpoint, kind, end):
    host, port = endpoint.split(":")
    database = b"projects/fireemu-oracle-sbx/databases/(default)"
    handshake = bytes([10, len(database)]) + database
    with socket.create_connection((host, int(port)), timeout=5) as sock:
        h2 = H2Connection()
        h2.initiate_connection()
        h2.send_headers(1, [(":method", "POST"), (":scheme", "http"), (":authority", endpoint),
                            (":path", "/google.firestore.v1.Firestore/Write"), ("content-type", "application/grpc"),
                            ("te", "trailers"), ("authorization", "Bearer owner")])
        pending = deque()

        def receive(types):
            while True:
                if not pending:
                    data = sock.recv(65536)
                    assert data, "listener closed without a terminal frame"
                    pending.extend(h2.receive_data(data))
                    sock.sendall(h2.data_to_send())
                while pending:
                    event = pending.popleft()
                    if isinstance(event, types):
                        return event

        if kind == "empty":
            h2.send_data(1, frame(handshake))
            sock.sendall(h2.data_to_send())
            receive(DataReceived)
            message = bytes([26, 0])
        else:
            message = handshake + bytes([34, 1, 1])
        h2.send_data(1, frame(message), end_stream=end == "same")
        if end == "adjacent":
            h2.end_stream(1)
        sock.sendall(h2.data_to_send())
        if end == "delayed":
            time.sleep(.025)
            h2.end_stream(1)
            sock.sendall(h2.data_to_send())
        while True:
            headers = dict(receive((ResponseReceived, TrailersReceived)).headers)
            if b"grpc-status" in headers:
                return [headers[b"grpc-status"].decode(), headers.get(b"grpc-message", b"").decode()]


def main(endpoint, profile):
    table = Path(__file__).resolve().parents[2] / "verification/pict/firestore-write-terminal-frames.tsv"
    results = {}
    with table.open() as source:
        for row in csv.DictReader(source, delimiter="\t"):
            if row["Profile"] != profile:
                continue
            kind, end = row["Request"], row["End"]
            result = terminal(endpoint, kind, end)
            expected = ["0", ""]
            if kind == "empty" and end in ("delayed", "open"):
                expected = ["3", "empty write operation"]
            elif kind == "firstToken" and end == "open":
                expected = ["10", "resuming a stream not supported"]
            assert result == expected, (profile, kind, end, result, expected)
            results[kind + "/" + end] = result
    print(json.dumps(results))


if __name__ == "__main__":
    main(*sys.argv[1:])
