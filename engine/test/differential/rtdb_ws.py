"""Compare RTDB v5 exchanges with fireemu 0.79.3 over actual masked sockets."""

import argparse
import base64
import csv
import hashlib
import json
import os
import random
from pathlib import Path
import socket
import struct
from contextlib import contextmanager

from rtdb_filtered_events import OWNER, PROJECT, ROWS, SETTINGS, request, running


class Client:
    def __init__(self, sock, stream):
        self.sock = sock
        self.stream = stream

    def send(self, data, opcode=1, final=True):
        payload = data.encode() if isinstance(data, str) else data
        n = len(payload)
        length = bytes([128 + n]) if n < 126 else (b"\xfe" + struct.pack(">H", n)
                                                  if n <= 65535 else b"\xff" + struct.pack(">Q", n))
        mask = os.urandom(4)
        self.sock.sendall(bytes([opcode + 128 * final]) + length + mask +
                          bytes(c ^ mask[i % 4] for i, c in enumerate(payload)))

    def frame(self):
        op, length = self.stream.read(2)
        assert op & 128 and length < 128
        if length >= 126:
            length = int.from_bytes(self.stream.read(2 if length == 126 else 8), "big")
        data = self.stream.read(length)
        assert len(data) == length
        return op & 15, data

    def receive(self):
        op, data = self.frame()
        assert op == 1, (op, data[:50])
        if data.isdigit():
            parts = [self.frame() for _ in range(int(data))]
            assert all(code == 1 and len(part.decode()) == 16384 for code, part in parts[:-1])
            assert parts[-1][0] == 1 and 0 < len(parts[-1][1].decode()) <= 16384
            data = b"".join(part for _, part in parts)
        else:
            assert len(data.decode()) <= 16384
        return json.loads(data)

    def action(self, action, body, framing="single", pushes=0):
        text = json.dumps({"t": "d", "d": {"r": 17, "a": action, "b": body}}, ensure_ascii=False)
        if framing == "split":
            self.send("2")
            self.send(text[:9])
            self.send(text[9:])
        elif framing == "continuation":
            self.send(text[:9], final=False)
            self.send("hi", 9)
            assert self.frame() == (10, b"hi")
            self.send(text[9:], 0)
        else:
            self.send(text)
        records = [self.receive() for _ in range(pushes + 1)]
        assert records[-1]["d"].get("r") == 17, records[-1]
        answer = records[-1]["d"]["b"]
        if action == "gauth" and answer["s"] == "ok":
            assert isinstance(answer["d"].pop("expires"), int)
        return records


@contextmanager
def connect(address, version=5):
    host, port = address.split(":")
    with socket.create_connection((host, int(port)), 4) as sock, sock.makefile("rb") as stream:
        key = base64.b64encode(os.urandom(16))
        sock.sendall((f"GET /.ws?ns={PROJECT}&v={version} HTTP/1.1\r\nHost: {address}\r\n"
                      "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
                      f"Sec-WebSocket-Key: {key.decode()}\r\n\r\n").encode())
        status = stream.readline()
        assert status.startswith(b"HTTP/1.1 101 "), status
        accept = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
        headers = {}
        while True:
            line = stream.readline()
            if line == b"\r\n":
                break
            name, value = line.split(b":", 1)
            headers[name.lower()] = value.strip()
        assert headers[b"sec-websocket-accept"] == accept
        client = Client(sock, stream)
        hello = client.receive()
        if version == 5:
            h = hello["d"]["d"]
            assert hello["t"] == "c" and hello["d"]["t"] == "h"
            assert h["h"] == address and h["v"] == "5" and isinstance(h["ts"], int)
            assert len(h["s"]) == 32 and h["s"].isalnum()
        yield client, hello


def exercise(address):
    with connect(address, 4) as (_, shutdown):
        records = [shutdown]
    with connect(address) as (c, hello):
        records.append(hello["d"]["d"]["s"])
        c.send("0")
        c.send('{"t":"c","d":{"t":"p"}}')
        records.append(c.receive())
        records += c.action("s", {"c": {"sdk": 1}})
        records += c.action("auth", {"cred": "invalid"})
        records += c.action("gauth", {"cred": "owner"})
        with (Path(__file__).resolve().parents[2] / "verification/pict/rtdb_ws.tsv").open() as table:
            for row in csv.DictReader(table, delimiter="\t"):
                value = {"small": 42, "large": "a" * 40000, "unicode": "火" * 17000}[row["value"]]
                records += c.action(row["action"], {"p": "data", "d": {"x": value}}, row["framing"])
                records += c.action("g", {"p": "data"})
        records += c.action("p", {"p": "rows", "d": {"a": 1, "b": 2}})
        one = base64.b64encode(hashlib.sha1(b"number:3ff0000000000000").digest()).decode()
        records += c.action("q", {"p": "rows/a", "h": one})
        records += c.action("n", {"p": "rows/a"})
        records += c.action("p", {"p": "rows/a", "h": one, "d": 1})
        records += c.action("q", {"p": "/rows", "h": ""}, pushes=1)
        records += c.action("m", {"p": "rows", "d": {"a": 2, "c": True}}, pushes=1)
        records += c.action("p", {"p": "rows/a", "h": "bad", "d": 8})
        request(address, "PUT", ROWS, '{"a":3,"b":4}', OWNER)
        records.append(c.receive())
        records += c.action("n", {"p": "rows"})
        records += c.action("q", {"p": "rows", "t": 2, "q": {"i": ".key", "vf": "l", "l": 1}}, pushes=1)
        records += c.action("p", {"p": "rows/a", "d": 7}, pushes=1)
        records += c.action("n", {"p": "rows", "t": 2})
        records += c.action("q", {"p": "rows"}, pushes=1)
        with connect(address) as (peer, _):
            records += peer.action("gauth", {"cred": "owner"})
            records += peer.action("p", {"p": "rows/e", "d": 9})
            records.append(c.receive())
            records += peer.action("om", {"p": "rows", "d": {"b": 5, "c": 6}})
            records += peer.action("oc", {"p": "rows/c"})
            records += peer.action("o", {"p": "rows/d", "d": 8})
            peer.send(b"\x03\xe8", 8)
            assert peer.frame() == (8, b"\x03\xe8")
        # The closing peer can receive its close before the server applies pending writes.
        committed = c.receive()
        assert committed["d"]["a"] == "m" and committed["d"]["b"]["d"] == {"b": 5, "d": 8}
        records.append(committed)
        records += c.action("n", {"p": "rows"})
        records += c.action("g", {"p": "rows"})
        # App Check action parity (lenient base64url, malformed header with valid payload, alg:none refusal, invalid token).
        records += c.action("appcheck", {"token": "e30.e30=.x"})
        records += c.action("appcheck", {"token": "!!!.e30.x"})
        records += c.action("appcheck", {"token": "eyJhbGciOiJub25lIn0.e30.x"})
        records += c.action("appcheck", {"token": "not-a-jwt"})
        # onDisconnect numeric-key split-cancel, interleaved subtree order, and intermediate 5->4 Scala HashMap order persistence.
        records += c.action("q", {"p": "ord"})
        with connect(address) as (peer, _):
            records += peer.action("gauth", {"cred": "owner"})
            records += peer.action("o", {"p": "ord/s", "d": {"2": 2, "10": 10, "x": 1}})
            records += peer.action("oc", {"p": "ord/s/x"})
            records += peer.action("o", {"p": "ord/sub/a/x", "d": 1})
            records += peer.action("o", {"p": "ord/sub/b/y", "d": 2})
            records += peer.action("o", {"p": "ord/sub/a/z", "d": 3})
            for k in ("e2", "e3", "e4", "e5", "e6"):
                records += peer.action("o", {"p": f"ord/h/{k}/x", "d": k})
            records += peer.action("oc", {"p": "ord/h/e2"})
            peer.send(b"\x03\xe8", 8)
            assert peer.frame() == (8, b"\x03\xe8")
        ord_push = c.receive()
        records.append(json.dumps(ord_push))
        records += c.action("n", {"p": "ord"})
        request(address, "PUT", SETTINGS, '{"rules":{".read":true,".write":false}}', OWNER)
        records += c.action("unauth", {})
        records += c.action("q", {"p": "rows"}, pushes=1)
        records += c.action("p", {"p": "rows/a", "d": 2})
        request(address, "PUT", SETTINGS, '{"rules":{".read":false}}', OWNER)
        records.append(c.receive())
        records += c.action("q", {"p": "rows"})
        c.send(b"\xff")
        assert c.frame() == (8, b"\x03\xef")
    for raw, code in ((b"\x81\x01x", 1002), (b"\x81\xff" + struct.pack(">Q", 16777217) + os.urandom(4), 1009)):
        with connect(address) as (client, _):
            client.sock.sendall(raw)
            assert client.frame() == (8, struct.pack(">H", code))
    return records


def child_windows(address):
    """Replay tagged frames like a filtered view, ignoring deep merges into unknown children."""
    rng = random.Random(20261226)
    request(address, "PUT", SETTINGS, json.dumps({"rules": {".read": True, ".write": True,
                                                            "rows": {".indexOn": "ts"}}}), OWNER)
    last = {"i": "ts", "vf": "r", "l": 2}
    new = {"ts": 9, "label": "D"}
    cases = [
        (last, [("m", "rows/d", new)]),
        (last, [("m", "rows/a", {"ts": 9})]),
        (last, [("m", "rows/c", {"ts": 0})]),
        ({"i": "ts", "sp": 2}, [("m", "rows/a", {"ts": 5})]),
        ({"i": "ts", "sp": 3, "ep": 3}, [("m", "rows/a", {"ts": 3})]),
        ({"vf": "r", "l": 2}, [("m", "rows/d", new)]),
        (last, [("m", "rows", {"a/ts": 9})]),
        (last, [("m", "rows", {"d": new})]),
        ({**last, "sp": 2}, [("p", "rows/c/ts", 0)]),
    ]
    for bounds in (last, {"i": "ts", "vf": "l", "l": 2}, {"i": "ts", "sp": 2},
                   {"i": "ts", "sp": 3, "ep": 3}, {**last, "sp": 2}):
        writes = []
        for _ in range(36):
            key, ts = rng.choice("abcd"), rng.randrange(6)
            writes.append(rng.choice([("m", "rows", {key + "/ts": ts}), ("m", "rows/" + key, {"ts": ts}),
                                      ("p", "rows/" + key + "/ts", ts)]))
        cases.append((bounds, writes))
    with connect(address) as (client, _):
        for bounds, writes in cases:
            query = {"p": "rows", "q": bounds}
            seed = {key: {"ts": i, "label": key} for i, key in enumerate("abc", 1)}
            client.action("p", {"p": "rows", "d": seed})
            initial = client.action("q", dict(query, t=7), pushes=1)
            view = initial[0]["d"]["b"]["d"]
            for action, path, value in writes:
                body = {"p": path, "d": value}
                client.send(json.dumps({"t": "d", "d": {"r": 18, "a": action, "b": body}}))
                while True:
                    frame = client.receive()["d"]
                    if frame.get("r") == 18:
                        assert frame["b"]["s"] == "ok", frame
                        break
                    push = frame["b"]
                    assert push["t"] == 7, frame
                    prefix = push["p"].split("/")[1:]
                    edits = push["d"] if frame["a"] == "m" else {"": push["d"]}
                    for suffix, value in edits.items():
                        child, *rest = prefix + (suffix.split("/") if suffix else [])
                        if not rest:
                            view[child] = value
                        elif child in view:
                            view[child][rest[0]] = value
                    ordered = sorted(view, key=lambda k: (view[k]["ts"], k)) if "i" in bounds else sorted(view)
                    visible = [k for k in ordered if bounds.get("sp", 0) <= view[k]["ts"] <= bounds.get("ep", 9)]
                    if "l" in bounds:
                        visible = visible[:bounds["l"]] if bounds["vf"] == "l" else visible[-bounds["l"]:]
                    view = {k: view[k] for k in visible}
                result = client.action("g", query)[0]["d"]["b"]
                assert result["s"] == "ok" and view == (result["d"] or {}), (bounds, body, view, result)
            client.action("n", {"p": "rows", "t": 7})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("native", type=Path)
    parser.add_argument("--portctl", type=Path)
    args = parser.parse_args()
    for profile in ("emulator", "strict"):
        with running(args.reference.resolve(), True, profile, args.portctl) as address:
            expected = exercise(address)
        with running(args.native.resolve(), False, profile, args.portctl) as address:
            actual = exercise(address)
            child_windows(address)
        assert len(actual) == len(expected)
        for i, record in enumerate(expected):
            assert actual[i] == record, (profile, i, str(actual[i])[:200], str(record)[:200])
        print(f"{profile}: {len(actual)} RTDB WebSocket records match")


if __name__ == "__main__":
    main()
