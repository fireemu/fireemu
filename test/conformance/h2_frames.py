#!/usr/bin/env python3
"""Sends HTTP/2 frame sequences to the Firestore listener of two emulator builds and compares how each reacts.

Each scenario opens one prior-knowledge h2c connection, exchanges SETTINGS, sends its frames and records the first
reaction: GOAWAY with its error code, RST_STREAM with its code on a stream, a response HEADERS frame, the connection
closing, or nothing within the timeout. The scenarios cover the frame rules h2spec checks (RFC 9113 sections 4 to
6) that need no particular response body. Each reaction is compared with the RFC requirement and with the reference.

usage: h2_frames.py NATIVE_CLI REFERENCE_CLI [--only NAME]
       h2_frames.py NATIVE_CLI --spec-only [--only NAME]
       h2_frames.py NATIVE_CLI --pict verification/pict/h2-frame-rules.tsv

With --pict, each row of the PICT table (frame type, the state of the stream it names, the defect) is built and
sent to NATIVE_CLI alone, and the answer is checked against what RFC 9113 allows for that row.
"""
import argparse
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
DATA, HEADERS, PRIORITY, RST_STREAM, SETTINGS, PUSH_PROMISE, PING, GOAWAY, WINDOW_UPDATE, CONTINUATION = range(10)
END_STREAM, ACK, END_HEADERS, PADDED, PRIO = 0x1, 0x1, 0x4, 0x8, 0x20
CODES = {0: "NO_ERROR", 1: "PROTOCOL_ERROR", 2: "INTERNAL_ERROR", 3: "FLOW_CONTROL_ERROR", 4: "SETTINGS_TIMEOUT",
         5: "STREAM_CLOSED", 6: "FRAME_SIZE_ERROR", 7: "REFUSED_STREAM", 8: "CANCEL", 9: "COMPRESSION_ERROR",
         10: "CONNECT_ERROR", 11: "ENHANCE_YOUR_CALM", 12: "INADEQUATE_SECURITY", 13: "HTTP_1_1_REQUIRED"}


def frame(kind, flags, stream, payload=b""):
    return struct.pack(">I", len(payload))[1:] + bytes([kind, flags]) + struct.pack(">I", stream) + payload


def literal(name, value):
    """Literal header field without indexing, new name, no Huffman (RFC 7541 section 6.2.2)."""
    n, v = name.encode(), value.encode()
    assert len(n) < 127 and len(v) < 127
    return b"\x00" + bytes([len(n)]) + n + bytes([len(v)]) + v


PROJECT_ID = "demo-h2-frames"
PROBE = b"probe!!!"
GRPC_PATH = "/google.firestore.v1.Firestore/GetDocument"


def request_block(path=GRPC_PATH):
    return b"".join(literal(k, v) for k, v in [(":method", "POST"), (":scheme", "http"), (":path", path),
                                                (":authority", "localhost"), ("content-type", "application/grpc"),
                                                ("te", "trailers")])


def headers(stream, flags=END_HEADERS, block=None, priority=None):
    payload = block if block is not None else request_block()
    if priority is not None:
        dep, weight = priority
        payload = struct.pack(">I", dep) + bytes([weight]) + payload
        flags |= PRIO
    return frame(HEADERS, flags, stream, payload)


def empty_grpc_message(stream, end=True):
    return frame(DATA, END_STREAM if end else 0, stream, b"\x00\x00\x00\x00\x00")


class Conn:
    def __init__(self, port, preface=PREFACE):
        self.s = socket.create_connection(("127.0.0.1", port), timeout=3)
        self.buf = b""
        self.s.sendall(preface)

    def handshake(self):
        self.s.sendall(frame(SETTINGS, 0, 0))
        deadline = time.time() + 3
        while time.time() < deadline:
            f = self.read()
            if f is None or isinstance(f, str):
                return
            if f[0] == SETTINGS and not f[1] & ACK:
                self.s.sendall(frame(SETTINGS, ACK, 0))
                self.settings = f[3]
                return

    def send(self, data):
        try:
            self.s.sendall(data)
        except OSError:
            pass

    def read(self, timeout=1.5):
        self.s.settimeout(timeout)
        while len(self.buf) < 9 or len(self.buf) < 9 + int.from_bytes(self.buf[:3], "big"):
            try:
                chunk = self.s.recv(65536)
            except socket.timeout:
                return "timeout"
            except OSError:
                return "closed"
            if not chunk:
                return "closed"
            self.buf += chunk
        n = int.from_bytes(self.buf[:3], "big")
        f = (self.buf[3], self.buf[4], int.from_bytes(self.buf[5:9], "big") & 0x7FFFFFFF, self.buf[9:9 + n])
        self.buf = self.buf[9 + n:]
        return f

    def reaction(self, timeout=1.5, skip_streams=()):
        """The first frame that is not SETTINGS, PING or WINDOW_UPDATE bookkeeping, as text."""
        deadline = time.time() + timeout
        while True:
            left = deadline - time.time()
            if left <= 0:
                return "timeout"
            f = self.read(left)
            if isinstance(f, str):
                return f
            kind, flags, stream, payload = f
            if kind == PING and flags & ACK and payload == PROBE:
                return "alive"
            if kind in (SETTINGS, PING, WINDOW_UPDATE):
                continue
            if kind == GOAWAY:
                return "GOAWAY " + CODES.get(int.from_bytes(payload[4:8], "big"), "?")
            if kind == RST_STREAM:
                return f"RST_STREAM {stream} " + CODES.get(int.from_bytes(payload[:4], "big"), "?")
            if stream in skip_streams:
                continue
            if kind == HEADERS:
                return f"HEADERS {stream}"
            if kind == DATA:
                return f"DATA {stream}"
            return f"frame {kind} on {stream}"

    def close(self):
        self.s.close()


def wait_response(c, stream):
    """Reads frames until the response on `stream` ends; True when it did."""
    deadline = time.time() + 3
    while time.time() < deadline:
        f = c.read(deadline - time.time())
        if isinstance(f, str):
            return False
        if f[2] == stream and f[0] in (HEADERS, DATA) and f[1] & END_STREAM:
            return True
        if f[0] in (GOAWAY, RST_STREAM):
            return False
    return False


# name -> (function(conn) -> reaction, accepted reactions per RFC 9113, section)
def s_priority_stream0(c):
    c.send(frame(PRIORITY, 0, 0, struct.pack(">I", 1) + b"\x0f"))
    return c.reaction()


def s_priority_bad_length(c):
    c.send(frame(PRIORITY, 0, 1, struct.pack(">I", 0) + b"\x0f\x00"))
    return c.reaction()


def s_priority_self(c):
    c.send(frame(PRIORITY, 0, 1, struct.pack(">I", 1) + b"\x0f"))
    return c.reaction()


def s_headers_self_dependency(c):
    c.send(headers(1, END_HEADERS, priority=(1, 15)) + empty_grpc_message(1))
    return c.reaction()


def s_goaway_on_stream(c):
    c.send(frame(GOAWAY, 0, 1, struct.pack(">II", 0, 0)))
    return c.reaction()


def s_stream_id_decreases(c):
    c.send(headers(5) + empty_grpc_message(5))
    wait_response(c, 5)
    c.send(headers(3) + empty_grpc_message(3))
    return c.reaction()


def s_headers_on_closed_stream(c):
    c.send(headers(1) + empty_grpc_message(1))
    wait_response(c, 1)
    c.send(headers(1, END_HEADERS | END_STREAM))
    return c.reaction()


def s_data_on_closed_stream(c):
    c.send(headers(1) + empty_grpc_message(1))
    wait_response(c, 1)
    c.send(empty_grpc_message(1))
    return c.reaction()


def s_concurrency_limit(c):
    limit = None
    raw = getattr(c, "settings", b"")
    for i in range(0, len(raw), 6):
        if int.from_bytes(raw[i:i + 2], "big") == 3:
            limit = int.from_bytes(raw[i + 2:i + 6], "big")
    if limit is None or limit > 512:
        return f"no usable limit ({limit})"
    data = b"".join(headers(2 * i + 1) for i in range(limit + 1))
    c.send(data)
    return c.reaction(skip_streams=set(range(1, 2 * limit + 1, 2)))


def s_window_update_half_closed(c):
    c.send(headers(1) + empty_grpc_message(1) + frame(WINDOW_UPDATE, 0, 1, struct.pack(">I", 1)))
    return c.reaction()


def s_priority_half_closed(c):
    c.send(headers(1) + empty_grpc_message(1) + frame(PRIORITY, 0, 1, struct.pack(">I", 0) + b"\x0f"))
    return c.reaction()


def indexed_literal(name, value):
    """Literal header field with incremental indexing, new name (RFC 7541 section 6.2.1): adds a table entry."""
    n, v = name.encode(), value.encode()
    return b"\x40" + bytes([len(n)]) + n + bytes([len(v)]) + v


NEWEST = b"\xbe"  # indexed header field 62: the newest dynamic table entry


def s_discarded_block_continuation(c):
    """A late HEADERS on a closed stream split across CONTINUATION, then one in a single frame: each must still update
    the HPACK table (RFC 9113 4.3) and reset only its stream; the next requests use the entries they added."""
    c.send(headers(1) + empty_grpc_message(1))
    wait_response(c, 1)
    late = indexed_literal("x-sync", "one")
    c.send(frame(HEADERS, END_STREAM, 1, late[:4]) + frame(CONTINUATION, END_HEADERS, 1, late[4:]) +
           headers(3, block=request_block() + NEWEST) + empty_grpc_message(3))
    first = [c.reaction(), c.reaction(skip_streams={1})]
    wait_response(c, 3)
    # a table size update is only allowed at the start of a block: left over bytes of the first block would break it
    c.send(headers(3, END_HEADERS | END_STREAM, block=b"\x3f\xe1\x1f" + indexed_literal("x-sync", "two")) +
           headers(5, block=request_block() + NEWEST) + empty_grpc_message(5))
    return " / ".join(first + [c.reaction(), c.reaction(skip_streams={3})])


def s_discarded_block_bad_hpack(c):
    """A discarded block whose HPACK is broken is a connection error (RFC 9113 4.3) even when it ends in CONTINUATION;
    nothing after it is processed."""
    c.send(headers(1) + empty_grpc_message(1))
    wait_response(c, 1)
    c.send(frame(HEADERS, END_STREAM, 1, indexed_literal("x-a", "b")) + frame(CONTINUATION, END_HEADERS, 1, b"\xff\xff") +
           frame(PING, 0, 0, PROBE))
    return " / ".join([c.reaction(), c.reaction(0.5)])


def _open(c, sids):
    for sid in sids:
        c.send(headers(sid) + empty_grpc_message(sid))
        if not wait_response(c, sid):
            return False
    return True


def s_skipped_stream_ids(port):
    """RFC 9113 5.1.1: ids the client skipped are closed and can never be opened (a connection error), unlike a stream
    that ran and closed (minimal processing, a stream error). Each probe runs on its own connection."""
    probes = [((1, 7), 1), ((1, 7), 7), ((1, 7), 3), ((1, 7), 5), ((5,), 1), ((1, 5, 9), 7),
              (tuple(range(1, 34, 4)), 31), (tuple(range(1, 34, 4)), 3), (tuple(range(1, 38, 4)), 3)]
    out = []
    for opened, late in probes:
        c = Conn(port)
        c.handshake()
        if not _open(c, opened):
            out.append("setup failed")
        else:
            c.send(headers(late, END_HEADERS | END_STREAM))
            out.append(f"{late}: " + c.reaction())
        c.close()
    return " / ".join(out)


def s_wide_self_dependency(c):
    sid = 0x01010101  # every byte of the dependency field is used
    c.send(headers(sid, END_HEADERS, priority=(sid, 15)) + empty_grpc_message(sid))
    return c.reaction()


def s_padded_self_dependency(c):
    payload = b"\x02" + struct.pack(">I", 1) + b"\x0f" + request_block() + b"\x00\x00"
    c.send(frame(HEADERS, END_HEADERS | PADDED | PRIO, 1, payload) + empty_grpc_message(1))
    return c.reaction()


def s_trailers_without_end_stream(c):
    c.send(headers(1) + empty_grpc_message(1, end=False) + frame(HEADERS, END_HEADERS, 1, literal("x-trailer", "1")))
    return c.reaction()


def s_invalid_preface(_c):
    return None


def rest_get_block(path="/"):
    return b"".join(literal(k, v) for k, v in [(":method", "GET"), (":scheme", "http"), (":path", path),
                                                (":authority", "localhost")])


def s_rest_get_root(c):
    c.send(headers(1, END_HEADERS | END_STREAM, block=rest_get_block("/")))
    return " / ".join([c.reaction(), c.reaction()])


def s_rest_window_update_half_closed(c):
    c.send(headers(1, END_HEADERS | END_STREAM, block=rest_get_block("/")) +
           frame(WINDOW_UPDATE, 0, 1, struct.pack(">I", 1)))
    return " / ".join([c.reaction(), c.reaction()])


# Where the reference answers differently, and why the server keeps its answer. Any other difference fails.
KNOWN_DIFFERENCES = {
    "priority_bad_length": "RFC 9113 6.3 makes a PRIORITY frame of the wrong length a stream error (FRAME_SIZE_ERROR); "
                           "the reference's h2 crate ends the whole connection with PROTOCOL_ERROR",
    "goaway_on_stream": "RFC 9113 6.8 makes GOAWAY on a stream a connection error of type PROTOCOL_ERROR; the "
                        "reference's h2 crate takes it as the client going away and answers GOAWAY NO_ERROR",
    "headers_on_closed_stream": "RFC 9113 5.1 allows a stream error after minimal processing; the server resets only "
                                "that stream so other RPCs on the connection go on, where h2 ends the connection",
    "discarded_block_continuation": "same as headers_on_closed_stream, with the block split across CONTINUATION: the "
                                    "server keeps the connection and its HPACK table, where h2 ends the connection",
    "discarded_block_bad_hpack": "RFC 7541 and RFC 9113 4.3 make a block that cannot be decompressed a "
                                 "COMPRESSION_ERROR; h2 answers PROTOCOL_ERROR because it ends the connection for the "
                                 "late HEADERS before decoding the block",
    "skipped_stream_ids": "a late HEADERS on a stream that ran and closed is a stream error here (as in "
                          "headers_on_closed_stream); h2 makes every id at or below the last one a connection error",
}


SCENARIOS = {
    # name: (function, reactions RFC 9113 allows, section)
    "priority_stream0": (s_priority_stream0, {"GOAWAY PROTOCOL_ERROR"}, "6.3"),
    "priority_bad_length": (s_priority_bad_length, {"RST_STREAM 1 FRAME_SIZE_ERROR", "GOAWAY FRAME_SIZE_ERROR"}, "6.3"),
    "priority_self_dependency": (s_priority_self, {"RST_STREAM 1 PROTOCOL_ERROR", "GOAWAY PROTOCOL_ERROR"}, "5.3.1"),
    "headers_self_dependency": (s_headers_self_dependency, {"RST_STREAM 1 PROTOCOL_ERROR", "GOAWAY PROTOCOL_ERROR"}, "5.3.1"),
    "goaway_on_stream": (s_goaway_on_stream, {"GOAWAY PROTOCOL_ERROR"}, "6.8"),
    "stream_id_decreases": (s_stream_id_decreases, {"GOAWAY PROTOCOL_ERROR"}, "5.1.1"),
    # RFC 9113 5.1 (closed): a connection error is a MAY; a stream error after minimal processing is allowed too
    "headers_on_closed_stream": (s_headers_on_closed_stream,
                                 {"GOAWAY STREAM_CLOSED", "GOAWAY PROTOCOL_ERROR", "RST_STREAM 1 STREAM_CLOSED"}, "5.1"),
    "data_on_closed_stream": (s_data_on_closed_stream, {"GOAWAY STREAM_CLOSED", "RST_STREAM 1 STREAM_CLOSED"}, "5.1"),
    "concurrency_limit": (s_concurrency_limit, {"RST_STREAM n REFUSED_STREAM", "RST_STREAM n PROTOCOL_ERROR"}, "5.1.2"),
    "window_update_half_closed": (s_window_update_half_closed, {"HEADERS 1"}, "5.1"),
    "priority_half_closed": (s_priority_half_closed, {"HEADERS 1"}, "5.1"),
    "invalid_preface": (s_invalid_preface, {"GOAWAY PROTOCOL_ERROR", "closed"}, "3.4"),
    # a stream error after minimal processing (RFC 9113 5.1); the HPACK entries the block added are usable afterwards
    "discarded_block_continuation": (s_discarded_block_continuation,
                                     {"RST_STREAM 1 STREAM_CLOSED / HEADERS 3 / RST_STREAM 3 STREAM_CLOSED / HEADERS 5"},
                                     "4.3"),
    "discarded_block_bad_hpack": (s_discarded_block_bad_hpack,
                                  {"GOAWAY COMPRESSION_ERROR / closed", "GOAWAY COMPRESSION_ERROR / timeout"}, "4.3"),
    # the last three probes: 8 skipped ranges are remembered (31, 3); a 9th makes the server forget the oldest (3), whose
    # id then reads as a closed stream (bounded memory; GOAWAY would be stricter)
    "skipped_stream_ids": (s_skipped_stream_ids,
                           {"1: RST_STREAM 1 STREAM_CLOSED / 7: RST_STREAM 7 STREAM_CLOSED / 3: GOAWAY PROTOCOL_ERROR / "
                            "5: GOAWAY PROTOCOL_ERROR / 1: GOAWAY PROTOCOL_ERROR / 7: GOAWAY PROTOCOL_ERROR / "
                            "31: GOAWAY PROTOCOL_ERROR / 3: GOAWAY PROTOCOL_ERROR / " + last
                            for last in ("3: GOAWAY PROTOCOL_ERROR", "3: RST_STREAM 3 STREAM_CLOSED")}, "5.1.1"),
    "wide_self_dependency": (s_wide_self_dependency,
                             {"RST_STREAM 16843009 PROTOCOL_ERROR", "GOAWAY PROTOCOL_ERROR"}, "5.3.1"),
    "padded_self_dependency": (s_padded_self_dependency, {"RST_STREAM 1 PROTOCOL_ERROR", "GOAWAY PROTOCOL_ERROR"},
                               "5.3.1"),
    "trailers_without_end_stream": (s_trailers_without_end_stream,
                                    {"RST_STREAM 1 PROTOCOL_ERROR", "GOAWAY PROTOCOL_ERROR"}, "8.1"),
    "rest_get_root": (s_rest_get_root, {"HEADERS 1 / DATA 1"}, "8.1"),
    "rest_window_update_half_closed": (s_rest_window_update_half_closed, {"HEADERS 1 / DATA 1"}, "5.1"),
}

CONNECTION_SCENARIOS = {"skipped_stream_ids"}  # open their own connections from the port


# --- PICT rows (verification/pict/h2-frame-rules.pict) ---

ALIVE = "alive"  # the connection goes on: the PING sent after the frame is answered first


def pict_frame(frame, target, defect, sid):
    """The frame under test for one row, naming stream `sid`."""
    dep = sid if defect == "selfdep" else 0
    if frame == "PRIORITY":
        payload = struct.pack(">I", dep) + b"\x0f"
        if defect == "badlength":
            payload += b"\x00"
        return frame_bytes(PRIORITY, 0, sid, payload)
    if frame == "GOAWAY":
        payload = struct.pack(">II", 0, 0)
        return frame_bytes(GOAWAY, 0, sid, payload[:7] if defect == "badlength" else payload)
    # HEADERS: a request, or trailers on the open stream, always with END_STREAM
    block = literal("grpc-status-probe", "1") if target == "open" else request_block()
    if defect == "badlength":
        return frame_bytes(HEADERS, END_HEADERS | END_STREAM | PRIO, sid, b"\x00\x00")
    prio = (dep, 15) if defect == "selfdep" else None
    return headers(sid, END_HEADERS | END_STREAM, block=block, priority=prio)


frame_bytes = frame


def pict_allowed(frame, target, defect, sid):
    """The answers RFC 9113 allows for one row."""
    if frame == "GOAWAY":
        if target != "conn0":
            return {"GOAWAY PROTOCOL_ERROR"}                      # 6.8
        return {"GOAWAY FRAME_SIZE_ERROR"} if defect == "badlength" else {ALIVE}  # 4.2
    if target == "conn0":  # PRIORITY 6.3, HEADERS 6.2; a bad length may be reported first (4.2)
        return {"GOAWAY PROTOCOL_ERROR"} | ({"GOAWAY FRAME_SIZE_ERROR"} if defect == "badlength" else set())
    if frame == "PRIORITY":
        if defect == "badlength":
            return {f"RST_STREAM {sid} FRAME_SIZE_ERROR"}         # 6.3
        if defect == "selfdep":
            return {f"RST_STREAM {sid} PROTOCOL_ERROR"}           # 5.3.1
        return {ALIVE}                                            # any state (6.3)
    # HEADERS
    if defect == "badlength":
        return {"GOAWAY FRAME_SIZE_ERROR"}                         # a field block: connection error (4.2)
    if target == "skipped":
        return {"GOAWAY PROTOCOL_ERROR"}                           # 5.1.1
    if target == "closed":
        return {f"RST_STREAM {sid} STREAM_CLOSED", "GOAWAY STREAM_CLOSED", "GOAWAY PROTOCOL_ERROR"}  # 5.1
    if defect == "selfdep":
        return {f"RST_STREAM {sid} PROTOCOL_ERROR"}               # 5.3.1
    return {f"HEADERS {sid}"}                                      # the request (or its trailers) is answered


def pict_run(c, frame, target, defect):
    sid = 1
    if target == "conn0":
        sid = 0
    elif target == "open":
        c.send(headers(1, END_HEADERS))
    elif target == "closed":
        c.send(headers(1) + empty_grpc_message(1))
        wait_response(c, 1)
    elif target == "skipped":
        c.send(headers(5) + empty_grpc_message(5))
        wait_response(c, 5)
        sid = 3
    c.send(pict_frame(frame, target, defect, sid) + frame_bytes(PING, 0, 0, PROBE))
    return sid, c.reaction(timeout=3)


def run_pict(binary, table):
    with open(table, encoding="utf-8") as f:
        lines = [line.rstrip("\n").split("\t") for line in f if line.strip()]
    header, rows = lines[0], lines[1:]
    assert header == ["Frame", "Target", "Defect"], header
    failures = 0
    with tempfile.TemporaryDirectory(prefix="h2-frames-") as tmp:
        child, port = start(binary, False, tmp)
        try:
            for frame, target, defect in rows:
                c = Conn(port)
                c.handshake()
                sid, got = pict_run(c, frame, target, defect)
                c.close()
                allowed = pict_allowed(frame, target, defect, sid)
                ok = got in allowed
                failures += not ok
                print(f"{'ok ' if ok else 'BAD'} {frame:8} {target:7} {defect:9} -> {got:32} "
                      f"allowed: {' | '.join(sorted(allowed))}")
        finally:
            child.terminate()
            child.wait(timeout=10)
    print(f"{len(rows)} rows, {failures} failures")
    return 1 if failures else 0


def start(binary, reference, tmp):
    ready = os.path.join(tmp, "ready")
    if os.path.exists(ready):
        os.unlink(ready)
    config = os.path.join(tmp, "fireemu.json")
    with open(config, "w", encoding="utf-8") as f:
        f.write('{"schemaVersion": 1}\n')
    args = [binary, "up", "--only", "firestore", "--project", PROJECT_ID, "--http-port", "0",
            "--firestore-port", "0", "--ready-file", ready, "--config", config]
    if reference:
        args += ["--ui-port", "0", "--eventarc-port", "0"]
    child = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(400):
        if os.path.exists(ready) and os.path.getsize(ready) > 0:
            break
        if child.poll() is not None:
            sys.exit(f"{binary} exited with {child.returncode}")
        time.sleep(0.02)
    with open(ready, encoding="utf-8") as f:
        host = json.load(f)["environment"]["FIRESTORE_EMULATOR_HOST"]
    return child, int(host.rsplit(":", 1)[1])


def run_all(binary, reference, names):
    out = {}
    with tempfile.TemporaryDirectory(prefix="h2-frames-") as tmp:
        child, port = start(binary, reference, tmp)
        try:
            for name in names:
                fn = SCENARIOS[name][0]
                if name in CONNECTION_SCENARIOS:
                    out[name] = fn(port)
                    continue
                if name == "invalid_preface":
                    c = Conn(port, preface=b"INVALID CONNECTION PREFACE\r\n\r\n")
                    out[name] = c.reaction()
                else:
                    c = Conn(port)
                    c.handshake()
                    out[name] = fn(c)
                    if name == "concurrency_limit" and out[name].startswith("RST_STREAM "):
                        # The limits differ (8 here, 200 in the reference): compare the reaction, not the stream
                        parts = out[name].split()
                        out[name] = f"RST_STREAM n {parts[2]}"
                c.close()
        finally:
            child.terminate()
            child.wait(timeout=10)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("native")
    ap.add_argument("reference", nargs="?")
    ap.add_argument("--only")
    ap.add_argument("--pict")
    ap.add_argument("--spec-only", action="store_true", help="check NATIVE_CLI against RFC 9113 alone (no reference)")
    args = ap.parse_args()
    if args.pict:
        return run_pict(args.native, args.pict)
    if args.spec_only:
        names = [args.only] if args.only else list(SCENARIOS)
        native = run_all(args.native, False, names)
        bad = [n for n in names if native[n] not in SCENARIOS[n][1]]
        for n in bad:
            print(f"BAD {n}: {native[n]}")
        print(f"{len(names)} scenarios, {len(bad)} failures")
        return 1 if bad else 0
    if not args.reference:
        ap.error("REFERENCE_CLI is required without --pict")
    names = [args.only] if args.only else list(SCENARIOS)
    native = run_all(args.native, False, names)
    ref = run_all(args.reference, True, names)
    failures = 0
    for name in names:
        _, allowed, section = SCENARIOS[name]
        spec_ok = native[name] in allowed
        same = native[name] == ref[name]
        known = name in KNOWN_DIFFERENCES
        if same and known:
            print(f"stale known difference {name}: the reference now answers the same")
        failures += (not spec_ok) + ((not same) != known)
        print(f"{'ok ' if spec_ok else 'BAD'} {'same' if same else 'DIFF'} {name:28} RFC 9113 {section:6} "
              f"native: {native[name]:32} reference: {ref[name]}")
    print(f"{len(names)} scenarios, {failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
