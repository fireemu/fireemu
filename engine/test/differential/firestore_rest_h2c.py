#!/usr/bin/env python3
"""Differential test for Firestore REST over prior-knowledge h2c (HTTP/2).

Sends REST requests (PICT matrix + protocol edge cases + seeded random calls) over h2c to both the
native C emulator and the Rust reference, comparing `:status`, response `content-type` media type,
CORS `access-control-allow-origin`, absence of HTTP/2-forbidden connection headers, and normalized
bodies. Also verifies that native h2c matches native HTTP/1.1 on the same requests.

usage: firestore_rest_h2c.py NATIVE_CLI REFERENCE_CLI [--count N] [--seed S] [--pict PATH]
"""
import argparse
import csv
import http.client
import json
import os
from pathlib import Path
import random
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
DATA, HEADERS, PRIORITY, RST_STREAM, SETTINGS, PUSH_PROMISE, PING, GOAWAY, WINDOW_UPDATE, CONTINUATION = range(10)
END_STREAM, ACK, END_HEADERS, PADDED, PRIO = 0x1, 0x1, 0x4, 0x8, 0x20
FORBIDDEN_H2_HEADERS = frozenset(
    {"connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade"}
)

PROJECT = "demo-h2c-rest"
RESOURCE = f"projects/{PROJECT}/databases/(default)/documents"
DOCS = "/v1/" + RESOURCE
STAMP = "2026-02-01T08:00:00Z"
DEFAULT_PICT = Path(__file__).resolve().parents[2] / "verification/pict/firestore-rest-h2c.tsv"
DEFAULT_KNOWN = Path(__file__).resolve().parents[2] / "test/conformance/firestore_rest_h2c_known_differences.json"

HPACK_STATIC = [
    ("", ""),
    (":authority", ""), (":method", "GET"), (":method", "POST"), (":path", "/"),
    (":path", "/index.html"), (":scheme", "http"), (":scheme", "https"), (":status", "200"),
    (":status", "204"), (":status", "206"), (":status", "304"), (":status", "400"),
    (":status", "404"), (":status", "500"), ("accept-charset", ""), ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""), ("accept-ranges", ""), ("accept", ""), ("access-control-allow-origin", ""),
    ("age", ""), ("allow", ""), ("authorization", ""), ("cache-control", ""),
    ("content-disposition", ""), ("content-encoding", ""), ("content-language", ""), ("content-length", ""),
    ("content-location", ""), ("content-range", ""), ("content-type", ""), ("cookie", ""),
    ("date", ""), ("etag", ""), ("expect", ""), ("expires", ""),
    ("from", ""), ("host", ""), ("if-match", ""), ("if-modified-since", ""),
    ("if-none-match", ""), ("if-range", ""), ("if-unmodified-since", ""), ("last-modified", ""),
    ("link", ""), ("location", ""), ("max-forwards", ""), ("proxy-authenticate", ""),
    ("proxy-authorization", ""), ("range", ""), ("referer", ""), ("refresh", ""),
    ("retry-after", ""), ("server", ""), ("set-cookie", ""), ("strict-transport-security", ""),
    ("transfer-encoding", ""), ("user-agent", ""), ("vary", ""), ("via", ""),
    ("www-authenticate", ""),
]

# RFC 7541 Appendix B Huffman codes (symbol -> (code, nbits))
HPACK_HUFF = [
    (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28),
    (0xfffffe4, 28), (0xfffffe5, 28), (0xfffffe6, 28), (0xfffffe7, 28),
    (0xfffffe8, 28), (0xffffea, 24), (0x3ffffffc, 30), (0xfffffe9, 28),
    (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28), (0xfffffec, 28),
    (0xfffffed, 28), (0xfffffee, 28), (0xfffffef, 28), (0xffffff0, 28),
    (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28),
    (0xffffff4, 28), (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28),
    (0xffffff8, 28), (0xffffff9, 28), (0xffffffa, 28), (0xffffffb, 28),
    (0x14, 6), (0x3f8, 10), (0x3f9, 10), (0xffa, 12),
    (0x1ff9, 13), (0x15, 6), (0xf8, 8), (0x7fa, 11),
    (0x3fa, 10), (0x3fb, 10), (0xf9, 8), (0x7fb, 11),
    (0xfa, 8), (0x16, 6), (0x17, 6), (0x18, 6),
    (0x0, 5), (0x1, 5), (0x2, 5), (0x19, 6),
    (0x1a, 6), (0x1b, 6), (0x1c, 6), (0x1d, 6),
    (0x1e, 6), (0x1f, 6), (0x5c, 7), (0xfb, 8),
    (0x7ffc, 15), (0x20, 6), (0xffb, 12), (0x3fc, 10),
    (0x1ffa, 13), (0x21, 6), (0x5d, 7), (0x5e, 7),
    (0x5f, 7), (0x60, 7), (0x61, 7), (0x62, 7),
    (0x63, 7), (0x64, 7), (0x65, 7), (0x66, 7),
    (0x67, 7), (0x68, 7), (0x69, 7), (0x6a, 7),
    (0x6b, 7), (0x6c, 7), (0x6d, 7), (0x6e, 7),
    (0x6f, 7), (0x70, 7), (0x71, 7), (0x72, 7),
    (0xfc, 8), (0x73, 7), (0xfd, 8), (0x1ffb, 13),
    (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14), (0x22, 6),
    (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5),
    (0x24, 6), (0x5, 5), (0x25, 6), (0x26, 6),
    (0x27, 6), (0x6, 5), (0x74, 7), (0x75, 7),
    (0x28, 6), (0x29, 6), (0x2a, 6), (0x7, 5),
    (0x2b, 6), (0x76, 7), (0x2c, 6), (0x8, 5),
    (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7),
    (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15),
    (0x7fc, 11), (0x3ffd, 14), (0x1ffd, 13), (0xffffffc, 28),
    (0xfffe6, 20), (0x3fffd2, 22), (0xfffe7, 20), (0xfffe8, 20),
    (0x3fffd3, 22), (0x3fffd4, 22), (0x3fffd5, 22), (0x7fffd9, 23),
    (0x3fffd6, 22), (0x7fffda, 23), (0x7fffdb, 23), (0x7fffdc, 23),
    (0x7fffdd, 23), (0x7fffde, 23), (0xffffeb, 24), (0x7fffdf, 23),
    (0xffffec, 24), (0xffffed, 24), (0x3fffd7, 22), (0x7fffe0, 23),
    (0xffffee, 24), (0x7fffe1, 23), (0x7fffe2, 23), (0x7fffe3, 23),
    (0x7fffe4, 23), (0x1fffdc, 21), (0x3fffd8, 22), (0x7fffe5, 23),
    (0x3fffd9, 22), (0x7fffe6, 23), (0x7fffe7, 23), (0xffffef, 24),
    (0x3fffda, 22), (0x1fffdd, 21), (0xfffe9, 20), (0x3fffdb, 22),
    (0x3fffdc, 22), (0x7fffe8, 23), (0x7fffe9, 23), (0x1fffde, 21),
    (0x7fffea, 23), (0x3fffdd, 22), (0x3fffde, 22), (0xfffff0, 24),
    (0x1fffdf, 21), (0x3fffdf, 22), (0x7fffeb, 23), (0x7fffec, 23),
    (0x1fffe0, 21), (0x1fffe1, 21), (0x3fffe0, 22), (0x1fffe2, 21),
    (0x7fffed, 23), (0x3fffe1, 22), (0x7fffee, 23), (0x7fffef, 23),
    (0xfffea, 20), (0x3fffe2, 22), (0x3fffe3, 22), (0x3fffe4, 22),
    (0x7ffff0, 23), (0x3fffe5, 22), (0x3fffe6, 22), (0x7ffff1, 23),
    (0x3ffffe0, 26), (0x3ffffe1, 26), (0xfffeb, 20), (0x7fff1, 19),
    (0x3fffe7, 22), (0x7ffff2, 23), (0x3fffe8, 22), (0x1ffffec, 25),
    (0x3ffffe2, 26), (0x3ffffe3, 26), (0x3ffffe4, 26), (0x7ffffde, 27),
    (0x7ffffdf, 27), (0x3ffffe5, 26), (0xfffff1, 24), (0x1ffffed, 25),
    (0x7fff2, 19), (0x1fffe3, 21), (0x3ffffe6, 26), (0x7ffffe0, 27),
    (0x7ffffe1, 27), (0x3ffffe7, 26), (0x7ffffe2, 27), (0xfffff2, 24),
    (0x1fffe4, 21), (0x1fffe5, 21), (0x3ffffe8, 26), (0x3ffffe9, 26),
    (0xffffffd, 28), (0x7ffffe3, 27), (0x7ffffe4, 27), (0x7ffffe5, 27),
    (0xfffec, 20), (0xfffff3, 24), (0xfffed, 20), (0x1fffe6, 21),
    (0x3fffe9, 22), (0x1fffe7, 21), (0x1fffe8, 21), (0x7ffff3, 23),
    (0x3fffea, 22), (0x3fffeb, 22), (0x1ffffee, 25), (0x1ffffef, 25),
    (0xfffff4, 24), (0xfffff5, 24), (0x3ffffea, 26), (0x7ffff4, 23),
    (0x3ffffeb, 26), (0x7ffffe6, 27), (0x3ffffec, 26), (0x3ffffed, 26),
    (0x7ffffe7, 27), (0x7ffffe8, 27), (0x7ffffe9, 27), (0x7ffffea, 27),
    (0x7ffffeb, 27), (0xffffffe, 28), (0x7ffffec, 27), (0x7ffffed, 27),
    (0x7ffffee, 27), (0x7ffffef, 27), (0x7fffff0, 27), (0x3ffffee, 26),
]


def _build_huff_trie():
    root = {}
    for sym, (code, nbits) in enumerate(HPACK_HUFF):
        node = root
        for shift in range(nbits - 1, -1, -1):
            bit = (code >> shift) & 1
            node = node.setdefault(bit, {})
        node["sym"] = sym
    return root


HUFF_TRIE = _build_huff_trie()


def huff_decode(raw):
    out = bytearray()
    node = HUFF_TRIE
    bits_in_node = 0
    for byte in raw:
        for shift in range(7, -1, -1):
            bit = (byte >> shift) & 1
            node = node[bit]
            bits_in_node += 1
            if "sym" in node:
                out.append(node["sym"])
                node = HUFF_TRIE
                bits_in_node = 0
    if bits_in_node > 7:
        raise ValueError("invalid HPACK Huffman padding")
    return bytes(out)


class HpackDecoder:
    def __init__(self, max_size=4096):
        self.dyn = []
        self.max_size = max_size
        self.used = 0

    def _evict(self):
        while self.used > self.max_size and self.dyn:
            n, v = self.dyn.pop()
            self.used -= 32 + len(n) + len(v)

    def _insert(self, name, val):
        entry = 32 + len(name) + len(val)
        if entry > self.max_size:
            self.dyn.clear()
            self.used = 0
            return
        self.dyn.insert(0, (name, val))
        self.used += entry
        self._evict()

    def _get(self, idx):
        if 1 <= idx <= 61:
            return HPACK_STATIC[idx]
        d = idx - 62
        if 0 <= d < len(self.dyn):
            return self.dyn[d]
        raise ValueError(f"bad HPACK index {idx}")

    def _int(self, buf, pos, prefix):
        mask = (1 << prefix) - 1
        val = buf[pos] & mask
        pos += 1
        if val < mask:
            return val, pos
        m = 0
        while True:
            b = buf[pos]
            pos += 1
            val += (b & 0x7F) << m
            if not (b & 0x80):
                return val, pos
            m += 7

    def _str(self, buf, pos):
        huff = bool(buf[pos] & 0x80)
        ln, pos = self._int(buf, pos, 7)
        raw = buf[pos:pos + ln]
        pos += ln
        text = huff_decode(raw) if huff else raw
        return text.decode("latin1"), pos

    def decode(self, buf):
        pos = 0
        out = []
        while pos < len(buf):
            b = buf[pos]
            if b & 0x80:
                idx, pos = self._int(buf, pos, 7)
                out.append(self._get(idx))
            elif (b & 0xE0) == 0x20:
                self.max_size, pos = self._int(buf, pos, 5)
                self._evict()
            else:
                inc = (b & 0xC0) == 0x40
                idx, pos = self._int(buf, pos, 6 if inc else 4)
                if idx == 0:
                    name, pos = self._str(buf, pos)
                else:
                    name = self._get(idx)[0]
                val, pos = self._str(buf, pos)
                if inc:
                    self._insert(name, val)
                out.append((name, val))
        return out


def encode_hpack_int(val, prefix_bits, mask_bits=0):
    max_p = (1 << prefix_bits) - 1
    if val < max_p:
        return bytes([mask_bits | val])
    out = bytearray([mask_bits | max_p])
    val -= max_p
    while val >= 128:
        out.append(0x80 | (val & 0x7F))
        val >>= 7
    out.append(val)
    return bytes(out)


def encode_hpack_literal(name, val):
    nb, vb = name.encode("latin1"), val.encode("latin1")
    return b"\x00" + encode_hpack_int(len(nb), 7) + nb + encode_hpack_int(len(vb), 7) + vb


def h2_frame(kind, flags, stream, payload=b""):
    return struct.pack(">I", len(payload))[1:] + bytes([kind, flags]) + struct.pack(">I", stream) + payload


class H2Client:
    def __init__(self, port, initial_window=None):
        self.port = port
        self.s = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.buf = b""
        self.dec = HpackDecoder()
        self.next_sid = 1
        self.peer_conn_win = 65535
        self.peer_init_stream_win = 65535
        self.peer_max_frame = 16384
        settings_payload = b""
        if initial_window is not None:
            settings_payload = struct.pack(">HI", 4, initial_window)
        self.s.sendall(PREFACE + h2_frame(SETTINGS, 0, 0, settings_payload))
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            f = self._read_frame(deadline - time.monotonic())
            if f is None:
                raise RuntimeError("h2 handshake closed")
            if f[0] == SETTINGS and not (f[1] & ACK):
                self._apply_peer_settings(f[3])
                self.s.sendall(h2_frame(SETTINGS, ACK, 0))
                break

    def _apply_peer_settings(self, payload):
        for i in range(0, len(payload), 6):
            ident, val = struct.unpack(">HI", payload[i:i + 6])
            if ident == 4:
                self.peer_init_stream_win = val
            elif ident == 5:
                self.peer_max_frame = val

    def _read_frame(self, timeout=5.0):
        self.s.settimeout(max(0.05, timeout))
        while len(self.buf) < 9 or len(self.buf) < 9 + int.from_bytes(self.buf[:3], "big"):
            try:
                chunk = self.s.recv(65536)
            except socket.timeout:
                return None
            if not chunk:
                return None
            self.buf += chunk
        n = int.from_bytes(self.buf[:3], "big")
        f = (self.buf[3], self.buf[4], int.from_bytes(self.buf[5:9], "big") & 0x7FFFFFFF, self.buf[9:9 + n])
        self.buf = self.buf[9 + n:]
        return f

    def _drain_nonblocking(self, stream_wins, early_frames):
        timeout = self.s.gettimeout()
        self.s.settimeout(0.0)
        try:
            while True:
                ch = self.s.recv(65536)
                if not ch:
                    break
                self.buf += ch
        except BlockingIOError:
            pass
        finally:
            self.s.settimeout(timeout)
        while len(self.buf) >= 9 and len(self.buf) >= 9 + int.from_bytes(self.buf[:3], "big"):
            n = int.from_bytes(self.buf[:3], "big")
            f = (self.buf[3], self.buf[4], int.from_bytes(self.buf[5:9], "big") & 0x7FFFFFFF, self.buf[9:9 + n])
            self.buf = self.buf[9 + n:]
            if f[0] == WINDOW_UPDATE:
                inc = int.from_bytes(f[3], "big") & 0x7FFFFFFF
                if f[2] == 0:
                    self.peer_conn_win += inc
                elif f[2] in stream_wins:
                    stream_wins[f[2]] += inc
            elif f[0] == SETTINGS and not (f[1] & ACK):
                self._apply_peer_settings(f[3])
                self.s.sendall(h2_frame(SETTINGS, ACK, 0))
            elif f[0] == PING and not (f[1] & ACK):
                self.s.sendall(h2_frame(PING, ACK, 0, f[3]))
            else:
                early_frames.append(f)

    def request(self, method, path, headers=None, body=b"", cl_override=None, window_step=None):
        sid = self.next_sid
        self.next_sid += 2
        hs = [(":method", method), (":scheme", "http"), (":path", path), (":authority", f"127.0.0.1:{self.port}")]
        if headers:
            hs.extend(headers)
        if cl_override is not None:
            hs.append(("content-length", str(cl_override)))
        blk = b"".join(encode_hpack_literal(k, v) for k, v in hs)
        stream_wins = {sid: self.peer_init_stream_win}
        early_frames = []
        send_data = bool(body) or cl_override is not None
        hflags = END_HEADERS | (0 if send_data else END_STREAM)
        # Split large request header blocks across CONTINUATION if needed
        for off in range(0, max(1, len(blk)), self.peer_max_frame):
            chunk = blk[off:off + self.peer_max_frame]
            last = off + self.peer_max_frame >= len(blk)
            if off == 0:
                self.s.sendall(h2_frame(HEADERS, (END_HEADERS if last else 0) | (0 if send_data else END_STREAM), sid, chunk))
            else:
                self.s.sendall(h2_frame(CONTINUATION, END_HEADERS if last else 0, sid, chunk))
        if send_data:
            pos = 0
            while pos < len(body) or (pos == 0 and len(body) == 0):
                previous_timeout = self.s.gettimeout()
                self._drain_nonblocking(stream_wins, early_frames)
                assert self.s.gettimeout() == previous_timeout
                if len(body) == 0:
                    self.s.sendall(h2_frame(DATA, END_STREAM, sid, b""))
                    break
                avail = min(self.peer_conn_win, stream_wins[sid], self.peer_max_frame)
                if avail <= 0:
                    f = self._read_frame(5.0)
                    if f is None:
                        break
                    if f[0] == WINDOW_UPDATE:
                        inc = int.from_bytes(f[3], "big") & 0x7FFFFFFF
                        if f[2] == 0:
                            self.peer_conn_win += inc
                        elif f[2] in stream_wins:
                            stream_wins[f[2]] += inc
                    elif f[0] == SETTINGS and not (f[1] & ACK):
                        self._apply_peer_settings(f[3])
                        self.s.sendall(h2_frame(SETTINGS, ACK, 0))
                    else:
                        early_frames.append(f)
                        if f[2] == sid and (f[0] == RST_STREAM or (f[1] & END_STREAM)):
                            break
                    continue
                take = min(avail, len(body) - pos)
                chunk = body[pos:pos + take]
                pos += take
                self.peer_conn_win -= take
                stream_wins[sid] -= take
                self.s.sendall(h2_frame(DATA, END_STREAM if pos >= len(body) else 0, sid, chunk))
                if pos >= len(body):
                    break

        resp_headers = []
        resp_body = bytearray()
        data_frames = 0
        rst_code = None
        hblock = bytearray()
        in_headers = False
        pending_end = False

        def handle_frame(f):
            nonlocal data_frames, rst_code, in_headers, pending_end
            kind, flags, fsid, payload = f
            if kind == SETTINGS and not (flags & ACK):
                self._apply_peer_settings(payload)
                self.s.sendall(h2_frame(SETTINGS, ACK, 0))
                return False
            if kind == PING and not (flags & ACK):
                self.s.sendall(h2_frame(PING, ACK, 0, payload))
                return False
            if kind == WINDOW_UPDATE:
                inc = int.from_bytes(payload, "big") & 0x7FFFFFFF
                if fsid == 0:
                    self.peer_conn_win += inc
                elif fsid in stream_wins:
                    stream_wins[fsid] += inc
                return False
            if fsid != sid:
                return False
            if kind == RST_STREAM:
                rst_code = int.from_bytes(payload[:4], "big")
                return True
            if kind == HEADERS:
                p = payload
                if flags & PADDED:
                    pad = p[0]
                    p = p[1:len(p) - pad]
                if flags & PRIO:
                    p = p[5:]
                hblock.extend(p)
                in_headers = not (flags & END_HEADERS)
                pending_end = bool(flags & END_STREAM)
                if not in_headers:
                    resp_headers.extend(self.dec.decode(bytes(hblock)))
                    hblock.clear()
                    return pending_end
                return False
            if kind == CONTINUATION:
                hblock.extend(payload)
                if flags & END_HEADERS:
                    in_headers = False
                    resp_headers.extend(self.dec.decode(bytes(hblock)))
                    hblock.clear()
                    return pending_end
                return False
            if kind == DATA:
                p = payload
                if flags & PADDED:
                    pad = p[0]
                    p = p[1:len(p) - pad]
                resp_body.extend(p)
                data_frames += 1
                if len(payload) > 0:
                    inc = window_step if window_step is not None else len(payload)
                    self.s.sendall(h2_frame(WINDOW_UPDATE, 0, 0, struct.pack(">I", inc)))
                    self.s.sendall(h2_frame(WINDOW_UPDATE, 0, sid, struct.pack(">I", inc)))
                return bool(flags & END_STREAM)
            return False

        for f in early_frames:
            if handle_frame(f):
                return {"headers": resp_headers, "body": bytes(resp_body), "data_frames": data_frames, "rst": rst_code}
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            f = self._read_frame(deadline - time.monotonic())
            if f is None:
                break
            if handle_frame(f):
                break
        return {"headers": resp_headers, "body": bytes(resp_body), "data_frames": data_frames, "rst": rst_code}

    def close(self):
        self.s.close()


def h1_request(port, method, path, headers=None, body=b""):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        hdr_dict = {}
        if headers:
            for k, v in headers:
                hdr_dict[k] = v
        conn.request(method, path, body if body else None, hdr_dict)
        resp = conn.getresponse()
        raw = resp.read()
        hmap = [(k.lower(), v) for k, v in resp.getheaders()]
        return resp.status, hmap, raw
    finally:
        conn.close()


NATIVE_TX_LIMIT = 256


def start_server(binary, profile, reference, tmp):
    ready = Path(tmp) / f"ready-{profile}-{'ref' if reference else 'nat'}"
    config = Path(tmp) / f"cfg-{profile}-{'ref' if reference else 'nat'}.json"
    config.write_text(json.dumps({"schemaVersion": 1, "profile": profile, "daemon": {"clockStart": STAMP}}))
    args = [str(binary), "up", "--only", "firestore", "--project", PROJECT,
            "--http-port", "0", "--firestore-port", "0",
            "--ready-file", str(ready), "--owner-stdin", "--config", str(config)]
    if reference:
        args += ["--ui-port", "0", "--hub-port", "0", "--logging-port", "0", "--eventarc-port", "0"]
    env = os.environ.copy()
    if not reference:
        env["FIREEMU_MAX_ACTIVE_TRANSACTIONS"] = str(NATIVE_TX_LIMIT)
    child = subprocess.Popen(args, env=env, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.monotonic() + 10.0
    while not ready.exists() or ready.stat().st_size == 0:
        if child.poll() is not None or time.monotonic() >= deadline:
            raise RuntimeError(f"failed to start {binary} (rc={child.poll()})")
        time.sleep(0.02)
    host = json.loads(ready.read_text())["environment"]["FIRESTORE_EMULATOR_HOST"]
    return child, int(host.rsplit(":", 1)[1])


def stop_server(child):
    try:
        child.stdin.close()
    except OSError:
        pass
    try:
        child.wait(timeout=5)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()


TS_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z")


def normalize_json(obj):
    if isinstance(obj, dict):
        return {k: ("<TIME>" if k in ("createTime", "updateTime", "readTime", "commitTime") else normalize_json(v))
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [normalize_json(x) for x in obj]
    if isinstance(obj, str):
        return TS_RE.sub("<TIME>", obj)
    return obj


def normalize_body(raw):
    if not raw:
        return ("empty", "")
    try:
        return ("json", normalize_json(json.loads(raw.decode("utf-8"))))
    except Exception:
        return ("text", TS_RE.sub("<TIME>", raw.decode("utf-8", errors="replace")))


def media_type(headers):
    for k, v in headers:
        if k == "content-type":
            return v.split(";", 1)[0].strip().lower()
    return ""


def first_header(headers, name):
    for k, v in headers:
        if k == name:
            return v
    return None


def assert_h2_header_hygiene(headers, label):
    for k, _ in headers:
        if k != k.lower():
            raise AssertionError(f"{label}: uppercase HTTP/2 response header name {k!r}")
        if k in FORBIDDEN_H2_HEADERS:
            raise AssertionError(f"{label}: forbidden HTTP/2 connection header {k!r}")


def build_pict_case(row):
    method = row["Method"]
    route = row["Route"]
    bsize = row["BodySize"]
    origin = row["Origin"]
    if route == "root":
        path = "/"
    elif route == "doc_existing":
        path = f"{DOCS}/items/existing"
    elif route == "doc_missing":
        path = f"{DOCS}/items/missing"
    elif route == "run_query":
        path = f"{DOCS}:runQuery"
    elif route == "commit":
        path = f"{DOCS}:commit"
    else:
        raise ValueError(route)

    headers = [("authorization", "Bearer owner")]
    if origin == "loopback":
        headers.append(("origin", "http://localhost:3000"))
    elif origin == "forbidden":
        headers.append(("origin", "https://evil.example"))

    body = b""
    if bsize == "small":
        headers.append(("content-type", "application/json"))
        if route == "run_query":
            body = json.dumps({"structuredQuery": {"from": [{"collectionId": "items"}]}}).encode()
        elif route == "commit":
            body = json.dumps({"writes": [{"update": {
                "name": f"{RESOURCE}/items/committed",
                "fields": {"k": {"stringValue": "v"}},
            }}]}).encode()
        else:
            body = json.dumps({"fields": {"k": {"stringValue": "small-val"}}}).encode()
    elif bsize == "invalid_json":
        headers.append(("content-type", "application/json"))
        body = b"{not json"
    elif bsize == "large":
        headers.append(("content-type", "application/json"))
        big_text = "L" * 75000
        if route == "run_query":
            body = json.dumps({
                "structuredQuery": {
                    "from": [{"collectionId": "items"}],
                    "where": {"fieldFilter": {
                        "field": {"fieldPath": "pad"},
                        "op": "EQUAL",
                        "value": {"stringValue": big_text},
                    }},
                }
            }).encode()
        elif route == "commit":
            body = json.dumps({"writes": [{"update": {
                "name": f"{RESOURCE}/items/bigcommit",
                "fields": {"pad": {"stringValue": big_text}},
            }}]}).encode()
        else:
            body = json.dumps({"fields": {"pad": {"stringValue": big_text}}}).encode()
    return method, path, headers, body


def seed_server(port):
    c = H2Client(port)
    try:
        r = c.request(
            "PATCH",
            f"{DOCS}/items/existing",
            [("authorization", "Bearer owner"), ("content-type", "application/json")],
            json.dumps({"fields": {"k": {"stringValue": "seed"}, "n": {"integerValue": "7"}}}).encode(),
        )
        assert first_header(r["headers"], ":status") == "200", r
    finally:
        c.close()


def summary_h2(resp, label):
    assert resp["rst"] is None, f"{label}: unexpected RST_STREAM {resp['rst']}"
    assert_h2_header_hygiene(resp["headers"], label)
    status = int(first_header(resp["headers"], ":status"))
    ct = media_type(resp["headers"])
    acao = first_header(resp["headers"], "access-control-allow-origin")
    body = normalize_body(resp["body"])
    return {"status": status, "content_type": ct, "acao": acao, "body": body}


def summary_h1(status, headers, raw):
    ct = media_type(headers)
    acao = first_header(headers, "access-control-allow-origin")
    body = normalize_body(raw)
    return {"status": status, "content_type": ct, "acao": acao, "body": body}


def check_cancelled_transactions(port):
    """A reset before any DATA must release a newly allocated slot, even with a frozen clock."""
    client = H2Client(port, initial_window=0)
    headers = [("authorization", "Bearer owner"), ("content-type", "application/json")]
    query = {"from": [{"collectionId": "items"}]}
    requests = [
        ("beginTransaction", {}),
        ("runQuery", {"structuredQuery": query, "newTransaction": {}}),
        ("runAggregationQuery", {"structuredAggregationQuery": {
            "structuredQuery": query, "aggregations": [{"count": {}, "alias": "total"}]}, "newTransaction": {}}),
    ]
    try:
        # Exceed the configured limit on each route so even a leak confined to one route exhausts the pool.
        for index, (action, data) in enumerate(requests * (NATIVE_TX_LIMIT + 1)):
            sid = 2 * index + 1
            fields = [(":method", "POST"), (":scheme", "http"), (":path", DOCS + ":" + action),
                      (":authority", f"127.0.0.1:{port}"), *headers]
            block = b"".join(encode_hpack_literal(k, v) for k, v in fields)
            client.s.sendall(h2_frame(HEADERS, END_HEADERS, sid, block) +
                             h2_frame(DATA, END_STREAM, sid, json.dumps(data).encode()))
            while True:
                kind, flags, stream, payload = client._read_frame()
                if stream != sid:
                    continue
                assert kind == HEADERS and flags & END_HEADERS, (action, index, kind)
                status = first_header(client.dec.decode(payload), ":status")
                assert status == "200", (action, index, status)
                client.s.sendall(h2_frame(RST_STREAM, 0, sid, struct.pack(">I", 8)))
                break
    finally:
        client.close()


def run_protocol_checks(port, label):
    out = {}
    # 1. Flow-controlled large response (> 80 KiB) with 4096-byte initial window
    big_val = "W" * 82000
    c = H2Client(port, initial_window=4096)
    try:
        r_put = c.request(
            "PATCH",
            f"{DOCS}/items/flowbig",
            [("authorization", "Bearer owner"), ("content-type", "application/json")],
            json.dumps({"fields": {"blob": {"stringValue": big_val}}}).encode(),
            window_step=4096,
        )
        assert r_put["data_frames"] >= 10, f"{label}: expected flow-controlled DATA splits, got {r_put['data_frames']}"
        out["flow_patch"] = summary_h2(r_put, f"{label}:flow_patch")

        r_get = c.request("GET", f"{DOCS}/items/flowbig", [("authorization", "Bearer owner")], window_step=4096)
        assert r_get["data_frames"] >= 10, f"{label}: expected flow-controlled GET DATA splits, got {r_get['data_frames']}"
        out["flow_get"] = summary_h2(r_get, f"{label}:flow_get")

        # 2. Mixed REST and gRPC on the same h2c connection
        doc_name = f"{RESOURCE}/items/flowbig".encode()
        pb = b"\x0a" + bytes([len(doc_name)]) + doc_name
        grpc_payload = struct.pack(">BI", 0, len(pb)) + pb
        r_grpc = c.request(
            "POST",
            "/google.firestore.v1.Firestore/GetDocument",
            [("content-type", "application/grpc"), ("te", "trailers"), ("authorization", "Bearer owner")],
            grpc_payload,
            window_step=4096,
        )
        assert r_grpc["rst"] is None and first_header(r_grpc["headers"], ":status") == "200", r_grpc
        assert first_header(r_grpc["headers"], "grpc-status") == "0", r_grpc["headers"]
        assert len(r_grpc["body"]) > 80000, len(r_grpc["body"])

        r_after = c.request("GET", "/", [])
        out["after_grpc_root"] = summary_h2(r_after, f"{label}:after_grpc_root")
    finally:
        c.close()

    # 3. Content-length mismatch resets only that stream with PROTOCOL_ERROR (1)
    c = H2Client(port)
    try:
        r_bad_cl = c.request(
            "POST",
            f"{DOCS}:commit",
            [("authorization", "Bearer owner"), ("content-type", "application/json")],
            b"{}",
            cl_override=99,
        )
        out["cl_mismatch_rst"] = r_bad_cl["rst"]
        r_ok = c.request("GET", "/", [])
        out["after_cl_mismatch"] = summary_h2(r_ok, f"{label}:after_cl_mismatch")
    finally:
        c.close()

    # 4. Oversized body (> 11 MiB) returns 400 INVALID_ARGUMENT
    c = H2Client(port)
    try:
        oversized = b'{"writes":[]}' + b" " * (11 * 1024 * 1024)
        r_over = c.request(
            "POST",
            f"{DOCS}:commit",
            [("authorization", "Bearer owner"), ("content-type", "application/json")],
            oversized,
        )
        out["oversized_commit"] = summary_h2(r_over, f"{label}:oversized_commit")
    finally:
        c.close()

    return out


def random_cases(count, seed):
    rng = random.Random(seed)
    cases = []
    for i in range(count):
        kind = rng.choice(["patch", "get_existing", "get_missing", "commit", "run_query", "delete", "head", "options"])
        doc_id = f"rnd{i % 6}"
        origin = rng.choice([None, "http://localhost:3000", "https://evil.example"])
        hdrs = [("authorization", "Bearer owner")]
        if origin is not None:
            hdrs.append(("origin", origin))
        if kind == "patch":
            hdrs.append(("content-type", "application/json"))
            val = rng.choice([
                {"stringValue": "x" * rng.choice([0, 5, 64, 512])},
                {"integerValue": str(rng.randint(-1000, 1000))},
                {"booleanValue": rng.choice([True, False])},
                {"nullValue": None},
            ])
            body = json.dumps({"fields": {"v": val, "tag": {"stringValue": f"t{i}"}}}).encode()
            cases.append((f"rand[{i}]:PATCH:{doc_id}:{origin}", "PATCH", f"{DOCS}/rnd/{doc_id}", hdrs, body))
        elif kind == "get_existing":
            cases.append((f"rand[{i}]:GET:{doc_id}:{origin}", "GET", f"{DOCS}/rnd/{doc_id}", hdrs, b""))
        elif kind == "get_missing":
            cases.append((f"rand[{i}]:GET:miss{i}:{origin}", "GET", f"{DOCS}/rnd/miss{i}", hdrs, b""))
        elif kind == "commit":
            hdrs.append(("content-type", "application/json"))
            body = json.dumps({"writes": [{"update": {
                "name": f"{RESOURCE}/rnd/{doc_id}",
                "fields": {"c": {"integerValue": str(i)}},
            }}]}).encode()
            cases.append((f"rand[{i}]:commit:{doc_id}:{origin}", "POST", f"{DOCS}:commit", hdrs, body))
        elif kind == "run_query":
            hdrs.append(("content-type", "application/json"))
            body = json.dumps({"structuredQuery": {
                "from": [{"collectionId": "rnd"}],
                "orderBy": [{"field": {"fieldPath": "__name__"}, "direction": "ASCENDING"}],
            }}).encode()
            cases.append((f"rand[{i}]:runQuery:{origin}", "POST", f"{DOCS}:runQuery", hdrs, body))
        elif kind == "delete":
            cases.append((f"rand[{i}]:DELETE:{doc_id}:{origin}", "DELETE", f"{DOCS}/rnd/{doc_id}", hdrs, b""))
        elif kind == "head":
            cases.append((f"rand[{i}]:HEAD:{doc_id}:{origin}", "HEAD", f"{DOCS}/rnd/{doc_id}", hdrs, b""))
        else:
            cases.append((f"rand[{i}]:OPTIONS:{doc_id}:{origin}", "OPTIONS", f"{DOCS}/rnd/{doc_id}", hdrs, b""))
    return cases


def main():
    t0 = time.monotonic()
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("native", type=Path)
    ap.add_argument("reference", type=Path)
    ap.add_argument("--count", type=int, default=40, help="number of seeded random REST requests (default: 40)")
    ap.add_argument("--seed", type=int, default=1, help="RNG seed for random requests (default: 1)")
    ap.add_argument("--pict", type=Path, default=DEFAULT_PICT, help="PICT TSV table path")
    ap.add_argument("--known", type=Path, default=DEFAULT_KNOWN, help="pinned known differences JSON")
    args = ap.parse_args()

    known = json.loads(args.known.read_text()) if args.known.exists() else {}
    with args.pict.open(newline="") as f:
        pict_rows = list(csv.DictReader(f, delimiter="\t"))

    observed_diffs = {}
    total_cases = 0

    with tempfile.TemporaryDirectory(prefix="firestore-rest-h2c-") as tmp:
        for profile in ("emulator", "strict"):
            rows = [r for r in pict_rows if r["Profile"] == profile]
            ref_proc, ref_port = start_server(args.reference.resolve(), profile, True, tmp)
            nat_proc, nat_port = start_server(args.native.resolve(), profile, False, tmp)
            try:
                seed_server(ref_port)
                seed_server(nat_port)
                check_cancelled_transactions(nat_port)

                # Run PICT rows: compare native h2c vs reference h2c, and native h2c vs native HTTP/1.
                for idx, row in enumerate(rows):
                    # Re-seed `existing` before each case so DELETE doesn't perturb later rows.
                    if row["Route"] == "doc_existing":
                        seed_server(ref_port)
                        seed_server(nat_port)
                    method, path, headers, body = build_pict_case(row)
                    key = f"pict/{profile}/{row['Method']}/{row['Route']}/{row['BodySize']}/{row['Origin']}"
                    total_cases += 1

                    rc = H2Client(ref_port)
                    nc = H2Client(nat_port)
                    try:
                        ref_h2 = summary_h2(rc.request(method, path, headers, body), f"ref:{key}")
                        nat_h2 = summary_h2(nc.request(method, path, headers, body), f"nat:{key}")
                    finally:
                        rc.close()
                        nc.close()

                    if ref_h2 != nat_h2:
                        observed_diffs[key] = {"reference": ref_h2, "native": nat_h2}

                    # Also verify native h2c matches native HTTP/1 on a fresh state for this row.
                    # RFC 9112 HTTP/1.1 clients never read a response body for HEAD, whereas HTTP/2 (hyper
                    # and native h2c alike) delivers the route's body; compare headers/status for HEAD.
                    if row["Route"] == "doc_existing":
                        seed_server(nat_port)
                    h1_st, h1_hdrs, h1_raw = h1_request(nat_port, method, path, headers, body)
                    nat_h1 = summary_h1(h1_st, h1_hdrs, h1_raw)
                    h2_cmp = {k: v for k, v in nat_h2.items() if not (method == "HEAD" and k == "body")}
                    h1_cmp = {k: v for k, v in nat_h1.items() if not (method == "HEAD" and k == "body")}
                    if h2_cmp != h1_cmp:
                        observed_diffs[f"h1_parity/{key}"] = {"h2c": h2_cmp, "http1": h1_cmp}

                # Protocol edge checks (flow control, mixed REST+gRPC, CL mismatch, >11 MiB)
                ref_proto = run_protocol_checks(ref_port, f"ref:{profile}")
                nat_proto = run_protocol_checks(nat_port, f"nat:{profile}")
                for pname in sorted(ref_proto):
                    total_cases += 1
                    pkey = f"proto/{profile}/{pname}"
                    if ref_proto[pname] != nat_proto[pname]:
                        observed_diffs[pkey] = {"reference": ref_proto[pname], "native": nat_proto[pname]}

                # Seeded random REST calls on one persistent multiplexed h2c connection (emulator profile)
                if profile == "emulator" and args.count > 0:
                    rc = H2Client(ref_port)
                    nc = H2Client(nat_port)
                    try:
                        for cname, method, path, headers, body in random_cases(args.count, args.seed):
                            total_cases += 1
                            ref_r = summary_h2(rc.request(method, path, headers, body), f"ref:{cname}")
                            nat_r = summary_h2(nc.request(method, path, headers, body), f"nat:{cname}")
                            if ref_r != nat_r:
                                observed_diffs[cname] = {"reference": ref_r, "native": nat_r}
                    finally:
                        rc.close()
                        nc.close()
            finally:
                stop_server(ref_proc)
                stop_server(nat_proc)

    elapsed = time.monotonic() - t0
    unexpected = sorted(set(observed_diffs) - set(known))
    stale = sorted(set(known) - set(observed_diffs))
    unexplained = [k for k, v in known.items() if not str(v).strip()]

    for k in unexpected:
        print(f"DIFF (unpinned): {k}\n  {json.dumps(observed_diffs[k], ensure_ascii=False)[:600]}")
    for k in stale:
        print(f"STALE (fixed; remove from {args.known}): {k}")
    for k in unexplained:
        print(f"BAD (pinned without reason): {k}")

    problems = len(unexpected) + len(stale) + len(unexplained)
    print(f"firestore_rest_h2c: {total_cases} cases (seed={args.seed}, count={args.count}), "
          f"{len(observed_diffs)} diffs ({len(set(observed_diffs) & set(known))} pinned), "
          f"{problems} problems, {elapsed:.2f}s")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
