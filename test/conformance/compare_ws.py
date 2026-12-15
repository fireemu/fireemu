#!/usr/bin/env python3
"""Checks the WebSocket frame decoder and message assembler (native/wire/femu_ws.c) against RFC 6455 and against the
reference's own decoder (tools/conformance-oracle `ws` mode, a verbatim copy of the reference websocket.rs), through
test/conformance/ws_driver.c.

The Autobahn test suite itself cannot run here: its wstest tool needs Python 2 and an echo server, and neither the
disposable VM nor the server has them. The cases below follow Autobahn's sections instead (1 framing, 2 ping and
pong, 3 reserved bits, 4 opcodes, 5 fragmentation, 6 UTF-8, 7 close, 9 limits), each with the outcome RFC 6455
requires of a server that negotiates no extension:
  - a violation ends the connection with close code 1002 (protocol), 1007 (invalid UTF-8 in a text message or a close
    reason) or 1009 (larger than the limit);
  - a ping is answered (its payload kept), a pong is accepted, a close is echoed with its code.
A text message is checked as UTF-8 when it is complete (RFC 6455 8.1 allows failing fast but does not require it).
Every case, and seeded mutations of them (bit flips, truncation, splices), must also give the same events as the
reference. The handshake key is checked against RFC 6455's example and Python's hashlib.

usage: compare_ws.py [--mutants N] [--seed S] [--oracle PATH]
"""
import argparse
import base64
import csv
import hashlib
import json
import os
import random
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DRIVER = os.path.join(ROOT, "build", "conformance", "ws_driver")
ORACLE = os.environ.get(
    "FEMU_CONFORMANCE_ORACLE",
    os.path.join(ROOT, "build", "conformance-oracle", "release", "conformance-oracle"),
)

TEXT, BINARY, CLOSE, PING, PONG, CONT = 1, 2, 8, 9, 10, 0
LIMIT = 70000


def frame(opcode, payload=b"", fin=True, rsv=0, mask=b"\x37\xfa\x21\x3d", masked=True, length_form=None):
    """A client frame. length_form forces the 16-bit (126) or 64-bit (127) length encoding."""
    first = (0x80 if fin else 0) | (rsv << 4) | opcode
    n = len(payload)
    form = length_form or (0 if n <= 125 else 126 if n <= 0xFFFF else 127)
    mbit = 0x80 if masked else 0
    if form == 0:
        head = bytes([first, mbit | n])
    elif form == 126:
        head = bytes([first, mbit | 126]) + n.to_bytes(2, "big")
    else:
        head = bytes([first, mbit | 127]) + n.to_bytes(8, "big")
    if not masked:
        return head + payload
    return head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload))


def hx(b):
    return b.hex()


def utf8_ok(b):
    try:
        b.decode("utf-8", "strict")
        return True
    except UnicodeDecodeError:
        return False


def cases():
    """(name, limit, stream, expected events, expected end)."""
    out = []

    def add(name, stream, events, end, limit=LIMIT):
        out.append((name, limit, stream, events, end))

    # 1 framing: every length encoding around its boundaries, text and binary
    for n in (0, 1, 125, 126, 127, 128, 65535, 65536):
        p = bytes((i * 7) % 256 for i in range(n))
        t = b"*" * n
        add(f"1 text {n} bytes", frame(TEXT, t), [f"text {hx(t)}"], "incomplete 0")
        add(f"1 binary {n} bytes", frame(BINARY, p), [f"binary {hx(p)}"], "incomplete 0")
    add("1 non-minimal 16-bit length", frame(TEXT, b"hello", length_form=126), [f"text {hx(b'hello')}"], "incomplete 0")
    add("1 non-minimal 64-bit length", frame(TEXT, b"hello", length_form=127), [f"text {hx(b'hello')}"], "incomplete 0")
    add("1 two frames in one read", frame(TEXT, b"a") + frame(BINARY, b"b"), [f"text {hx(b'a')}", f"binary {hx(b'b')}"],
        "incomplete 0")
    whole = frame(TEXT, b"x" * 300)
    for cut in (1, 2, 3, 4, 7, 8, len(whole) - 1):
        add(f"1 truncated after {cut} bytes", whole[:cut], [], f"incomplete {cut}")
    add("1 unmasked client frame", frame(TEXT, b"hi", masked=False), [], "error 1002 unmasked")
    # 2 ping and pong
    for n in (0, 1, 125):
        p = bytes(range(n))
        add(f"2 ping {n} bytes", frame(PING, p), [f"ping {hx(p)}"], "incomplete 0")
    add("2 ping 126 bytes", frame(PING, b"x" * 126), [], "error 1002 bad-control")
    add("2 ping 126 bytes in 16-bit form", frame(PING, b"x" * 126, length_form=126), [], "error 1002 bad-control")
    add("2 fragmented ping", frame(PING, b"a", fin=False), [], "error 1002 bad-control")
    add("2 unsolicited pong", frame(PONG, b"abc"), ["pong"], "incomplete 0")
    add("2 ten pings", b"".join(frame(PING, bytes([i])) for i in range(10)), [f"ping {i:02x}" for i in range(10)],
        "incomplete 0")
    # 3 reserved bits
    for rsv in range(1, 8):
        add(f"3 rsv {rsv} on text", frame(TEXT, b"a", rsv=rsv), [], "error 1002 reserved-bits")
    add("3 rsv on ping", frame(PING, b"", rsv=4), [], "error 1002 reserved-bits")
    add("3 rsv on close", frame(CLOSE, b"", rsv=2), [], "error 1002 reserved-bits")
    add("3 rsv after a good frame", frame(TEXT, b"a") + frame(TEXT, b"b", rsv=1), [f"text {hx(b'a')}"],
        "error 1002 reserved-bits")
    # 4 opcodes
    for op in (3, 4, 5, 6, 7, 11, 12, 13, 14, 15):
        add(f"4 opcode {op}", frame(op, b"x"), [], "error 1002 unknown-opcode")
        add(f"4 opcode {op} after a ping", frame(PING, b"") + frame(op, b""), ["ping "], "error 1002 unknown-opcode")
    # 5 fragmentation
    add("5 text in two fragments", frame(TEXT, b"fra", fin=False) + frame(CONT, b"gment"), [f"text {hx(b'fragment')}"],
        "incomplete 0")
    add("5 binary in three fragments", frame(BINARY, b"\x01", fin=False) + frame(CONT, b"\x02", fin=False) +
        frame(CONT, b"\x03"), ["binary 010203"], "incomplete 0")
    add("5 ping between fragments", frame(TEXT, b"a", fin=False) + frame(PING, b"p") + frame(CONT, b"b"),
        [f"ping {hx(b'p')}", f"text {hx(b'ab')}"], "incomplete 0")
    add("5 pong between fragments", frame(TEXT, b"a", fin=False) + frame(PONG, b"") + frame(CONT, b"b"),
        ["pong", f"text {hx(b'ab')}"], "incomplete 0")
    add("5 close between fragments", frame(TEXT, b"a", fin=False) + frame(CLOSE, b"\x03\xe8") + frame(CONT, b"b"),
        [], "close 1000")
    add("5 empty fragments", frame(TEXT, b"", fin=False) + frame(CONT, b"", fin=False) + frame(CONT, b""),
        ["text "], "incomplete 0")
    add("5 continuation without a message", frame(CONT, b"x"), [], "error 1002 unexpected-continuation")
    add("5 final continuation without a message", frame(CONT, b"x", fin=True), [], "error 1002 unexpected-continuation")
    add("5 text while a message is open", frame(TEXT, b"a", fin=False) + frame(TEXT, b"b"), [],
        "error 1002 expected-continuation")
    add("5 binary while a text is open", frame(TEXT, b"a", fin=False) + frame(BINARY, b"b"), [],
        "error 1002 expected-continuation")
    add("5 fragmented message then a new one", frame(TEXT, b"a", fin=False) + frame(CONT, b"b") + frame(TEXT, b"c"),
        [f"text {hx(b'ab')}", f"text {hx(b'c')}"], "incomplete 0")
    # 6 UTF-8: Markus Kuhn's sequences and Autobahn 6.x, whole and split byte by byte across fragments
    samples = [b"\xce\xba\xe1\xbd\xb9\xcf\x83\xce\xbc\xce\xb5", b"\xf0\x90\x80\x80", b"\xf4\x8f\xbf\xbf",
               b"\xef\xbf\xbf", b"\xed\x9f\xbf", b"\xee\x80\x80", b"\xc2\x80", b"\x7f", b"\x00",
               b"\xce\xba\xe1\xbd\xb9\xcf\x83\xce\xbc\xce\xb5\xed\xa0\x80edited", b"\xed\xa0\x80", b"\xed\xbf\xbf",
               b"\xf4\x90\x80\x80", b"\xf8\x88\x80\x80\x80", b"\xc0\xaf", b"\xe0\x80\xaf", b"\xf0\x80\x80\xaf",
               b"\x80", b"\xbf", b"\xc2", b"\xe1\x80", b"\xfe", b"\xff", b"\xc0\x80", b"\xed\xa0\x80\xed\xb0\x80",
               b"\xf0\x9f\x98", b"hello\xc3", b"\xc3\xa9t\xc3\xa9"]
    for i, s in enumerate(samples):
        ok = utf8_ok(s)
        ev = [f"text {hx(s)}"] if ok else []
        end = "incomplete 0" if ok else "error 1007 invalid-utf8"
        add(f"6 utf-8 sample {i} whole", frame(TEXT, s), ev, end)
        split = b"".join(frame(TEXT if k == 0 else CONT, s[k:k + 1], fin=k == len(s) - 1) for k in range(len(s)))
        add(f"6 utf-8 sample {i} byte by byte", split, ev, end)
        add(f"6 utf-8 sample {i} as binary", frame(BINARY, s), [f"binary {hx(s)}"], "incomplete 0")
    # 7 close
    add("7 close without a payload", frame(CLOSE, b""), [], "close none")
    add("7 close with one byte", frame(CLOSE, b"\x03"), [], "error 1002 bad-close")
    for code in (1000, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014, 3000, 3999, 4000, 4999):
        add(f"7 close code {code}", frame(CLOSE, code.to_bytes(2, "big")), [], f"close {code}")
    for code in (0, 999, 1004, 1005, 1006, 1015, 1016, 1100, 2000, 2999, 5000, 65535):
        add(f"7 close code {code}", frame(CLOSE, code.to_bytes(2, "big")), [], "error 1002 bad-close")
    add("7 close with a reason", frame(CLOSE, b"\x03\xe8" + b"bye"), [], "close 1000")
    add("7 close with a 123-byte reason", frame(CLOSE, b"\x03\xe8" + b"r" * 123), [], "close 1000")
    add("7 close with a 124-byte reason", frame(CLOSE, b"\x03\xe8" + b"r" * 124), [], "error 1002 bad-control")
    add("7 close reason not UTF-8", frame(CLOSE, b"\x03\xe8\xff"), [], "error 1007 invalid-utf8")
    add("7 frames after a close are not read", frame(CLOSE, b"") + frame(TEXT, b"late"), [], "close none")
    # 9 limits
    add("9 text over the limit", frame(TEXT, b"x" * 101), [], "error 1009 too-big", limit=100)
    add("9 text at the limit", frame(TEXT, b"x" * 100), [f"text {hx(b'x' * 100)}"], "incomplete 0", limit=100)
    add("9 fragments over the limit", frame(TEXT, b"x" * 60, fin=False) + frame(CONT, b"x" * 41), [],
        "error 1009 too-big", limit=100)
    add("9 fragments at the limit", frame(TEXT, b"x" * 60, fin=False) + frame(CONT, b"x" * 40),
        [f"text {hx(b'x' * 100)}"], "incomplete 0", limit=100)
    add("9 frame header over the limit before its payload", frame(BINARY, b"x" * 200)[:4], [], "error 1009 too-big",
        limit=100)
    add("9 64-bit length 2^63", bytes([0x82, 0xFF]) + (1 << 63).to_bytes(8, "big"), [], "error 1009 too-big")
    add("9 64-bit length 2^64-1", bytes([0x82, 0xFF]) + b"\xff" * 8, [], "error 1009 too-big")
    return out


def mutants(rng, base, n):
    out = []
    streams = [c[2] for c in base if len(c[2]) < 4096]
    for i in range(n):
        s = bytearray(rng.choice(streams))
        for _ in range(rng.randint(1, 3)):
            kind = rng.random()
            if kind < 0.4 and s:
                k = rng.randrange(len(s))
                s[k] ^= 1 << rng.randrange(8)
            elif kind < 0.6 and s:
                del s[rng.randrange(len(s)):]
            elif kind < 0.8:
                other = rng.choice(streams)
                s += other[: rng.randrange(len(other) + 1)]
            elif s:
                k = rng.randrange(len(s))
                s[k] = rng.choice([0x00, 0x80, 0x88, 0x89, 0x8A, 0x81, 0x01, 0x7E, 0x7F, 0xFE, 0xFF])
        out.append((f"mutant {i}", rng.choice([10, 100, 1000, LIMIT]), bytes(s), None, None))
    return out


def pict_cases():
    """Drive the same eight axes as the unit suite through both assemblers."""
    ops = dict(cont=CONT, text=TEXT, binary=BINARY, op3=3, close=CLOSE, ping=PING, pong=PONG, opB=11)
    with open(os.path.join(ROOT, "verification/pict/ws-frames.tsv"), newline="") as table:
        for i, row in enumerate(csv.DictReader(table, delimiter="\t")):
            stream = b""
            if row["Fragment"] != "idle":
                stream += frame(ops[row["Fragment"].removeprefix("open_")], b"abc", fin=False)
            if row["Interleave"] != "none":
                stream += frame(ops[row["Interleave"].removesuffix("_before")], b"x")
            op = ops[row["Opcode"]]
            masked = row["Mask"] == "masked"
            fin = row["Fin"] == "fin"
            rsv = 4 if row["Rsv"] == "rsv1" else 0
            if row["LenEnc"] == "l64msb":
                header = frame(op, fin=fin, rsv=rsv, masked=masked, length_form=127)
                stream += header[:2] + ((1 << 63) + 1).to_bytes(8, "big") + header[10:]
            else:
                payload = bytearray(b"a" * int(row["LenEnc"][1:]))
                if op == CLOSE and len(payload) >= 2:
                    payload[:2] = b"\x03\xe8"
                if row["Utf8"] == "invalid":
                    payload[-1] = 255
                stream += frame(op, payload, fin=fin, rsv=rsv, masked=masked)
            yield f"PICT {i}", LIMIT, stream, None, None


def run_both(all_cases, tmp):
    paths = []
    for i, (_, limit, stream, _, _) in enumerate(all_cases):
        p = os.path.join(tmp, f"ws-{i:05d}.bin")
        with open(p, "wb") as f:
            f.write(f"{limit}\n".encode() + stream)
        paths.append(p)
    listing = "".join(p + "\n" for p in paths)
    native = [json.loads(l) for l in subprocess.run([DRIVER, "frames"], input=listing, capture_output=True, text=True,
                                                    check=True).stdout.splitlines()]
    ref = [json.loads(l) for l in subprocess.run([ORACLE, "ws"], input=listing, capture_output=True, text=True,
                                                 check=True).stdout.splitlines()]
    if [n["file"] for n in native] != paths or [r["file"] for r in ref] != paths:
        raise SystemExit("missing, extra or reordered WebSocket results")

    def observe(row):
        trace = row["trace"]
        return [item for item in trace if isinstance(item, str)], row["end"], trace

    return [observe(n) for n in native], [observe(r["value"]) for r in ref]


def main():
    global ORACLE
    ap = argparse.ArgumentParser()
    ap.add_argument("--mutants", type=int, default=20000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--oracle", help="the conformance-oracle executable (default: this tree's build)")
    args = ap.parse_args()
    ORACLE = args.oracle or ORACLE
    rng = random.Random(args.seed)
    base = cases()
    pict = list(pict_cases())
    if len(pict) != 60:
        raise SystemExit(f"expected 60 WebSocket PICT rows, got {len(pict)}")
    all_cases = base + mutants(rng, base, args.mutants) + pict
    with tempfile.TemporaryDirectory(prefix="ws-conf-") as tmp:
        native, ref = run_both(all_cases, tmp)
    failures = 0
    for (name, _, _, events, end), got, want in zip(all_cases, native, ref):
        if events is not None and got[:2] != (events, end):
            failures += 1
            print(f"FAIL RFC 6455 {name}: expected {events} {end}, got {got[0]} {got[1]}"[:400])
        if name == "5 binary while a text is open" and got[2] != [
            {"offset": 0, "opcode": TEXT, "open": None},
            {"offset": 7, "opcode": BINARY, "open": [TEXT, 1]},
        ]:
            failures += 1
            print(f"FAIL frame position and fragment state {name}: {got[2]}")
        if got != want:
            failures += 1
            print(f"FAIL reference {name}: server {got} / reference {want}"[:400])
    keys = ["dGhlIHNhbXBsZSBub25jZQ=="] + [base64.b64encode(rng.randbytes(16)).decode() for _ in range(200)]
    keys += ["  " + keys[1] + "\t", keys[2] + " ", "\t" + keys[3], keys[4] + "\t \t", " \t" + keys[5] + "\t ",
             "\t \t", "", "a" * 64, "b" * 65, "c" * 300, " d" + "e" * 3000 + " ", "x\ty", "x y",
             # refused by hyper's HeaderValue::to_str (the reference answers 400): controls, DEL, non-ASCII
             "ab\x01cd", "ab\x7fcd", "\x1f" + keys[6], keys[7] + "\x0b", "abc\u00e9", "\u3042"]
    raw = "".join(k + "\n" for k in keys).encode("utf-8")
    got = subprocess.run([DRIVER, "accept"], input=raw, capture_output=True, check=True).stdout.decode().splitlines()
    guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

    def expected(k):
        if any(not (c == "\t" or " " <= c <= "~") for c in k):
            return "-"
        return base64.b64encode(hashlib.sha1((k.strip(" \t") + guid).encode()).digest()).decode()
    want = [expected(k) for k in keys]
    if want[0] != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=":
        raise SystemExit("the RFC 6455 example key is computed wrongly by the test itself")
    if len(got) != len(keys):
        raise SystemExit("missing or extra handshake results")
    bad_keys = [(k, g, w) for k, g, w in zip(keys, got, want) if g != w]
    for k, g, w in bad_keys[:5]:
        print(f"FAIL accept key {k!r}: server {g} / expected {w}")
    failures += len(bad_keys)
    print(f"websocket: {len(base)} RFC 6455 cases (Autobahn sections 1-7, 9), {args.mutants} mutants, "
          f"{len(pict)} PICT traces, {len(keys)} handshake keys; {failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
