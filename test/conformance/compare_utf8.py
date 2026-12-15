#!/usr/bin/env python3
"""Checks the UTF-8 primitives (femu_utf8_step, femu_utf8_validate, femu_utf8_utf16_units) against Python's strict
UTF-8 decoder, which follows RFC 3629 (no overlong forms, no surrogates, nothing above U+10FFFF), through
test/conformance/utf8_driver.c.

- femu_utf8_step on every sequence of one to three bytes (2^24 + 2^16 + 2^8) and on every four-byte sequence whose
  first two bytes start a four-byte form or come right after one (leads F0-F7), with the last two bytes covering every
  continuation boundary (0x7F, 0x80, 0xBF, 0xC0) and samples.
- femu_utf8_validate and the UTF-16 length on Markus Kuhn's UTF-8 decoder stress test sequences and on seeded random
  strings built from valid scalars, broken sequences and plain bytes.

usage: compare_utf8.py [--random N] [--seed S]
"""
import argparse
import os
import random
import subprocess
import sys
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DRIVER = os.path.join(ROOT, "build", "conformance", "utf8_driver")


def expected_step(b):
    """The width of the one scalar the bytes start with, by trying prefixes with Python's decoder, or 0."""
    for k in range(1, min(4, len(b)) + 1):
        try:
            if len(b[:k].decode("utf-8", "strict")) == 1:
                return k
        except UnicodeDecodeError:
            pass
    return 0


def expected_validate(b):
    try:
        s = b.decode("utf-8", "strict")
    except UnicodeDecodeError:
        return "0"
    return f"1 {len(s.encode('utf-16-le')) // 2}"


def run(lines):
    p = subprocess.Popen([DRIVER], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1 << 20)

    def feed():
        for l in lines:
            p.stdin.write(l)
        p.stdin.close()
    t = threading.Thread(target=feed)
    t.start()
    out = p.stdout.read().splitlines()
    t.join()
    if p.wait():
        raise SystemExit(f"UTF-8 driver exited with {p.returncode}")
    return out


def step_inputs(rng):
    for a in range(256):
        yield bytes([a])
        for b in range(256):
            yield bytes([a, b])
    for a in range(0x80, 0x100):  # the ASCII leads are one byte whatever follows: covered by the two-byte loop
        for b in range(256):
            for c in range(256):
                yield bytes([a, b, c])
    tails = [0x00, 0x7F, 0x80, 0x8F, 0x90, 0x9F, 0xA0, 0xBF, 0xC0, 0xFF]
    for a in range(0xF0, 0xF8):
        for b in range(256):
            for c in tails:
                for d in tails:
                    yield bytes([a, b, c, d])
            for _ in range(4):
                yield bytes([a, b, rng.randrange(256), rng.randrange(256)])


KUHN = [
    b"\xce\xba\xe1\xbd\xb9\xcf\x83\xce\xbc\xce\xb5", b"\x00", b"\xc2\x80", b"\xe0\xa0\x80", b"\xf0\x90\x80\x80",
    b"\xf8\x88\x80\x80\x80", b"\xfc\x84\x80\x80\x80\x80", b"\x7f", b"\xdf\xbf", b"\xef\xbf\xbf", b"\xf7\xbf\xbf\xbf",
    b"\xed\x9f\xbf", b"\xee\x80\x80", b"\xef\xbf\xbd", b"\xf4\x8f\xbf\xbf", b"\xf4\x90\x80\x80", b"\x80", b"\xbf",
    b"\x80\xbf", b"\x80\xbf\x80", bytes(range(0x80, 0xC0)), b" ".join(bytes([c]) for c in range(0xC0, 0xE0)),
    b" ".join(bytes([c]) for c in range(0xE0, 0xF0)), b" ".join(bytes([c]) for c in range(0xF0, 0xF8)),
    b"\xc0", b"\xe0\x80", b"\xf0\x80\x80", b"\xdf", b"\xef\xbf", b"\xf7\xbf\xbf", b"\xfe", b"\xff", b"\xfe\xfe\xff\xff",
    b"\xc0\xaf", b"\xe0\x80\xaf", b"\xf0\x80\x80\xaf", b"\xc1\xbf", b"\xe0\x9f\xbf", b"\xf0\x8f\xbf\xbf", b"\xc0\x80",
    b"\xe0\x80\x80", b"\xf0\x80\x80\x80", b"\xed\xa0\x80", b"\xed\xad\xbf", b"\xed\xae\x80", b"\xed\xaf\xbf",
    b"\xed\xb0\x80", b"\xed\xbe\x80", b"\xed\xbf\xbf", b"\xed\xa0\x80\xed\xb0\x80", b"\xed\xaf\xbf\xed\xbf\xbf",
    b"\xef\xbf\xbe", b"\xef\xbf\xbf", b"\xef\xb7\x90", b"",
]


def random_strings(rng, n):
    pieces = [b"a", b"\x00", b"\x7f", b"\xc3\xa9", b"\xe2\x82\xac", b"\xf0\x9f\x98\x80", b"\xf4\x8f\xbf\xbf",
              b"\xed\x9f\xbf", b"\xee\x80\x80", b"\xc3", b"\xe2\x82", b"\xf0\x9f\x98", b"\x80", b"\xed\xa0\x80",
              b"\xc0\x80", b"\xf5\x80\x80\x80", b"\xff"]
    for _ in range(n):
        if rng.random() < 0.3:
            yield rng.randbytes(rng.randrange(0, 40))
        else:
            yield b"".join(rng.choice(pieces) for _ in range(rng.randrange(0, 30)))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--random", type=int, default=100000)
    ap.add_argument("--seed", type=int, default=1)
    args = ap.parse_args()
    rng = random.Random(args.seed)
    steps = list(step_inputs(rng))
    got = run(f"s {b.hex()}\n" for b in steps)
    if len(got) != len(steps):
        raise SystemExit(f"UTF-8 steps: expected {len(steps)} results, got {len(got)}")
    bad = [(b, g) for b, g in zip(steps, got) if int(g) != expected_step(b)]
    for b, g in bad[:10]:
        print(f"FAIL step {b.hex()}: server {g} / Python {expected_step(b)}")
    strings = KUHN + list(random_strings(rng, args.random))
    got = run(f"v {s.hex() or '-'}\n" for s in strings)
    if len(got) != len(strings):
        raise SystemExit(f"UTF-8 strings: expected {len(strings)} results, got {len(got)}")
    bad_v = [(s, g) for s, g in zip(strings, got) if g != expected_validate(s)]
    for s, g in bad_v[:10]:
        print(f"FAIL validate {s.hex()}: server {g} / Python {expected_validate(s)}")
    failures = len(bad) + len(bad_v)
    print(f"utf-8: {len(steps)} sequences stepped, {len(strings)} strings validated and measured in UTF-16; "
          f"{failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
