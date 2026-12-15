#!/usr/bin/env python3
"""Checks RFC 3339 timestamps (femu_parse_rfc3339, femu_format_rfc3339) and Cloud Storage matchGlob patterns
(femu_st_glob_refusal, femu_st_glob_matches) through test/conformance/misc_driver.c.

RFC 3339 (section 5.6):
- Seeded valid timestamps from the grammar (years 0000-9999, lower and upper case T and Z, numeric offsets, one to
  nine fractional digits) must parse to the instant Python's proleptic Gregorian calendar gives.
- Values the grammar refuses (month 00 and 13, days past the month, hour 24, minute 60, offsets past 23:59, missing
  parts, trailing text) must be refused. Two refusals go beyond RFC 3339 on purpose, as the reference does: a leap
  second (60) and more than nine fractional digits (a Timestamp holds nanoseconds).
- Formatting must give text that parses back to the same instant, for every formatted instant.
Reference (`conformance-oracle time`, fireemu-core-types time.rs copied verbatim): the same answers, error offsets
and messages included, for those inputs, for seeded mutations of them, and for instants around the edges of the
range.

matchGlob: the refusal message and the match result must equal the reference's (`conformance-oracle glob`,
fireemu-core-storage glob.rs) for seeded patterns over the glob syntax (`*`, `**`, `?`, classes, braces, escapes)
and names around them. Google publishes no test suite for matchGlob; the reference's reading is the target.

Storage XML error bodies (XML 1.0, section 2.4): femu_storage_xml_escape must give text that an XML parser reads
back as the original inside an element, for every string of XML characters, and must equal the reference's
`xml_escape` (`&`, `<` and `>` replaced, in that order). Control characters other than tab, line feed and carriage
return have no XML 1.0 form; the reference writes them unchanged, and so does the server (counted, not failed).

usage: compare_misc.py [--count N] [--seed S]
"""
import argparse
import datetime
import json
import os
import random
import subprocess
import sys
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DRIVER = os.path.join(ROOT, "build", "conformance", "misc_driver")
ORACLE = os.environ.get(
    "FEMU_CONFORMANCE_ORACLE",
    os.path.join(ROOT, "build", "conformance-oracle", "release", "conformance-oracle"),
)


def run(cmd, lines):
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def feed():
        p.stdin.write("".join(lines).encode())
        p.stdin.close()
    t = threading.Thread(target=feed)
    t.start()
    out = p.stdout.read().decode("utf-8", "replace").split("\n")[:-1]
    t.join()
    p.wait()
    return out


def oracle(mode, lines):
    with tempfile.TemporaryDirectory(prefix="misc-conf-") as tmp:
        path = os.path.join(tmp, "cases.txt")
        with open(path, "w", encoding="utf-8") as f:
            f.write("".join(lines))
        r = json.loads(subprocess.run([ORACLE, mode, path], capture_output=True, text=True, check=True).stdout)
    if not r["ok"]:
        raise SystemExit(f"oracle {mode}: {r['error']}")
    return r["value"]


def hx(s):
    return s.encode("utf-8").hex() or "-"


EPOCH = datetime.date(1970, 1, 1).toordinal()


def days_from_civil(y, m, d):
    # date() covers years 1-9999; year 0 is 400 years (146097 days) before year 400.
    if y == 0:
        return datetime.date(400, m, d).toordinal() - 146097 - EPOCH
    return datetime.date(y, m, d).toordinal() - EPOCH


def is_leap(y):
    return y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)


def month_days(y, m):
    return [31, 29 if is_leap(y) else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][m - 1]


def valid_timestamp(rng):
    y = rng.choice([0, 1, 1969, 1970, 2000, 2024, 9999, rng.randrange(0, 10000)])
    m = rng.randint(1, 12)
    d = rng.choice([1, month_days(y, m), rng.randint(1, month_days(y, m))])
    hh, mi, ss = rng.choice([0, 23, rng.randint(0, 23)]), rng.choice([0, 59, rng.randint(0, 59)]), \
        rng.choice([0, 59, rng.randint(0, 59)])
    digits = rng.choice([0, 0, 1, 3, 6, 9, rng.randint(1, 9)])
    frac = "".join(rng.choice("0123456789") for _ in range(digits))
    nanos = int(frac.ljust(9, "0")) if digits else 0
    if rng.random() < 0.4:
        zone, off = rng.choice("Zz"), 0
    else:
        oh, om = rng.choice([0, 23, rng.randint(0, 23)]), rng.choice([0, 59, rng.randint(0, 59)])
        sign = rng.choice("+-")
        zone = f"{sign}{oh:02d}:{om:02d}"
        off = (oh * 3600 + om * 60) * (1 if sign == "+" else -1)
    text = f"{y:04d}-{m:02d}-{d:02d}{rng.choice('Tt')}{hh:02d}:{mi:02d}:{ss:02d}" + (f".{frac}" if digits else "") + zone
    secs = days_from_civil(y, m, d) * 86400 + hh * 3600 + mi * 60 + ss - off
    return text, secs * 10**9 + nanos


INVALID = [
    "2024-13-01T00:00:00Z", "2024-00-01T00:00:00Z", "2023-02-29T00:00:00Z", "2024-04-31T00:00:00Z",
    "2024-01-00T00:00:00Z", "2024-01-01T24:00:00Z", "2024-01-01T00:60:00Z", "2024-01-01T00:00:00+24:00",
    "2024-01-01T00:00:00+00:60", "2024-01-01T00:00:00", "2024-01-01", "2024-01-01T00:00Z", "2024-01-01T00:00:00.Z",
    "2024-01-01T00:00:00Z ", " 2024-01-01T00:00:00Z", "2024-01-01 00:00:00Z", "2024-01-01T00:00:00+0000",
    "24-01-01T00:00:00Z", "2024-1-01T00:00:00Z", "2024-01-01T00:00:00ZZ", "", "２０２４-01-01T00:00:00Z",
]
# Refused although RFC 3339's grammar allows them (see the docstring).
BEYOND_RFC = ["2016-12-31T23:59:60Z", "1990-12-31T15:59:60-08:00", "2024-01-01T00:00:00.1234567891Z"]


def mutate(rng, s):
    s = list(s)
    for _ in range(rng.randint(1, 3)):
        op = rng.randrange(3)
        i = rng.randrange(len(s) + 1)
        ch = rng.choice("0123456789-:TtZz+.  x9")
        if op == 0 or not s:
            s.insert(i, ch)
        elif op == 1:
            del s[min(i, len(s) - 1)]
        else:
            s[min(i, len(s) - 1)] = ch
    return "".join(s)


def check_time(rng, count):
    failures = 0
    valid = [valid_timestamp(rng) for _ in range(count)]
    texts = [t for t, _ in valid] + INVALID + BEYOND_RFC
    texts += [mutate(rng, rng.choice(texts)) for _ in range(count)]
    max_ns = (days_from_civil(9999, 12, 31) * 86400 + 86399) * 10**9 + 999_999_999
    min_ns = days_from_civil(0, 1, 1) * 86400 * 10**9
    instants = [0, -1, 1, 999_999_999, 10**9, 10**6, 10**3, 120 * 10**6, 123_456 * 10**3, max_ns, max_ns + 1, min_ns,
                min_ns - 1, -(2**127), 2**127 - 1, -(10**9) + 1]
    instants += [rng.randint(min_ns - 10**12, max_ns + 10**12) for _ in range(count)]
    instants += [rng.randint(-10**12, 10**12) * 1000 * rng.choice([1, 1000, 10**6]) for _ in range(count // 4)]
    lines = [f"P {hx(t)}\n" for t in texts] + [f"F {n}\n" for n in instants]
    got = run([DRIVER, "time"], lines)
    want = oracle("time", lines)
    for line, g, w in zip(lines, got, want):
        if g != w:
            failures += 1
            if failures <= 10:
                print(f"FAIL time reference {line.strip()[:80]}: server {g!r} / reference {w!r}")
    parsed = dict(zip(texts, got))
    for text, nanos in valid:
        g = parsed[text].split(" ")
        if g[0] != "ok" or int(g[1]) != nanos:
            failures += 1
            print(f"FAIL RFC 3339 {text}: expected {nanos}, server {parsed[text]}")
    for text in INVALID + BEYOND_RFC:
        if not parsed[text].startswith("err "):
            failures += 1
            print(f"FAIL RFC 3339 {text!r} must be refused: server {parsed[text]}")
    # Every formatted instant reads back as itself (both the nine-digit and the protobuf form).
    back = []
    for n, g in zip(instants, got[len(texts):]):
        for s in g.split(" "):
            if s != "E":
                back.append((n, s))
    reread = run([DRIVER, "time"], [f"P {hx(s)}\n" for _, s in back])
    for (n, s), r in zip(back, reread):
        if not r.startswith("ok ") or int(r.split(" ")[1]) != n:
            failures += 1
            print(f"FAIL RFC 3339 round trip {n}: {s} reads as {r}")
    in_range = sum(1 for n in instants if min_ns <= n <= max_ns)
    print(f"rfc3339: {len(valid)} valid and {len(INVALID) + len(BEYOND_RFC)} invalid timestamps, {count} mutations, "
          f"{len(instants)} instants ({in_range} in range, {len(back)} texts read back); {failures} failures")
    return failures


GLOB_ATOMS = ["*", "**", "?", "/", "a", "b", "c", ".", "é", "😀", "\\", "\\*", "\\[", "[", "]", "[!", "[^", "-", "{", "}",
              ",", "{a,b}", "[a-c]", "[]]", "[!/]", "[^a]", "[\\]]", "**/", "/**", "x", "\\{", "\\}"]
NAME_ATOMS = ["a", "b", "c", "/", ".", "é", "😀", "*", "?", "[", "]", "{", "}", ",", "-", "\\", "x", "ab", "a/b"]


def check_glob(rng, count):
    failures = 0
    patterns = ["", "*", "**", "?", "a/*", "a/**", "**/b", "a/**/b", "*.txt", "**.txt", "[abc]", "[!abc]", "[^abc]",
                "[a-c]*", "{a,b}/c", "{a,{b,c}}", "a{,b}", "\\*", "[", "{", "}", "a[", "a{b", "[]]", "[!]]", "a" * 1024,
                "a" * 1025, "é" * 512, "é" * 513]
    patterns += ["".join(rng.choice(GLOB_ATOMS) for _ in range(rng.randint(1, 8))) for _ in range(count)]
    lines = [f"V {hx(p)}\n" for p in patterns]
    pairs = []
    for p in patterns[: count // 2 + 29]:
        names = ["", "a", "a/b", "a/b/c", "abc", "a.txt", "x/y.txt", "b/c"]
        names += ["".join(rng.choice(NAME_ATOMS) for _ in range(rng.randint(0, 6))) for _ in range(8)]
        pairs += [(p, n) for n in names]
    lines += [f"M {hx(p)} {hx(n)}\n" for p, n in pairs]
    got = run([DRIVER, "glob"], lines)
    want = oracle("glob", lines)
    for line, g, w in zip(lines, got, want):
        if g != w:
            failures += 1
            if failures <= 10:
                print(f"FAIL glob reference {line.strip()[:100]}: server {g!r} / reference {w!r}")
    refused = sum(1 for w in want[: len(patterns)] if w.startswith("err"))
    matched = sum(1 for w in want[len(patterns):] if w == "1")
    print(f"glob: {len(patterns)} patterns ({refused} refused), {len(pairs)} pattern and name pairs ({matched} match); "
          f"{failures} failures")
    return failures


XML_ATOMS = ["a", "&", "<", ">", "&amp;", "]]>", "\"", "'", "\t", "\n", "\r", " ", "é", "😀", "\x01", "\x1f", "\x7f",
             "\ufffe", "\uffff", "\u2028", "&#x41;", "<!--", "<![CDATA[", "\u0085"]


def xml_char(c):
    o = ord(c)
    return o in (9, 10, 13) or 0x20 <= o <= 0xD7FF or 0xE000 <= o <= 0xFFFD or 0x10000 <= o <= 0x10FFFF


def check_xml(rng, count):
    import xml.etree.ElementTree as ET
    failures = 0
    texts = ["", "plain", "&<>", "a&b<c>d", "&amp;lt;"] + \
        ["".join(rng.choice(XML_ATOMS) for _ in range(rng.randint(1, 10))) for _ in range(count)]
    got = run([DRIVER, "xml"], [f"X {hx(t)}\n" for t in texts])
    unrepresentable = 0
    for t, g in zip(texts, got):
        out = bytes.fromhex(g) if g != "-" else b""
        want = t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").encode()
        if out != want:
            failures += 1
            print(f"FAIL xml reference {t!r}: server {out!r} / reference {want!r}")
            continue
        if not all(xml_char(c) for c in t):
            unrepresentable += 1
            continue
        # XML normalizes line ends when it reads: CR LF and lone CR become LF (section 2.11).
        normalized = t.replace("\r\n", "\n").replace("\r", "\n")
        try:
            back = ET.fromstring(b"<Details>" + out + b"</Details>").text or ""
        except ET.ParseError as e:
            failures += 1
            print(f"FAIL xml {t!r}: {out!r} is not well-formed ({e})")
            continue
        if back != normalized:
            failures += 1
            print(f"FAIL xml {t!r} reads back as {back!r}")
    print(f"xml: {len(texts)} texts ({unrepresentable} with characters XML 1.0 cannot carry, written as the reference "
          f"does); {failures} failures")
    return failures


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--count", type=int, default=20000)
    ap.add_argument("--seed", type=int, default=3339)
    args = ap.parse_args()
    rng = random.Random(args.seed)
    failures = check_time(rng, args.count) + check_glob(rng, args.count) + check_xml(rng, args.count)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
