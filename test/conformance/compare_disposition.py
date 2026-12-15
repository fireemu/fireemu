#!/usr/bin/env python3
"""Checks the Storage emulator's Content-Disposition values (femu_storage_disposition.h) through
test/conformance/misc_driver.c (disposition mode).

  - rfc5987 (spec): the file name after `filename*=` holds only RFC 5987 attr-char and %HH, and percent-decoding it
    gives back the bytes of the object name after its last '/'. The upload default is an RFC 5987 ext-value
    (`utf-8''...`) that Python's email.utils.decode_rfc2231 reads back to that name.
  - reference: the same values as the reference's storage.rs (rfc5987_encode, the default disposition and the read
    header), copied into tools/conformance-oracle (disposition mode). Differences of a known class are counted,
    not failed: test/conformance/disposition_known_differences.json gives each reason.

usage: compare_disposition.py [--count N] [--seed S]
"""
import argparse
import email.utils
import json
import os
import random
import re
import subprocess
import sys
import tempfile
import urllib.parse

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DRIVER = os.path.join(ROOT, "build", "conformance", "misc_driver")
ORACLE = os.environ.get(
    "FEMU_CONFORMANCE_ORACLE",
    os.path.join(ROOT, "build", "conformance-oracle", "release", "conformance-oracle"),
)
KNOWN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "disposition_known_differences.json")
ATTR_CHAR = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$&+-.^_`|~")
PCT = re.compile(rb"%[0-9A-F]{2}")


def hx(b):
    return b.hex() if b else "-"


def unhx(s):
    return b"" if s == "-" else bytes.fromhex(s)


def names(rng, count):
    pool = ["a", "Z", "0", " ", "%", "'", '"', ";", ",", "*", "=", "\\", "/", ".", "-", "_", "!", "~", "|", "`", "^",
            "#", "$", "&", "+", "(", ")", "<", ">", "@", "[", "]", "{", "}", "?", ":", "\t", "\x7f", "é", "日本",
            "\U0001F600", "‮", "\x01"]
    fixed = ["", "a", "dir/", "dir/file.txt", "a/b/c d.bin", "x%20y", "naïve résumé.pdf", "日本語/ファイル.txt",
             "/", "//", "a//b", "attr-char!#$&+-.^_`|~", "\U0001F600.png", "trailing.", "semi;colon"]
    out = [s.encode() for s in fixed]
    for _ in range(count):
        out.append("".join(rng.choice(pool) for _ in range(rng.randrange(0, 24))).encode())
    return out


def stored_values(rng):
    return [None, "E", b"inline", b"attachment", b"inline; filename*=utf-8''old", b"attachment; filename=\"x\"",
            b"form-data; name=\"f\"; filename*=a; filename*=b", b"; filename*=", b"weird;filename*=x",
            b"  inline  ", "日本; filename*=y".encode()]


def run(cmd, lines):
    out = subprocess.run(cmd, input="\n".join(lines) + "\n", capture_output=True, text=True, check=True).stdout
    return out.splitlines()


def oracle(lines):
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
        f.write("\n".join(lines) + "\n")
        path = f.name
    try:
        out = subprocess.run([ORACLE, "disposition", path], capture_output=True, text=True, check=True).stdout
    finally:
        os.unlink(path)
    rec = json.loads(out.splitlines()[0])
    if not rec["ok"]:
        sys.exit(f"oracle: {rec['error']}")
    return rec["value"]


def check_filename(encoded, name):
    """The spec check of one encoded file name; returns a reason or None."""
    base = name.rsplit(b"/", 1)[-1]
    rest = PCT.sub(b"", encoded)
    if any(c not in ATTR_CHAR for c in rest):
        return f"a byte outside attr-char and %HH: {encoded!r}"
    if urllib.parse.unquote_to_bytes(encoded) != base:
        return f"decodes to {urllib.parse.unquote_to_bytes(encoded)!r}, not {base!r}"
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--count", type=int, default=3000)
    ap.add_argument("--seed", type=int, default=1)
    args = ap.parse_args()
    rng = random.Random(args.seed)
    known = json.load(open(KNOWN))
    ns = names(rng, args.count)
    lines = [f"D {hx(n)}" for n in ns]
    cases = [("D", None, n) for n in ns]
    for n in ns[: max(64, args.count // 10)]:
        for st in stored_values(rng):
            token = "-" if st is None else ("E" if st == "E" else hx(st))
            lines.append(f"R {token} {hx(n)}")
            cases.append(("R", st, n))
    got = run([DRIVER, "disposition"], lines)
    ref = oracle(lines)
    groups = {"rfc5987": [0, 0], "rfc2231-default": [0, 0], "reference": [0, 0]}
    counted = {k: 0 for k in known}  # nothing is known to differ now; kept for a class found later
    shown = 0

    def fail(group, why):
        nonlocal shown
        groups[group][1] += 1
        if shown < 12:
            shown += 1
            print(f"  FAIL {group}: {why}")

    for (kind, st, n), g, r, line in zip(cases, got, ref, lines):
        value = unhx(g)
        groups["rfc5987"][0] += 1
        marker = b"; filename*=" if kind == "R" else b"inline; filename*=utf-8''"
        if kind == "D" and not value.startswith(marker):
            fail("rfc5987", f"{line}: {value!r}")
        elif kind == "R" and marker not in value:
            fail("rfc5987", f"{line}: {value!r}")
        else:
            why = check_filename(value[value.rindex(marker) + len(marker):] if kind == "R" else value[len(marker):], n)
            if why:
                fail("rfc5987", f"{line}: {why}")
        if kind == "D":
            groups["rfc2231-default"][0] += 1
            charset, _, text = email.utils.decode_rfc2231(value.decode("ascii")[len("inline; filename*="):])
            try:
                decoded = urllib.parse.unquote(text, encoding=charset, errors="strict")
                if decoded.encode() != n.rsplit(b"/", 1)[-1]:
                    fail("rfc2231-default", f"{line}: {decoded!r}")
            except UnicodeDecodeError as e:
                fail("rfc2231-default", f"{line}: {e}")
        groups["reference"][0] += 1
        if g != r:
            fail("reference", f"{line}: server {unhx(g)!r} reference {unhx(r)!r}")
    print("known differences: " + ", ".join(f"{k} {v}" for k, v in counted.items()))
    total = 0
    for name, (n, f) in groups.items():
        total += f
        print(f"{'ok ' if f == 0 else 'BAD'} {n:6} {f:5}  {name}")
    print(f"{sum(n for n, _ in groups.values())} checks, {total} failures")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
