#!/usr/bin/env python3
"""Generate seeds for the rtdb_rules fuzz target (test/fuzz/fuzz_targets.c) from recorded files.

    python3 verification/rtdb-rules/gen_fuzz_seeds.py test/fuzz/corpus/rtdb_rules

Seed format: byte 0 is the wrapper mode (0=raw file, 1=`.read` expression, 2=regex body, 3=`$w` `.validate` expression),
byte 1 is the allocation-failure index (0=no failure), and the rest is the payload. Includes every row from
test/data/rtdb/rules-load-cases.tsv (adversarial inputs and boundaries), several rows per kind from rules-load-records.tsv
as raw files, plus short expression and regex examples. Recreates the output directory."""
import hashlib
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def unescape(field):
    def one(match):
        text = match.group(0)
        return {b"\\\\": b"\\", b"\\t": b"\t", b"\\n": b"\n", b"\\r": b"\r"}.get(text) or bytes([int(text[2:], 16)])

    return re.sub(rb"\\(\\|t|n|r|x[0-9A-F]{2})", one, field)


def files(path, per_kind):
    seen = {}
    with open(os.path.join(ROOT, path), "rb") as fp:
        for line in fp:
            cols = line.rstrip(b"\n").split(b"\t")
            if len(cols) < 5:
                continue
            kind = cols[0]
            if per_kind is not None:
                seen[kind] = seen.get(kind, 0) + 1
                if seen[kind] > per_kind:
                    continue
            yield unescape(cols[4])


EXPRESSIONS = [
    b"auth != null", b"data.child('a').val() == 'b'", b"newData.isString() && newData.val().length < 10",
    b"root.child('x').exists() || $w == 'y'", b"now > 0 ? true : false", b"query.orderByChild == 'a/b'",
    b"auth.token.email.matches(/.*@x[.]com$/i)", b"(1 + 2) * 3 == 9", b"!(true)", b"'a' < 'b'",
    b"data.hasChildren(['a', 'b'])", b"auth.uid.beginsWith('x') && auth.uid.contains('y')",
]
PATTERNS = [b"^a{4999}$", b"(a|b)*a(a|b){12}", b"^[a-\\uffff]$", b"^((a{10}){10}){50}$", b"^(a?){30}$", b"[^\\d\\W]+"]


def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    for name in os.listdir(out):
        os.remove(os.path.join(out, name))
    seeds = []
    for body in files("test/data/rtdb/rules-load-cases.tsv", None):
        if len(body) <= 1024:
            seeds.append(b"\x00\x00" + body)
    for body in files("test/data/rtdb/rules-load-records.tsv", 3):
        seeds.append(b"\x00\x00" + body)
    for i, expr in enumerate(EXPRESSIONS):
        seeds.append(bytes([1 if i % 2 == 0 else 3, 0]) + expr)
        seeds.append(bytes([1, 5 + i]) + expr)
    for i, pattern in enumerate(PATTERNS):
        seeds.append(b"\x02\x00" + pattern)
        seeds.append(bytes([2, 130 + i]) + pattern)
    written = set()
    for seed in seeds:
        digest = hashlib.sha1(seed).hexdigest()
        if digest in written:
            continue
        written.add(digest)
        with open(os.path.join(out, digest), "wb") as fp:
            fp.write(seed)
    print(f"{len(written)} seeds in {out}")


if __name__ == "__main__":
    main()
