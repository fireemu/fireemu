#!/usr/bin/env python3
"""Replays a table of recorded rules files (verification/rtdb-rules/gen_load_records.py) through
`build/femu_cli diff-rtdb` and reports every row answered otherwise.

  python3 verification/rtdb-rules/check_load_records.py <table.tsv> [--show N]

Exit status 1 when a row is accepted that the record refuses (the loose side), 2 when another row differs. The full
corpus (85k rows with every cell of the cells corpus) is too large for the repository; this is how it is run:

  python3 verification/rtdb-rules/gen_load_records.py <reference> --cells all > /tmp/all.tsv
  python3 verification/rtdb-rules/check_load_records.py /tmp/all.tsv
"""

import collections
import re
import subprocess
import sys

UNDECIDED = b"could not decide whether it determinizes efficiently"


def unescape(field):
    def one(match):
        text = match.group(0)
        if text == b"\\\\":
            return b"\\"
        if text == b"\\t":
            return b"\t"
        if text == b"\\n":
            return b"\n"
        if text == b"\\r":
            return b"\r"
        return bytes([int(text[2:], 16)])

    return re.sub(rb"\\(\\|t|n|r|x[0-9A-F]{2})", one, field)


def main():
    table = sys.argv[1]
    show = int(sys.argv[sys.argv.index("--show") + 1]) if "--show" in sys.argv else 20
    rows = []
    for line in open(table, "rb"):
        source, case, mark, status, rules, detail = line.rstrip(b"\n").split(b"\t")
        rows.append((source, case, mark, int(status), unescape(rules), unescape(detail)))
    stdin = b"".join(b"!" + row[4].hex().encode() + b"\n" for row in rows)
    answers = subprocess.run(["build/femu_cli", "diff-rtdb"], input=stdin, stdout=subprocess.PIPE, check=True)
    lines = answers.stdout.split(b"\n")
    assert len(lines) == len(rows) + 1, (len(lines), len(rows))
    tally = collections.Counter()
    shown = collections.Counter()
    for row, line in zip(rows, lines):
        source, case, mark, status, rules, detail = row
        fields = line.split(b"\t")
        got_detail = bytes.fromhex(fields[1].decode()) if fields[0] == b"err" else b""
        if fields[0] == b"ok":
            kind = "same" if status == 200 else "LOOSE"
        elif fields[0] != b"err":
            kind = "OOM"
        elif UNDECIDED in got_detail:
            kind = "undecided"
        elif status == 200:
            kind = "open-strict" if mark == b"open" else "STRICT"
        elif mark in (b"refuses", b"open") or got_detail == detail:
            kind = "same"
        else:
            kind = "TEXT"
        tally[(source.decode(), kind)] += 1
        if kind not in ("same", "undecided") and shown[kind] < show:
            shown[kind] += 1
            print(kind, source.decode(), case.decode("utf-8", "replace"), rules, "\n   got ", got_detail, "\n   want", detail)
    for key in sorted(tally):
        print("%-12s %-12s %d" % (key[0], key[1], tally[key]))
    kinds = collections.Counter()
    for (source, kind), count in tally.items():
        kinds[kind] += count
    print(dict(kinds))
    if kinds["LOOSE"]:
        sys.exit(1)
    if kinds["STRICT"] or kinds["TEXT"] or kinds["OOM"]:
        sys.exit(2)


if __name__ == "__main__":
    main()
