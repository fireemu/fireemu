#!/usr/bin/env python3
"""Writes the recorded decisions of the official emulator (firebase-database-emulator v4.11.2) on Realtime Database
rules to one table: test/data/rtdb/rules-eval-records.tsv (RTDB-13).

  python3 verification/rtdb-rules/gen_eval_records.py <the reference checkout> > out.tsv

The records are the reference's fixtures (crates/fireemu-core-database/tests/fixtures), the ones its
tests/rules.rs replays against `Rules::can_read` and `Rules::can_write`. Each row is one of:

  read  <TAB> source <TAB> case <TAB> mark <TAB> rules <TAB> query <TAB> indexOn <TAB> expected
  write <TAB> source <TAB> case <TAB> mark <TAB> rules <TAB> method <TAB> path <TAB> body <TAB> auth <TAB> expected

`rules` is the rules file (for a read: `{"rules":{"t":{".read":<expr>}}}`), `query` the REST parameters recorded,
`indexOn` the names beside the rule joined by a line feed escape, `expected` 1 when the request was allowed, 0 when
it was denied. Only rows whose rules loaded are written (the load is RTDB-12's table). `mark`:

  (empty)   the decision is compared
  denies    the reference denies where the official emulator allows (a declared difference: a regular expression
            construct it does not read as there); the row expects a denial
  matches   the expression calls `matches` (the matcher is a later slice: until then the row must not be allowed
            where the record denies)

Escapes as in gen_load_records.py: `\\\\`, `\\t`, `\\n`, `\\r` and `\\xHH`.
"""

import json
import unicodedata
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_load_records import escape, stringify  # noqa: E402


def emit(out, fields):
    out.write(b"\t".join(f if isinstance(f, bytes) else escape(f) for f in fields) + b"\n")


def main():
    root = sys.argv[1]
    out = sys.stdout.buffer
    core = os.path.join(root, "crates/fireemu-core-database/tests/fixtures")
    for name, short in [
        ("rules-expressions-official-emulator-4.11.2.json", "expr1"),
        ("rules-expressions-2-official-emulator-4.11.2.json", "expr2"),
        ("rules-expressions-3-official-emulator-4.11.2.json", "expr3"),
        ("rules-query-syntax-official-emulator-4.11.2.json", "qsyntax"),
        ("rules-query-orderby-official-emulator-4.11.2.json", "qorderby"),
        ("rules-lone-surrogates-official-emulator-4.11.2.json", "lone"),
        ("rules-regex-dialect-official-emulator-4.11.2.json", "redialect"),
        ("rules-regex-escapes-and-units-official-emulator-4.11.2.json", "reunits"),
    ]:
        rows = json.load(open(os.path.join(core, name), encoding="utf-8"))
        for index, row in enumerate(rows):
            if row["load"] != 200 or row.get("fireemu") == "refuses":
                continue
            expected = 1 if row["read"] == 200 else 0
            mark = ""
            if row.get("fireemu") is not None and row.get("fireemu_current") != "official":
                assert row["fireemu"] == "denies" and expected == 1, row
                mark = "denies"
            elif "matches" in "".join(c for c in row["expr"] if unicodedata.category(c) != "Cf"):
                mark = "matches"
            rules = '{"rules":{"t":{".read":' + stringify(row["expr"]) + "}}}"
            index_on = "\n".join(row.get("indexOn") or [])
            emit(out, ["read", short, str(index), mark, rules, row["query"], index_on, str(expected)])

    rows = json.load(open(os.path.join(core, "rules-writes-official-emulator-4.11.2.json"), encoding="utf-8"))
    for index, row in enumerate(rows):
        if row.get("method") is None or row["load"] != 200:
            continue
        body = json.dumps(row.get("body"), ensure_ascii=False, separators=(",", ":"))
        emit(
            out,
            [
                "write",
                "writes",
                str(index),
                "",
                row["rulesText"],
                row["method"],
                row["path"],
                body,
                "0" if row["auth"] is False else "1",
                "1" if row["status"] == 200 else "0",
            ],
        )


if __name__ == "__main__":
    main()
