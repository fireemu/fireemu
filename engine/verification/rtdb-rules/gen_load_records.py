#!/usr/bin/env python3
"""Writes the recorded answers of the official emulator (firebase-database-emulator v4.11.2) and of production to a
rules file as one table: test/data/rtdb/rules-load-records.tsv.

  python3 verification/rtdb-rules/gen_load_records.py <the reference checkout> [--cells all|none|distinct] > out.tsv

The records are the reference's fixtures (crates/fireemu-core-database/tests/fixtures,
crates/fireemu-adapter-database/tests/fixtures, tools/sdk-smoke-database/fixtures). Each row:

  source <TAB> case <TAB> mark <TAB> status <TAB> rules <TAB> detail

`rules` is the text given to `PUT /.settings/rules.json`, `status` the answer (200 or 400) and `detail` the `error`
member of a 400. In `rules` and `detail`, `\\\\`, `\\t`, `\\n`, `\\r` and `\\xHH` (one byte) are escapes. `mark`:

  (empty)   the answer is compared whole
  refuses   the reference refuses the file with another text than the recorded one: only the refusal is compared
  open      the reference answers otherwise (a declared difference there): the row must not be accepted when the
            record refuses it, and is otherwise not compared
"""

import json
import os
import re
import sys


def stringify(text):
    """JSON.stringify of a string (well-formed: a lone surrogate is written as its escape)."""
    out = ['"']
    for ch in text:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif code < 0x20 or 0xD800 <= code <= 0xDFFF:
            out.append("\\u%04x" % code)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def escape(text):
    """The UTF-8 of `text` (a lone surrogate as its three bytes) with the table's escapes."""
    out = bytearray()
    for b in text.encode("utf-8", "surrogatepass"):
        if b == 0x5C:
            out += b"\\\\"
        elif b == 0x09:
            out += b"\\t"
        elif b == 0x0A:
            out += b"\\n"
        elif b == 0x0D:
            out += b"\\r"
        elif b < 0x20 or b == 0x7F:
            out += b"\\x%02X" % b
        else:
            out.append(b)
    return bytes(out)


def emit(out, source, case, mark, status, rules, detail):
    assert status in (200, 400), status
    line = b"\t".join(
        [
            source.encode(),
            escape(case),
            mark.encode(),
            str(status).encode(),
            escape(rules),
            escape(detail or ""),
        ]
    )
    out.write(line + b"\n")


def rust_string(text, at):
    """Reads a Rust string literal starting at text[at] == '"'; answers (value, the index after it)."""
    assert text[at] == '"'
    at += 1
    out = []
    while text[at] != '"':
        ch = text[at]
        if ch != "\\":
            out.append(ch)
            at += 1
            continue
        esc = text[at + 1]
        at += 2
        if esc == "n":
            out.append("\n")
        elif esc == "r":
            out.append("\r")
        elif esc == "t":
            out.append("\t")
        elif esc == "0":
            out.append("\0")
        elif esc in "\"\\'":
            out.append(esc)
        elif esc == "u":
            end = text.index("}", at)
            out.append(chr(int(text[at + 1 : end], 16)))
            at = end + 1
        elif esc == "x":
            out.append(chr(int(text[at : at + 2], 16)))
            at += 2
        else:
            raise ValueError("escape \\" + esc)
    return "".join(out), at + 1


def rust_rows(path):
    """The (case, rules, status, body) tuples of a Rust table of string literals."""
    text = open(path, encoding="utf-8").read()
    rows = []
    for match in re.finditer(r'^\s*\("', text, re.M):
        at = match.end() - 1
        case, at = rust_string(text, at)
        at = text.index('"', at)
        rules, at = rust_string(text, at)
        status = re.match(r"\s*,\s*(\d+)\s*,\s*", text[at:])
        at += status.end()
        body, at = rust_string(text, at)
        rows.append((case, rules, int(status.group(1)), body))
    return rows


def body_detail(status, body):
    if status == 200:
        return ""
    return json.loads(body)["error"]


def main():
    root = sys.argv[1]
    cells_mode = "distinct"
    if "--cells" in sys.argv:
        cells_mode = sys.argv[sys.argv.index("--cells") + 1]
    out = sys.stdout.buffer
    core = os.path.join(root, "crates/fireemu-core-database/tests/fixtures")
    adapter = os.path.join(root, "crates/fireemu-adapter-database/tests/fixtures")
    smoke = os.path.join(root, "tools/sdk-smoke-database/fixtures")
    seen = set()

    # The expression corpora: `{"rules":{"t":{".read":<expr>}}}`.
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
            rules = '{"rules":{"t":{".read":' + stringify(row["expr"]) + "}}}"
            mark = "refuses" if row.get("fireemu") == "refuses" else ""
            seen.add(rules)
            emit(out, short, str(index), mark, row["load"], rules, row["error"])

    # The probed documents (rules-load-official.rs), and the lone-surrogate rows of tests/rules.rs.
    open_cases = {"i:new auth", "i:function(){}", "i:auth..x", "i:auth::x", 'h-index:"\\u001f"'}
    for case, rules, status, body in rust_rows(os.path.join(adapter, "rules-load-official.rs")):
        emit(out, "probe", case, "open" if case in open_cases else "", status, rules, body_detail(status, body))

    # Rule files of the write corpus.
    rows = json.load(open(os.path.join(core, "rules-writes-official-emulator-4.11.2.json"), encoding="utf-8"))
    for index, row in enumerate(rows):
        if row["rulesText"] in seen:
            continue
        seen.add(row["rulesText"])
        emit(out, "writes", str(index), "", row["load"], row["rulesText"], row["error"])

    # Production: the rules documents it was recorded loading or refusing.
    for name, short in [
        ("production-sdk-rules-load.json", "prod-load"),
        ("production-sdk-rules-syntax.json", "prod-syntax"),
    ]:
        fixture = json.load(open(os.path.join(smoke, name), encoding="utf-8"))
        for profile in fixture["profiles"]:
            for row in profile["rows"]:
                if row.get("outcome") != "answered" or row.get("requestBody") is None:
                    continue
                if "path" in row and row["path"] != "/.settings/rules.json":
                    continue
                if row["status"] not in (200, 400):
                    continue
                emit(
                    out,
                    short,
                    profile["name"] + "/" + row["id"],
                    "",
                    row["status"],
                    row["requestBody"],
                    body_detail(row["status"], row["body"]),
                )

    # The cells corpus: each expression as `.read`, `.write` and `.validate`.
    if cells_mode != "none":
        rows = json.load(open(os.path.join(adapter, "rules-cells-official-emulator-4.11.2.json"), encoding="utf-8"))
        for index, row in enumerate(rows):
            rule = stringify(row["expr"])
            texts = [
                '{"rules":{"t":{"$k":{".read":' + rule + ',".indexOn":["m"]}}}}',
                '{"rules":{"t":{"$k":{".read":true,".write":' + rule + "}}}}",
                '{"rules":{"t":{"$k":{".read":true,".write":true,".validate":' + rule + "}}}}",
            ]
            ours = row.get("fireemu")
            # (The place of an error differs with the context; its text seldom does.)
            messages = set(None if e is None else e.split(": ", 1)[1] for e in row["error"])
            distinct = len(set(row["load"])) > 1 or len(messages) > 1 or ours is not None
            if cells_mode == "distinct" and not distinct:
                continue
            for context in range(3):
                mark = ""
                if ours is not None and (
                    ours["load"][context] != row["load"][context] or ours["error"][context] != row["error"][context]
                ):
                    mark = "open" if ours["load"][context] == 200 else "refuses"
                emit(
                    out,
                    "cells",
                    "%d/%s" % (index, ("read", "write", "validate")[context]),
                    mark,
                    row["load"][context],
                    texts[context],
                    row["error"][context],
                )


if __name__ == "__main__":
    main()
