#!/usr/bin/env python3
"""Builds one rules file per row of verification/pict/rtdb-rules-load.tsv and records the reference's answer to it,
as test/data/rtdb/rules-load-pict.tsv (the table format of gen_load_records.py, source `pict`).

  python3 verification/rtdb-rules/gen_pict_cases.py verification/pict/rtdb-rules-load.tsv <femu-diff-oracle binary> \
      > test/data/rtdb/rules-load-pict.tsv

The factors: the syntax class of the expression, the fault put into it (none, a character no expression has, a
variable nobody declares, a value of the wrong type), which of its three operands holds the fault, the rule's kind,
where the rule sits, how the file spells it, and what else the file holds.
"""

import json
import subprocess
import sys

from record_cases import escape

# Per class: the expression with three operands left out, and the operands that make it load.
CLASSES = {
    "literal": ("{0} + 2 < {1} * 3 || {2} == 'x'", ["1", "4", "'y'"]),
    "name": ("{0} != null && {1} > 0 && {2} != null", ["auth", "now", "data"]),
    "member": ("{0}.uid == auth.token.sub && {1}.orderByKey == true && {2}.exists()", ["auth", "query", "data"]),
    "method": ("{0}.child('a').val() == 1 && newData.hasChildren([{1}]) && root.child({2}).exists()",
               ["data", "'a'", "'b'"]),
    "unary": ("!{0} && -{1} < 0 && !!{2}", ["true", "now", "false"]),
    "binary": ("{0} * 2 - 1 >= {1} / 3 % 2 && 1 != {2}", ["1", "6", "2"]),
    "chain": ("{0} || {1} || {2}", ["true", "false", "auth == null"]),
    "ternary": ("{0} ? {1} : {2}", ["true", "auth != null", "false"]),
    "regex": ("{0}.matches(/^a+$/) && 'b'.matches({1}) && {2}.matches(/x{{2,3}}/i)", ["'a'", "/b|c/", "auth.uid"]),
    "string": ("{0}.length > 1 && {1}.contains('a') && 'x' + {2} == 'xy'", ["'ab'", '"cd"', "'y'"]),
}
POSITIONS = {"start": 0, "middle": 1, "end": 2}


def expression(row):
    template, operands = CLASSES[row["class"]]
    operands = list(operands)
    if row["fault"] != "none":
        at = POSITIONS[row["position"]]
        if row["fault"] == "syntax":
            operands[at] = operands[at] + " #"
        elif row["fault"] == "unknown":
            operands[at] = "nobody"
        else:
            # A snapshot where the class wants a string, a number or a boolean; a number where it wants a snapshot.
            operands[at] = "7" if operands[at] in ("data", "auth", "query") else "root"
    expr = template.format(*operands)
    if row["place"] in ("wildcard", "deep"):
        expr += " && $w != 'q'"
    return expr


def spell(expr, spelling):
    text = json.dumps(expr)
    if spelling == "escaped":
        # Every third character as an escape (a place then counts six columns for it).
        body = "".join("\\u%04x" % ord(c) if i % 3 == 0 else json.dumps(c)[1:-1] for i, c in enumerate(expr))
        text = '"' + body + '"'
    return text


def rules_file(row):
    rule = '".%s":%s' % (row["kind"], spell(expression(row), row["spelling"]))
    if row["spelling"] == "comment":
        rule = '/* a rule */ ".%s": /* its value */ %s // done\n' % (row["kind"], spell(expression(row), "plain"))
    if row["other"] == "index":
        rule = '".indexOn":["x","y"],' + rule
    level = "{" + rule + "}"
    if row["place"] == "named":
        level = '{"a":' + level + "}"
    elif row["place"] == "wildcard":
        level = '{"$w":' + level + "}"
    elif row["place"] == "deep":
        level = '{"a":{"$w":{"b":' + level + "}}}"
    if row["other"] == "second-error":
        level = level[:-1] + (',' if level != "{}" else '') + '"zz":{".read":"somebody"}}'
    text = '{"rules":' + level + "}"
    if row["spelling"] == "multiline":
        # A line feed after every structural character outside the strings.
        out, inside, escaped = [], False, False
        for c in text:
            out.append(c)
            if inside:
                if escaped:
                    escaped = False
                elif c == "\\":
                    escaped = True
                elif c == '"':
                    inside = False
            elif c == '"':
                inside = True
            elif c in "{},:":
                out.append("\n  ")
        text = "".join(out)
    return text.encode()


def main():
    lines = open(sys.argv[1]).read().splitlines()
    header = lines[0].split("\t")
    rows = [dict(zip(header, line.split("\t"))) for line in lines[1:]]
    files = [rules_file(row) for row in rows]
    stdin = b"".join(data.hex().encode() + b"\n" for data in files)
    answers = subprocess.run([sys.argv[2], "rtdb-rules-answers"], input=stdin, stdout=subprocess.PIPE, check=True)
    out = sys.stdout.buffer
    for row, data, line in zip(rows, files, answers.stdout.split(b"\n")):
        fields = line.split(b"\t")
        status, detail = (b"200", b"") if fields[0] == b"ok" else (b"400", bytes.fromhex(fields[1].decode()))
        name = "-".join(row[h] for h in header)
        out.write(b"\t".join([b"pict", name.encode(), b"", status, escape(data), escape(detail)]) + b"\n")


if __name__ == "__main__":
    main()
