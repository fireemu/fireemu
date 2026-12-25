#!/usr/bin/env python3
"""Replay optional concatenations through the complete Rules loader."""

import argparse
import csv
import json
from pathlib import Path
import subprocess


COUNTS = {
    "short": 4,
    "previous-edge-limit": 1200,
    "above-edge-limit": 1300,
    "at-guard": 4999,
    "past-guard": 5000,
}
OPERANDS = {
    "literal": ("a?", "a?"),
    "range": ("[x-z]?", "[x-z]?"),
    "different": ("a?", "b?"),
    "any": (".?", ".?"),
    "equivalent": ("a?", "[a]?"),
    "word": ("(ab)?", "(ab)?"),
    "folded": ("a?", "A?"),
}
RESOURCE = "1:32: Illegal regular expression, could not determinize efficiently"


def rules_for(row):
    copies = COUNTS[row["Copies"]]
    operands = OPERANDS[row["Operand"]]
    chain = "".join(operands[i % len(operands)] for i in range(copies))
    if row["Context"] == "counted-child":
        chain = f"({chain}){{2}}"
    end = "" if row["Context"] == "trailing-search" else "$"
    flags = "i" if row["Operand"] == "folded" else ""
    expr = f"'x'.matches(/^{chain}{end}/{flags})"
    return json.dumps({"rules": {".read": expr}}, separators=(",", ":")).encode().hex()


def ask(cmd, rows, prefix):
    stdin = "".join(f"{prefix}{rules_for(row)}\n" for row in rows)
    answers = subprocess.run(cmd, input=stdin, text=True, capture_output=True, check=True).stdout.splitlines()
    if len(answers) != len(rows):
        raise RuntimeError(f"expected {len(rows)} Rules answers, got {len(answers)}")
    return answers


def diagnostic(answer):
    if not answer.startswith("err\t"):
        return answer
    return bytes.fromhex(answer.split("\t")[2]).decode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli")
    parser.add_argument("--oracle", help="Rust differential executable for the short rows")
    args = parser.parse_args()
    table = Path(__file__).resolve().parents[1] / "pict" / "rtdb-rules-regex-optional.tsv"
    with table.open() as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    answers = ask([args.cli, "diff-rtdb"], rows, "!")
    failures = []
    for row, answer in zip(rows, answers):
        wanted = RESOURCE if row["Copies"] == "past-guard" else "ok"
        if diagnostic(answer) != wanted:
            failures.append(f"{row}: expected {wanted!r}, got {diagnostic(answer)!r}")
    if args.oracle:
        short = [(row, answer) for row, answer in zip(rows, answers) if row["Copies"] == "short"]
        expected = ask([args.oracle, "rtdb-rules-answers"], [row for row, _ in short], "")
        for (row, answer), wanted in zip(short, expected):
            if answer != wanted:
                failures.append(f"{row}: expected Rust answer {wanted!r}, got {answer!r}")
    if failures:
        raise SystemExit("\n".join(failures))
    print(f"RTDB optional concatenation: {len(rows)} Rules cases passed")


if __name__ == "__main__":
    main()
