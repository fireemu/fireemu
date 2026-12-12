#!/usr/bin/env python3
"""Compare counted regular expressions in whole Rules files against the Rust loader."""

import argparse
import csv
import json
from pathlib import Path
import random
import subprocess


CHILD = {
    "literal": "a", "wide": ".", "word": "(ab)", "prefix": "(a|aa)", "optional": "(a?)",
    "empty": "[b-a]", "branch": "(ab|acb)", "loop": "(a+)", "nullable-loop": "(a*)", "disjoint": "[ac]",
}
REPEAT = {
    "zero": "0", "noop": "1", "reverse": "6,2", "few": "0,5", "positive": "3,7",
    "open": "2,", "open-zero": "0,", "open-large": "5001,", "max": "2147483647",
}


def pattern(row):
    count = 2499 if row["Child"] in ("word", "prefix") else 4999
    repeat = {
        "at": str(count), "past": str(count + 1),
        "open-at": f"{count},", "open-past": f"{count + 1},", **REPEAT,
    }[row["Repeat"]]
    return CHILD[row["Child"]], repeat, row["Fold"] == "on"


def run_pattern(row):
    body = {
        "literal": "a", "class": r"\w", "nullable": "(a?)",
        "prefix": "(a|aa)", "wide": ".", "mixed": "(ab|bc)",
    }[row["Body"]]
    count = {"small": 7, "below": 2043, "above": 2048}[row["Length"]]
    return body, count, row["Fold"] == "on", row["Search"]


def tail_pattern(row):
    # Allowing the child to accept the empty word moves the last admitted length by one.
    last = 4997 if row["Child"] == "nonempty" else 4998
    count = {"small": 5, "before": 2046, "at": 2047, "last": last, "past": last + 1}[row["Width"]]
    child = {
        "nonempty": f"(a{{2,{count}}})",
        "nullable": f"(a{{0,{count}}})",
        "alternative": f"(Z?*b{{0,{count}}}.b?|a*)",
    }[row["Child"]]
    return child, "+" if row["Quantifier"] == "plus" else "1,", row["Fold"] == "on"


def rules(child, repeat, fold, search=None):
    flags = "i" if fold else ""
    start = "" if search in ("leading", "both") else "^"
    end = "" if search in ("trailing", "both") else "$"
    suffix = "c" if search else ""
    quantifier = "+" if repeat == "+" else f"{{{repeat}}}"
    expr = f"'x'.matches(/{start}{child}{quantifier}{suffix}{end}/{flags})"
    return json.dumps({"rules": {".read": expr}}, separators=(",", ":")).encode().hex()


def ask(cmd, cases, prefix):
    stdin = "".join(f"{prefix}{rules(*case)}\n" for case in cases)
    output = subprocess.run(cmd, input=stdin, text=True, capture_output=True, check=True).stdout.splitlines()
    if len(output) != len(cases):
        raise RuntimeError(f"expected {len(cases)} Rules answers, got {len(output)}")
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli")
    parser.add_argument("--oracle", required=True)
    args = parser.parse_args()
    table = Path(__file__).resolve().parents[1] / "pict" / "rtdb-rules-finite.tsv"
    with table.open() as stream:
        cases = [pattern(row) for row in csv.DictReader(stream, delimiter="\t")]
    with table.with_name("rtdb-rules-runs.tsv").open() as stream:
        cases.extend(run_pattern(row) for row in csv.DictReader(stream, delimiter="\t"))
    with table.with_name("rtdb-rules-tail.tsv").open() as stream:
        cases.extend(tail_pattern(row) for row in csv.DictReader(stream, delimiter="\t"))
    fixed = len(cases)
    rng = random.Random(793)
    for _ in range(64):
        choices = ["".join(rng.choices("abc", k=rng.randrange(1, 6))) for _ in range(rng.randrange(1, 4))]
        low, high = sorted(rng.sample(range(8), 2))
        cases.append(("(" + "|".join(choices) + ")", f"{low},{high}", rng.choice([True, False])))
    for _ in range(64):
        low, high = sorted(rng.sample(range(8), 2))
        child = rng.choice([".", "[ab]", "(ab)"]) + f"{{{low},{high}}}"
        cases.append((child, f"{rng.randrange(8)},", rng.choice([True, False])))
    for _ in range(24):
        body = rng.choice(["a", "[a-c]", "[ac]", ".", "(ab)"])
        count = rng.randrange(2040, 2057)
        cases.append((body, count, rng.choice([True, False]), rng.choice(["exact", "trailing"])))
    for _ in range(12):
        low = rng.choice([0, 1, 2, 4])
        count = rng.randrange(2046, 2051)
        cases.append((f"(a{{{low},{count}}})", rng.choice(["+", "1,"]), rng.choice([True, False])))
    rust = ask([args.oracle, "rtdb-rules-answers"], cases, "")
    native = ask([args.cli, "diff-rtdb"], cases, "!")
    for case, expected, got in zip(cases, rust, native):
        if expected != got:
            raise SystemExit(f"{case}: expected {expected!r}, got {got!r}")
    print(f"RTDB counted expressions: {fixed} table rows and {len(cases) - fixed} seeded cases matched")


if __name__ == "__main__":
    main()
