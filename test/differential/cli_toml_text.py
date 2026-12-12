"""Compare multiline configuration values and refusal of malformed delimiters."""

import csv
import json
from pathlib import Path
import random
import sys
import tempfile

from cli_toml_number import outcome


def cases():
    table = Path(__file__).resolve().parents[2] / "verification/pict/cli-toml-text.tsv"
    with table.open() as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            q = '"' if row["Style"] == "basic" else "'"
            nl = "\n" if row["Ending"] == "lf" else "\r\n"
            prefix = {"immediate": "", "newline": nl, "blank": nl * 2}[row["Prefix"]]
            middle = {"plain": "abc", "quotes": "a" + q + "b", "pair": "a" + q * 2 + "b",
                      "unicode": "太陽\\u2600", "multiline": "one" + nl + "two", "backslash": "a\\\\b",
                      "continuation": "a\\ \t" + nl + nl + "  b"}[row["Body"]]
            tail = {"zero": 0, "one": 1, "two": 2}[row["Tail"]]
            yield q * 3 + prefix + middle + q * (3 + tail), True
    rng = random.Random(2046)
    for quote in ('"', "'"):
        delimiter = quote * 3
        yield quote * 2, True
        yield quote + "x" + quote, True
        yield quote + "\nabc" + quote, False
        yield quote + "abc\nxyz" + quote, False
        yield delimiter * 2, True
        for _ in range(24):
            text = "".join(rng.choice(["a", " ", "\t", "\n", "\r\n", "青", "q" + quote * 2 + "p"]) for _ in range(8))
            yield delimiter + text + delimiter, True
        for body in ("x", "x" + quote * 2, "\x01" + delimiter, "a\rb" + delimiter, "a" + quote * 6):
            yield delimiter + body, False


def main(native, rust):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "settings.toml"
        for count, (text, valid) in enumerate(cases(), start=1):
            path.write_bytes(("schemaVersion = 1\n[functions]\nrunner = [\"node\", " + text + "]\n").encode())
            expected, actual = (outcome(cli, path, "functions.runner") for cli in (rust, native))
            if valid:
                assert not expected[0] and len(json.loads(expected[1])) == 1, (text, expected)
                assert expected == actual, (text, expected, actual)
            else:
                assert expected[:2] == actual[:2] == (1, b""), (text, expected, actual)
        for q in ("'", '"'):
            path.write_text("schemaVersion = 1\n[functions]\n" + q * 3 + "runner" + q * 3 + ' = ["node"]\n')
            for cli in (rust, native):
                assert outcome(cli, path, "functions.runner")[:2] == (1, b"")
            count += 1
    print(f"{count} TOML string values and rejection decisions match")


if __name__ == "__main__":
    main(*sys.argv[1:])
