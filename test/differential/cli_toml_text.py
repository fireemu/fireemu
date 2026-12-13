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
    for escape in (r"\x41", r"\x7F", r"\x80", r"\xFF", r"\e", r"\x414", r"\x5c"):
        for q in ('"', '"' * 3, "'"):
            yield q + escape + q, True
    for escape in (r"\x", r"\xA", r"\xG0", r"\x0G", r"\X41"):
        yield '"' + escape + '"', False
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


def inline_cases():
    table = Path(__file__).resolve().parents[2] / "verification/pict/cli-toml11.tsv"
    with table.open() as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            gap = {"oneLine": " ", "lf": "\n", "crlf": "\r\n", "comment": " # } ,\n"}[row["Spacing"]]
            tail = "," if row["Tail"] == "comma" else ""
            key = {"bare": "firestore", "hex": r'"\x66irestore"', "literal": "'firestore'"}[row["Key"]]
            modes = "{" + gap + key + gap + "=" + gap + '"off"' + gap + tail + gap + "}"
            yield {"root": "appCheck.services = " + modes, "section": "[appCheck]\nservices = " + modes,
                   "nested": "appCheck = {" + gap + "services = " + modes + tail + gap + "}"}[row["Layout"]]

    rng = random.Random(20261213)
    for _ in range(16):
        gaps = rng.choices([" ", "\n", "\r\n", " # next entry\n"], k=2)
        yield 'appCheck = { enabled = true,' + gaps[0] + 'services = { firestore = "off",' + gaps[1] + 'storage = "off", }, }'


def verify_inline(path, native, rust):
    for text in ("{", "{ # comment", "{enabled=true", "{enabled=true,\n", "{enabled=true # }", "{enabled=true # }\n"):
        path.write_text("schemaVersion = 1\nappCheck = " + text)
        expected, actual = (outcome(cli, path, "appCheck.enabled") for cli in (rust, native))
        assert expected[:2] == (1, b"") and expected == actual, (text, expected, actual)
    for text in inline_cases():
        path.write_text("schemaVersion = 1\n" + text + "\n")
        expected, actual = (outcome(cli, path, "appCheck.services.firestore") for cli in (rust, native))
        assert expected[0] == 0 and json.loads(expected[1])[0]["source"] == "explicit", (text, expected)
        assert actual == expected, (text, expected, actual)
    for text in ("{,}", "{enabled=true,,}", "{enabled=true\n enabled=false}", "{enabled=true,\n enabled=false}",
                 "{enabled=true # }", "{enabled=true\r}", "{enabled=true # invalid\r\n# invalid\r}\n}", "{enabled=true,\n,}", "{enabled=true,\n"):
        path.write_bytes(("schemaVersion = 1\nappCheck = " + text + "\n").encode())
        for cli in (rust, native):
            assert outcome(cli, path, "appCheck.enabled")[:2] == (1, b""), (cli, text)


def verify_comments(path, native, rust):
    placements = ("#{}\nappCheck.enabled=true", "appCheck.enabled=true #{}",
                  "appCheck={{enabled=true, #{}\n}}", "appCheck={{enabled #{}\n= true}}",
                  "appCheck={{enabled= #{}\ntrue}}", 'functions.runner=["node", #{}\n"server.js"]')
    for layout in (*placements, *(item.replace("#", "") for item in placements)):
        for following in ("x", "\r", ""):
            text = layout.format("\r" + following) if following else layout.split("{}")[0].replace("{{", "{") + "\r"
            path.write_bytes(("schemaVersion=1\n" + text).encode())
            expected, actual = (outcome(cli, path, "appCheck.enabled") for cli in (rust, native))
            assert expected[0] == 1 and b"carriage return" in expected[2], (text, expected)
            assert expected == actual, (text, expected, actual)
    for layout in placements:
        for code in (*range(1, 32), 32, 35, 126, 127, 128, 0x3042):
            path.write_bytes(("schemaVersion=1\n" + layout.format(chr(code)) + "\n").encode())
            expected, actual = (outcome(cli, path, "appCheck.enabled") for cli in (rust, native))
            assert expected == actual, (layout, code, expected, actual)
            assert expected[0] == int((code < 32 and code not in (9, 10, 13)) or code == 127), (layout, code, expected)


def main(native, rust):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "settings.toml"
        verify_inline(path, native, rust)
        verify_comments(path, native, rust)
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
