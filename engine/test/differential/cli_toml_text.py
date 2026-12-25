"""Compare multiline configuration values and refusal of malformed delimiters."""

import csv
import json
from pathlib import Path
import random
import subprocess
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


def verify_diagnostics(path, native, rust):
    cases = {
        "bom": ["", "a=1", "schemaVersion=2", "\ufeff", "\ufeffschemaVersion=1", "\ufeffx==", "\ufeff\ufeffschemaVersion=1"],
        "depth": ["x=" + left * n + "0" + right * n
                  for left, right in [("[", "]"), ("{a=", "}")] for n in (32, 33, 80, 81)],
        "parts": [pattern.format(".".join(["a"] * n))
                  for pattern in ("{}=1", "[{}]") for n in (16, 17, 80, 81)],
        "private": ['a={"$__toml_private_datetime"=' + value + "}"
                    for value in ("1", "true", "[]", "{}", "nan", "12:30", "1e300", "5e-324",
                                  "-inf", "1.2345678901234568e16", "9223372036854775808", "18446744073709551616", str(2**127),
                                  str(2**128 - 1), '"bad"', '"2000-01-01"')],
        "path": ['"a' + escape + 'b"=nan' for escape in
                 (r"\n", r"\t", r"\r", r"\b", r"\f", r"\u001b", r"\u007f", r"\\", r'\"')],
    }
    cases["depth"].append("a=1\na=2\nx=" + "[" * 81 + "0" + "]" * 81)
    cases["private"].extend(['a."$__toml_private_datetime"=1', 'a={b=1,"$__toml_private_datetime"=1}',
                             'a={""=1,"$__toml_private_datetime"=1}', 'a={"$__toml_private_datetime"="2000-01-01",b=0}',
                             'a=9223372036854775807', 'a=9223372036854775808'])
    cases["path"].extend(json.dumps(key) + "=nan" for key in
                         ["a b", 'a\x1f"', "a\x1f", "a \\", "a\t\\", "a\x1f\\", 'a"', "'\\", "''\\", "'''\\",
                          "'" + '"' * 2, "'" + '"' * 3, "a\n" + '"' * 3, "a\u200b"])
    cases["path"].extend(["a=nan\nb=12:30", "a=12:30\nb=nan", "a=12:30\nbb=nan"])
    failures = []
    for group, documents in cases.items():
        for text in documents:
            path.write_text(text if group == "bom" else "schemaVersion=1\n" + text)
            expected, actual = (outcome(cli, path, "schemaVersion") for cli in (rust, native))
            if expected != actual:
                failures.append((group, text, expected, actual))
    discovered = path.with_name("fireemu.toml")
    discovered.write_text("a=[")
    for args in (["up"], ["exec", "--", "true"]):
        results = [subprocess.run([Path(cli).resolve(), *args], cwd=path.parent, capture_output=True, timeout=10)
                   for cli in (rust, native)]
        if [(r.returncode, r.stdout, r.stderr) for r in results] != [(1, b"", results[0].stderr)] * 2:
            failures.append(("label", args, *[r.stderr for r in results]))
    assert not failures, failures
    print(f"{sum(map(len, cases.values())) + 2} TOML diagnostics match")


def main(native, rust):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "settings.toml"
        verify_diagnostics(path, native, rust)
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
