"""Exercise production scalar transformations independently of service policies."""
import csv
import datetime as dt
import json
from pathlib import Path
import subprocess

data = Path("test/external/unicode")


def records(name):
    for line in (data / (name + ".txt")).read_text(encoding="utf8").splitlines():
        body = line.partition("#")[0].strip()
        if body and not body.startswith("@"):
            yield body


def scalars(field):
    return " ".join(f"{int(c, 16):x}" for c in field.split())


def cases():
    for line in records("WordBreakTest"):
        parts = line.split()
        yield "w " + scalars(" ".join(parts[1::2])), " ".join(str(i) for i, sep in enumerate(parts[::2]) if sep == "÷")
    for line in records("NormalizationTest"):
        columns = line.split(";")[:5]
        for value in columns:
            yield "n " + scalars(value), scalars(columns[3])
    for line in records("CaseFolding"):
        code, status, mapping, _ = line.split(";")
        if status.strip() in ("C", "F"):
            yield "f " + scalars(code), scalars(mapping)
    special = {}
    for line in records("SpecialCasing"):
        code, lower, _, upper, condition, *_ = line.split(";")
        if not condition.strip():
            special[int(code, 16)] = (upper, lower)
    for line in records("UnicodeData"):
        fields = line.split(";")
        code = int(fields[0], 16)
        for op, mapping in zip("ul", special.get(code, fields[12:14])):
            if mapping:
                yield f"{op} {code:x}", scalars(mapping)
    with open("verification/pict/unicode.tsv") as table:
        for op, name, context in list(csv.reader(table, delimiter="\t"))[1:]:
            ch = {"sigma": "Σ", "sharp": "ß", "dotted": "İ"}[name]
            text = {"alone": ch, "final": "A" + ch, "medial": "A" + ch + "B"}[context]
            expected = {"upper": str.upper, "lower": str.lower, "fold": str.casefold}[op](text)
            yield op[0] + "".join(f" {ord(c):x}" for c in text), " ".join(f"{ord(c):x}" for c in expected)


rows = list(cases())
answers = subprocess.run(["build/conformance/unicode_driver"], input="".join(q + "\n" for q, _ in rows),
                         text=True, stdout=subprocess.PIPE, check=True).stdout.splitlines()
failures = 0
if len(rows) != len(answers):
    raise SystemExit("Unexpected Unicode result count")
for (query, expected), actual in zip(rows, answers):
    if expected != actual:
        if failures < 5:
            print(query, "expected", expected, "got", actual)
        failures += 1
# Exercise the JSON5 category rules and the consumer's CJK split at their
# boundaries. The lexical fold deliberately predates the Unicode 18 mappings.
probes = []
for key in (r"\u0024", r"\u005F", r"\u00Aa", r"a\uFF19", r"a\u200C",
            r"a\u200D", "a٠", "𐐀", "\U0001e6c0", r"\u00c9"):
    probes.append((["json5", "{" + key + ":1}", None, None], True))
for key in (r"\u00Afx", r"\uFF19", r"\u0301", "℘", "a·", "꟝", r"\u00g0", r"\u00G0"):
    probes.append((["json5", "{" + key + ":1}", None, None], False))
for cp in (0x3400, 0x4dbf, 0x4e00, 0x9fff, 0x20000, 0x323af):
    for mode in ("index", "search"):
        probes.append(([mode, chr(cp) + "\u0301", None, None], [chr(cp), "\u0301"]))
for mode in ("index", "search"):
    probes.append(([mode, "꟝", None, None], []))
for cp in (0, 128, 2048, 65536, 0x10ffff):
    probes.append((["upper", chr(cp), None, None], chr(cp)))

epoch = dt.date(1970, 1, 1)
for year in (1969, 1970, 2000, 2015, 2016, 2020, 2021, 2100):
    for delta in range(-4, 5):
        day = dt.date(year, 1, 1) + dt.timedelta(days=delta)
        instant = (day - epoch).days * 86400 + 123
        iso, week, weekday = day.isocalendar()
        for unit, expected in (("isoyear", iso), ("isoweek", week), ("week", int(day.strftime("%U"))),
                               ("week(monday)", int(day.strftime("%W")))):
            probes.append((["extract", "UTC", instant, unit], expected))
        for unit, start in (("isoyear", dt.date.fromisocalendar(iso, 1, 1)),
                            ("isoweek", day - dt.timedelta(days=weekday - 1))):
            probes.append((["trunc", "UTC", instant, unit], (start - epoch).days * 86400))
output = subprocess.run(["build/conformance/query_driver"], input="".join(json.dumps(q) + "\n" for q, _ in probes),
                        text=True, stdout=subprocess.PIPE, check=True).stdout.splitlines()
if len(output) != len(probes):
    raise SystemExit("Unexpected query result count")
for (query, expected), line in zip(probes, output):
    if json.loads(line) != expected:
        if failures < 5:
            print(query, "expected", expected, "got", line)
        failures += 1
print(f"{len(rows) + len(probes)} checks, {failures} failures")
raise SystemExit(bool(failures))
