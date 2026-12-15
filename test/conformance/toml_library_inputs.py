"""Raw library documents without configuration policy or schema injection."""

import csv
from pathlib import Path
import random

import toml_mutate

ROOT = Path(toml_mutate.ROOT)
TABLE = ROOT / "verification/pict/toml-library-diagnostics.tsv"


def pict():
    # Place a competing structure error before or after a document error.
    base = {"structure": "a=1", "table": "a=1\na=2", "value": "a=9223372036854775808"}
    faults = {"none": "x=" + "[" * 81 + "0" + "]" * 81, "empty": "x==1",
              "literal": "x", "description": "x=[,]", "mixed": "x=[=]", "clean": "x=1"}
    with TABLE.open(encoding="utf8") as stream:
        for stage, position, expected in list(csv.reader(stream, delimiter="\t"))[1:]:
            doc, fault = base[stage], faults[expected]
            text = {
                "start": fault + "\n" + doc,
                "middle": doc + "\n" + fault + "\nz=0",
                "eof": doc + "\n" + fault,
                "lf": doc + "\n" + fault + "\n",
                "crlf": doc + "\r\n" + fault + "\r\n",
                "cr": doc + "\r" + fault,
                "bom": "\ufeff" + fault + "\n" + doc,
                "unicode": '"日"=1\n' + doc + "\n" + fault,
                "nul": doc + "\n#\0\n" + fault,
            }[position]
            yield f"pict/{stage}/{position}/{expected}", text.encode()


def boundaries():
    yield "empty", b""
    yield "invalid", b"x=\xff"
    yield "bom", b"\xef\xbb\xbfx=1"
    yield "duplicate", b"x=1\nx=2"
    yield "priority", b"x=1\nx=2\ny=="
    yield "ordered", b"z=9223372036854775808\na=18446744073709551616"
    for n in (15, 16, 17, 31, 32, 33, 79, 80, 81):
        key = b".".join([b"a"] * n)
        yield f"key-{n}", key + b"=1"
        yield f"header-{n}", b"[" + key + b"]"
        yield f"array-{n}", b"x=" + b"[" * n + b"0" + b"]" * n
        yield f"inline-{n}", b"x=" + b"{a=" * n + b"0" + b"}" * n
    for i, pattern in enumerate(['a={P=1}', 'a={P=true}', 'a={P=[]}', 'a={P={}}', 'a={P="bad"}',
                                 'a={P="2000-01-01"}', 'a={P=0xff}', 'a={P=1e20}', 'a={P=1e-6}',
                                 'a={""=0,P=1}', 'a={b=0,P=1}', 'a.P.x=1', '[a.P]', '[[a.P]]',
                                 'a={P=1}\nb==', 'a=[{P=1}]', 'a={P=1e300}', 'a={P=5e-324}',
                                 'a={P=9223372036854775808}', 'a={P=18446744073709551616}',
                                 'a={P=-9223372036854775809}', 'a={P=0xffffffffffffffff}']):
        yield f"reserved-{i}", pattern.replace("P", '"$__toml_private_datetime"').encode()
    for bits in (63, 64, 127, 128):
        for sign in (-1, 1):
            for offset in (-1, 0, 1):
                value = sign * (2**bits + offset)
                yield f"integer-{value}", f"x={value}".encode()
    for i, scalar in enumerate(["-0.0", "+inf", "-inf", "nan", "13:37", "23:59:60.1234567899",
                                "2024-02-29", "2023-02-29", "1", '"2000-01-01"']):
        yield f"scalar-{i}", f"x={scalar}".encode()
        yield f"private-{i}", f'"$__toml_private_datetime"={scalar}'.encode()


def inputs():
    for folder in ("valid", "invalid"):
        for path in sorted((Path(toml_mutate.SUITE) / folder).rglob("*.toml")):
            yield path.relative_to(toml_mutate.SUITE).as_posix(), path.read_bytes()
    for path in sorted(Path(__file__).with_name("toml-cases").glob("*.toml")):
        yield "manual/" + path.name, path.read_bytes()
    yield from pict()
    with TABLE.with_name("toml-values.tsv").open() as stream:
        for i, row in enumerate(csv.DictReader(stream, delimiter="\t")):
            suffix = {"omitted": "", "seconds": ":56", "short": ":56.02", "nine": ":56.123456789",
                      "long": ":56.123456789987"}[row["Precision"]]
            zone = {"local": "", "utc": "Z", "minus": "-07:45", "plus": "+05:30"}[row["Offset"]]
            date = "2000-02-29T12:34" + suffix + zone
            text = {"top": f"x={date}", "array": f"x=[nan,{date},-inf]",
                    "inline": f"x={{d={date}}}", "row": f"[[x]]\nd={date}"}[row["Container"]]
            yield f"values/{i}", text.encode()
    for name, data in boundaries():
        yield "boundary/" + name, data
    rng = random.Random(1)
    docs = toml_mutate.corpus()
    for i in range(20000):
        yield f"mutant/{i:06d}", toml_mutate.mutate(rng, rng.choice(docs), docs)
