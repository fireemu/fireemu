"""Compare complete rules files, including byte offsets, both renderings and evaluation."""
import csv
import datetime
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
REF = Path(os.environ.get("FEMU_REFERENCE_REPO", Path.home() / "work/firebase-emulator"))
PREFIX = "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{db}/documents/items/{id} {\n"


def program(expr, declarations=""):
    return PREFIX + declarations + "    allow get: if " + expr + ";\n  }\n}\n"


def chain(depth):
    lines = []
    for i in reversed(range(depth + 1)):
        body = "true" if i == depth else f"h{i + 1}()"
        lines.append(f"             function h{i}() {{ return {body}; }}\n")
    return program("h0()", "".join(lines))


def float_programs():
    # The rounding interval below an exact power of two can be half as wide as the one above.
    cases = {
        "simple": ("1.5", "1.5"),
        "zero": ("0.0", "0"),
        "pow53": ("math.pow(2, 53)", "9007199254740992"),
        "pow89": ("math.pow(2, 89)", "618970019642690200000000000"),
        "subnormal": ("math.pow(2, -1074)", "0." + "0" * 323 + "5"),
        "tie": ("0.1 * 9007199254740992", "900719925474099.3"),
        "fixed_small": ("0.000012345678901234567", "0.000012345678901234568"),
        "whole": ("100.0", "100"),
        "infinity": ("1.0 / 0.0", "inf"),
        "nan": ("0.0 / 0.0", "NaN"),
    }
    with (ROOT / "verification/pict/cel_float_text.tsv").open() as stream:
        for kind, sign, route, profile in list(csv.reader(stream, delimiter="\t"))[1:]:
            value, expected = cases[kind]
            if sign == "negative":
                value = f"-({value})"
                if kind != "nan":
                    expected = "-" + expected
            text = f"string({value})" if route == "string" else f"[{value}].join(',')"
            name = f"float/{kind}/{sign}/{route}"
            yield name, program(f"{text} == '{expected}'"), profile == "strict", "ALLOW"


def time_programs():
    # The integer duration can put a timestamp outside the signed 64-bit seconds range.
    magnitudes = {"zero": 0, "one": 1, "large": -86400001, "day_bound": -106751991167301, "max": 2**63 - 1, "min": -(2**63)}
    units = {"ns": 1, "ms": 10**6, "s": 10**9, "h": 3600 * 10**9, "d": 86400 * 10**9, "w": 604800 * 10**9}

    def narrow(n, fallback=2**63 - 1):
        return n if -(2**63) <= n < 2**63 else fallback

    with (ROOT / "verification/pict/cel_time.tsv").open() as stream:
        for mag, unit, method, profile in list(csv.reader(stream, delimiter="\t"))[1:]:
            n = magnitudes[mag]
            t = n * units[unit]
            days, within = divmod(t, units["d"])
            # Date fields of this era repeat every 400 years. Years 1970..2369 are in datetime's range.
            era, delta = divmod(narrow(days, 0), 146097)
            date = datetime.date(1970, 1, 1) + datetime.timedelta(days=delta)
            expected = {
                "seconds": within // units["s"] % 60,
                "nanos": t % units["s"],
                "toMillis": narrow(t // units["ms"]),
                "hours": within // units["h"],
                "minutes": within // (60 * units["s"]) % 60,
                "date_seconds": 0,
                "time_seconds": within // units["s"],
                "year": date.year + era * 400,
                "dayOfWeek": date.isoweekday(),
                "dayOfYear": date.timetuple().tm_yday,
                "month": date.month,
                "day": date.day,
            }[method]
            call = method.replace("_", "().") + "()"
            expr = f"(timestamp.value(0) + duration.value({n}, '{unit}')).{call} == {expected}"
            # DOC-C04: the Rust reference still returns epoch seconds for timestamps.
            legacy = {"seconds": narrow(t // units["s"]), "date_seconds": narrow(days * 86400)}
            decisions = ("ALLOW", "DENY") if legacy.get(method, expected) != expected else "ALLOW"
            yield f"time/{mag}/{unit}/{method}", program(expr), profile == "strict", decisions


def corpus():
    yield from float_programs()
    yield from time_programs()
    selected = json.loads((ROOT / "test/external/cel-spec/selected.json").read_text())
    for strict in (False, True):
        for case in selected:
            expected = json.dumps(case["expected"], ensure_ascii=False)
            yield case["name"], program(f"({case['expr']}) == {expected}"), strict, "ALLOW"
        yield "absent", program("resource == null"), strict, "ALLOW"
        for name, source in {
            "missing-brace": "service cloud.firestore  ",
            "identifier": "service cloud.firestore unexpected",
            "string": "service cloud.firestore 'x'",
            "number": "service cloud.firestore 42",
            "long-identifier": "service cloud.firestore " + "x" * (511 - len("expected `{`, found identifier ``")),
            "wrong-brace": "service cloud.firestore  (",
            "bad-paren": program("(true"),
            "expression-eof": PREFIX + "allow get: if ",
            "allow-outside-match": "service cloud.firestore { allow get: if true; }",
            "service-eof": "service cloud.firestore { ",
            "wildcard-v1": "service cloud.firestore { match /{a=**}/b {} }",
            "wildcard-twice": "rules_version='2'; service cloud.firestore { match /{x=**}/{y=**} {} }",
            "tilde": program("~"),
            "long-version": program("true").replace("'2'", "'" + "x" * (511 - len("unsupported rules_version ``")) + "'"),
            "control": "service\x00", "comment": " /* open", "eof": PREFIX,
            "char": program("@"), "empty": "", "keyword": "oops", "semicolon": program(""),
            "unicode": program("/* λ */\n   )"), "paren": program(")"),
            "version": program("true").replace("'2'", "'3'"),
            "recursion-self-call": program("f()", "             function f() { return f(); }\n"),
            "recursion-depth-chain": chain(20),
            "recursion-depth-chain-21-calls": chain(21),
        }.items():
            yield name, source, strict, "ALLOW" if name == "recursion-depth-chain" else None
    with (ROOT / "verification/pict/rules_layers.tsv").open() as stream:
        for profile, method, kind in list(csv.reader(stream, delimiter="\t"))[1:]:
            pattern = {"valid": "x", "group": "(", "class": "["}[kind]
            expr = {"matches": "'x'.matches('%s')", "split": "'x'.split('%s').size() > 0",
                    "replace": "'x'.replace('%s', 'y') == 'y'"}[method] % pattern
            expected = "ALLOW" if kind == "valid" else "SOFT_ERR" if method == "replace" else None
            yield method + "/" + kind, program(expr), profile == "strict", expected


def compare(driver, oracle):
    cases = list(corpus())
    subprocess.run([driver, "bounds"], check=True)
    inputs = "".join(json.dumps([src, strict]) + "\n" for _, src, strict, _ in cases)
    rows = subprocess.check_output([oracle, "cel-programs"], input=inputs, text=True).splitlines()
    if len(rows) != len(cases):
        raise ValueError((len(cases), len(rows)))
    official = {p["id"]: p["oracle"] for p in json.loads(
        (REF / "conformance/rules-programs.json").read_text())["programs"]}
    known = json.loads(Path(__file__).with_name("cel_program_differences.json").read_text())
    seen = set()
    failures = []
    for (name, src, strict, expected), row in zip(cases, rows):
        rust = json.loads(row)
        c = subprocess.check_output([driver, "strict" if strict else "emulator"],
                                    input=src.encode()).decode().split("\0")
        if len(c) == 7:
            c[1:4] = map(int, c[1:4])
        if len(c) == 5:
            c[2:] = [int(c[2]), int(c[3]), bool(int(c[4]))]
        if isinstance(expected, tuple):
            c_decision, rust_decision = expected
            if c[:2] != ["evaluation", c_decision] or rust[:2] != ["evaluation", rust_decision] or c[2:] != rust[2:]:
                failures.append((name, strict, c, rust, expected))
        elif c != rust or (expected and rust[:2] != ["evaluation", expected]) or (not expected and len(rust) != 7):
            failures.append((name, strict, c, rust, expected))
        if name.startswith("recursion-"):
            record = official[name]
            if "compileError" in record:
                message = json.loads(record["compileError"])["error"]["message"]
                if rust[-1] != message:
                    pin = known.get(name, {})
                    if not pin.get("reason") or (pin.get("official"), pin.get("rust")) != (message, rust[-1]):
                        failures.append((name, message, rust))
                    seen.add((name, strict))
            elif record["steps"]["read"]["status"] != 404 or rust[:2] != ["evaluation", "ALLOW"]:
                failures.append((name, "expected successful compilation and read authorization"))
    required = {(k, strict) for k in known for strict in (True, False)}
    if failures or seen != required:
        raise SystemExit(f"{len(failures)} differences: {failures[:8]}, stale pins: {required-seen}")
    print(f"{len(cases)} programs, {len(known)} known official difference(s), 0 unexplained")


if __name__ == "__main__":
    compare(*sys.argv[1:])
