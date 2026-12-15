"""Compare complete rules files, including byte offsets, both renderings and evaluation."""
import csv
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


def corpus():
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
        if c != rust or (expected and rust[:2] != ["evaluation", expected]) or (not expected and len(rust) != 7):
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
