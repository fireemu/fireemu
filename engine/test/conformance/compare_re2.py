#!/usr/bin/env python3
"""Checks the Rules regex engine (native/re2/femu_re2.c) against RE2's own search tests and against the reference's
engine (tools/conformance-oracle `regex` mode, a verbatim copy of the reference fireemu-core-rules regex.rs), through
test/conformance/re2_driver.c.

Spec: RE2's search tests as Go ships them ($GOROOT/src/regexp/testdata/re2-search.txt, and with --exhaustive the
larger re2-exhaustive.txt.bz2). Each regexp and text pair lists where RE2 matches; two of the four results apply here:
  - the anchored match ("full match", Rules `matches()`) must succeed exactly when RE2's does;
  - the first leftmost-first match, read back from replace_all("\x01$0\x02"), must cover the same bytes as RE2's.
Only pairs both engines accept are compared with RE2; texts that are not UTF-8 are skipped (Rules strings are
Unicode). Differences from RE2 are pinned with a reason in re2_known_differences.json.
Compatibility: for every pattern and text, the compile verdict, the full match, replace_all and split() must equal
the reference's except for pinned Rust partial-match bugs. Each digest covers inputs and both complete outputs.

usage: compare_re2.py [--exhaustive N|all]
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import bz2
import csv
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DRIVER = os.path.join(ROOT, "build", "conformance", "re2_driver")
ORACLE = os.environ.get(
    "FEMU_CONFORMANCE_ORACLE",
    os.path.join(ROOT, "build", "conformance-oracle", "release", "conformance-oracle"),
)
BASELINE = os.path.join(ROOT, "test", "conformance", "re2_known_differences.json")
EXHAUSTIVE_BASELINE = os.path.join(ROOT, "test", "conformance", "re2_exhaustive_known_differences.json")


def go_unquote(s):
    """A Go double-quoted string literal as bytes."""
    assert s[0] == '"' and s[-1] == '"', s
    s = s[1:-1]
    out = bytearray()
    i = 0
    simple = {"n": 10, "t": 9, "r": 13, "a": 7, "b": 8, "f": 12, "v": 11, "\\": 92, '"': 34, "'": 39}
    while i < len(s):
        c = s[i]
        if c != "\\":
            out += c.encode("utf-8")
            i += 1
            continue
        e = s[i + 1]
        if e in simple:
            out.append(simple[e])
            i += 2
        elif e == "x":
            out.append(int(s[i + 2:i + 4], 16))
            i += 4
        elif e == "u":
            out += chr(int(s[i + 2:i + 6], 16)).encode("utf-8", "surrogatepass")
            i += 6
        elif e == "U":
            out += chr(int(s[i + 2:i + 10], 16)).encode("utf-8")
            i += 10
        elif e in "01234567":
            out.append(int(s[i + 1:i + 4], 8))
            i += 4
        else:
            raise ValueError(f"unknown escape \\{e} in {s!r}")
    return bytes(out)


def iter_search(lines, limit=None):
    """Yield (pattern bytes, [(text bytes, full result, partial result)]) from RE2's search test format."""
    strings = []
    count = 0
    it = iter(lines)
    for line in it:
        line = line.rstrip("\n")
        if not line or line.startswith("#") or not line.startswith(('"', "strings")):
            continue  # comments and section names (Regexp.SearchTests, EgrepLiterals.Lowercase, ...)
        if line == "strings":
            strings = []
            for s in it:
                s = s.rstrip("\n")
                if s == "regexps":
                    break
                strings.append(go_unquote(s))
            continue
        pattern = go_unquote(line)
        results = []
        for text in strings:
            fields = next(it).rstrip("\n").split(";")
            results.append((text, fields[0], fields[1]))
        yield (pattern, results)
        count += 1
        if limit is not None and count >= limit:
            break


def parse_exhaustive_arg(value):
    if value == "all":
        return -1
    n = int(value)
    if n < -1:
        raise argparse.ArgumentTypeError("expected 'all', -1, or a non-negative integer")
    return n


def run_batch(batch, tmp):
    lines, index = [], []
    for pattern, results in batch:
        lines.append(f"P {pattern.hex() or '-'}\n")
        index.append((pattern, None))
        for text, full, partial in results:
            lines.append(f"T {text.hex() or '-'}\n")
            index.append((pattern, (text, full, partial)))
    path = os.path.join(tmp, "cases.txt")
    with open(path, "w", encoding="utf-8") as f:
        f.writelines(lines)
    with open(path, encoding="utf-8") as f:
        p_native = subprocess.Popen([DRIVER], stdin=f, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        p_ref = subprocess.Popen([ORACLE, "regex", path], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        nat_out, nat_err = p_native.communicate()
        ref_out, ref_err = p_ref.communicate()
    if p_native.returncode != 0:
        raise subprocess.CalledProcessError(p_native.returncode, [DRIVER], nat_out, nat_err)
    if p_ref.returncode != 0:
        raise subprocess.CalledProcessError(p_ref.returncode, [ORACLE, "regex", path], ref_out, ref_err)
    native = nat_out.splitlines()
    ref = json.loads(ref_out)["value"]
    return index, native, ref


def run(cmd, lines, *, timeout=None):
    return subprocess.run(cmd, input="".join(lines), timeout=timeout, capture_output=True, text=True, check=True).stdout.splitlines()


def checked_rows(index, native, ref):
    if len(index) != len(native) or len(index) != len(ref):
        raise ValueError(f"re2 row counts: expected {len(index)}, native {len(native)}, reference {len(ref)}")
    return zip(index, native, ref)


def first_match(rep_hex, text):
    """The byte span of the first match, read back from the replace_all output."""
    rep = bytes.fromhex(rep_hex)
    i = rep.find(b"\x01")
    if i < 0:
        return None
    j = rep.find(b"\x02", i)
    return (i, i + (j - i - 1))


# Single-character patterns whose match sets are compared with the reference's over every Unicode scalar value: the
# named classes and their aliases, Perl and POSIX classes, negations, and case folding of literals, ranges and
# classes (Rust's to_lowercase / to_uppercase, and the ASCII-only folding of POSIX classes).
NAMES = ("alpha Alpha L Letter digit Nd alnum Alnum space Space Zs White_Space upper Upper Lu lower Lower Ll punct "
         "Punct P xdigit XDigit word Word N Number ascii ASCII cntrl Cc print Print graph Graph blank Blank").split()
POSIX = "alnum alpha ascii blank cntrl digit graph lower print punct space upper word xdigit".split()
CLASS_PATTERNS = (
    [f"\\p{{{n}}}" for n in NAMES] + [f"\\P{{{n}}}" for n in NAMES] + [f"(?i)\\p{{{n}}}" for n in NAMES]
    + [f"(?i)\\P{{{n}}}" for n in NAMES] + [f"[[:{n}:]]" for n in POSIX] + [f"[[:^{n}:]]" for n in POSIX]
    + [f"(?i)[[:{n}:]]" for n in POSIX] + [f"(?i)[[:^{n}:]]" for n in POSIX]
    + ["\\pL", "\\pN", "\\PL", "\\w", "\\W", "\\d", "\\D", "\\s", "\\S", "(?i)\\w", "(?i)\\W", "(?i)\\d",
       "(?i)\\D", "(?i)\\s", "(?i)\\S", "[\\w]", "[^\\w]", "(?i)[^\\w]", "[\\W]", "(?i)[\\W]", ".", "(?s).",
       "[^a]", "(?i)[^a]", "(?i)[^k]", "(?i)[^s]", "[\\p{L}\\p{N}]", "[^\\p{L}]", "(?i)[^\\p{Lu}]",
       "(?i)[\\p{Lu}\\d]", "(?i)[^[:upper:]]"]
    + [f"(?i){c}" for c in ["a", "k", "s", "K", "S", "\\x{17F}", "\\x{212A}", "\\x{130}", "\\x{131}", "i", "I",
                            "\\x{DF}", "\\x{1E9E}", "\\x{3A3}", "\\x{3C2}", "\\x{3C3}", "\\x{1C5}", "\\x{1F88}",
                            "\\x{FB00}", "\\x{10400}", "\\x{10428}", "\\x{2C65}", "\\x{23A}", "\\x{3B9}",
                            "\\x{345}", "\\x{1FBE}", "\\x{E9}", "\\x{C9}"]]
    + [f"(?i)[{r}]" for r in ["a-z", "A-Z", "k", "s", "\\x{17F}", "\\x{212A}", "\\x{130}", "\\x{100}-\\x{17F}",
                              "\\x{391}-\\x{3A9}", "\\x{3B1}-\\x{3C9}", "\\x{DF}", "\\x{1E9E}", "\\x{10400}-\\x{1044F}",
                              "\\x{2C00}-\\x{2C5F}", "\\x{1F80}-\\x{1FAF}", "\\x{FB00}-\\x{FB06}", "^a-z", "^\\x{100}-\\x{17F}"]]
)


FOLD_REGRESSIONS = r"""(?i)[^s]
(?i)𐐀
(?i)𐐨
(?i)𞤀
(?i)𞤢
(?i)ÿ
(?i)Ÿ
(?i)ƀ
(?i)Ƀ
(?i)[[:^upper:]s]
(?i)[^[:^upper:]s]
(?i)[\W\D]
(?i)[[:^ascii:]]
(?i)[^K]
(?i)[^k]
(?i)s
(?i)k
(?i)[^μ]
(?i)[^a-z]
(?i)[^A-Z]
(?i)[s-t]
(?i)[^ǅ]
(?i)[^ß]
(?i)[^ẞ]
(?i)[^Σ]
(?i)[^θ]
(?i)[^\p{Lu}]
(?i)\P{^Lu}
(?i)[^\P{Lu}]
(?i)[\P{^Lu}]
(?i)[^\p{Greek}]
(?i)\p{Ll}
(?i)\P{Ll}
(?i)[^\w]
(?i)\W
(?i)[^[:alpha:]]
(?i)[^[:^upper:]]
[^\P{Lu}]
\P{^Greek}
(?i)[^ı]
(?i)[^İ]
(?i)[^ﬀ]
(?i)[^ᲀ]""".splitlines()


def fold_patterns(orbits):
    patterns = set(FOLD_REGRESSIONS)
    for orbit in orbits:
        for cp in orbit:
            literal = chr(cp)
            patterns.add("(?i)" + literal)
            for item in (literal, literal + "-" + chr(cp + 1), chr(cp - 1) + "-" + literal):
                for prefix in ("", "^"):
                    for extra in ("", r"\p{Lu}", r"\p{Ll}", r"\p{Lt}", r"\p{Greek}", r"\w", "[:upper:]"):
                        patterns.add(f"(?i)[{prefix}{item}{extra}]")
    return sorted(patterns)


def scalar_mask(spans):
    mask = bytearray(0x110000)
    for lo, hi in spans:
        mask[lo:hi + 1] = b"\1" * (hi - lo + 1)
    return mask


def matched_mask(line):
    return scalar_mask(tuple(int(end, 16) for end in span.split("-")) for span in line.split())


def fold_expectations(data):
    """Recompute every potentially version-dependent scalar using the pinned UCD."""
    with open(os.path.join(os.path.dirname(BASELINE), "re2_unicode.json")) as f:
        groups = json.load(f)
    orbits = {cp: orbit for orbit in data["changed_orbits"] + data["orbits"] for cp in orbit}
    keys = ("Greek", "Greek+", "Lu", "Lu+", "Ll+", "Lt+")
    membership = {key: scalar_mask(groups[key]["ranges"]) for key in keys}
    spans = data["fold_delta"] + [span for key in keys for span in groups[key]["version_delta"]]
    points = sorted({cp for lo, hi in spans for cp in range(lo, hi + 1)})

    if any(min(orbits.get(cp, (cp,))) < 128 for cp in points):
        raise ValueError("review ASCII classes for changed fold orbits")

    def expected(pattern, want):
        folded = pattern.startswith("(?i)")
        body = pattern[4:] if folded else pattern
        negate = body.startswith("[^")
        if body.startswith("["):
            body = body[2 if negate else 1:-1]
        # All changed points and their old orbits are outside ASCII, including its fold closure.
        positive = set()
        while body:
            prop = re.match(r"\\([pP])\{(\^?)(\w+)\}", body)
            special = re.match(r"\\[wWD]|\[:\^?(?:upper|alpha|ascii):\]", body)
            if prop:
                group = membership[prop[3] + ("+" if folded else "")]
                invert = (prop[1] == "P") != bool(prop[2])
                positive.update(cp for cp in points if bool(group[cp]) != invert)
                body = body[prop.end():]
            elif special:
                if special[0].startswith("[:^") or special[0] in (r"\W", r"\D"):
                    positive.update(points)
                body = body[special.end():]
            else:
                if body[0] in "\\[":
                    raise ValueError(f"unsupported fold pattern: {pattern}")
                width = 3 if body[1:2] == "-" else 1
                lo, hi = ord(body[0]), ord(body[width - 1])
                positive.update(cp for cp in points if any(lo <= x <= hi for x in (orbits.get(cp, (cp,)) if folded else (cp,))))
                body = body[width:]
        for cp in points:
            want[cp] = (cp in positive) != negate

    return expected


def compare_folds():
    here = os.path.dirname(BASELINE)
    with open(os.path.join(here, "re2_fold.json")) as f:
        data = json.load(f)
    patterns = fold_patterns(data["orbits"])
    expected = fold_expectations(data)
    probes = len(patterns) * (0x110000 - 0x800)
    print("re2 fold exclusions: total 0")
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        go = os.path.join(tmp, "fold")
        subprocess.run(["go", "build", "-o", go, os.path.join(here, "re2_fold.go")], check=True)

        def compare(batch):
            native = run([DRIVER], [f"C {p.encode().hex()}\n" for p in batch])
            oracle = run([go], [p + "\n" for p in batch])
            for pattern, got, want in checked_rows(batch, native, oracle):
                actual, reference = matched_mask(got), matched_mask(want)
                expected(pattern, reference)
                actual[0xd800:0xe000] = reference[0xd800:0xe000]
                if actual != reference:
                    yield pattern, next(i for i, (x, y) in enumerate(zip(actual, reference)) if x != y)

        batches = [patterns[i:i + 32] for i in range(0, len(patterns), 32)]
        with ThreadPoolExecutor(max_workers=6) as pool:
            for errors in pool.map(lambda batch: list(compare(batch)), batches):
                for pattern, cp in errors:
                    failures += 1
                    if failures <= 10:
                        print(f"FAIL {pattern} U+{cp:04X}")
    print(f"re2 folds: {len(patterns)} patterns, {probes} probes, {failures} failures")
    return failures


def compare_unicode():
    here = os.path.dirname(BASELINE)
    with open(os.path.join(here, "re2_unicode.json")) as f:
        groups = json.load(f)
    with open(os.path.join(ROOT, "verification/pict/re2_unicode.tsv")) as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    if len({tuple(row.values()) for row in rows}) != 12:
        raise ValueError("incomplete Unicode class matrix")
    probes = []
    requests = []
    for key, group in groups.items():
        name = key.rstrip("+")
        folded = key.endswith("+")
        points = {0x378, 0x10ffff, *(plane << 16 for plane in range(17))}
        for spans in group.values():
            for lo, hi in spans:
                points.update((lo - 1, lo, hi, hi + 1))
        points = sorted(cp for cp in points if 0 <= cp <= 0x10ffff and not 0xd800 <= cp <= 0xdfff)
        delta = {cp for lo, hi in group["version_delta"] for cp in range(lo, hi + 1)}
        cn = {cp for lo, hi in group.get("go_cn", []) for cp in range(lo, hi + 1)}
        for row in rows:
            if folded != (row["Fold"] == "folded"):
                continue
            escape = {"positive": r"\p", "negative": r"\P", "caret": r"\p"}[row["Escape"]]
            prop = escape + "{" + ("^" if row["Escape"] == "caret" else "") + name + "}"
            for item in [prop] + ([escape + name] if len(name) == 1 and row["Escape"] != "caret" else []):
                pattern = ("(?i)" if folded else "") + (f"[{item}]" if row["Bracket"] == "bracket" else item)
                requests.append(pattern + " " + " ".join(format(cp, "x") for cp in points) + "\n")
                probes.append((pattern, points, delta, cn))
    oracle = run(["go", "run", os.path.join(here, "re2_unicode.go")], requests)
    if len(oracle) != len(probes):
        raise ValueError("missing Go regexp results")
    total = versions = unassigned = failures = 0
    for start in range(0, len(probes), 100):
        lines = []
        for pattern, points, _, _ in probes[start:start + 100]:
            lines.append("P " + pattern.encode().hex() + "\n")
            lines.extend("T " + chr(cp).encode().hex() + "\n" for cp in points)
        native = iter(run([DRIVER], lines))
        for (pattern, points, delta, cn), bits in zip(probes[start:start + 100], oracle[start:start + 100]):
            if next(native) != "compile ok" or len(bits) != len(points):
                raise ValueError(pattern)
            for cp, bit in zip(points, bits):
                total += 1
                versions += cp in delta
                unassigned += cp in cn
                expected = int(bit) ^ (cp in delta) ^ (cp in cn)
                if not next(native).startswith(f"full={expected} "):
                    failures += 1
                    if failures <= 10:
                        print(f"FAIL {pattern} U+{cp:04X} expected {expected}")
        if next(native, None) is not None:
            raise ValueError("extra native results")
    print(f"re2 Unicode: {total} probes, {versions} version differences, {unassigned} Go Cn differences, {failures} failures")
    return failures


def compare_classes():
    """Check full scalar range lists against the reference and reject changed or stale exceptions."""
    with tempfile.TemporaryDirectory(prefix="re2-classes-") as tmp:
        path = os.path.join(tmp, "classes.txt")
        with open(path, "w", encoding="utf-8") as f:
            f.write("".join(p.encode("utf-8").hex() + "\n" for p in CLASS_PATTERNS))
        native = run([DRIVER], [f"C {p.encode('utf-8').hex()}\n" for p in CLASS_PATTERNS])
        ref = json.loads(subprocess.run([ORACLE, "regex-classes", path], capture_output=True, text=True,
                                        check=True).stdout)["value"]

    with open(BASELINE, encoding="utf-8") as f:
        baseline = json.load(f)
    pinned = baseline["unicode_differences"]
    if not baseline["why"][pinned["why"]].strip():
        raise ValueError("missing Unicode difference rationale")
    folds = baseline["fold_differences"]
    if not baseline["why"][folds["why"]].strip() or folds["patterns"].keys() & pinned["patterns"].keys():
        raise ValueError("missing rationale or duplicate fold difference")
    expected = {**pinned["patterns"], **folds["patterns"]}
    actual = {pattern: hashlib.sha256((got + "\n" + want).encode()).hexdigest()
              for pattern, got, want in checked_rows(CLASS_PATTERNS, native, ref) if got != want}
    bad = 0
    for pattern in sorted(actual.keys() | expected.keys()):
        if actual.get(pattern) != expected.get(pattern):
            print(f"NEW/STALE/CHANGED Unicode difference {pattern!r}")
            bad += 1
    print(f"re2 class pins: {len(actual)}, {bad} failures")
    return bad


def compare_diagnostics():
    patterns = [
        "[", "[z-a]", r"[a-\d]", r"[\b]", "[[:nope:]]", r"\p{Nope}", r"\p{^Unknown}", r"\p{漢}", r"\p{", r"\p",
        "\\", r"\x", r"\x{", r"\x{}", r"\x{d800}", r"\q", "\\\x00", r"\1", "(?", "(?i", "(?X)", "(",
        ")", "(?=a)", "*", "+", "?", "a{1", "a{1,0}", "a{1001}", "a{18446744073709551616}",
        "a{18446744073709551609}", "a{18446744073709551615}", "a{1,18446744073709551615}", "a{1,18446744073709551616}",
        "a{18446744073709551616", "a{1,18446744073709551616", r"\p{" + "A" * 2044 + "}",
        "(" * 9 + ")" * 9, "a" * 2049, "[\ud800]", "[a-\udfff]",
    ]
    native_lines, ref_lines = [], []
    for pattern in patterns:
        encoded = pattern.encode("utf-8", "surrogatepass").hex()
        if any(0xd800 <= ord(c) <= 0xdfff for c in pattern):
            native_lines.append(f"W {encoded}\n")
            ref_lines.append(f"W {pattern.encode('utf-16-be', 'surrogatepass').hex()}\n")
        else:
            native_lines.append(f"P {encoded}\n")
            ref_lines.append(f"P {encoded}\n")
    with open(os.path.join(ROOT, "test/conformance/re2_runtime_differences.json"), encoding="utf-8") as f:
        cases = json.load(f)
    runtime = [
        ("a?" * 20 + "b", "a" * 20),
        ("(a|aa)*b", "a" * 24),
        ("(?:.*a){25}b", "a" * 10_000),
    ]
    pins = {}
    for case in cases:
        ch, n = case["text_repeat"]
        key = (case["pattern"], ch * n, case["operation"])
        if key in pins or not case["why"].strip():
            raise ValueError("duplicate or unexplained RE2 runtime pin")
        pins[key] = case
    for pattern, text in runtime:
        lines = [f"P {pattern.encode().hex()}\n", f"T {text.encode().hex()}\n"]
        native_lines.extend(lines)
        ref_lines.extend(lines)
    # Keep a timeout to catch regressions in unanchored search on the long runtime cases.
    native = run([DRIVER], native_lines, timeout=180)
    with tempfile.NamedTemporaryFile("w", encoding="ascii") as f:
        f.writelines(ref_lines)
        f.flush()
        ref = json.loads(subprocess.run([ORACLE, "regex", f.name], capture_output=True, text=True,
                                        check=True, timeout=180).stdout)["value"]
    failures = 0
    for i, got, want in checked_rows(range(len(native_lines)), native, ref):
        if i < len(patterns):
            if got == want and got.startswith("compile error ") and "message=" in got and "display=" in got:
                continue
        elif (i - len(patterns)) % 2 == 0:
            if got == want == "compile ok":
                continue
        else:
            pat, txt = runtime[(i - len(patterns)) // 2]
            expected = {"full": "0", "rep": txt.encode().hex(), "split": txt.encode().hex()}
            native_fields = got.split(" ")
            ref_fields = want.split(" ")
            if len(native_fields) != len(expected) or len(ref_fields) != len(expected):
                raise ValueError(f"incomplete RE2 runtime result for {pat}")
            for op, actual, reference in zip(expected, native_fields, ref_fields):
                pin = pins.pop((pat, txt, op), None)
                if pin is None:
                    if actual == reference == f"{op}={expected[op]}":
                        continue
                else:
                    value = txt.encode().hex() if pin["native"] == "input_hex" else pin["native"]
                    if actual != reference and actual == f"{op}={value}" and reference == f"{op}={pin['reference']}":
                        continue
                failures += 1
                print(f"FAIL re2 runtime {pat} {op}: native {actual[:120]} / reference {reference[:120]}")
            continue
        failures += 1
        print(f"FAIL re2 diagnostic {i}: native {got} / reference {want}")
    if pins:
        raise ValueError("stale RE2 runtime pins")
    print(f"re2 diagnostics: {len(patterns)} compile errors, {len(cases)} pinned runtime differences, {failures} failures")
    return failures


def check_partial():
    """All bodies prefer empty at every offset, including after a previous empty match."""
    failures = 0
    with open("verification/pict/re2_partial.tsv", encoding="utf-8") as table:
        rows = list(csv.DictReader(table, delimiter="\t"))
    for row in rows:
        body = {"emptyFirst": "|a", "lazyStar": "a*?", "lazyOptional": "a??"}[row["Body"]]
        outer = {"star": "*", "plus": "+", "optional": "?", "twicePlus": "{2,}", "bounded": "{0,2}"}[row["Outer"]]
        text = {"empty": "", "run": "aa", "mixed": "aba"}[row["Text"]]
        pattern = f"(?:{body}){outer}"
        result = run([DRIVER], [f"P {pattern.encode().hex()}\nT {text.encode().hex() or '-'}\n"])
        rep = "0102" + "".join(c.encode().hex() + "0102" for c in text)
        split = "".join("," + c.encode().hex() for c in text)
        if len(result) != 2 or not result[1].endswith(f" rep={rep} split={split}"):
            print("FAIL partial", row, result)
            failures += 1
    print(f"re2 partial: {len(rows)} rows, {failures} failures")
    return failures


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--exhaustive",
        type=parse_exhaustive_arg,
        default=0,
        help="also take this many regexps from re2-exhaustive.txt.bz2 ('all' or -1 for every regexp)",
    )
    ap.add_argument("--batch-size", type=int, default=2000, help="regexps per driver/oracle batch")
    args = ap.parse_args()
    goroot = subprocess.run(["go", "env", "GOROOT"], capture_output=True, text=True, check=True).stdout.strip()
    testdata = os.path.join(goroot, "src", "regexp", "testdata")

    def checked_patterns(stream, count, digest):
        fingerprint = hashlib.sha256()

        def lines():
            for line in stream:
                fingerprint.update(line.encode("utf-8"))
                yield line

        actual = 0
        for item in iter_search(lines()):
            actual += 1
            yield item
        if actual != count or fingerprint.hexdigest() != digest:
            raise SystemExit(f"RE2 corpus changed: {actual} patterns (expected {count}), SHA-256 {fingerprint.hexdigest()}")

    def all_tests():
        with open(os.path.join(testdata, "re2-search.txt"), encoding="utf-8", newline="\n") as f:
            yield from checked_patterns(f, 944, "b6876d87b65a31a3d909f58f7100d9f7b501dfd4c79c3e6a73c50868de434c9d")
        if args.exhaustive != 0:
            limit = None if args.exhaustive < 0 else args.exhaustive
            with bz2.open(
                os.path.join(testdata, "re2-exhaustive.txt.bz2"), "rt", encoding="utf-8", newline="\n"
            ) as f:
                if limit is None:
                    yield from checked_patterns(f, 107012, "928b1d9f2428385e4fbce4354ca987c68a169f76f86394291988f4918513dafd")
                else:
                    yield from iter_search(f, limit)

    with open(EXHAUSTIVE_BASELINE if args.exhaustive < 0 else BASELINE, encoding="utf-8") as f:
        base = json.load(f)
    if args.exhaustive < 0:
        with open(BASELINE, encoding="utf-8") as f:
            common = json.load(f)
        for group in ("why", "reference_differences"):
            base[group].update(common[group])
    observed = {"reference_differences": {}, "re2_differences": {}}

    def record(group, pattern, text, got, want):
        entry = observed[group].setdefault(pattern, [0, hashlib.sha256()])
        entry[0] += 1
        entry[1].update(json.dumps([text.hex(), got, want]).encode())

    failures = 0
    total_regexps = 0
    compat = spec = skipped = refused = 0
    batch = []

    def process_batch(cur_batch, tmp):
        nonlocal failures, compat, spec, skipped, refused
        index, native, ref = run_batch(cur_batch, tmp)
        compiled = None
        for (pattern, case), got, want in checked_rows(index, native, ref):
            pat_str = pattern.decode("utf-8", "replace")
            if got != want:
                if pat_str in base["reference_differences"]:
                    record("reference_differences", pat_str, b"" if case is None else case[0], got, want)
                elif case is not None and got.split(" ", 1)[0] == want.split(" ", 1)[0]:
                    record("reference_differences", pat_str, case[0], got, want)
                else:
                    failures += 1
                    if failures <= 50:
                        print(f"FAIL reference {pattern!r}: server {got[:120]} / reference {want[:120]}")
            compat += 1
            if case is None:
                compiled = got == "compile ok"
                refused += not compiled
                continue
            text, full, partial = case
            if not compiled:
                continue
            try:
                text.decode("utf-8")
            except UnicodeDecodeError:
                skipped += 1
                continue
            if b"\x01" in text or b"\x02" in text:
                skipped += 1
                continue
            fields = dict(f.split("=", 1) for f in got.split(" "))
            problems = []
            full_mismatch = fields["full"] != ("0" if full == "-" else "1")
            if full_mismatch:
                problems.append(f"full match {fields['full']}, RE2 {full}")
            if not fields["rep"].startswith("E:"):
                span = first_match(fields["rep"], text)
                want_span = None if partial == "-" else tuple(int(x) for x in partial.split(" ")[0].split("-"))
                if span != want_span:
                    problems.append(f"first match {span}, RE2 {want_span}")
            spec += 1
            if problems:
                if not full_mismatch and pat_str == r"\B" and want_span is not None and (
                        0 < want_span[0] < len(text) and text[want_span[0]] & 0xC0 == 0x80):
                    record("re2_differences", pat_str, text, got, partial)
                else:
                    failures += 1
                    if failures <= 50:
                        print(f"FAIL RE2 {pat_str!r} on {text!r}: {'; '.join(problems)}")

    with tempfile.TemporaryDirectory(prefix="re2-conf-") as tmp:
        for item in all_tests():
            batch.append(item)
            total_regexps += 1
            if len(batch) >= args.batch_size:
                process_batch(batch, tmp)
                batch = []
        if batch:
            process_batch(batch, tmp)
    pinned_total = 0
    for group, results in observed.items():
        pins = base[group]
        for pattern in sorted(pins.keys() | results.keys()):
            pin = pins.get(pattern, {})
            count, digest = results.get(pattern, (0, hashlib.sha256()))
            if (not count or count != pin.get("count") or digest.hexdigest() != pin.get("sha256")
                    or not base["why"].get(pin.get("why"), "").strip()):
                failures += 1
                print(f"NEW/STALE/CHANGED {group} {pattern!r}: {count} rows")
            pinned_total += count
        print(f"{group}: {len(results)} patterns, {sum(v[0] for v in results.values())} rows")
    failures += compare_unicode()
    failures += compare_folds()
    failures += check_partial()
    failures += compare_diagnostics()
    class_failures = compare_classes()
    failures += class_failures
    print(f"re2 classes: {len(CLASS_PATTERNS)} single-character patterns compared on every scalar value, "
          f"{class_failures} differ")
    print(f"re2: {total_regexps} regexps ({refused} refused by both engines), {spec} pairs compared with RE2 "
          f"({pinned_total} pinned differences, {skipped} non-UTF-8 texts skipped), {compat} lines compared with the "
          f"reference; {failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
