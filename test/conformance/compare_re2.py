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
the reference's.

usage: compare_re2.py [--exhaustive N|all]
"""
import argparse
import bz2
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DRIVER = os.path.join(ROOT, "build", "conformance", "re2_driver")
ORACLE = os.path.join(ROOT, "tools", "conformance-oracle", "target", "release", "conformance-oracle")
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


def run(cmd, lines):
    return subprocess.run(cmd, input="".join(lines), capture_output=True, text=True, check=True).stdout.splitlines()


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


def compare_classes():
    """The number of patterns whose match sets differ from the reference's, after printing them."""
    with tempfile.TemporaryDirectory(prefix="re2-classes-") as tmp:
        path = os.path.join(tmp, "classes.txt")
        with open(path, "w", encoding="utf-8") as f:
            f.write("".join(p.encode("utf-8").hex() + "\n" for p in CLASS_PATTERNS))
        native = run([DRIVER], [f"C {p.encode('utf-8').hex()}\n" for p in CLASS_PATTERNS])
        ref = json.loads(subprocess.run([ORACLE, "regex-classes", path], capture_output=True, text=True,
                                        check=True).stdout)["value"]

    def expand(text):
        if text == "compile error":
            return None
        out = set()
        for r in text.split():
            a, b = (int(x, 16) for x in r.split("-"))
            out.update(range(a, b + 1))
        return out
    bad = 0
    for pattern, got, want in checked_rows(CLASS_PATTERNS, native, ref):
        if got == want:
            continue
        bad += 1
        a, b = expand(got), expand(want)
        if a is None or b is None:
            print(f"FAIL classes {pattern}: server {got[:30]} / reference {want[:30]}")
            continue
        print(f"FAIL classes {pattern}: {len(a - b)} code points only the server matches "
              f"({', '.join(f'U+{c:04X}' for c in sorted(a - b)[:4])}), {len(b - a)} only the reference "
              f"({', '.join(f'U+{c:04X}' for c in sorted(b - a)[:4])})")
    return bad


def compare_diagnostics():
    patterns = [
        "[", "[z-a]", r"[a-\d]", r"[\b]", "[[:nope:]]", r"\p{Nope}", r"\p{漢}", r"\p{", r"\p",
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
    runtime = [("a?" * 20 + "b", "a" * 20), ("(a|aa)*b", "a" * 24)]
    pins = {(case["pattern"], case["text"]): case for case in cases}
    if len(pins) != len(cases) or set(pins) != set(runtime):
        raise ValueError("missing, stale or duplicate RE2 runtime pins")
    for pattern, text in runtime:
        for tag, value in (("P", pattern), ("T", text)):
            line = f"{tag} {value.encode().hex()}\n"
            native_lines.append(line)
            ref_lines.append(line)
    native = run([DRIVER], native_lines)
    with tempfile.NamedTemporaryFile("w", encoding="ascii") as f:
        f.writelines(ref_lines)
        f.flush()
        ref = json.loads(subprocess.run([ORACLE, "regex", f.name], capture_output=True, text=True,
                                        check=True).stdout)["value"]
    failures = 0
    for i, got, want in checked_rows(range(len(native_lines)), native, ref):
        if i < len(patterns):
            if got == want and got.startswith("compile error ") and "message=" in got and "display=" in got:
                continue
        elif (i - len(patterns)) % 2 == 0:
            if got == want == "compile ok":
                continue
        else:
            case = pins[runtime[(i - len(patterns)) // 2]]
            if got != want and case["why"].strip() and got == case["native"] and want == case["reference"]:
                continue
        failures += 1
        print(f"FAIL re2 diagnostic {i}: native {got} / reference {want}")
    print(f"re2 diagnostics: {len(patterns)} compile errors, {len(cases)} pinned runtime differences, {failures} failures")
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

    def all_tests():
        with open(os.path.join(testdata, "re2-search.txt"), encoding="utf-8", newline="\n") as f:
            yield from iter_search(f)
        if args.exhaustive != 0:
            limit = None if args.exhaustive < 0 else args.exhaustive
            with bz2.open(
                os.path.join(testdata, "re2-exhaustive.txt.bz2"), "rt", encoding="utf-8", newline="\n"
            ) as f:
                yield from iter_search(f, limit)

    exhaustive_mode = args.exhaustive < 0
    if exhaustive_mode:
        with open(EXHAUSTIVE_BASELINE, encoding="utf-8") as f:
            ex_base = json.load(f)
        ex_ref_pinned = ex_base["reference_differences"]
        ex_re2_pinned = ex_base["re2_differences"]
        ex_ref_seen = {}
        ex_re2_seen = {}
        base = ex_base
        pinned = {}
    else:
        with open(BASELINE, encoding="utf-8") as f:
            base = json.load(f)
        pinned = {(e["pattern"], e["text"]): e for e in base["cases"]}
        ex_ref_pinned = {}
        ex_re2_pinned = {}
        ex_ref_seen = {}
        ex_re2_seen = {}
    seen = set()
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
                if exhaustive_mode and case is not None and pat_str in ex_ref_pinned:
                    got_full = got.split(" ", 1)[0]
                    want_full = want.split(" ", 1)[0]
                    if got_full == want_full:
                        ex_ref_seen[pat_str] = ex_ref_seen.get(pat_str, 0) + 1
                    else:
                        failures += 1
                        if failures <= 50:
                            print(f"FAIL reference full-match {pattern!r} text {case[0]!r}: server {got[:120]} / reference {want[:120]}")
                else:
                    failures += 1
                    if failures <= 50:
                        what = "pattern" if case is None else f"text {case[0]!r}"
                        print(f"FAIL reference {pattern!r} {what}: server {got[:120]} / reference {want[:120]}")
            compat += 1
            if case is None:
                compiled = got == "compile ok"
                refused += not compiled
                continue
            text, full, partial = case
            if not compiled or got != want:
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
            key = (pat_str, text.decode("utf-8"))
            if problems:
                if exhaustive_mode:
                    if not full_mismatch and pat_str in ex_re2_pinned:
                        ex_re2_seen[pat_str] = ex_re2_seen.get(pat_str, 0) + 1
                        continue
                elif key in pinned and pinned[key]["problem"] == "; ".join(problems):
                    seen.add(key)
                    continue
                failures += 1
                if failures <= 50:
                    print(f"FAIL RE2 {key[0]!r} on {key[1]!r}: {'; '.join(problems)}")

    with tempfile.TemporaryDirectory(prefix="re2-conf-") as tmp:
        for item in all_tests():
            batch.append(item)
            total_regexps += 1
            if len(batch) >= args.batch_size:
                process_batch(batch, tmp)
                batch = []
        if batch:
            process_batch(batch, tmp)
    if exhaustive_mode:
        for label, expected_map, observed_map in (
            ("reference", ex_ref_pinned, ex_ref_seen),
            ("RE2", ex_re2_pinned, ex_re2_seen),
        ):
            for pat_str, e in expected_map.items():
                got_cnt = observed_map.get(pat_str, 0)
                if got_cnt != e["count"]:
                    failures += 1
                    print(f"STALE/CHANGED {label} pinned difference {pat_str!r}: expected {e['count']}, observed {got_cnt}")
                if not base.get("why", {}).get(e["why"], "").strip():
                    failures += 1
                    print(f"FAIL {label} pinned difference {pat_str!r} names an unknown reason {e['why']!r}")
        pinned_total = sum(ex_ref_seen.values()) + sum(ex_re2_seen.values())
    else:
        for key, e in pinned.items():
            if key not in seen:
                failures += 1
                print(f"STALE pinned difference {key}")
            if not base.get("why", {}).get(e["why"], "").strip():
                failures += 1
                print(f"FAIL pinned difference {key} names an unknown reason {e['why']!r}")
        pinned_total = len(seen)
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
