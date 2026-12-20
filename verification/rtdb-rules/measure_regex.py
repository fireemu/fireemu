#!/usr/bin/env python3
"""Measures what regular expressions cost native/rtdb/femu_rtdb_rules_regex.c, against its own bounds.

  python3 verification/rtdb-rules/measure_regex.py table <table.tsv>   the most steps, states and edges any file
                                                                        of a table of rules files needs
  python3 verification/rtdb-rules/measure_regex.py worst                patterns built to cost as much as the
                                                                        bounds allow: steps, CPU seconds, peak MiB

Uses build/femu_cli (`!?` of `diff-rtdb` prints the peaks since the process started).
"""

import json
import re
import resource
import subprocess
import sys
import time


def unescape(field):
    def one(match):
        text = match.group(0)
        return {b"\\\\": b"\\", b"\\t": b"\t", b"\\n": b"\n", b"\\r": b"\r"}.get(text) or bytes([int(text[2:], 16)])

    return re.sub(rb"\\(\\|t|n|r|x[0-9A-F]{2})", one, field)


def ask(files):
    stdin = b"".join(b"!" + data.hex().encode() + b"\n" for data in files) + b"!?\n"
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.time()
    out = subprocess.run(["build/femu_cli", "diff-rtdb"], input=stdin, stdout=subprocess.PIPE, check=True).stdout
    wall = time.time() - start
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    lines = out.split(b"\n")
    peaks = [int(x) for x in lines[len(files)].split(b"\t")[1:]]
    cpu = (after.ru_utime + after.ru_stime) - (before.ru_utime + before.ru_stime)
    return lines[: len(files)], peaks, cpu, wall, after.ru_maxrss


def text_of(line):
    fields = line.split(b"\t")
    if fields[0] != b"err":
        return fields[0].decode()
    return bytes.fromhex(fields[1].decode()).decode("utf-8", "replace").strip()[:110]


def main():
    if sys.argv[1] == "table":
        files = [unescape(line.rstrip(b"\n").split(b"\t")[4]) for line in open(sys.argv[2], "rb")]
        _, peaks, cpu, wall, _ = ask(files)
        print("%d files: steps %d, states %d, edges %d (%.1f s CPU)" % (len(files), peaks[0], peaks[1], peaks[2], cpu))
        return
    worst = [
        ("optional chain 300", "^" + "a?" * 300 + "$"),
        ("optional chain 600", "^" + "a?" * 600 + "$"),
        ("optional chain 1200", "^" + "a?" * 1200 + "$"),
        ("optional chain 2500", "^" + "a?" * 2500 + "$"),
        ("optional chain 4000", "^" + "a?" * 4000 + "$"),
        ("optional chain 4900", "^" + "a?" * 4900 + "$"),
        ("floating \\w{2500}", "\\w{2500}"),
        ("floating \\w{4999}", "\\w{4999}"),
        ("floating [^a]{4997}", "[^a]{4997}"),
        ("floating a{4998}", "a{4998}"),
        ("floating literal 4998", "a" * 4998),
        ("class chain 4990", "^" + "[ab]" * 4990 + "$"),
        ("nested unions 2000", "^" + "(" * 2000 + "a" + "|b)" * 2000 + "$"),
        ("nested unions 20000", "^" + "(" * 20000 + "a" + "|b)" * 20000 + "$"),
        ("nested optionals 3000", "^" + "(" * 3000 + "a" + ")?" * 3000 + "$"),
        ("alternatives 4000", "^(" + "|".join("a%d" % i for i in range(4000)) + ")$"),
        ("alternatives 60000 units", "^(" + "|".join(chr(0x4E00 + i) + "x" for i in range(4990)) + ")$"),
        ("wide classes", "^" + "[a-zA-Z0-9_]{0,70}" * 60 + "$"),
        ("ignore-case all", "^[\u0001-￾]{50}$"),
        ("blowup 12", "(a|b)*a(a|b){12}"),
        ("long word in group x1", "^(" + "a" * 1000000 + "){1}$"),
        ("long word in group x1, 4M", "^(" + "a" * 4100000 + "){1}$"),
        ("many small groups", "^" + "(a|b)" * 4990 + "$"),
        ("many small groups floating", "(a|b){0,2}" * 800),
        # Sort-heavy shapes found by the RTDB-12b verifier (nested repetitions over wildcard classes).
        ("nested counts .{1,20}{5,570}", ".{1,20}{5,570}$"),
        ("nested counts .{1,50}{5,570}", ".{1,50}{5,570}$"),
        ("nested counts .{1,1000}{5,570}", ".{1,1000}{5,570}$"),
        ("nested counts a{1,1000}{5,570}", "a{1,1000}{5,570}$"),
        ("nested counts .{1,50}{5,300}", ".{1,50}{5,300}$"),
        ("nested counts [^a]{1,50}{5,570}", "[^a]{1,50}{5,570}$"),
        ("ignore-case wide class chain", "^" + "[\u00c0-\ufffe]" * 2000 + "$"),
        ("many big nodes", "^" + "|".join("(a?){%d}" % (4900 + i) for i in range(20)) + "$"),
        ("long optional chain 4990", "^" + "a?" * 4990 + "$"),
    ]
    # One file with many costly literals: the steps are counted over the whole load.
    many = ",".join('"k%d":{".read":%s}' % (i, json.dumps("'x'.matches(/\\w{%d}/)" % (2000 + i))) for i in range(200))
    lines, peaks, cpu, wall, rss = ask([('{"rules":{' + many + "}}").encode()])
    print("%-32s steps %11d  %6.2f s CPU  %s" % ("200 costly literals in one file", peaks[0], cpu, text_of(lines[0])))
    for name, body in worst:
        flags = "i" if name.startswith("ignore-case") else ""
        rules = ('{"rules":{".read":' + json.dumps("'x'.matches(/%s/%s)" % (body, flags)) + "}}").encode()
        lines, peaks, cpu, wall, rss = ask([rules])
        # (ru_maxrss is the largest child so far: bytes on macOS, kilobytes on Linux.)
        rss_mib = rss / (1024.0 * 1024.0) if sys.platform == "darwin" else rss / 1024.0
        print("%-32s steps %11d states %8d edges %8d  %6.2f s CPU  max %6.0f MiB  %s" % (
            name, peaks[0], peaks[1], peaks[2], cpu, rss_mib, text_of(lines[0])))


if __name__ == "__main__":
    main()
