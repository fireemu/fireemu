#!/usr/bin/env python3
"""Preprocess every harness of scripts/verify-cbmc.sh, in a few seconds.

verify-cbmc.sh preprocesses a harness only when it reaches it, so a missing header ended a run after 20 minutes."""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent


def registered(script):
    """The (source, preprocessor flags) pairs of the registry."""
    variables = {}
    pairs = set()
    for line in re.sub(r"\\\n\s*", "", script).splitlines():
        if m := re.match(r'\s*(\w+)="([^"]*)"$', line):
            variables[m[1]] = expand(m[2], variables)
        elif m := re.match(r'\s*harness (\S+) \S+ [01] "([^"]*)"', line):
            pairs.add((m[1], expand(m[2], variables)))
        elif re.match(r"\s*harness \S", line):
            sys.exit(f"check-cbmc-sources: cannot read this line: {line}")
    return sorted(pairs), variables["INC_FLAGS"]


def expand(text, variables):
    return re.sub(r"\$\{?(\w+)\}?", lambda m: variables.get(m[1], m[0]), text)


def preprocess(source, flags):
    compiler = os.environ.get("CC_PRE") or ("/usr/bin/clang" if Path("/usr/bin/clang").exists() else "cc")
    done = subprocess.run([compiler, "-E", "-P", "-o", os.devnull, *shlex.split(flags), source], cwd=ROOT, capture_output=True, text=True)
    return done.returncode and f"{source} ({flags}):\n{done.stderr}"


def main():
    pairs, includes = registered((ROOT / "scripts/verify-cbmc.sh").read_text())
    if len(pairs) < 100:
        sys.exit(f"check-cbmc-sources: only {len(pairs)} sources found in the registry")
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        failures = [text for text in pool.map(lambda pair: preprocess(pair[0], f"{includes} {pair[1]}"), pairs) if text]
    for text in failures:
        print(f"check-cbmc-sources: {text}", file=sys.stderr)
    if failures:
        sys.exit(1)
    print(f"check-cbmc-sources: {len(pairs)} harness sources preprocess")


if __name__ == "__main__":
    main()
