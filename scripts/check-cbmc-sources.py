#!/usr/bin/env python3
"""Parse every harness of scripts/verify-cbmc.sh, in a few seconds: each must preprocess and call only declared functions.

verify-cbmc.sh preprocesses a harness only when it reaches it, so a missing header ended a run after 20 minutes. CBMC
accepts a call of a function that was renamed or removed, as one without a body, and reports it only when it runs."""

from concurrent.futures import ThreadPoolExecutor
import functools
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


def loop_functions(script):
    """(source, preprocessor flags) -> the functions whose loops --unwindset bounds, in the registry's lines for that pair."""
    found, variables = {}, {}
    for line in re.sub(r"\\\n\s*", "", script).splitlines():
        if m := re.match(r'\s*(\w+)="([^"]*)"$', line):
            variables[m[1]] = expand(m[2], variables)
        elif m := re.match(r'\s*harness (\S+) \S+ [01] "([^"]*)"', line):
            key = (m[1], expand(m[2], variables))
            for bounds in re.findall(r"--unwindset[ =]([^\s\"]+)", expand(line, variables)):
                found.setdefault(key, set()).update(bound.split(":")[0].rsplit(".", 1)[0] for bound in bounds.split(","))
    return found


# Functions whose loops are in CBMC's own C library, some under the names that macOS or glibc headers give them.
LIBRARY = re.compile(r"(?:__builtin_+)?(?:mem|str|v?s?n?printf|v?snprintf)\w*$")


def stale_bounds(names, text):
    """CBMC ignores a bound for a function that is gone, and the loop then runs under the general bound."""
    return sorted(name for name in names if not LIBRARY.match(name) and not re.search(rf"\b{re.escape(name)}\b", text))


def expand(text, variables):
    return re.sub(r"\$\{?(\w+)\}?", lambda m: variables.get(m[1], m[0]), text)


UNDECLARED = re.compile(r"(?:undeclared (?:library )?function|implicit declaration of function) '(\w+)'")
# CBMC's own functions, and the undeclared inputs it gives any value.
CBMC_NAMES = ("__CPROVER_", "nondet_")


def undeclared(diagnostics):
    return sorted({name for name in UNDECLARED.findall(diagnostics) if not name.startswith(CBMC_NAMES)})


def check(source, flags, bounded=()):
    """What is wrong with a harness, or nothing. CBMC's dialect is not quite C, so other errors of the parse are left."""
    compiler = os.environ.get("CC_PRE") or ("/usr/bin/clang" if Path("/usr/bin/clang").exists() else "cc")
    env = {**os.environ, "LC_ALL": "C"}

    def run(*options):
        return subprocess.run([compiler, *options, *shlex.split(flags), source], cwd=ROOT, env=env, capture_output=True, text=True)

    done = run("-E", "-P")
    if done.returncode:
        return f"{source} ({flags}):\n{done.stderr}"
    limit = "-fmax-errors=0" if "Free Software" in version(compiler) else "-ferror-limit=0"
    parsed = run("-std=gnu11", "-fsyntax-only", "-w", limit, "-Werror=implicit-function-declaration")
    if names := undeclared(parsed.stderr):
        return f"{source} ({flags}) calls functions that do not exist: {', '.join(names)}"
    if names := stale_bounds(bounded, done.stdout):
        return f"{source} ({flags}): --unwindset names functions that do not exist: {', '.join(names)}"
    return None


@functools.cache
def version(compiler):
    return subprocess.run([compiler, "--version"], capture_output=True, text=True).stdout


def main():
    script = (ROOT / "scripts/verify-cbmc.sh").read_text()
    pairs, includes = registered(script)
    loops = loop_functions(script)
    if len(pairs) < 100:
        sys.exit(f"check-cbmc-sources: only {len(pairs)} sources found in the registry")
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        failures = [text for text in pool.map(lambda pair: check(pair[0], f"{includes} {pair[1]}", loops.get(pair, ())), pairs) if text]
    for text in failures:
        print(f"check-cbmc-sources: {text}", file=sys.stderr)
    if failures:
        sys.exit(1)
    print(f"check-cbmc-sources: {len(pairs)} harness sources preprocess and name only functions that exist")


if __name__ == "__main__":
    main()
