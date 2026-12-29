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


def registry_errors(entries):
    """Compare expanded shell entries with definitions, including files absent from the script."""
    definitions = set()
    includes = {}
    errors = []
    for path in sorted((ROOT / "verification/cbmc").rglob("*.c")):
        source = str(path.relative_to(ROOT))
        text = path.read_text()
        includes[source] = {str(path.with_name(name).relative_to(ROOT)) for name in
                            re.findall(r'^\s*#include "([\w.-]+\.c)"', text, re.M)}
        code = re.sub(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', " ", text, flags=re.S)
        names = re.findall(r"\b(proof_\w+|main)\s*\([^;{}]*\)\s*\{", code)
        proofs = {name for name in names if name != "main"}
        # Some proof files also have a native test driver in the non-CBMC branch.
        if (source, "main") in entries and "main" in names:
            proofs.add("main")
        if not proofs and not any(src == source for src, _ in entries):
            errors.append(f"{source}: no proof_* entry to register in scripts/verify-cbmc.sh")
        definitions.update((source, name) for name in proofs)
    # Some registered translation units include another harness under specialized macros.
    covered = set()
    for source, name in sorted(entries):
        matches = {(path, name) for path in {source} | includes.get(source, set())} & definitions
        if not matches:
            errors.append(f"scripts/verify-cbmc.sh: {source} does not define {name}")
        covered.update(matches)
    # A pending proof must still exist, cannot be registered, and cannot justify a C exception.
    pending = ROOT / "verification/cbmc/pending.tsv"
    if pending.is_file():
        cited = set(re.findall(r"\bproof_\w+\b", (ROOT / "verification/unproved-c.tsv").read_text()))
        for row in pending.read_text().splitlines():
            if row.startswith("#"):
                continue
            fields = row.split("\t", 2)
            if len(fields) != 3:
                errors.append(f"{pending}: expected source, entry and reason separated by tabs: {row}")
                continue
            source, name, reason = fields
            if not reason.strip() or (source, name) not in definitions - covered:
                errors.append(f"{pending}: stale or invalid pending entry: {source} {name}")
            if name in cited:
                errors.append(f"verification/unproved-c.tsv cites pending {source} {name}")
            covered.add((source, name))
    for source, name in sorted(definitions - covered):
        errors.append(f"add to scripts/verify-cbmc.sh: harness {source} {name} ...")
    return errors


def inputs(rows):
    """Group the actual shell expansion by translation unit and flags."""
    entries, loops = {}, {}
    for row in rows:
        source, name, flags, args = row.split("\t")
        key = (source, flags)
        entries.setdefault(key, set()).add(name)
        for bounds in re.findall(r"--unwindset[ =](\S+)", args):
            loops.setdefault(key, set()).update(bound.split(":")[0].rsplit(".", 1)[0] for bound in bounds.split(","))
    return entries, loops


# Functions whose loops are in CBMC's own C library, some under the names that macOS or glibc headers give them.
LIBRARY = re.compile(r"(?:__builtin_+)?(?:mem|str|v?s?n?printf|v?snprintf)\w*$")


def stale_bounds(names, text):
    """CBMC ignores a bound for a function that is gone, and the loop then runs under the general bound."""
    return sorted(name for name in names if not LIBRARY.match(name) and not re.search(rf"\b{re.escape(name)}\b", text))


UNDECLARED = re.compile(r"(?:undeclared (?:library )?function|implicit declaration of function) '(\w+)'")
# CBMC's own functions, and the undeclared inputs it gives any value.
CBMC_NAMES = ("__CPROVER_", "nondet_")


def undeclared(diagnostics):
    return sorted({name for name in UNDECLARED.findall(diagnostics) if not name.startswith(CBMC_NAMES)})


def check(source, flags, bounded=(), entries=()):
    """What is wrong with a harness, or nothing. CBMC's dialect is not quite C, so other errors of the parse are left."""
    compiler = os.environ.get("CC_PRE") or ("/usr/bin/clang" if Path("/usr/bin/clang").exists() else "cc")
    env = {**os.environ, "LC_ALL": "C"}

    def run(*options):
        return subprocess.run([compiler, *options, *shlex.split(flags), source], cwd=ROOT, env=env, capture_output=True, text=True)

    done = run("-E", "-P", "-D__CPROVER__")
    if done.returncode:
        return f"{source} ({flags}):\n{done.stderr}"
    active = set(re.findall(r"\b(proof_\w+|main)\s*\([^;{}]*\)\s*\{", done.stdout))
    if missing := sorted(set(entries) - active):
        return f"{source}: inactive or missing {', '.join(missing)} under scripts/verify-cbmc.sh flags {flags}"
    limit = "-fmax-errors=0" if "Free Software" in version(compiler) else "-ferror-limit=0"
    parsed = run("-D__CPROVER__", "-std=gnu11", "-fsyntax-only", "-w", limit, "-Werror=implicit-function-declaration")
    if names := undeclared(parsed.stderr):
        return f"{source} ({flags}) calls functions that do not exist: {', '.join(names)}"
    if names := stale_bounds(bounded, done.stdout):
        return f"{source} ({flags}): --unwindset names functions that do not exist: {', '.join(names)}"
    return None


@functools.cache
def version(compiler):
    return subprocess.run([compiler, "--version"], capture_output=True, text=True).stdout


def main():
    if subprocess.run(["sh", "scripts/verify-cbmc.sh", "--check-registry"], cwd=ROOT).returncode:
        sys.exit(1)
    rows = subprocess.check_output(["sh", "scripts/verify-cbmc.sh", "--list-inputs"], cwd=ROOT, text=True)
    pairs, loops = inputs(rows.splitlines())
    if len(pairs) < 100:
        sys.exit(f"check-cbmc-sources: only {len(pairs)} sources found in the registry")
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        failures = [text for text in pool.map(lambda pair: check(*pair, loops.get(pair, ()), pairs[pair]), pairs) if text]
    for text in failures:
        print(f"check-cbmc-sources: {text}", file=sys.stderr)
    if failures:
        sys.exit(1)
    print(f"check-cbmc-sources: {len(pairs)} harness sources preprocess and name only functions that exist")


if __name__ == "__main__":
    main()
