#!/usr/bin/env python3
"""Preprocess and typecheck every CBMC harness, including pending proofs.

verify-cbmc.sh preprocesses a harness only when it reaches it, so a missing header ended a run after 20 minutes. CBMC
accepts a call of a function that was renamed or removed, as one without a body, and reports it only when it runs."""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile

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
STUB = """
void __CPROVER_assume(_Bool);
void __CPROVER_assert(_Bool, const char *);
void __CPROVER_cover(_Bool);
void *__CPROVER_allocate(__SIZE_TYPE__, _Bool);
void __CPROVER_havoc_object(void *);
__SIZE_TYPE__ __CPROVER_OBJECT_SIZE(const void *);
_Bool __CPROVER_isfinited(double);
_Bool __CPROVER_r_ok(const void *, __SIZE_TYPE__);
_Bool __CPROVER_w_ok(const void *, __SIZE_TYPE__);
_Bool nondet_bool(void);
int nondet_int(void);
unsigned nondet_uint(void);
__SIZE_TYPE__ nondet_size(void);
"""


def check(source, flags, bounded=(), entries=()):
    """Check the registered proof entries, C11 types and unwind bounds."""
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
    # GCC 14+ rejects the existing atomic size_t counter passed to alloc_allowed(size_t *).
    extra = ["-Wno-error=incompatible-pointer-types"] if source == "verification/cbmc/verify_rtdb_rules_hooks.c" else []
    with tempfile.NamedTemporaryFile(mode="w", suffix=".h") as header:
        header.write(STUB)
        header.flush()
        parsed = run("-D__CPROVER__", "-DCBMC", "-DFEMU_SCALAR_SCANS", "-std=gnu11", "-fsyntax-only",
                     *extra, "-include", header.name, "-Werror=implicit-function-declaration")
    if parsed.returncode:
        if names := sorted(set(UNDECLARED.findall(parsed.stderr))):
            return f"{source} ({flags}) calls functions that do not exist: {', '.join(names)}"
        return f"{source} ({flags}):\n{parsed.stderr}"
    if names := stale_bounds(bounded, done.stdout):
        return f"{source} ({flags}): --unwindset names functions that do not exist: {', '.join(names)}"
    return None


def main():
    if subprocess.run(["sh", "scripts/verify-cbmc.sh", "--check-registry"], cwd=ROOT).returncode:
        sys.exit(1)
    rows = subprocess.check_output(["sh", "scripts/verify-cbmc.sh", "--list-inputs"], cwd=ROOT, text=True)
    pairs, loops = inputs(rows.splitlines())
    if len(pairs) < 100:
        sys.exit(f"check-cbmc-sources: only {len(pairs)} sources found in the registry")
    registered = {source for source, _ in pairs}
    # Pending and included-only files have no standalone row. Use the registry's include paths.
    includes = " ".join(dict.fromkeys(flag for _, flags in pairs for flag in flags.split() if flag.startswith("-I")))
    for path in sorted((ROOT / "verification/cbmc").rglob("*.c")):
        source = str(path.relative_to(ROOT))
        if source not in registered:
            pairs[source, includes] = set()
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        failures = [text for text in pool.map(lambda pair: check(*pair, loops.get(pair, ()), pairs[pair]), pairs) if text]
    for text in failures:
        print(f"check-cbmc-sources: {text}", file=sys.stderr)
    if failures:
        sys.exit(1)
    print(f"check-cbmc-sources: {len({source for source, _ in pairs})} harness sources ({len(pairs)} configurations), 0 errors")


if __name__ == "__main__":
    main()
