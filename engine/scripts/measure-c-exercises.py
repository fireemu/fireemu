#!/usr/bin/env python3
"""Find tests that reached each unproved C function using LLVM instrumentation.

In a clean, dedicated worktree, build both binaries with matching Clang and LLVM tools.

    make -j2 CC=/usr/bin/clang OBJ_ROOT=build/obj/exercises CFLAGS='-std=c11 -O2 -ffp-contract=off -Wall -Wextra -Werror -fprofile-instr-generate -fcoverage-mapping -fprofile-update=atomic' build/test_main build/femu_cli
    FEMU_SUITES_JOBS=2 python3 -B scripts/measure-c-exercises.py > build/exercises.tsv
    python3 -B scripts/measure-c-exercises.py --test test_dec2flt
    python3 -B scripts/measure-c-exercises.py --cli-check hub-clients python3 test/test_cli_hub_clients.py

Pass --checks FILE to run trusted commands from a JSON array. The optional probe identifies an instrumented driver by running it with empty stdin. It defaults to ["build/femu_cli", "--version"]. Use matching LLVM_PROFDATA and LLVM_COV paths if the system tools differ from the compiler.

    [{"name":"hub","argv":["python3","test/test_cli_hub_clients.py"]},
     {"name":"remote","probe":["build/test_fn_remote_config"],"argv":["build/test_fn_remote_config"]}]

A check must pass LLVM_PROFILE_FILE through to its instrumented children. Use --profiles DIR to retain the raw profiles. The profiles.tsv index maps successful checks to files inside DIR.

A positive count shows that the named check reached a function. It cannot establish what the check asserted or prove correctness. A group result does not attribute the call to any one of its tests. Use --test for that. A process that exits without flushing its profile may leave no evidence.
"""

import argparse
from collections import Counter, defaultdict
import csv
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parent.parent


def inventory(directory):
    """Expand grouped exception rows using the same (source, function) keys as check-proved-c.py."""
    functions = {}
    for filename, kind in (("unproved-c.tsv", "exception"), ("unproved-c-legacy.txt", "legacy")):
        for number, line in enumerate((directory / filename).read_text().splitlines(), 1):
            if not line or line.startswith("#"):
                continue
            fields = line.split("\t")
            if (len(fields) < 3 if kind == "exception" else len(fields) != 2) or not fields[0]:
                raise ValueError(f"{filename}:{number}: malformed {kind} row")
            names = fields[1].split()
            if not names or (kind == "legacy" and len(names) != 1):
                raise ValueError(f"{filename}:{number}: invalid function list")
            for name in names:
                key = fields[0], name
                if key in functions:
                    raise ValueError(f"{filename}:{number}: duplicate {key}")
                functions[key] = kind
    return functions


def symbols(lcov, root):
    """Map the full LLVM symbol to its definition, including definitions in .h or .inc files."""
    mapping = {}
    source = None
    for line in lcov.splitlines():
        if line.startswith("SF:"):
            if source is not None or not line[3:]:
                raise ValueError("invalid LCOV source record")
            source = os.path.relpath(root / line[3:], root)
        elif line.startswith("FNDA:"):
            count, _, symbol = line[5:].partition(",")
            name = symbol.rpartition(":")[-1]
            if source is None or not count.isdecimal() or not name:
                raise ValueError(f"invalid LCOV function record: {line}")
            if mapping.setdefault(symbol, (source, name)) != (source, name):
                raise ValueError(f"ambiguous LLVM symbol: {symbol}")
        elif line == "end_of_record":
            source = None
    if source is not None or not mapping:
        raise ValueError("empty or truncated LCOV export")
    return mapping


def covered(output, mapping):
    """Resolve llvm-profdata's covered list within exactly one binary."""
    names = set(output.splitlines())
    unknown = names.difference(mapping)
    if unknown:
        raise ValueError(f"unmapped LLVM symbol: {min(unknown)}")
    return {mapping[name] for name in names}


def group_hits(directory, catalog, required, read):
    hits = {}
    for path in directory.glob("*.profraw"):
        if path.name not in catalog:
            raise ValueError(f"unexpected instrumented binary: {path}")
        binary, mapping = catalog[path.name]
        hits[binary] = covered(read(path), mapping)
        if mapping["main"] not in hits[binary]:
            raise ValueError(f"{path}: missing executed main in {binary}")
    if required not in hits:
        raise ValueError(f"{directory}: no profile from {required}")
    return hits


def rows(functions, known, hits):
    checks = defaultdict(list)
    for check, keys in sorted(hits.items()):
        for key in keys:
            checks[key].append(check)
    for key, kind in sorted(functions.items()):
        status = "executed" if checks[key] else "unreached" if key in known else "unmapped"
        yield (*key, kind, status, " ".join(checks[key]))


CLI_PROBE = ("build/femu_cli", "--version")
TEST_PROBE = ("build/test_main",)


def check_plan(entries):
    """Read named argv vectors. Each distinct probe identifies one instrumented executable."""
    if not isinstance(entries, list) or not entries:
        raise ValueError("checks must be a nonempty JSON array")
    plan = {}
    for entry in entries:
        if not isinstance(entry, dict) or entry.keys() - {"name", "argv", "probe"}:
            raise ValueError("a check must contain name, argv and optionally probe")
        name = entry.get("name")
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_./#+-]+", name) or name in plan:
            raise ValueError(f"invalid or duplicate check name: {name!r}")
        probe, command = entry.get("probe", list(CLI_PROBE)), entry.get("argv")
        for argv in (probe, command):
            if not isinstance(argv, list) or not argv or not argv[0] or not all(isinstance(arg, str) for arg in argv):
                raise ValueError(f"{name}: expected a nonempty command array of strings")
        plan[name] = tuple(probe), tuple(command)
    return plan


def profile_env(directory):
    if "%" in str(directory.resolve()):
        raise ValueError("LLVM profile paths cannot contain percent escapes")
    directory.mkdir()
    env = dict(os.environ, LLVM_PROFILE_FILE=str(directory.resolve() / "%m.profraw"), FEMU_SUITES_RECHECK="0")
    env.pop("FEMU_TEST_LIST_SUITES", None)
    env.pop("FEMU_TEST_SUITE_FILE", None)
    env.pop("PYTHONOPTIMIZE", None)
    return env


def run_checked(command, env, capture=False):
    """Preserve the repository's cross-worktree port lock for live tests and comparisons."""
    return subprocess.run(["sh", "scripts/with-port-lock.sh", *command], check=True, cwd=ROOT, env=env,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE if capture else sys.stderr)


def llvm_tool(name):
    override = os.environ.get(name.upper().replace("-", "_"))
    if override or sys.platform != "darwin":
        return override or name
    return subprocess.check_output(["xcrun", "--find", name], text=True).strip()


def llvm_output(command):
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    if result.returncode or result.stderr:
        raise ValueError(f"{command[0]} {command[1]} failed or warned: {result.stderr.strip()}")
    return result.stdout


def probe_binary(probe, directory, profdata, cov):
    """Identify the binary by its LLVM %m filename. Never count the probe as a test."""
    env = profile_env(directory)
    if probe == TEST_PROBE:
        env["FEMU_TEST_LIST_SUITES"] = "1"
    output = subprocess.check_output(probe, cwd=ROOT, env=env, stdin=subprocess.DEVNULL, text=True)
    profiles = list(directory.glob("*.profraw"))
    if len(profiles) != 1:
        raise ValueError(f"{probe[0]}: expected one profile from the probe, got {len(profiles)}")
    raw = profiles[0]
    merged = directory / "map.profdata"
    # A sparse merge can omit uncalled static functions, including fsa_parse_index.
    llvm_output([profdata, "merge", "--num-threads=1", raw, "-o", merged])
    exported = llvm_output([cov, "export", "--format=lcov", "--skip-branches", "--skip-expansions",
                            "--num-threads=1", f"-instr-profile={merged}", probe[0]])
    mapping = symbols(exported, ROOT)
    if "main" not in mapping or mapping["main"][0].startswith("../"):
        raise ValueError(f"{probe[0]}: missing main in this source tree")
    return raw.name, mapping, output


def measure(directory, suites, tests, checks):
    directory = directory.resolve()
    profdata, cov = llvm_tool("llvm-profdata"), llvm_tool("llvm-cov")
    probes = {probe for probe, _ in checks.values()}
    if suites or tests:
        probes.update((TEST_PROBE, CLI_PROBE))
    catalog, known, hits, index_rows = {}, set(), {}, []
    for index, probe in enumerate(sorted(probes)):
        binary = Path(probe[0]).name
        signature, mapping, output = probe_binary(probe, directory / f"probe-{index}", profdata, cov)
        if signature in catalog or any(name == binary for name, _ in catalog.values()):
            raise ValueError(f"ambiguous binary name or LLVM profile signature: {binary}")
        catalog[signature] = (binary, mapping)
        known.update(mapping.values())
        if probe == TEST_PROBE:
            for test in tests:
                if test not in output.splitlines():
                    raise ValueError(f"unknown test: {test}")

    def read(path):
        return llvm_output([profdata, "show", "--covered", "--all-functions", path])

    def record(folder, label, required, selected=None):
        observed = group_hits(folder, catalog, required, read)
        if selected is not None:
            missing = selected - {name for source, name in observed["test_main"] if source.startswith("test/")}
            if missing:
                raise ValueError(f"{label}: unexecuted test names: {sorted(missing)}")
        for binary, keys in observed.items():
            check = f"{binary}:{label}"
            if check in hits:
                raise ValueError(f"duplicate check: {check}")
            hits[check] = keys
            signature = next(key for key, (name, _) in catalog.items() if name == binary)
            index_rows.append((check, (folder / signature).relative_to(directory)))

    if suites:
        groups = directory / "groups"
        env = profile_env(groups)
        env.setdefault("FEMU_SUITES_JOBS", "2")
        env["FEMU_PROFILE_DIR"] = str(groups.resolve())
        driver = directory / "profile-suite"
        driver.write_text("""#!/bin/sh
set -eu
suite=${FEMU_TEST_SUITE_FILE:-list}
mkdir "$FEMU_PROFILE_DIR/${suite##*/}"
export LLVM_PROFILE_FILE="$FEMU_PROFILE_DIR/${suite##*/}/%m.profraw"
exec ./build/test_main
""")
        driver.chmod(0o700)
        run_checked(["sh", "scripts/run-suites.sh", driver.resolve()], env)
        for group in sorted((ROOT / "test/suites").glob("*.suite")):
            names = {line.split("#", 1)[0].strip() for line in group.read_text().splitlines()} - {""}
            record(groups / group.name, group.name, "test_main", names)

    for index, test in enumerate(tests):
        folder = directory / f"selected-{index}"
        env = profile_env(folder)
        selection = folder / "selected.suite"
        selection.write_text(test + "\n")
        env["FEMU_TEST_SUITE_FILE"] = str(selection.resolve())
        result = run_checked(TEST_PROBE, env, capture=True)
        if not re.search(rb"^Selected suites passed \(1 of [0-9]+\)\.$", result.stdout, re.MULTILINE):
            raise ValueError(f"{test}: missing single-test completion line")
        record(folder, test, "test_main", {test})

    for index, (name, (probe, command)) in enumerate(checks.items()):
        folder = directory / f"check-{index}"
        print(f"Measuring {name}", file=sys.stderr)
        run_checked(command, profile_env(folder))
        record(folder, name, Path(probe[0]).name)
    if not hits:
        raise ValueError("no measured checks")
    with (directory / "profiles.tsv").open("x") as index:
        writer = csv.writer(index, delimiter="\t", lineterminator="\n")
        writer.writerow(("check", "profile"))
        writer.writerows(index_rows)
    return known, hits


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--suites", action="store_true", help="include all groups (default without other checks)")
    parser.add_argument("--test", action="append", default=[], help="run one named test in isolation, repeatable")
    parser.add_argument("--checks", type=Path, help="JSON array of named comparison commands")
    parser.add_argument("--profiles", type=Path, help="keep profiles in a new directory")
    parser.add_argument("--cli-check", nargs=argparse.REMAINDER, help="NAME COMMAND [ARG ...] that exercises build/femu_cli")
    args = parser.parse_args()
    checks = check_plan(json.loads(args.checks.read_text())) if args.checks else {}
    if args.cli_check is not None:
        if len(args.cli_check) < 2 or args.cli_check[0] in checks:
            parser.error("--cli-check needs a unique name followed by a command")
        checks.update(check_plan([{"name": args.cli_check[0], "argv": args.cli_check[1:]}]))
    functions = inventory(ROOT / "verification")
    suites = args.suites or not (args.test or checks)
    if args.profiles:
        args.profiles.mkdir()
        known, hits = measure(args.profiles, suites, args.test, checks)
    else:
        with tempfile.TemporaryDirectory(dir=ROOT / "build", prefix="c-exercises.") as scratch:
            known, hits = measure(Path(scratch), suites, args.test, checks)
    writer = csv.writer(sys.stdout, delimiter="\t", lineterminator="\n")
    writer.writerow(("source", "function", "inventory", "status", "checks"))
    totals = Counter()
    for row in rows(functions, known, hits):
        writer.writerow(row)
        totals[row[2], row[3]] += 1
    for (kind, status), count in sorted(totals.items()):
        print(f"{kind} {status}: {count}", file=sys.stderr)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"measure-c-exercises: {error}")
