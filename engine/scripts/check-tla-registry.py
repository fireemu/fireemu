#!/usr/bin/env python3
"""Refuse a TLA+ model or configuration that scripts/verify-tla.sh does not check.

A model that nobody runs proves nothing, and it goes stale without a word. Every file in verification/tla/ is one of:

  <Model>.tla            registered with `schedule_tlc <Model> ...`, or a helper module listed in HELPERS below
  <Model>.cfg            the configuration that `schedule_tlc <Model>` checks
  <Model>.<variant>.cfg  a broken variant, registered with `schedule_tlc_violation <Model> <variant> <Invariant>`

The registry is read strictly: a line in it that is neither a registration nor a plain `for` loop over names is refused,
so an entry behind a condition does not count as registered.
"""

from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = "scripts/verify-tla.sh"
MODELS = "verification/tla"
# Modules that other models EXTEND or INSTANCE and that have no behaviour of their own: name -> why TLC cannot run it.
# A helper has no .cfg; a module with one is a model and is registered instead.
HELPERS = {}

BEGIN, END = "# femu-registry-begin", "# femu-registry-end"
WORKERS = r'(?:"\$TLC_WORKERS_(?:LIGHT|HEAVY)"|[1-9][0-9]*|auto)'
# Anything after the worker count is a file that belongs to the cache key of the entry.
POSITIVE = re.compile(rf"schedule_tlc (\w+) {WORKERS}((?: verification/tla/[\w.]+)*)")
NEGATIVE = re.compile(r"schedule_tlc_violation (\w+) ([\w-]+) (\w+)")
LOOP = re.compile(rf'for name in ((?:\w+\s+)*\w+)\s*; do\s+schedule_tlc "\$name" {WORKERS}\s+done')


def registrations(script):
    """The configuration files that the registry checks, in order, and what is wrong with the registry."""
    lines = script.splitlines()
    marks = [[at for at, line in enumerate(lines) if line.startswith(mark)] for mark in (BEGIN, END)]
    if any(len(found) != 1 for found in marks) or marks[0][0] > marks[1][0]:
        return [], [f"{REGISTRY}: expected one {BEGIN} before one {END}"]
    begin, end = marks[0][0], marks[1][0]
    problems = [f"{REGISTRY}:{at + 1}: a registration outside the registry" for at, line in enumerate(lines)
                if not begin < at < end and re.match(r"\s*schedule_tlc(?:_violation)?\s", line)]
    block = "\n".join(line for line in lines[begin + 1:end] if not line.lstrip().startswith("#"))
    block = block.replace("\\\n", " ")
    found = []

    def expand(loop):
        found.extend(f"{name}.cfg" for name in loop[1].split())
        return ""

    for line in filter(None, map(str.strip, LOOP.sub(expand, block).splitlines())):
        if entry := POSITIVE.fullmatch(line):
            found.append(f"{entry[1]}.cfg")
        elif entry := NEGATIVE.fullmatch(line):
            found.append(f"{entry[1]}.{entry[2]}.cfg")
        else:
            problems.append(f"{REGISTRY}: not a plain registration: {line}")
    problems += [f"{REGISTRY}: registered twice: {name}" for name in sorted({n for n in found if found.count(n) > 1})]
    return found, problems


def check(script, files, helpers):
    """What is wrong between the registry, the files under verification/tla/ and the helper modules."""
    found, problems = registrations(script)
    registered, files = set(found), set(files)
    modules = {name[:-4] for name in files if name.endswith(".tla")}
    configurations = {name for name in files if name.endswith(".cfg")}
    for name in sorted(files):
        if "/" in name:
            problems.append(f"{MODELS}/{name}: verify-tla.sh reads no subdirectory")
    for name in sorted(modules - {config[:-4] for config in registered} - helpers.keys()):
        problems.append(f"{MODELS}/{name}.tla: not registered (add `schedule_tlc {name} \"$TLC_WORKERS_LIGHT\"` to "
                        f"{REGISTRY}, or list a module without behaviour in HELPERS)")
    for name in sorted(configurations - registered):
        problems.append(f"{MODELS}/{name}: no entry of {REGISTRY} checks this configuration")
    for name in sorted(registered - configurations):
        problems.append(f"{REGISTRY}: registered, but {MODELS}/{name} is missing")
    for name in sorted({config.split(".")[0] for config in registered} - modules):
        problems.append(f"{REGISTRY}: registered, but {MODELS}/{name}.tla is missing")
    for name in sorted(helpers):
        if name not in modules:
            problems.append(f"HELPERS: {MODELS}/{name}.tla is missing")
        if any(config.split(".")[0] == name for config in registered | configurations):
            problems.append(f"HELPERS: {name} has a configuration, so it is a model: register it")
    return problems


def main():
    listed = subprocess.check_output(["git", "ls-files", "-co", "--exclude-standard", MODELS], cwd=ROOT, text=True)
    files = {path[len(MODELS) + 1:] for path in listed.splitlines()
             if path.endswith((".tla", ".cfg")) and (ROOT / path).is_file()}
    script = (ROOT / REGISTRY).read_text()
    problems = check(script, files, HELPERS)
    for problem in problems:
        print(f"check-tla-registry: {problem}", file=sys.stderr)
    if problems:
        sys.exit(1)
    models = sum(name.endswith(".tla") for name in files)
    print(f"check-tla-registry: {models} modules ({len(HELPERS)} helpers), "
          f"{len(registrations(script)[0])} registered configurations")


if __name__ == "__main__":
    main()
