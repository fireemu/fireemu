#!/usr/bin/env python3
"""Refuse new C that carries no proof.

Code here is F*, Pulse, or C with PAL contracts. Every C function written by hand in native/ and tools/ is one of:

  proved     registered in scripts/verify-pal.sh, so PAL translates it and F* proves its contract
  excepted   listed in verification/unproved-c.tsv with the reason that it has no contract and what checks it instead
  legacy     listed in verification/unproved-c-legacy.txt: it was there before this rule

The legacy list only shrinks. A function that was proved, renamed, moved or removed leaves it with --prune.
"""

import argparse
from collections import Counter
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = "scripts/verify-pal.sh"
EXCEPTIONS = "verification/unproved-c.tsv"
LEGACY = "verification/unproved-c-legacy.txt"
COMMENTS = r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\''
DIRECTIVE = re.compile(r"[ \t]*#[ \t]*(\w+)(?:\\\n|[^\n])*", re.S)
INCLUDE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*"(?:[^"\n]*/)?([^"/\n]+)"', re.M)
NOT_A_NAME = {"__attribute__", "_Alignas", "_Static_assert", "__declspec"}


def branch(text, chosen):
    """The text without directives, with one branch of every conditional (the last one when there are fewer): braces match."""
    kept, open_conditionals, position = [], [], 0
    directives = [m for m in re.finditer(r"^[ \t]*#(?:\\\n|[^\n])*", text, re.M)]
    branches = {}  # start of a branch -> whether it is kept
    stack = []
    for m in directives:
        word = DIRECTIVE.match(m[0])
        word = word[1] if word else ""
        if word in ("if", "ifdef", "ifndef"):
            stack.append([m.start()])
        elif word in ("elif", "else") and stack:
            stack[-1].append(m.start())
        elif word == "endif" and stack:
            starts = stack.pop()
            for start in starts:
                branches[start] = start == starts[min(chosen, len(starts) - 1)]
    for m in directives:
        if all(open_conditionals):
            kept.append(text[position:m.start()])
        position = m.end()
        word = DIRECTIVE.match(m[0])
        word = word[1] if word else ""
        if word in ("if", "ifdef", "ifndef"):
            open_conditionals.append(branches.get(m.start(), True))
        elif word in ("elif", "else") and open_conditionals:
            open_conditionals[-1] = branches.get(m.start(), True)
        elif word == "endif" and open_conditionals:
            open_conditionals.pop()
    kept.append(text[position:])
    return "\n".join(kept)


def functions(source, path="the source"):
    """The names of the functions that a C file defines, in order, in either branch of its conditionals."""
    text = re.sub(COMMENTS, " ", source, flags=re.S)
    found = []
    for chosen in range(1 + len(re.findall(r"^[ \t]*#[ \t]*(?:elif|else)\b", text, re.M))):
        found += [name for name in definitions(branch(text, chosen), path) if name not in found]
    return found


def definitions(text, path):
    braces = parens = groups = 0  # groups: the parentheses opened so far at the top of this definition
    name, candidate, found, assigned, previous = None, None, [], False, ""
    for token in re.finditer(r"[A-Za-z_]\w*|[{}();=*]", text):
        word = token[0]
        if word == "{":
            if braces == 0 and parens == 0 and name and not assigned:
                found.append(name)
            braces += 1
        elif word == "}":
            braces -= 1
            if braces < 0:
                sys.exit(f"check-proved-c: the braces of {path} do not match")
        if braces or word in "{};":
            if not braces:
                name, candidate, groups, assigned = None, None, 0, False
        elif word == "(":
            if name is None and candidate not in NOT_A_NAME and (parens == 0 or (parens == 1 and candidate)):
                name = candidate
            groups += parens == 0
            parens += 1
        elif word == ")":
            parens -= 1
            candidate = None if parens else candidate
        elif word == "*" and previous == "(" and parens == 1 and groups == 1:
            name = candidate = None  # `int (*name(int))(void)`: the name is inside
        elif word == "=":
            assigned = assigned or parens == 0
        elif word != "*" and (parens == 0 or name is None):
            candidate = word
        previous = word
    if braces:
        sys.exit(f"check-proved-c: the braces of {path} do not match")
    return found


def defined():
    files = subprocess.check_output(["git", "ls-files", "-co", "--exclude-standard", "native", "tools"], cwd=ROOT, text=True)
    return {(path, name) for path in files.splitlines()
            if path.endswith((".c", ".h", ".inc")) and "/generated/" not in path and (ROOT / path).is_file()
            for name in functions((ROOT / path).read_text(errors="replace"), path)}


def included(path):
    """The names of the headers that a file includes, directly or not."""
    by_name = {}
    for header in subprocess.check_output(["git", "ls-files", "-co", "--exclude-standard", "*.h"], cwd=ROOT, text=True).split():
        by_name.setdefault(Path(header).name, []).append(header)
    seen, waiting = set(), [path]
    while waiting:
        file = ROOT / waiting.pop()
        for name in INCLUDE.findall(file.read_text(errors="replace")) if file.is_file() else ():
            for header in by_name.get(name, ()):
                if header not in seen:
                    seen.add(header)
                    waiting.append(header)
    return seen


def proved(all_functions):
    """What the registry names. A kernel registered with a .c file may lie in a header that the file includes."""
    found, headers = set(), {}
    text = re.sub(r"(?m)(^|[ \t])#.*$", "", (ROOT / REGISTRY).read_text().replace("\\\n", " "))
    for path, names in re.findall(r'^verify_kernel "[^"]*" "([^"]+)"([^\n]*)', text, re.M):
        if not path.startswith(("native/", "tools/")):
            continue
        for name in names.split():
            if (path, name) in all_functions:
                found.add((path, name))
                continue
            if path not in headers:
                headers[path] = included(path)
            places = {(header, name) for header in headers[path]} & all_functions
            if not places:
                sys.exit(f"check-proved-c: registered for PAL but not found: {path}: {name}")
            found |= places
    return found


def read_legacy(text):
    return {tuple(line.split("\t")) for line in text.splitlines() if line and not line.startswith("#")}


def legacy_before():
    """The list where this branch left main, or before the last commit on main itself. None when there was no list yet."""
    def git(*command):
        return subprocess.run(["git", *command], cwd=ROOT, capture_output=True, text=True)

    for main in ("main", "origin/main"):
        base = git("merge-base", "HEAD", main)
        if base.returncode == 0:
            break
    else:
        sys.exit("check-proved-c: neither main nor origin/main is here, so nothing shows whether the legacy list grew. Fetch it.")
    commit = base.stdout.strip()
    if commit == git("rev-parse", "HEAD").stdout.strip():
        commit += "^"
    shown = git("show", f"{commit}:{LEGACY}")
    return None if shown.returncode else read_legacy(shown.stdout)


def read_exceptions():
    rows = {}
    for number, line in enumerate((ROOT / EXCEPTIONS).read_text().splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        path, names, reason = (line.split("\t") + ["", ""])[:3]
        if len(reason.strip()) < 20:
            sys.exit(f"{EXCEPTIONS}:{number}: say why there is no contract and what checks the function instead")
        rows.update({(path, name): reason for name in names.split()})
    return rows


def listed(title, rows):
    for path, name in sorted(rows):
        print(f"check-proved-c: {title}: {path}: {name}", file=sys.stderr)
    return bool(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--prune", action="store_true", help="take out of the legacy list what is proved or gone")
    args = parser.parse_args()
    all_functions, exceptions = defined(), read_exceptions()
    contracts = proved(all_functions)
    legacy = read_legacy((ROOT / LEGACY).read_text())
    open_functions = all_functions - contracts
    if args.prune:
        kept = legacy & open_functions - exceptions.keys()
        header = [line for line in (ROOT / LEGACY).read_text().splitlines() if line.startswith("#")]
        (ROOT / LEGACY).write_text("\n".join(header + ["\t".join(row) for row in sorted(kept)]) + "\n")
        print(f"check-proved-c: {len(legacy) - len(kept)} functions left the legacy list, {len(kept)} remain")
        legacy = kept
    before = legacy_before()
    failed = listed("no PAL contract and no reason in " + EXCEPTIONS, open_functions - legacy - exceptions.keys())
    failed |= listed("proved or gone, run with --prune", legacy - open_functions)
    failed |= listed("the exception is proved or gone", exceptions.keys() - open_functions)
    failed |= before is not None and listed("added to the legacy list, which only shrinks", legacy - before)
    if failed:
        sys.exit(1)
    per_part = Counter(path.rsplit("/", 1)[0] for path, _ in legacy)
    print(f"check-proved-c: {len(all_functions)} functions, {len(contracts)} with contracts, "
          f"{len(exceptions)} excepted, {len(legacy)} legacy ({', '.join(f'{k} {v}' for k, v in per_part.most_common(4))}, ...)")


if __name__ == "__main__":
    main()
