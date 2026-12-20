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
# Excused functions that branch like code that decides, call no proved function and no CBMC harness calls them, from
# before that was checked. Like the legacy list it only shrinks.
BRANCHING = "verification/unproved-c-branching.txt"
WEAK = "verification/weak-contracts.txt"
UNCATEGORIZED = "verification/unproved-c-uncategorized.txt"
# An excuse names why PAL cannot hold the function. The first four are checked against the function's own code.
CATEGORY = re.compile(r"\s*(syscall|alloc|fnptr|variadic|test-hook|pal-bug|debt)\s*:")
ALLOC_CALL = re.compile(r"\b(?:malloc|calloc|realloc|reallocf|free|aligned_alloc|posix_memalign|strdup|strndup|"
                        r"\w*_(?:alloc|calloc|realloc|free|release|destroy|reserve|grow|new|drop|dup|clone|own)\w*)\s*\(")
SYSCALL_CALL = re.compile(
    r"\b(?:pthread_\w+|clock_\w+|getrandom|getentropy|arc4random\w*|f?open|openat|f?read|pread|f?write|pwrite|f?close|"
    r"socket|bind|listen|accept4?|connect|send\w*|recv\w*|poll|epoll_\w+|kqueue|kevent|select|fcntl|ioctl|f?stat|lstat|"
    r"unlink|rename|mkdir|rmdir|opendir|readdir|closedir|getenv|setenv|unsetenv|time|gettimeofday|nanosleep|usleep|sleep|"
    r"fork|exec\w*|posix_spawn\w*|waitpid|wait|kill|signal|sigaction|sigprocmask|pipe2?|dup2?|mmap|munmap|getpid|getppid|"
    r"fflush|fputs|fputc|fprintf|printf|puts|putchar|perror|dlopen|dlsym|realpath|getcwd|chdir|isatty|getaddrinfo|"
    r"freeaddrinfo|getnameinfo|inet_\w+|setsockopt|getsockopt|getsockname|getpeername|shutdown|fsync|ftruncate|lseek|"
    r"access|chmod|readlink|symlink|truncate|fdopen|fileno|tmpfile|mkstemp|mkdtemp|getuid|geteuid|gethostname|uname|"
    r"sysconf|sched_yield|setvbuf|fgets|getline|fseek|ftell|rewind|remove|system|popen|pclose|atexit|exit|_exit|abort|"
    r"raise|alarm|setitimer|getrlimit|setrlimit|sysctl\w*|mach_\w+|os_unfair_\w+|dispatch_\w+|atomic_\w+)\s*\(")
VARIADIC = re.compile(r"\bva_(?:start|arg|end|copy|list)\b|\b(?:v?s?n?printf|v?f?printf)\s*\(")
# A name or path that marks test-only code. native/*/*_diff.c are the drivers of `femu_cli diff-pubsub`, which only the
# differential oracle (tools/diff-oracle) calls.
TEST_HOOK = re.compile(r"test|debug|hook|count|stat|peak|fault|inject|trace|probe|fixture|_diff\.c$", re.I)
TRIVIAL = re.compile(r"\s*\(?\s*(?:true|1)\s*\)?\s*|\s*\(?\s*(\w+)\s*==\s*\1\s*\)?\s*")
TYPE_BOUND = re.compile(r"\s*\(?\s*return\s*(?:<=|<|>=)\s*\(?\s*(?:[A-Z0-9_]*MAX|[0-9]+[UL]*)\s*\)?\s*\)?\s*")
COMMENTS = r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\''
DIRECTIVE = re.compile(r"[ \t]*#[ \t]*(\w+)(?:\\\n|[^\n])*", re.S)
LINE = re.compile(r"^[ \t]*#(?:\\\n|[^\n])*", re.M)
INCLUDE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*"(?:[^"\n]*/)?([^"/\n]+)"', re.M)
NOT_A_NAME = {"__attribute__", "_Alignas", "_Static_assert", "__declspec"}
# Names PAL gives the modules it generates. The PAL checker trusts their shape (a global's address and elements, a
# struct's representation), so a hand-written `_include_pulse` module must not take one.
GENERATED_MODULE = re.compile(r"(?:Func|FuncImpl|Global|Struct|Union|Enum|Typedef)_\w*|TranslationErrors", re.IGNORECASE)
PAL_OPEN = re.compile(r"_(?:include_pulse|let|let_rec|letimpure|type)[ \t\n]*\(")
TOP_LEVEL_TOKEN = re.compile(r"^[ \t]*#(?:\\\n|[^\n])*|[A-Za-z_]\w*|[{}();]", re.M)


def pal_block_end(text, start, path, fstar):
    """The end of the parenthesised PAL block that opens at `start`.

    In `_include_pulse` the block is F*, whose comments `(* ... *)` nest and may hold any parenthesis. The other forms
    hold C, where `(*p)` is a dereference. A block that holds a preprocessor directive could close differently in each
    branch of a conditional, so it is refused, as is one that does not close."""
    depth, comments, at = 0, 0, start
    while at < len(text):
        pair = text[at:at + 2]
        if fstar and pair == "(*":
            comments, at = comments + 1, at + 2
            continue
        if fstar and pair == "*)" and comments:
            comments, at = comments - 1, at + 2
            continue
        if text[at] == "\n" and re.match(r"[ \t]*#", text[at + 1:]):
            sys.exit(f"check-proved-c: a PAL block in {path} holds a preprocessor directive")
        if not comments:
            depth += {"(": 1, ")": -1}.get(text[at], 0)
        at += 1
        if depth == 0 and not comments:
            return at
    sys.exit(f"check-proved-c: a PAL block in {path} does not close (an unbalanced parenthesis or F* comment)")


GUARD = re.compile(r"\s*#[ \t]*ifndef[ \t]+(\w+)[ \t]*\n[ \t]*#[ \t]*define[ \t]+\1\b")


def without_pal_blocks(text, path="the source"):
    """The text of one configuration, its directives kept, without PAL's top-level blocks (`_include_pulse(Module,
    ...)`, `_let(...)`): they hold F* or Pulse, not C.

    A block is recognised only where a declaration begins: outside braces and parentheses, after the start of the file,
    a `;`, a `}` or another block. A directive changes nothing, so a C function named like one (`int _type(int x)`,
    with or without a conditional between the type and the name) stays. A block inside a conditional, the include
    guard apart, is refused: another configuration could read it, or what surrounds it, otherwise."""
    # Only the full token walk can locate declaration boundaries. Most views have no possible block at all.
    if not PAL_OPEN.search(text):
        return text
    kept, position, braces, parens, boundary = [], 0, 0, 0, True
    opened = []  # for every open conditional, whether it counts: the include guard, first in the file, does not
    guard = GUARD.match(text)
    tokens = TOP_LEVEL_TOKEN.finditer(text)
    for token in tokens:
        if token.start() < position:
            continue
        word = token[0]
        if word.lstrip().startswith("#"):
            directive = (DIRECTIVE.match(word) or [0, ""])[1]
            if directive in ("if", "ifdef", "ifndef"):
                opened.append(not (guard and token.start() < guard.end()))
            elif directive == "endif" and opened:
                opened.pop()
            continue
        if boundary and braces == 0 and parens == 0 and (opening := PAL_OPEN.match(text, token.start())):
            if any(opened):
                sys.exit(f"check-proved-c: a PAL block in {path} is inside a preprocessor conditional")
            named = re.compile(r"\s*([A-Za-z_][\w.]*)").match(text, opening.end())
            if word == "_include_pulse" and named and GENERATED_MODULE.fullmatch(named[1]):
                sys.exit(f"check-proved-c: {path} writes a module named like one PAL generates: {named[1]}")
            kept.append(text[position:token.start()])
            position = pal_block_end(text, opening.end() - 1, path, word == "_include_pulse")
            boundary = True
            continue
        braces += {"{": 1, "}": -1}.get(word, 0)
        parens += {"(": 1, ")": -1}.get(word, 0)
        boundary = braces == 0 and parens == 0 and word in (";", "}")
    kept.append(text[position:])
    return " ".join(kept)


def conditionals(text):
    """The directives, and for the start of every branch its place in its conditional: (conditional, index, outer branch)."""
    directives = [(m.start(), m.end(), (DIRECTIVE.match(m[0]) or [0, ""])[1]) for m in LINE.finditer(text)]
    places, sizes, stack = {}, {}, []
    for start, _, word in directives:
        if word in ("if", "ifdef", "ifndef"):
            places[start] = (start, 0, stack[-1] if stack else None)
            sizes[start] = 1
            stack.append(start)
        elif word in ("elif", "else") and stack:
            group, index, outer = places[stack.pop()]
            places[start] = (group, index + 1, outer)
            sizes[group] += 1
            stack.append(start)
        elif word == "endif" and stack:
            stack.pop()
    return directives, places, sizes


def branch(text, chosen, inner=None, *, layout=None):
    """The text with one branch of every conditional (the last one when there are fewer): braces match. The directives
    stay, each on its own line. `inner` is the start of a branch to keep, whatever its place and those of the branches
    around it."""
    directives, places, sizes = layout if layout is not None else conditionals(text)
    wanted = {}
    while inner is not None:
        group, index, inner = places[inner]
        wanted[group] = index
    kept, stack, position = [], [], 0
    for start, end, word in directives:
        # The text before a directive ends with a newline; dropped, it leaves one, so each directive keeps its line.
        kept.append(text[position:start] if all(stack) else "\n")
        kept.append(text[start:end])
        position = end
        if word in ("if", "ifdef", "ifndef", "elif", "else") and start in places:
            group, index, _ = places[start]
            if group != start:
                stack.pop()
            stack.append(index == wanted.get(group, min(chosen, sizes[group] - 1)))
        elif word == "endif" and stack:
            stack.pop()
    kept.append(text[position:])
    return "".join(kept)


def functions(source, path="the source", spans=None):
    """The names of the functions that a C file defines, in order, in any branch of its conditionals. With `spans`,
    also the bodies of each, from every branch (see definitions)."""
    text = re.sub(COMMENTS, " ", source, flags=re.S)
    layout = conditionals(text)
    places = layout[1]
    views = [(chosen, None) for chosen in range(1 + max((index for _, index, _ in places.values()), default=0))]
    views += [(index, start) for start, (_, index, outer) in places.items() if outer is not None]
    found, seen = [], {}
    for view in views:
        selected = branch(text, *view, layout=layout)
        # A nested branch may select exactly the same text as an earlier view. Preserve the order and multiplicity
        # of its bodies, including multiple definitions of one name in a view.
        if selected in seen:
            for name, bodies in seen[selected].items():
                spans[name].extend(bodies)
            continue
        code = LINE.sub("", without_pal_blocks(selected, path))
        names = definitions(code, path, spans)
        found += [name for name in names if name not in found]
        seen[selected] = {} if spans is None else {name: spans[name][-n:] for name, n in Counter(names).items()}
    return found


def definitions(text, path, spans=None):
    """The names of the functions `text` defines. With `spans`, also each body's text: spans[name] gets it appended."""
    braces = parens = groups = 0  # groups: the parentheses opened so far at the top of this definition
    name, candidate, found, assigned, previous, opened = None, None, [], False, "", None
    for token in re.finditer(r"[A-Za-z_]\w*|[{}();=*]", text):
        word = token[0]
        if word == "{":
            if braces == 0 and parens == 0 and name and not assigned:
                found.append(name)
                opened = (name, token.start())
            braces += 1
        elif word == "}":
            braces -= 1
            if braces < 0:
                sys.exit(f"check-proved-c: the braces of {path} do not match")
            if braces == 0 and opened and spans is not None:
                spans.setdefault(opened[0], []).append(text[opened[1]:token.end()])
            if braces == 0:
                opened = None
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


def defined(bodies=None):
    """Find every definition. Keep each view's body for the two exception checks in this run."""
    files = subprocess.check_output(["git", "ls-files", "-co", "--exclude-standard", "native", "tools"], cwd=ROOT, text=True)
    return {(path, name) for path in files.splitlines()
            if path.endswith((".c", ".h", ".inc")) and "/generated/" not in path and (ROOT / path).is_file()
            for name in functions((ROOT / path).read_text(errors="replace"), path,
                                  bodies.setdefault(path, {}) if bodies is not None else None)}


def included(path, by_name=None):
    """The names of the headers that a file includes, directly or not. Share the Git listing across roots in a check."""
    if by_name is None:
        by_name = {}
    if not by_name:
        files = subprocess.check_output(["git", "ls-files", "-co", "--exclude-standard", "*.h"], cwd=ROOT, text=True)
        for header in files.split():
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
    found, headers, by_name = set(), {}, {}
    text = re.sub(r"(?m)(^|[ \t])#.*$", "", (ROOT / REGISTRY).read_text().replace("\\\n", " "))
    for path, names in re.findall(r'^verify_kernel "[^"]*" "([^"]+)"([^\n]*)', text, re.M):
        if not path.startswith(("native/", "tools/")):
            continue
        for name in names.split():
            if (path, name) in all_functions:
                found.add((path, name))
                continue
            if path not in headers:
                headers[path] = included(path, by_name)
            places = {(header, name) for header in headers[path]} & all_functions
            if not places:
                sys.exit(f"check-proved-c: registered for PAL but not found: {path}: {name}")
            found |= places
    return found


def read_legacy(text):
    return {tuple(line.split("\t")) for line in text.splitlines() if line and not line.startswith("#")}


def legacy_before(listing=None):
    """The list (the legacy list unless `listing` names another) where this branch left main, or before the last commit
    on main itself. None when there was no list yet."""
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
    shown = git("show", f"{commit}:{listing or LEGACY}")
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


# An excused function may keep at most this many branches (if, switch, while, for, ?:) of its own without calling a proved
# function: a NULL check after an allocation, a loop that frees. More means it decides something, and the rule is that
# its decisions move into proved kernels first; then it calls them.
GLUE_BRANCHES = 3
BRANCH = re.compile(r"\b(?:if|switch|while|for)\b|\?")


def exception_bodies(exceptions):
    """Collect the same views when running an exception check on its own."""
    bodies = {}
    for path in {path for path, _ in exceptions}:
        functions((ROOT / path).read_text(errors="replace"), path, bodies.setdefault(path, {}))
    return bodies


def undelegated(exceptions, contracts, bodies=None):
    """The excused functions that branch more than glue does, call no proved function and no CBMC harness calls, with
    their branch count."""
    proved_names = {name for _, name in contracts}
    # A function that a CBMC harness calls is checked there, for every branch, within the harness's bounds.
    harnessed = set()
    for harness in sorted((ROOT / "verification/cbmc").glob("*.c")):
        harnessed |= set(re.findall(r"\b([A-Za-z_]\w*)\s*\(", re.sub(COMMENTS, " ", harness.read_text(errors="replace"),
                                                                       flags=re.S)))
    if bodies is None:
        bodies = exception_bodies(exceptions)
    found = {}
    for path, name in exceptions:
        # Each branch of the file's conditionals gives a view; a body that is the same in several views counts once,
        # and each different body must pass on its own.
        for body in dict.fromkeys(bodies.get(path, {}).get(name, [])):
            branches = len(BRANCH.findall(body))
            calls = {called for called in re.findall(r"\b([A-Za-z_]\w*)\s*\(", body)} & proved_names
            if branches > GLUE_BRANCHES and not calls and name not in harnessed:
                found[(path, name)] = max(branches, found.get((path, name), 0))
    return found


def listed(title, rows):
    for path, name in sorted(rows):
        print(f"check-proved-c: {title}: {path}: {name}", file=sys.stderr)
    return bool(rows)


def miscategorized(exceptions, bodies=None):
    """Excused functions whose category the code does not bear out: `alloc:` that allocates or frees nothing,
    `syscall:` that calls no system interface, `fnptr:` neither taking a function pointer nor passed as one,
    `variadic:` with no variadic call, `test-hook:` with no test or debug name. A body without a branch passes (it
    decides nothing). A call to another excused function of the
    same category counts (a wrapper). `pal-bug:` and `debt:` are not checked here. Also returns the uncategorized."""
    if bodies is None:
        bodies = exception_bodies(exceptions)
    texts = {}
    category, uncategorized = {}, set()
    for key, reason in exceptions.items():
        match = CATEGORY.match(reason)
        if match:
            category[key] = match[1]
        else:
            uncategorized.add(key)
    by_category = {}
    for (path, name), kind in category.items():
        by_category.setdefault(kind, set()).add(name)

    def evident(path, name, kind):
        views = bodies[path].get(name, [])
        if not any(BRANCH.search(body) for body in views):
            return True  # no branch: it decides nothing, whatever it is called
        if kind == "test-hook":
            return bool(TEST_HOOK.search(name) or TEST_HOOK.search(path))
        if kind in ("fnptr", "variadic"):
            if path not in texts:
                texts[path] = re.sub(COMMENTS, " ", (ROOT / path).read_text(errors="replace"), flags=re.S)
            text = texts[path]
            params = re.findall(rf"\b{re.escape(name)}\s*\(([^;{{]*?)\)\s*\{{", text)
        wrappers = by_category.get(kind, set()) - {name}

        def calls(body):
            return set(re.findall(r"\b([A-Za-z_]\w*)\s*\(", body))

        if kind == "fnptr":
            as_value = re.search(rf"[,(=]\s*&?\s*{re.escape(name)}\b(?!\s*\()", text)
            # The last identifier of each parameter is its name; a body that calls one calls through a pointer.
            param_names = {
                found[-1] for p in params for piece in p.split(",") if (found := re.findall(r"[A-Za-z_]\w*", piece))}
            return bool(as_value or any("(*" in p.replace(" ", "") or "void*" in p.replace(" ", "") for p in params)
                        or any(re.search(r"(?:->|\.)\s*\w+\s*\(", body) or calls(body) & param_names
                               for body in views))
        if kind == "variadic":
            return (any("..." in p for p in params)
                    or any(VARIADIC.search(body) or calls(body) & wrappers for body in views))
        pattern = ALLOC_CALL if kind == "alloc" else SYSCALL_CALL
        return any(pattern.search(body) or calls(body) & wrappers for body in views)

    wrong = {key: kind for key, kind in category.items()
             if kind in ("alloc", "syscall", "fnptr", "variadic", "test-hook") and bodies[key[0]].get(key[1])
             and not evident(key[0], key[1], kind)}
    return wrong, uncategorized


def contract_of(text, name):
    """The text between a function's closing parenthesis and its body or ';', for the declaration that carries
    _ensures if one does, else the definition."""
    found = None
    for match in re.finditer(rf"\b{re.escape(name)}\s*\(", text):
        depth, at = 0, match.end() - 1
        while at < len(text):
            depth += {"(": 1, ")": -1}.get(text[at], 0)
            if depth == 0:
                break
            at += 1
        rest = text[at + 1:]
        stop = re.search(r"[{;]", rest)
        if not stop:
            continue
        head = rest[:stop.start()]
        if "_ensures" in head:
            return head
        if rest[stop.start()] == "{" or "_requires" in head:
            found = head
    return found or ""


DETACHED = re.compile(r"[;{}]\s*(_(?:ensures|requires|preserves|decreases|invariant))\s*\(")


def detached():
    """Contract clauses that follow a `;`, `{` or `}`, so that they belong to no function and no loop: C expands them to
    nothing and PAL drops them without a word, while the proof still passes for the contract without them."""
    files = subprocess.check_output(["git", "ls-files", "-co", "--exclude-standard", "native", "tools"], cwd=ROOT, text=True)
    for path in files.splitlines():
        if not path.endswith((".c", ".h", ".inc")) or "/generated/" in path or not (ROOT / path).is_file():
            continue
        # Keep the line count: a comment or a directive becomes its own newlines.
        blank = lambda match: " " + "\n" * match[0].count("\n")
        text = re.sub(COMMENTS, blank, (ROOT / path).read_text(errors="replace"), flags=re.S)
        text = LINE.sub(blank, text)
        for match in DETACHED.finditer(text):
            yield path, text.count("\n", 0, match.start(1)) + 1, match[1]


def clauses(head, keyword):
    """The argument of each `keyword(...)` in a contract."""
    out = []
    for match in re.finditer(rf"\b{keyword}\s*\(", head):
        depth, at = 0, match.end() - 1
        while at < len(head):
            depth += {"(": 1, ")": -1}.get(head[at], 0)
            if depth == 0:
                break
            at += 1
        out.append(head[match.end():at])
    return out


def weak(contracts):
    """Registered kernels whose proof says nothing a caller can rely on: no _ensures, only `true`/`x == x`, only a
    bound of the result by a constant, or a _requires that is false. Memory safety alone is not counted as proved."""
    texts, headers, by_name = {}, {}, {}

    def text(path):
        if path not in texts:
            texts[path] = re.sub(COMMENTS, " ", (ROOT / path).read_text(errors="replace"), flags=re.S)
        return texts[path]

    for path, name in contracts:
        head = contract_of(text(path), name)
        if "_ensures" not in head:
            # The contract may sit on the declaration in a header that the file includes.
            if path not in headers:
                headers[path] = sorted(included(path, by_name))
            for header in headers[path]:
                if "_ensures" in (other := contract_of(text(header), name)):
                    head = other
                    break
        ensures = clauses(head, "_ensures")
        if (not ensures or all(TRIVIAL.fullmatch(e) or TYPE_BOUND.fullmatch(e) for e in ensures)
                or any(re.fullmatch(r"\s*\(?\s*(?:false|0)\s*\)?\s*", r) for r in clauses(head, "_requires"))):
            yield path, name


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--prune", action="store_true", help="take out of the legacy list what is proved or gone")
    args = parser.parse_args()
    bodies = {}
    all_functions, exceptions = defined(bodies), read_exceptions()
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
    branching = set(undelegated(exceptions.keys() & open_functions, contracts, bodies))
    allowed = read_legacy((ROOT / BRANCHING).read_text()) if (ROOT / BRANCHING).is_file() else set()
    if args.prune:
        header = [line for line in (ROOT / BRANCHING).read_text().splitlines() if line.startswith("#")]
        allowed &= branching
        (ROOT / BRANCHING).write_text("\n".join(header + ["\t".join(row) for row in sorted(allowed)]) + "\n")
    failed |= listed(f"excused, branches more than {GLUE_BRANCHES} times, calls no proved function and no CBMC harness "
                     "calls it (extract its decisions into a proved kernel first)", branching - allowed)
    failed |= listed(f"left {BRANCHING}, run with --prune", allowed - branching)
    branching_before = legacy_before(BRANCHING)
    failed |= branching_before is not None and listed(f"added to {BRANCHING}, which only shrinks",
                                                      allowed - branching_before)
    wrong, uncategorized = miscategorized({key: reason for key, reason in exceptions.items() if key in open_functions},
                                         bodies)
    for (path, name), kind in sorted(wrong.items()):
        print(f"check-proved-c: excused as `{kind}:`, but its code shows no {kind} (move its decisions into a proved "
              f"kernel, or name the real obstacle): {path}: {name}", file=sys.stderr)
    failed |= bool(wrong)
    uncategorized_allowed = (read_legacy((ROOT / UNCATEGORIZED).read_text()) if (ROOT / UNCATEGORIZED).is_file()
                             else set())
    if args.prune and (ROOT / UNCATEGORIZED).is_file():
        header = [line for line in (ROOT / UNCATEGORIZED).read_text().splitlines() if line.startswith("#")]
        uncategorized_allowed &= uncategorized
        (ROOT / UNCATEGORIZED).write_text("\n".join(header + ["\t".join(row) for row in sorted(uncategorized_allowed)])
                                          + "\n")
    failed |= listed("excused without a category: start the reason with syscall:, alloc:, fnptr:, variadic:, "
                     "test-hook:, pal-bug: (PAL tried, first error quoted) or debt: <obstacle>",
                     uncategorized - uncategorized_allowed)
    failed |= listed(f"left {UNCATEGORIZED}, run with --prune", uncategorized_allowed - uncategorized)
    uncategorized_before = legacy_before(UNCATEGORIZED)
    failed |= uncategorized_before is not None and listed(f"added to {UNCATEGORIZED}, which only shrinks",
                                                          uncategorized_allowed - uncategorized_before)
    for path, line, clause in detached():
        print(f"check-proved-c: {path}:{line}: this {clause} follows a `;`, `{{` or `}}`, so it belongs to no function or "
              "loop and PAL ignores it (remove the stray `;` before it)", file=sys.stderr)
        failed = True
    weak_now = set(weak(contracts))
    weak_allowed = read_legacy((ROOT / WEAK).read_text()) if (ROOT / WEAK).is_file() else set()
    if args.prune:
        header = [line for line in (ROOT / WEAK).read_text().splitlines() if line.startswith("#")]
        weak_allowed &= weak_now
        (ROOT / WEAK).write_text("\n".join(header + ["\t".join(row) for row in sorted(weak_allowed)]) + "\n")
    failed |= listed("registered for PAL, but the contract promises the caller nothing (no _ensures, only true or "
                     "x == x, only a constant bound on the result, or _requires false); state what the result means",
                     weak_now - weak_allowed)
    failed |= listed(f"left {WEAK}, run with --prune", weak_allowed - weak_now)
    weak_before = legacy_before(WEAK)
    failed |= weak_before is not None and listed(f"added to {WEAK}, which only shrinks", weak_allowed - weak_before)
    failed |= before is not None and listed("added to the legacy list, which only shrinks", legacy - before)
    if failed:
        sys.exit(1)
    per_part = Counter(path.rsplit("/", 1)[0] for path, _ in legacy)
    kinds = Counter((CATEGORY.match(reason) or [None, "uncategorized"])[1] for reason in exceptions.values())
    print(f"check-proved-c: excused by category: {', '.join(f'{k} {v}' for k, v in kinds.most_common())}")
    print(f"check-proved-c: {len(all_functions)} functions, {len(contracts)} with contracts, "
          f"{len(exceptions)} excepted, {len(legacy)} legacy ({', '.join(f'{k} {v}' for k, v in per_part.most_common(4))}, ...)")


if __name__ == "__main__":
    main()
