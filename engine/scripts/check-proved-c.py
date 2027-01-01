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
import os
from pathlib import Path
import posixpath
import re
import shlex
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = "scripts/verify-pal.sh"
EXCEPTIONS = "verification/unproved-c.tsv"
LEGACY = "verification/unproved-c-legacy.txt"
# Excused functions that branch like code that decides, call no proved function and no CBMC harness calls them, from
# before that was checked. Like the legacy list it only shrinks.
BRANCHING = "verification/unproved-c-branching.txt"
# The excused functions with at least LARGE_BRANCHES branches, each with the most branches it may have.
BRANCH_BUDGET = "verification/unproved-branch-budget.tsv"
WEAK = "verification/weak-contracts.txt"
UNCATEGORIZED = "verification/unproved-c-uncategorized.txt"
# An excuse names why PAL cannot hold the function. The first four are checked against the function's own code.
CATEGORY = re.compile(r"\s*(syscall|alloc|fnptr|variadic|test-hook|pal-bug|debt)\s*:")
ALLOC_CALL = re.compile(r"\b(?:malloc|calloc|realloc|reallocf|free|aligned_alloc|posix_memalign|strdup|strndup|"
                        r"\w*_(?:alloc|calloc|realloc|free|release|destroy|reserve|grow|new|drop|dup|clone|own)\w*)\s*\(")
# Allocating APIs whose names do not reveal allocation (and that may be excused under another category such as fnptr).
ALLOC_APIS = {"femu_btree_upsert", "femu_btree_upsert_attached", "femu_btree_remove", "femu_rtdb_text_append"}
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
INCLUDE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*"([^"\n]+)"', re.M)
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
    # Count the route blocks in their enclosing function, including its indirect calls.
    if path == "native/services/femu_auth_dispatch.inc":
        source = re.sub(r'^#include "(femu_auth_dispatch_\w+\.inc)"$',
                        lambda m: (ROOT / path).with_name(m[1]).read_text(), source, flags=re.M)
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
            if braces == 0 and parens == 0 and name and name != "if" and not assigned:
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


PAL_HEADER = "native/runtime/pal.h"
C2PULSE_DIRECTIVE = re.compile(r"^[ \t]*#[ \t]*(?:if|ifdef|ifndef|elif)\b(?:(?:[^\n]*\\\r?\n)*[^\n]*)", re.M)
# Registered kernels whose bodies still contain a C2PULSE conditional. Each entry states why the two branches exist.
# This allowlist only shrinks: remove an entry once its C2PULSE conditional is moved out of the kernel body.
C2PULSE_BODY_ALLOWLIST = {
    ("native/base/femu_arena.h", "femu_align_up_u64"): "bitwise fast path proved equivalent to modulo spec in Z3 (verify_arena_align_equiv.smt2)",
    ("native/base/femu_bytes_decide.h", "femu_bytes_has_control"): "SIMD fast path guarded by !defined(C2PULSE), proved equal in PulseEquiv (verification/pequiv.json)",
    ("native/base/femu_utf8.c", "femu_utf8_validate"): "SIMD fast path guarded by !defined(C2PULSE)",
    ("native/base/femu_utf8.c", "femu_utf8_count_utf16_units"): "SIMD fast path guarded by !defined(C2PULSE)",
    ("native/wire/femu_wire.c", "femu_wire_has_strict_ctl"): "SIMD fast path guarded by !defined(C2PULSE), proved equal in PulseEquiv (verification/pequiv.json)",
    ("native/wire/femu_wire.c", "femu_wire_has_header_ctl"): "SIMD fast path guarded by !defined(C2PULSE), proved equal in PulseEquiv (verification/pequiv.json)",
    ("native/functions/femu_eventarc_segments.h", "femu_ea_find_byte"): "memchr fast path guarded by !defined(C2PULSE) && !defined(FEMU_SCALAR_SCANS)",
    ("native/functions/femu_fn_database.h", "fn_database_star"): "SIMD fast path guarded by !defined(C2PULSE) && !defined(FEMU_SCALAR_SCANS)",
    ("native/functions/femu_fn_database.h", "fn_database_tail"): "SIMD fast path guarded by !defined(C2PULSE) && !defined(FEMU_SCALAR_SCANS)",
    ("native/json/femu_json.c", "scan_json_plain_run"): "SIMD fast path guarded by !defined(C2PULSE)",
    ("native/pubsub/femu_ps_core_rules.h", "femu_ps_project_shape"): "SIMD fast path guarded by !defined(C2PULSE) && !defined(FEMU_SCALAR_SCANS)",
    ("native/pubsub/femu_ps_core_rules.h", "femu_ps_core_find"): "SIMD fast path guarded by !defined(C2PULSE) && !defined(FEMU_SCALAR_SCANS)",
    ("native/pubsub/femu_ps_core_rules.h", "femu_ps_name_split_at"): "SIMD fast path guarded by !defined(C2PULSE) && !defined(FEMU_SCALAR_SCANS)",
    ("native/services/femu_appcheck_text_out.h", "femu_appcheck_hex"): "unused-parameter silencer (void)out_len under !C2PULSE",
    ("native/services/femu_auth_name_scan.h", "femu_auth_key_text"): "unused-parameter silencer under !C2PULSE",
    ("native/services/femu_auth_name_scan.h", "femu_auth_wipe"): "unused-parameter silencer (void)cap under !C2PULSE",
    ("native/services/femu_auth_oidc_text.h", "femu_oidc_attribute"): "unused-parameter silencer under !C2PULSE",
    ("native/services/femu_auth_quota_rules.h", "femu_auth_quota_compact"): "unused-parameter silencer under !C2PULSE",
    ("native/services/femu_auth_quota_rules.h", "femu_auth_quota_scan"): "unused-parameter silencer under !C2PULSE",
    ("native/services/femu_auth_shape_scan.h", "femu_auth_ascii_upper_copy"): "unused-parameter silencer under !C2PULSE",
    ("native/services/femu_auth_tenant.c", "femu_auth_tenant_debug_fail_history_write"): "test-only debug hook guarded by FEMU_TEST_ALLOC_COUNTERS || C2PULSE (no #else split)",
    ("native/services/femu_auth_text_out.h", "femu_auth_owner_prefix_text"): "unused-parameter silencer under !C2PULSE",
    ("native/services/femu_auth_text_out.h", "femu_auth_uuid4_text"): "unused-parameter silencer under !C2PULSE",
    ("native/services/femu_auth_text_out.h", "femu_auth_base62_id"): "unused-parameter silencer under !C2PULSE",
    ("native/services/femu_auth_widget_query.h", "femu_auth_widget_decode"): "unused-parameter silencer under !C2PULSE",
}
NOT_MACRO_FN = NOT_A_NAME | {"if", "else", "for", "while", "switch", "do", "return", "sizeof", "_Alignof", "alignof", "typeof", "__typeof__"}
MACRO_DEF = re.compile(r"^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)(?:\([^)]*\)[ \t]*|[ \t]+)((?:[^\n]*\\\r?\n)*[^\n]*)", re.M)
MACRO_FN_SIG = re.compile(r"([A-Za-z_#][\w#]*)\s*\([^;{}]*\)\s*(?:_[a-z_]+\s*\([^;{}]*\)\s*)*\{")
SHELL_OPEN = re.compile(r"^(?:if|case|for|while|until)\b")
SHELL_CLOSE = re.compile(r"^(?:fi|esac|done)\b")


def include_dirs_from_registry(text=None):
    """Extract -I<dir> include directories from scripts/verify-pal.sh in declaration order."""
    if text is None:
        registry = ROOT / REGISTRY
        if not registry.is_file():
            return []
        text = registry.read_text(errors="replace")
    dirs = []
    for line in text.replace("\\\n", " ").splitlines():
        clean = re.sub(r"(^|[ \t])#.*$", "", line).strip()
        if clean.startswith("INC="):
            for match in re.finditer(r"-I([^\s\"']+)", clean):
                if match[1] not in dirs:
                    dirs.append(match[1])
    return dirs


def included(path, by_name=None, include_dirs=None):
    """Resolve the headers a file includes directly or transitively using include-path order.

    A relative include resolves against the including file's directory first, then the registry's -I paths in order.
    If multiple headers match the same include path across -I directories, or an unqualified include cannot be
    resolved uniquely and matches multiple repository headers, fail rather than guessing which one PAL translates."""
    if by_name is None:
        by_name = {}
    if include_dirs is None:
        include_dirs = include_dirs_from_registry()
    if not by_name:
        files = subprocess.check_output(["git", "ls-files", "-co", "--exclude-standard", "*.h"], cwd=ROOT, text=True)
        for header in files.split():
            by_name.setdefault(Path(header).name, []).append(header)
    all_headers = {h for hs in by_name.values() for h in hs}
    seen, waiting = set(), [path]
    while waiting:
        current = waiting.pop()
        file = ROOT / current
        if not file.is_file():
            continue
        cur_dir = posixpath.dirname(current)
        for inc_path in INCLUDE.findall(file.read_text(errors="replace")):
            resolved = None
            rel = posixpath.normpath(posixpath.join(cur_dir, inc_path)) if cur_dir else posixpath.normpath(inc_path)
            if rel in all_headers:
                resolved = rel
            else:
                hits = []
                for inc_dir in include_dirs:
                    cand = posixpath.normpath(posixpath.join(inc_dir, inc_path))
                    if cand in all_headers and cand not in hits:
                        hits.append(cand)
                if len(hits) > 1:
                    sys.exit(f"check-proved-c: ambiguous header include \"{inc_path}\" in {current}: matches {', '.join(hits)}")
                if len(hits) == 1:
                    resolved = hits[0]
                elif "/" not in inc_path:
                    cands = by_name.get(inc_path, [])
                    if len(cands) > 1:
                        sys.exit(f"check-proved-c: ambiguous header include \"{inc_path}\" in {current}: matches {', '.join(cands)}")
                    if len(cands) == 1:
                        resolved = cands[0]
            if resolved and resolved not in seen:
                seen.add(resolved)
                waiting.append(resolved)
    return seen


def registry_entries(kernels_tsv=None):
    """Parse unconditional verify_kernel registrations from scripts/verify-pal.sh.

    Rejects any verify_kernel call inside a shell conditional/loop/case/block, guarded by &&/||/;, or outside the
    femu-registry-begin .. femu-registry-end markers when those markers are present. When `kernels_tsv` is given,
    cross-checks that the runtime list emitted by verify-pal.sh matches the registry exactly."""
    raw = (ROOT / REGISTRY).read_text().replace("\\\n", " ")
    lines = raw.splitlines()
    has_markers = any(line.strip().startswith("# femu-registry-begin") for line in lines)
    in_registry = not has_markers
    shell_depth = 0
    brace_depth = 0
    entries = []
    seen_labels = set()
    for lineno, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith("# femu-registry-begin"):
            in_registry = True
            continue
        if stripped.startswith("# femu-registry-end"):
            in_registry = False
            continue
        clean = re.sub(r"(^|[ \t])#.*$", "", line).strip()
        if not clean:
            continue
        # Skip the function definition itself.
        unquoted = re.sub(r"'[^']*'|\"(?:\\.|[^\"\\])*\"", "", clean)
        if re.match(r"^verify_kernel\s*\(\s*\)", clean):
            brace_depth += unquoted.count("{") - unquoted.count("}")
            continue
        if brace_depth > 0:
            brace_depth += unquoted.count("{") - unquoted.count("}")
            if "verify_kernel" in clean and re.search(r"\bverify_kernel\s+\"", clean):
                sys.exit(f"check-proved-c: {REGISTRY}:{lineno}: verify_kernel inside a shell block or function")
            continue
        if "verify_kernel" in clean and re.search(r"\bverify_kernel\s+\"", clean):
            if not in_registry:
                sys.exit(f"check-proved-c: {REGISTRY}:{lineno}: verify_kernel outside femu-registry-begin/end")
            if shell_depth > 0:
                sys.exit(f"check-proved-c: {REGISTRY}:{lineno}: verify_kernel inside a shell conditional or loop")
            if not re.match(r'^verify_kernel "([^"]+)" "([^"]+)"([^\n;&|]*)$', clean):
                sys.exit(f"check-proved-c: {REGISTRY}:{lineno}: guarded or compound verify_kernel line: {clean}")
            match = re.match(r'^verify_kernel "([^"]+)" "([^"]+)"([^\n]*)$', clean)
            label, path, names = match[1], match[2], match[3].split()
            if label in seen_labels:
                sys.exit(f"check-proved-c: duplicate PAL label in {REGISTRY}: {label}")
            seen_labels.add(label)
            entries.append((label, path, names))
            continue
        # Track shell control-flow nesting across non-comment statements.
        for part in unquoted.split(";"):
            tok = part.strip()
            if not tok:
                continue
            if SHELL_CLOSE.match(tok):
                shell_depth = max(0, shell_depth - 1)
            elif SHELL_OPEN.match(tok):
                shell_depth += 1
            elif tok.endswith("{") or tok == "{":
                brace_depth += 1
            elif tok.startswith("}"):
                brace_depth = max(0, brace_depth - 1)
    if kernels_tsv is not None:
        tsv_entries = []
        for lineno, line in enumerate(Path(kernels_tsv).read_text().splitlines(), 1):
            if not line.strip():
                continue
            parts = line.split("\t")
            if len(parts) != 3:
                sys.exit(f"check-proved-c: {kernels_tsv}:{lineno}: expected 3 tab-separated columns")
            tsv_entries.append((parts[0], parts[1], parts[2].split()))
        reg_map = {(lbl, p): set(fns) for lbl, p, fns in entries}
        tsv_map = {(lbl, p): set(fns) for lbl, p, fns in tsv_entries}
        if reg_map != tsv_map:
            only_reg = sorted(set(reg_map) - set(tsv_map))
            only_tsv = sorted(set(tsv_map) - set(reg_map))
            diff_fns = sorted(k for k in set(reg_map) & set(tsv_map) if reg_map[k] != tsv_map[k])
            details = []
            if only_reg:
                details.append(f"missing from kernels.tsv: {only_reg[:5]}")
            if only_tsv:
                details.append(f"extra in kernels.tsv: {only_tsv[:5]}")
            if diff_fns:
                details.append(f"function mismatch: {diff_fns[:5]}")
            sys.exit(f"check-proved-c: {REGISTRY} does not match {kernels_tsv}: {'; '.join(details)}")
    return entries


def proved(all_functions, kernels_tsv=None):
    """What the registry names. A kernel registered with a .c file may lie in a header that the file includes."""
    found, headers, by_name = set(), {}, {}
    inc_dirs = include_dirs_from_registry()
    for _, path, names in registry_entries(kernels_tsv=kernels_tsv):
        if not path.startswith(("native/", "tools/")):
            continue
        for name in names:
            if (path, name) in all_functions:
                found.add((path, name))
                continue
            if path not in headers:
                headers[path] = included(path, by_name, include_dirs=inc_dirs)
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
    shown = git("show", f"{commit}:./{listing or LEGACY}")
    return None if shown.returncode else read_legacy(shown.stdout)


def read_exceptions():
    rows = {}
    for number, line in enumerate((ROOT / EXCEPTIONS).read_text().splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        path, names, reason = (line.split("\t") + ["", ""])[:3]
        if len(reason.strip()) < 20:
            sys.exit(f"{EXCEPTIONS}:{number}: say why there is no contract and what checks the function instead")
        for name in names.split():
            key = (path, name)
            if key in rows:
                sys.exit(f"{EXCEPTIONS}:{number}: duplicate exception entry: {path}: {name}")
            rows[key] = reason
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


def harness_code(source, flags):
    """Use the executed branch and include specialized harnesses, keeping native implementations out of the roots."""
    code = (ROOT / source).read_text()
    if not re.search(r'^\s*#\s*(?:if|include\s*"[^"/]+\.c")', code, re.M):
        return code
    compiler = os.environ.get("CC_PRE") or ("/usr/bin/clang" if Path("/usr/bin/clang").exists() else "cc")
    expanded = subprocess.check_output([compiler, "-E", "-D__CPROVER__", *shlex.split(flags), source],
                                       cwd=ROOT, text=True)
    keep = False
    lines = []
    for line in expanded.splitlines():
        if line.startswith("#"):
            if marker := re.match(r'#\s*\d+ "([^"]+)"', line):
                keep = posixpath.normpath(marker[1]).startswith("verification/cbmc/")
        elif keep:
            lines.append(line)
    return "\n".join(lines)


def harness_calls():
    """Follow direct calls through local helpers, starting only at the executed entry points."""
    registry = subprocess.check_output(["sh", "scripts/verify-cbmc.sh", "--list-inputs"], cwd=ROOT, text=True)
    roots = {}
    for row in registry.splitlines():
        source, entry, flags, _ = row.split("\t")
        roots.setdefault((source, flags), set()).add(entry)
    harnessed = set()
    for (source, flags), pending in roots.items():
        local = {}
        functions(harness_code(source, flags), source, local)
        seen = set()
        while pending:
            name = pending.pop()
            seen.add(name)
            for body in local.get(name, ()):
                calls = set(re.findall(r"\b([A-Za-z_]\w*)\s*\(", body))
                harnessed.update(calls - local.keys())
                pending.update((calls & local.keys()) - seen)
    return harnessed


def undelegated(exceptions, contracts, bodies=None):
    """The excused functions that branch more than glue does, call no proved function and no CBMC harness calls, with
    their branch count."""
    proved_names = {name for _, name in contracts}
    harnessed = harness_calls()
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


# An excused function this large needs a budget, which only shrinks. A `case` label is a branch here as well, so that a
# switch cannot take new cases unseen.
LARGE_BRANCHES = 40
COUNTED_BRANCH = re.compile(BRANCH.pattern + r"|\bcase\b")


def large_exceptions(exceptions, bodies=None):
    """The branch count of every excused function with at least LARGE_BRANCHES of them. A function with a different body
    in several branches of the file's conditionals counts as its largest."""
    if bodies is None:
        bodies = exception_bodies(exceptions)
    counts = {}
    for path, name in exceptions:
        views = dict.fromkeys(bodies.get(path, {}).get(name, []))
        branches = max((len(COUNTED_BRANCH.findall(body)) for body in views), default=0)
        if branches >= LARGE_BRANCHES:
            counts[(path, name)] = branches
    return counts


def read_budget(rows):
    """The branch budgets, from the rows of BRANCH_BUDGET."""
    budget = {}
    for row in sorted(rows):
        if len(row) != 3 or not re.fullmatch(r"[1-9][0-9]*", row[2]) or int(row[2]) < LARGE_BRANCHES:
            sys.exit(f"check-proved-c: {BRANCH_BUDGET}: expected a path, a function and a count of at least "
                     f"{LARGE_BRANCHES}: {' '.join(row)}")
        if row[:2] in budget:
            sys.exit(f"check-proved-c: {BRANCH_BUDGET}: duplicate entry: {row[0]}: {row[1]}")
        budget[row[:2]] = int(row[2])
    return budget


def over_budget(counts, budget, before):
    """What breaks the branch budget: a large function without one, a function beyond it, a budget that is no longer
    exact, and a budget that is new or higher than `before` (None when there was no list yet)."""
    for key, count in sorted(counts.items()):
        if key not in budget:
            yield key, (f"excused with {count} branches; {LARGE_BRANCHES} or more need a proof, or a split into proved "
                        "kernels")
        elif count > budget[key]:
            yield key, f"excused and grew from {budget[key]} to {count} branches (put the new decision in a proved kernel)"
        elif count < budget[key]:
            yield key, f"has {count} branches, fewer than the {budget[key]} in {BRANCH_BUDGET}, run with --prune"
    for key in sorted(budget.keys() - counts.keys()):
        yield key, f"left {BRANCH_BUDGET}, run with --prune"
    for key, count in sorted(budget.items() if before is not None else ()):
        if count > before.get(key, 0):
            yield key, f"added to {BRANCH_BUDGET} or raised in it, which only shrinks"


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
        if kind == "alloc":
            wrappers |= ALLOC_APIS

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
PROHIBITED_MEM = re.compile(r"\b(memcpy|memmove)\s*\(")
TRAILING_CONJ = re.compile(r"/\\[ \t]*$", re.M)


def prohibited_mem_calls(contracts, bodies):
    """Registered PAL kernels calling memcpy/memmove directly: translation may pass, but prove-kernel fails because
    no registered kernel proves memcpy/memmove. Use a proved byte copy loop instead."""
    for path, name in sorted(contracts):
        for body in bodies.get(path, {}).get(name, []):
            match = PROHIBITED_MEM.search(body)
            if match:
                yield path, name, match[1]
                break


def trailing_conjunctions():
    """`_include_pulse(...)` blocks with `/\\` at end of line: the C preprocessor consumes the trailing backslash as
    line continuation, silently turning logical conjunction into division."""
    files = subprocess.check_output(["git", "ls-files", "-co", "--exclude-standard", "native", "tools"], cwd=ROOT, text=True)
    for path in files.splitlines():
        if not path.endswith((".c", ".h", ".inc")) or "/generated/" in path or not (ROOT / path).is_file():
            continue
        text = (ROOT / path).read_text(errors="replace")
        if "_include_pulse" not in text:
            continue
        for match in re.finditer(r"\b_include_pulse\s*\(", text):
            end = pal_block_end(text, match.end() - 1, path, True)
            block = text[match.start():end]
            hit = TRAILING_CONJ.search(block)
            if hit:
                yield path, text.count("\n", 0, match.start() + hit.start()) + 1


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


def _split_macro_hits(contracts, pattern):
    by_file = {}
    for path, name in contracts:
        by_file.setdefault(path, set()).add(name)
    pp_re = re.compile(r"^[ \t]*#[ \t]*(if|ifdef|ifndef|elif|else|endif)\b(?:(?:[^\n]*\\\r?\n)*[^\n]*)", re.M)
    split_macro = re.compile(pattern)
    hits = {}
    for path, target_names in sorted(by_file.items()):
        file = ROOT / path
        if not file.is_file():
            continue
        source = file.read_text(errors="replace")
        if not split_macro.search(source):
            continue
        blank = lambda match: " " + "\n" * match[0].count("\n")
        text = re.sub(COMMENTS, blank, source, flags=re.S)
        c2_lines = []
        enclosing_spans = []
        stack = []
        for m in pp_re.finditer(text):
            kind = m[1]
            ln = text.count("\n", 0, m.start()) + 1
            has_split = bool(split_macro.search(m[0]))
            if kind in ("if", "ifdef", "ifndef"):
                stack.append([ln, has_split])
                if has_split:
                    c2_lines.append(ln)
            elif kind == "elif":
                if stack:
                    stack[-1][1] = stack[-1][1] or has_split
                if has_split:
                    c2_lines.append(ln)
            elif kind == "else":
                pass
            elif kind == "endif":
                if stack:
                    chain_start_ln, was_split = stack.pop()
                    if was_split:
                        enclosing_spans.append((chain_start_ln, ln))
        if not c2_lines:
            continue
        braces = parens = groups = 0
        name = candidate = opened = None
        assigned = False
        previous = ""
        for token in TOP_LEVEL_TOKEN.finditer(text):
            word = token[0]
            if word.lstrip().startswith("#"):
                continue
            if word == "{":
                if braces == 0 and parens == 0 and name and name != "if" and not assigned:
                    opened = (name, text.count("\n", 0, token.start()) + 1)
                braces += 1
            elif word == "}":
                braces -= 1
                if braces == 0 and opened:
                    end_line = text.count("\n", 0, token.start()) + 1
                    fn, start_line = opened
                    if fn in target_names:
                        inside = [ln for ln in c2_lines if start_line <= ln <= end_line]
                        outer = [s for s, e in enclosing_spans if s < start_line and end_line < e]
                        found = sorted(set(inside + outer))
                        if found:
                            hits.setdefault((path, fn), []).extend(found)
                    opened = None
            if braces or word in "{};":
                if not braces:
                    name = candidate = None
                    groups = 0
                    assigned = False
            elif word == "(":
                if name is None and candidate not in NOT_A_NAME and (parens == 0 or (parens == 1 and candidate)):
                    name = candidate
                groups += parens == 0
                parens += 1
            elif word == ")":
                parens -= 1
                candidate = None if parens else candidate
            elif word == "*" and previous == "(" and parens == 1 and groups == 1:
                name = candidate = None
            elif word == "=":
                assigned = assigned or parens == 0
            elif word != "*" and (parens == 0 or name is None):
                candidate = word
            previous = word
    return hits


def c2pulse_in_kernel_bodies(contracts):
    """Find registered kernels whose body or enclosing file-scope conditional splits on C2PULSE."""
    return _split_macro_hits(contracts, r"\bC2PULSE\b")


def scalar_scans_in_kernel_bodies(contracts):
    """Find registered kernels whose body or enclosing conditional splits on FEMU_SCALAR_SCANS."""
    return _split_macro_hits(contracts, r"\bFEMU_SCALAR_SCANS\b")


def simd_split_in_kernel_bodies(contracts):
    """Find registered kernels whose body or enclosing conditional splits on FEMU_SIMD_BACKEND_*."""
    return _split_macro_hits(contracts, r"\bFEMU_SIMD_BACKEND_\w+\b")


def pal_macro_names():
    """Macro names defined in native/runtime/pal.h (excluding `assert`, which pal.h itself overrides under C2PULSE)."""
    pal_file = ROOT / PAL_HEADER
    if not pal_file.is_file():
        return set()
    names = set(re.findall(r"^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)", pal_file.read_text(errors="replace"), re.M))
    names.discard("assert")
    return names


def _source_files():
    files = subprocess.check_output(["git", "ls-files", "-co", "--exclude-standard", "native", "tools"], cwd=ROOT, text=True)
    return [path for path in files.splitlines()
            if path.endswith((".c", ".h", ".inc")) and "/generated/" not in path and (ROOT / path).is_file()]


def pal_macro_overrides(files=None):
    """Detect #undef or #define of any macro defined in native/runtime/pal.h outside pal.h itself."""
    macros = pal_macro_names()
    if not macros:
        return
    if files is None:
        files = _source_files()
    directive_re = re.compile(r"^[ \t]*#[ \t]*(define|undef)[ \t]+([A-Za-z_]\w*)", re.M)
    blank = lambda m: " " + "\n" * m[0].count("\n")
    for path in files:
        if path == PAL_HEADER:
            continue
        text = re.sub(COMMENTS, blank, (ROOT / path).read_text(errors="replace"), flags=re.S)
        for match in directive_re.finditer(text):
            if match[2] in macros:
                yield path, text.count("\n", 0, match.start()) + 1, match[1], match[2]


def macro_defined_functions(files=None):
    """Detect #define macros outside pal.h whose expansion contains a C function definition."""
    if files is None:
        files = _source_files()
    blank = lambda m: " " + "\n" * m[0].count("\n")
    for path in files:
        if path == PAL_HEADER:
            continue
        raw = (ROOT / path).read_text(errors="replace")
        if "{" not in raw or "define" not in raw:
            continue
        text = re.sub(COMMENTS, blank, raw, flags=re.S)
        for match in MACRO_DEF.finditer(text):
            macro_name = match[1]
            body = match[2].replace("\\\n", " ")
            if "{" not in body:
                continue
            for sig in MACRO_FN_SIG.finditer(body):
                fn = sig[1]
                if fn in NOT_MACRO_FN:
                    continue
                before = body[:sig.start()].rstrip()
                if before and (before[-1] in "*)" or re.search(r"[A-Za-z_#][\w#]*$", before)):
                    prev = re.search(r"([A-Za-z_]\w*)$", before)
                    if not prev or prev[1] not in {"return", "else", "do"}:
                        yield path, text.count("\n", 0, match.start()) + 1, macro_name, fn
                        break


def check_preprocessed(path, expected_names, include_dirs=None, defines=None):
    """Cross-check function definitions in a translation unit after `clang -E` against `expected_names`.

    Uses preprocessor line markers to restrict checking to definitions originating from `path` itself (not included
    headers). Returns (only_in_preprocessed, only_in_lint). Catches macro-generated functions and redefined macros
    that a source-level scanner would miss."""
    if include_dirs is None:
        include_dirs = include_dirs_from_registry()
    clang = "/usr/bin/clang" if Path("/usr/bin/clang").is_file() else "clang"
    cmd = [clang, "-E"]
    for inc_dir in include_dirs:
        cmd.extend(["-I", str(ROOT / inc_dir)])
    for define in defines or ():
        cmd.extend(["-D", define])
    target = (ROOT / path).resolve()
    cmd.append(str(ROOT / path))
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    if proc.returncode != 0:
        sys.exit(f"check-proved-c: clang -E failed for {path}: {proc.stderr.strip()}")
    kept = []
    in_target = True
    marker = re.compile(r'^#\s+\d+\s+"([^"]+)"')
    for line in proc.stdout.splitlines():
        m = marker.match(line)
        if m:
            src = m[1]
            in_target = (src == path) or (not src.startswith("<") and (ROOT / src).resolve() == target)
            continue
        if in_target:
            kept.append(line)
    clean = LINE.sub("", re.sub(COMMENTS, " ", "\n".join(kept), flags=re.S))
    pp_names = set(definitions(clean, f"{path} (preprocessed)"))
    expected = set(expected_names)
    return sorted(pp_names - expected), sorted(expected - pp_names)


def weak(contracts):
    """Registered kernels whose proof says nothing a caller can rely on: no _ensures, only `true`/`x == x`, only a
    bound of the result by a constant, or a _requires that is false. Memory safety alone is not counted as proved."""
    texts, headers, by_name = {}, {}, {}
    inc_dirs = include_dirs_from_registry()

    def text(path):
        if path not in texts:
            texts[path] = re.sub(COMMENTS, " ", (ROOT / path).read_text(errors="replace"), flags=re.S)
        return texts[path]

    for path, name in contracts:
        head = contract_of(text(path), name)
        if "_ensures" not in head:
            # The contract may sit on the declaration in a header that the file includes.
            if path not in headers:
                headers[path] = sorted(included(path, by_name, include_dirs=inc_dirs))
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
    parser.add_argument("--kernels-tsv", help="cross-check verify-pal.sh registrations against a runtime kernels.tsv")
    parser.add_argument("--check-preprocessed", action="append", default=[],
                        help="also compare function definitions in this file against clang -E output")
    args = parser.parse_args()
    bodies = {}
    all_functions, exceptions = defined(bodies), read_exceptions()
    contracts = proved(all_functions, kernels_tsv=args.kernels_tsv)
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
    counts = large_exceptions(exceptions.keys() & open_functions, bodies)
    budget = read_budget(read_legacy((ROOT / BRANCH_BUDGET).read_text())) if (ROOT / BRANCH_BUDGET).is_file() else {}
    if args.prune and budget:
        header = [line for line in (ROOT / BRANCH_BUDGET).read_text().splitlines() if line.startswith("#")]
        budget = {key: min(count, counts[key]) for key, count in budget.items() if key in counts}
        (ROOT / BRANCH_BUDGET).write_text("\n".join(header + [f"{path}\t{name}\t{count}" for (path, name), count
                                                              in sorted(budget.items())]) + "\n")
    budget_before = legacy_before(BRANCH_BUDGET)
    previous = None if budget_before is None else read_budget(budget_before)
    # Carry each existing limit across its source move until the comparison base includes the split.
    if previous is not None:
        for old, new, names in (
            ("native/io/femu_server.c", "native/io/femu_server_conn.c", ("drain_http1_requests", "on_conn_readable")),
            ("native/io/femu_server.c", "native/io/femu_server_routes.c", ("handle_control_http1", "handle_firestore_http1")),
            ("native/io/femu_server.c", "native/io/femu_server_h2.c", ("process_h2c_buffer", "try_flush_h2_stream_response")),
            ("native/services/femu_storage_strict_ops.inc", "native/services/femu_storage_strict_ops_xml.inc", ("se_form_upload",)),
            ("native/services/femu_fs_grpc.inc", "native/services/femu_fs_grpc_dispatch.inc", ("femu_services_dispatch_grpc_streaming",)),
            ("native/services/femu_fs_grpc.inc", "native/services/femu_fs_grpc_listen.inc", ("femu_services_listen_stream_step_to", "femu_services_listen_stream_sync_to")),
            ("native/services/femu_fs_grpc.inc", "native/services/femu_fs_grpc_webchannel.inc", ("femu_services_wc_listen_response", "wc_listen_query_target")),
            ("native/services/femu_fs_grpc.inc", "native/services/femu_fs_grpc_write.inc", ("write_stream_step",)),
            ("native/services/femu_fs_query.inc", "native/services/femu_fs_query_execution.inc", ("fs_consume_query",)),
            ("native/services/femu_fs_query.inc", "native/services/femu_fs_query_json.inc", ("parse_json_structured_query",)),
            ("native/services/femu_fs_tx_batch.inc", "native/services/femu_fs_listings.inc", ("fs_list_documents",)),
            ("native/services/femu_fs_tx_batch.inc", "native/services/femu_fs_tx_locks_writes.inc", ("stage_write_batch",)),
            ("native/services/femu_services.c", "native/services/femu_fs_document_codec.inc", ("decode_pb_doc_entries",)),
            ("native/services/femu_services.c", "native/services/femu_fs_json_codec.inc", ("fs_json_value_problem_ex", "json_to_value_depth")),
        ):
            for name in names:
                if (old, name) in previous and (new, name) not in previous:
                    previous[new, name] = previous.pop((old, name))
    for (path, name), problem in over_budget(counts, budget, previous):
        print(f"check-proved-c: {problem}: {path}: {name}", file=sys.stderr)
        failed = True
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
    for path, name, call in prohibited_mem_calls(contracts, bodies):
        print(f"check-proved-c: {path}: {name} calls {call}() inside a registered PAL kernel "
              "(replace with a proved copy loop so prove-kernel does not fail)", file=sys.stderr)
        failed = True
    for path, line in trailing_conjunctions():
        print(f"check-proved-c: {path}:{line}: trailing `/\\` at end of line inside _include_pulse "
              "(C preprocessor treats trailing `\\` as line continuation; move `/\\` to start of next line)", file=sys.stderr)
        failed = True
    c2pulse_hits = c2pulse_in_kernel_bodies(contracts)
    for (path, name), lines in sorted(c2pulse_hits.items()):
        if (path, name) not in C2PULSE_BODY_ALLOWLIST:
            line_list = ", ".join(str(ln) for ln in lines)
            print(f"check-proved-c: {path}: {name} has a C2PULSE conditional inside its body (line {line_list}); "
                  "do not split proved and shipped bodies (move harmless compiler hints to a macro outside the body)",
                  file=sys.stderr)
            failed = True
    scalar_scans_allowlist = {
        k for k, v in C2PULSE_BODY_ALLOWLIST.items() if "FEMU_SCALAR_SCANS" in v
    }
    scalar_scans_hits = scalar_scans_in_kernel_bodies(contracts)
    for (path, name), lines in sorted(scalar_scans_hits.items()):
        if (path, name) not in scalar_scans_allowlist:
            line_list = ", ".join(str(ln) for ln in lines)
            print(f"check-proved-c: {path}: {name} has a FEMU_SCALAR_SCANS conditional inside its body (line {line_list}); "
                  "do not split proved and shipped bodies (move SIMD fast paths to an unproved wrapper)",
                  file=sys.stderr)
            failed = True
    for (path, name), lines in sorted(simd_split_in_kernel_bodies(contracts).items()):
        line_list = ", ".join(str(ln) for ln in lines)
        print(f"check-proved-c: {path}: {name} has a FEMU_SIMD_BACKEND_* conditional inside its body (line {line_list}); "
              "do not split proved and shipped bodies (move SIMD fast paths to an unproved wrapper)",
              file=sys.stderr)
        failed = True
    for (path, name) in sorted((set(C2PULSE_BODY_ALLOWLIST) & contracts) - set(c2pulse_hits)):
        print(f"check-proved-c: stale C2PULSE_BODY_ALLOWLIST entry (no C2PULSE in body anymore): {path}: {name}",
              file=sys.stderr)
        failed = True
    source_files = _source_files()
    for path, line, directive, macro in pal_macro_overrides(source_files):
        print(f"check-proved-c: {path}:{line}: #{directive} {macro} overrides a macro from {PAL_HEADER}",
              file=sys.stderr)
        failed = True
    for path, line, macro, fn in macro_defined_functions(source_files):
        print(f"check-proved-c: {path}:{line}: macro {macro} defines function {fn} (write the function directly so "
              "check-proved-c can inspect it)", file=sys.stderr)
        failed = True
    inc_dirs = include_dirs_from_registry()
    for pp_path in args.check_preprocessed:
        expected_names = {name for p, name in all_functions if p == pp_path}
        only_pp, _ = check_preprocessed(pp_path, expected_names, include_dirs=inc_dirs)
        if only_pp:
            print(f"check-proved-c: {pp_path}: clang -E defined functions missing from lint scan: {', '.join(only_pp)}",
                  file=sys.stderr)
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
