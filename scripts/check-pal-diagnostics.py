"""Reject incomplete PAL translations before accepting any verification receipt.

`check-pal-diagnostics.py <out> <fn...>` checks one translation: PAL's diagnostics and the kernels' own modules.

`check-pal-diagnostics.py --plan <scratch> <fstar> <pulse> <cache>` runs once all registered kernels are translated.
For every kernel it lists, from F*'s own dependency analysis, the generated modules that F* would load unchecked, and
it decides what each one may be:

  the kernel's own Func_/FuncImpl_ modules   checked by the kernel's job
  a callee's interface Func_<g>.fsti         trusted only when a registered kernel proves the same contract, read
                                             against the same generated modules (by F*'s dependency rules)
  any other generated module                 checked by the kernel's job before its own modules

and refuses any of them that switches checking off. It refuses a cycle of trust too: proofs in different kernels
that assume each other's contracts, directly or through other kernels. It writes `<out>/.dependencies` (the modules to check, in F*'s
order) and `<out>/.trust` (the kernels that vouch for the callees) for the cache key.
"""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys


# What lets F* accept a module without proving it, looked for outside comments and strings: admit and every
# identifier that starts with admit or tadmit (admitP, admit_all, admit1, admit_smt_queries, tadmit_t), assume and
# assume val, magic, unsafe_coerce, lax, and friend, which opens an abstraction. The last component of a qualified
# name counts, so `FStar.Tactics.V2.admit_all` is one; a C function named `..._admit` is not.
UNCHECKED_WORD = re.compile(r"(?<![\w'])(?:t?admit\w*|assume|magic|unsafe_coerce|lax|friend)(?![\w'])")
# F* pragmas: `#` and a hyphenated name (`#push-options`) anywhere, or any `#name` that starts a line. An implicit
# argument (`#perm`) has no hyphen and does not start a line in generated code.
PRAGMA = re.compile(r"#[A-Za-z]+(?:-[A-Za-z]+)+|^[ \t]*#[A-Za-z]+", re.MULTILINE)
HARMLESS_PRAGMAS = {"#pop-options", "#restart-solver", "#lang-pulse"}
OPTION_PRAGMAS = {"#push-options", "#set-options", "#reset-options"}
STRING = re.compile(r'\s*"((?:\\.|[^"\\])*)"')
# Options that change how hard the solver tries, never what it accepts.
HARMLESS_OPTIONS = {"z3rlimit", "z3rlimit_factor", "fuel", "ifuel", "initial_fuel", "max_fuel", "initial_ifuel",
                    "max_ifuel", "split_queries", "z3seed", "z3refresh", "query_stats"}
OPTION_VALUE = re.compile(r"[A-Za-z0-9_.]+")


# F*'s character literals, as its lexer reads them: one character other than a backslash or a newline (a double quote
# and a single quote too), or an escape. F* reads `'a'` as a character, not as a type variable.
CHARACTER = re.compile(r"""'(?:[^\\\n]|\\(?:[ntbrvf0\\'"]|x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}))'""")
# F*'s identifiers and type variables start with a letter or an underscore; a number takes no prime (`0'"'` is 0 and
# a character literal).
IDENTIFIER = re.compile(r"[A-Za-z_][\w']*")
STRING_LITERAL = re.compile(r'"(?:\\.|[^"\\])*"', re.S)


def lexed(source):
    """The source with F* comments (`(* *)`, which nest, and `//` to the end of the line) blanked, and the same with
    string and character literals blanked too. Both are as long as the source, so a place in one is the same place in
    the other. A comment opener inside a literal is no comment.

    Returns (code, bare, problem). `problem` names a part that F* could read otherwise than this lexer does: an
    unclosed comment or string, or a quote that starts neither a character literal nor a type variable. Such a module
    is refused rather than guessed at."""
    code, bare, at, depth, problem = [], [], 0, 0, None

    def keep(text, blank):
        code.append(text)
        bare.append(" " * len(text) if blank else text)

    while at < len(source):
        pair = source[at:at + 2]
        if depth:
            step = 2 if pair in ("(*", "*)") else 1
            depth += {"(*": 1, "*)": -1}.get(pair, 0)
            keep(" " * step, False)
            at += step
        elif pair == "(*" and source[at + 2:at + 3] != ")":
            depth, at = 1, at + 2
            keep("  ", False)
        elif pair == "//":
            end = source.find("\n", at)
            end = len(source) if end < 0 else end
            keep(" " * (end - at), False)
            at = end
        elif source[at] == '"':
            string = STRING_LITERAL.match(source, at)
            if not string:
                problem = problem or "an unclosed string"
            text = string.group(0) if string else source[at:]
            keep(text, True)
            at += len(text)
        elif source[at] == "'":
            # Not after an identifier, which takes its primes along (`x'`): a character literal or a type variable.
            character = CHARACTER.match(source, at)
            variable = IDENTIFIER.match(source, at + 1)
            if character:
                keep(character.group(0), True)
                at = character.end()
            elif variable:
                keep(source[at:variable.end()], False)
                at = variable.end()
            else:
                problem = problem or f"a quote that F* may read otherwise: {source[at:at + 8]!r}"
                keep(source[at], False)
                at += 1
        elif IDENTIFIER.match(source, at):
            word = IDENTIFIER.match(source, at).group(0)
            keep(word, False)
            at += len(word)
        else:
            keep(source[at], False)
            at += 1
    if depth:
        problem = problem or "an unclosed comment"
    return "".join(code), "".join(bare), problem


def harmless_options(options):
    words = options.split()
    at = 0
    while at < len(words):
        name = words[at]
        if not name.startswith("--") or name[2:] not in HARMLESS_OPTIONS:
            return False
        at += 1
        if at < len(words) and not words[at].startswith("--"):
            if not OPTION_VALUE.fullmatch(words[at]):
                return False
            at += 1
    return True


def unchecked(source):
    """The first construct in an F* module that lets a false statement through, or None."""
    code, bare, problem = lexed(source)
    if problem:
        return problem
    found = UNCHECKED_WORD.search(bare)
    if found:
        return found.group(0)
    if "contract dropped" in source:
        return "contract dropped"
    # Pragmas are looked for outside literals; their options are read from the string that follows.
    for pragma in PRAGMA.finditer(bare):
        name = pragma.group(0).strip()
        if name in HARMLESS_PRAGMAS:
            continue
        options = STRING.match(code, pragma.end()) if name in OPTION_PRAGMAS else None
        if not options or not harmless_options(options.group(1)):
            return code[pragma.start():pragma.end() + (len(options.group(0)) if options else 0)].strip()
    return None


def check(directory, functions):
    diagnostics = json.loads((directory / "diagnostics.json").read_text())
    if not isinstance(diagnostics, dict):
        raise ValueError("expected a diagnostic map")
    errors = []
    for source, entries in diagnostics.items():
        if not isinstance(entries, list):
            raise ValueError(f"invalid diagnostics for {source}")
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get("message"), str):
                raise ValueError(f"invalid diagnostic for {source}")
            severity = entry.get("severity")
            if type(severity) is not int or severity not in (1, 2, 3, 4):
                raise ValueError(f"unknown diagnostic severity for {source}")
            if severity == 1:
                errors.append(f"{source}: {entry['message']}")
    marker = (directory / "TranslationErrors.fst").read_text()
    if marker.strip() != "module TranslationErrors":
        errors.append("PAL marked this translation as incomplete in TranslationErrors.fst")
    # PAL also emits external declarations for functions outside --only-function.
    # Check the same selected modules that the F* driver will verify, interfaces included.
    for function in functions:
        modules = [directory / f"{prefix}{function}.fst" for prefix in ("Func_", "FuncImpl_")]
        if not any(module.is_file() for module in modules):
            errors.append(f"no generated Pulse module for {function}")
        for module in modules:
            if module.is_file():
                source = module.read_text()
                definition = rf"^fn func_{re.escape(function)}\s*\("
                if not re.search(definition, source, re.MULTILINE):
                    errors.append(f"{module.name}: missing proof")
            for path in (module, module.with_suffix(".fsti")):
                construct = path.is_file() and unchecked(path.read_text())
                if construct:
                    errors.append(f"{path.name}: {construct} switches checking off")
    if errors:
        raise ValueError("\n".join(errors))


# --plan

def own_modules(directory, functions):
    return [f"{prefix}{function}.{suffix}" for function in functions for prefix in ("Func_", "FuncImpl_")
            for suffix in ("fst", "fsti") if (directory / f"{prefix}{function}.{suffix}").is_file()]


def fstar_library(fstar):
    """The directory of F*'s own library, as the F* that runs reports it."""
    located = subprocess.run([fstar, "--locate_lib"], capture_output=True, text=True).stdout.strip()
    if not located:
        raise ValueError("F* does not report its library (--locate_lib)")
    return Path(located)


def tool_identity(fstar, pulse, library):
    """What F*'s dependency analysis depends on besides the translation: F* and its library, and PAL's Pulse library."""
    digest = hashlib.sha256()
    version = subprocess.run([fstar, "--version"], capture_output=True, text=True)
    digest.update(f"{Path(fstar).resolve()}\0{version.stdout}\0{library.resolve()}\0{Path(pulse).resolve()}\0".encode())
    for path in sorted(Path(pulse).rglob("*.fst*")):
        digest.update(str(path).encode() + b"\0" + path.read_bytes() + b"\0")
    return digest.hexdigest()


def dependency_rules(output, directory):
    """The direct dependencies of every file in F*'s `--dep full` output, from its `<file>.checked:` rules. A generated
    file goes by its name, however F* spells its path (`Spec.fst`, `./Spec.fst`), on either side of a rule."""
    def named(token):
        return generated_name(directory, token) or token

    rules = {}
    for line in output.replace("\\\n", " ").splitlines():
        rule = re.match(r"(\S+)\.checked:(.*)", line)
        if rule:
            target = named(rule.group(1))
            needs = [named(token[:-len(".checked")] if token.endswith(".checked") else token)
                     for token in rule.group(2).split()]
            rules.setdefault(target, [])
            rules[target] += [need for need in needs if need != target and need not in rules[target]]
    return rules


def dependency_listing(directory, functions, fstar, pulse, cache, tool):
    """F*'s `--dep full` analysis of the kernels' own modules, kept under the hash of the translation and the tools:
    the files F* loads, in its order, and the direct dependencies of each."""
    digest = hashlib.sha256(f"rules by generated name\0{tool}".encode())
    for path in sorted(directory.glob("*.fst*")):
        digest.update(path.name.encode() + b"\0" + path.read_bytes() + b"\0")
    digest.update(" ".join(functions).encode())
    stored = cache / f"{digest.hexdigest()}.json"
    if stored.is_file():
        listing = json.loads(stored.read_text())
        return listing["files"], listing["rules"]
    own = [module for module in own_modules(directory, functions) if module.endswith(".fst")]
    result = subprocess.run([fstar, "--include", str(pulse), "--include", ".", "--dep", "full", *own], cwd=directory,
                            capture_output=True, text=True)
    if result.returncode != 0:
        raise ValueError(f"F* dependency analysis failed: {result.stdout[-2000:]}{result.stderr[-2000:]}")
    files = []
    for listing in re.findall(r"^ALL_FSTI?_FILES=((?:[^\n]*\\\n)*[^\n]*)", result.stdout, re.MULTILINE):
        files += [token for token in listing.replace("\\", " ").split() if token not in files]
    if not files:
        raise ValueError("F* dependency analysis listed no modules")
    rules = dependency_rules(result.stdout, directory)
    cache.mkdir(parents=True, exist_ok=True)
    stored.write_text(json.dumps({"files": files, "rules": rules}))
    return files, rules


LIBRARY_NAMES = {}


def library_names(library):
    """The file names in a library, read once."""
    if library not in LIBRARY_NAMES:
        LIBRARY_NAMES[library] = {path.name for path in library.rglob("*.fst*")}
    return LIBRARY_NAMES[library]


def generated_name(directory, token):
    """The name of a file of F*'s listing when the translation generated it, else None."""
    path = (directory / token).resolve()
    return path.name if path.parent == directory.resolve() else None


def generated_files(directory, listing, pulse, library):
    """The files of the listing that the translation generated, in F*'s order. A file elsewhere must be in PAL's Pulse
    library or F*'s own library, and no generated module may stand in for one of theirs."""
    inside, errors = [], []
    roots = [Path(pulse).resolve(), library.resolve()]
    for token in listing:
        name = generated_name(directory, token)
        if name:
            inside.append(name)
        elif not any((directory / token).resolve().is_relative_to(root) for root in roots):
            errors.append(f"{token}: a module from outside the translation and the libraries")
    for name in inside:
        if any(name in library_names(root) for root in roots):
            errors.append(f"{name}: a generated module named like a library module")
    return inside, errors


def generated_closure(directory, rules, start):
    """The generated files that F* loads for `start`, directly or not, by F*'s own dependency rules. The
    implementation of every interface in it is in it too: its text is part of what the interface means.

    F* prints a rule for every file it loads, so `start` and every file reached through a rule must have one: a missing
    rule means the output was not read as F* meant it, and an empty closure would compare nothing."""
    seen, waiting = set(), [(start, True)]
    while waiting:
        name, loaded = waiting.pop()
        if name in seen:
            continue
        seen.add(name)
        if loaded and name not in rules:
            raise ValueError(f"{directory.name}: F*'s dependency rules say nothing of {name}")
        if name.endswith(".fsti") and (directory / name[:-1]).is_file():
            waiting.append((name[:-1], False))
        for token in rules.get(name, ()):
            inner = generated_name(directory, token)
            if inner and inner not in seen:
                waiting.append((inner, True))
    return seen


def interface_text(text, function, bare=()):
    """The interface of `func_<function>` as a module states it: no module line, no comments, the body cut off, and
    no `open` of the modules in `bare` (see bare_interfaces). Returns the text and whether it says `divergent`."""
    code = lexed(text)[0]
    code = re.sub(r"^module [^\n]*\n", "", code, count=1)
    head = re.search(rf"^fn func_{re.escape(function)}\s*\(", code, re.MULTILINE)
    if head:
        body = re.compile(r"^\{\s*$", re.MULTILINE).search(code, head.end())
        code = code[:body.start()] if body else code
    for module in bare:
        code = re.sub(rf"^open {re.escape(module)}\s*$", "", code, flags=re.MULTILINE)
    divergent = bool(re.search(r"^divergent\s*$", code, re.MULTILINE))
    code = re.sub(r"^divergent\s*$", "", code, flags=re.MULTILINE)
    return re.sub(r"\s+", " ", code).strip(), divergent


HEADER_LINE = re.compile(r"\s*(?:module [\w.]+(?: = [\w.]+)?|open [\w.]+|#lang-pulse|#(?:set|push)-options \"[^\"\n]*\"|"
                         r"#pop-options)?\s*")
def signature(code, function):
    """From `fn func_<function>` to the body or the end, whitespace collapsed; None when there is no such line."""
    head = re.search(rf"^(?:divergent\s+)?fn func_{re.escape(function)}\s*\(", code, re.MULTILINE)
    if not head:
        return None
    body = re.compile(r"^\{\s*$", re.MULTILINE).search(code, head.end())
    return re.sub(r"\s+", " ", code[head.start():body.start() if body else len(code)]).strip()


def bare_interfaces(directory, text, functions):
    """The modules `text` opens that are the generated interface of a function `h` the same kernel proves, declaring
    `fn func_<h>` and nothing else. A kernel that proves a function from its own callees opens their interfaces; such
    a module brings only `func_<h>` into scope, which a contract cannot name, so opening it does not change what the
    contract says. An allowlist, not a search for declarations: every line before the declaration must be a module
    line, an open, an abbreviation or an option, and from the declaration on the module must say exactly what the
    kernel's own proof of `h` states, up to its body. Any other module opened is kept in the comparison."""
    found = set()
    for module in re.findall(r"^open (Func_\w+)\s*$", lexed(text)[0], re.MULTILINE):
        function = module[len("Func_"):]
        path = directory / f"{module}.fsti"
        # The module F* checks for h: Func_<h>.fst against this very interface, or FuncImpl_<h>.fst without it.
        proved = next((directory / name for name in (f"{module}.fst", f"FuncImpl_{function}.fst")
                       if (directory / name).is_file()), None) if function in functions else None
        if not path.is_file() or proved is None:
            continue
        code = lexed(path.read_text())[0]
        head = re.search(rf"^(?:divergent\s+)?fn func_{re.escape(function)}\s*\(", code, re.MULTILINE)
        if head and all(HEADER_LINE.fullmatch(line) for line in code[:head.start()].split("\n")) \
                and signature(code, function) == signature(lexed(proved.read_text())[0], function):
            found.add(module)
    return found


def proved_interface(directory, function):
    """The interface under which a kernel's own job proves `function`: the module it checks, or that module's own
    interface. A `Func_<function>.fsti` beside a `FuncImpl_<function>.fst` is no such interface: F* checks the
    implementation without it."""
    names = [f"Func_{function}.fsti", f"Func_{function}.fst"] if (directory / f"Func_{function}.fst").is_file() \
        else [f"FuncImpl_{function}.fst"]
    for name in names:
        path = directory / name
        if path.is_file() and re.search(rf"^fn func_{re.escape(function)}\s*\(", path.read_text(), re.MULTILINE):
            return path
    return None


def vouching_kernel(kernels, caller, function):
    """A registered kernel, other than the caller, that proves the contract the caller's interface `Func_<function>.fsti`
    states, as (label, source), or None. The interfaces must say the same, and every generated module that F* loads
    for the caller's interface, .fst and .fsti, must be one that F* loads for the kernel's proof, byte for byte."""
    name = f"Func_{function}.fsti"
    callee = caller["out"] / name
    text = callee.read_text()
    wanted, weaker = interface_text(text, function, bare_interfaces(caller["out"], text, caller["functions"]))
    modules = generated_closure(caller["out"], caller["rules"], name) - {name}
    for kernel in kernels:
        if function not in kernel["functions"] or kernel is caller:
            continue
        proved = proved_interface(kernel["out"], function)
        if proved is None:
            continue
        text = proved.read_text()
        stated, divergent = interface_text(text, function, bare_interfaces(kernel["out"], text, kernel["functions"]))
        if stated != wanted or (divergent and not weaker):
            continue
        loaded = generated_closure(kernel["out"], kernel["rules"], proved.name)
        if all(module in loaded and (kernel["out"] / module).read_bytes() == (caller["out"] / module).read_bytes()
               for module in modules):
            return kernel["label"], kernel["source"]
    return None


def plan_kernel(kernel, kernels, pulse, library):
    """Decide what a kernel's job checks and which kernels it trusts. Returns (errors, trusted callees)."""
    directory, functions = kernel["out"], kernel["functions"]
    files, errors = generated_files(directory, kernel["files"], pulse, library)
    own = set(own_modules(directory, functions))
    check, trust = [], {}
    for name in files:
        stem, suffix = name.rsplit(".", 1)
        if name in own:
            continue
        generated = re.fullmatch(r"(Func|FuncImpl)_(\w+)", stem)
        if generated:
            if generated.group(1) == "FuncImpl" or suffix != "fsti":
                errors.append(f"{name}: the implementation of {generated.group(2)}, which this kernel does not prove")
                continue
            vouch = vouching_kernel(kernels, kernel, generated.group(2))
            if vouch is None:
                errors.append(f"{name}: no registered kernel proves this contract of {generated.group(2)}")
            else:
                trust[generated.group(2)] = vouch
            continue
        construct = unchecked((directory / name).read_text())
        if construct:
            errors.append(f"{name}: {construct} switches checking off")
        if suffix == "fsti" and not (directory / f"{stem}.fst").is_file():
            errors.append(f"{name}: an interface without an implementation")
        else:
            check.append(name)
    if not errors:
        (directory / ".dependencies").write_text("".join(f"{name}\n" for name in check))
        (directory / ".trust").write_text("".join(f"{g} {label} {source}\n" for g, (label, source) in trust.items()))
    return errors, trust


def contract_edges(kernel, trust):
    """Whose contract each of the kernel's proofs assumes: (label, function) -> (label, function), from the callee
    interfaces that F* loads for the function's own modules."""
    directory, functions, label = kernel["out"], kernel["functions"], kernel["label"]
    edges = []
    for function in functions:
        loaded = set()
        for name in own_modules(directory, [function]):
            # F* loads the own .fst modules (they are on its command line) and any own interface it lists.
            if name.endswith(".fst") or name in kernel["rules"] or \
                    name in {generated_name(directory, token) for token in kernel["files"]}:
                loaded |= generated_closure(directory, kernel["rules"], name)
        for name in loaded:
            callee = re.fullmatch(r"Func_(\w+)\.fsti", name)
            if not callee or callee.group(1) == function:
                continue
            if callee.group(1) in functions:
                edges.append(((label, function), (label, callee.group(1))))
            elif callee.group(1) in trust:
                edges.append(((label, function), (trust[callee.group(1)][0], callee.group(1))))
    return edges


def trust_cycles(edges):
    """The groups of proofs that assume one another's contracts through more than one kernel.

    Each kernel proves its functions assuming the contracts of the functions they call. Inside one translation PAL
    sees a cycle of calls and marks its functions divergent, so their contracts claim nothing about returning. Across
    kernels nobody sees it: k1 proving f from g's contract and k2 proving g from f's would prove anything."""
    graph = {}
    for source, target in edges:
        graph.setdefault(source, []).append(target)
        graph.setdefault(target, [])
    index, low, stack, on_stack, groups = {}, {}, [], set(), []
    for root in graph:
        if root in index:
            continue
        work = [(root, iter(graph[root]))]
        index[root] = low[root] = len(index)
        stack.append(root)
        on_stack.add(root)
        while work:
            node, targets = work[-1]
            target = next(targets, None)
            if target is None:
                work.pop()
                if work:
                    low[work[-1][0]] = min(low[work[-1][0]], low[node])
                if low[node] == index[node]:
                    group = []
                    while True:
                        member = stack.pop()
                        on_stack.discard(member)
                        group.append(member)
                        if member == node:
                            break
                    if len({label for label, _ in group}) > 1:
                        groups.append(sorted(group))
            elif target not in index:
                index[target] = low[target] = len(index)
                stack.append(target)
                on_stack.add(target)
                work.append((target, iter(graph[target])))
            elif target in on_stack:
                low[node] = min(low[node], index[target])
    return groups


def plan(scratch, fstar, pulse, cache, jobs):
    library = fstar_library(fstar)
    library_names(library)
    library_names(Path(pulse).resolve())
    tool = tool_identity(fstar, pulse, library)
    kernels = []
    for line in (scratch / "kernels.tsv").read_text().splitlines():
        label, source, names = line.split("\t")
        kernels.append({"label": label, "source": source, "functions": names.split(), "out": scratch / label})
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        listings = list(pool.map(
            lambda kernel: dependency_listing(kernel["out"], kernel["functions"], fstar, pulse, cache, tool), kernels))
    for kernel, (files, rules) in zip(kernels, listings):
        kernel["files"], kernel["rules"] = files, rules
    failures, edges = [], []
    for kernel in kernels:
        errors, trust = plan_kernel(kernel, kernels, pulse, library)
        failures += [f"[pal] {kernel['label']}: {error}" for error in errors]
        edges += contract_edges(kernel, trust)
    for group in trust_cycles(edges):
        failures.append("[pal] a cycle of trust between kernels, each proof assuming the next one's contract: " +
                        ", ".join(f"{function} ({label})" for label, function in group))
    if failures:
        raise ValueError("\n".join(failures))


if __name__ == "__main__":
    if sys.argv[1] == "--plan":
        try:
            plan(Path(sys.argv[2]), sys.argv[3], sys.argv[4], Path(sys.argv[5]), int(sys.argv[6]))
        except (OSError, ValueError) as error:
            sys.exit(str(error))
        sys.exit(0)
    location = Path(sys.argv[1])
    try:
        check(location, sys.argv[2:])
    except (OSError, ValueError) as error:
        sys.exit(f"[pal] {location.name}: {error}")
