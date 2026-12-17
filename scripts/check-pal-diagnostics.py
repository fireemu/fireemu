"""Reject incomplete PAL translations before accepting any verification receipt.

`check-pal-diagnostics.py <out> <fn...>` checks one translation: PAL's diagnostics and the kernels' own modules.

`check-pal-diagnostics.py --plan <scratch> <fstar> <pulse> <cache>` runs once all registered kernels are translated.
For every kernel it lists, from F*'s own dependency analysis, the generated modules that F* would load unchecked, and
it decides what each one may be:

  the kernel's own Func_/FuncImpl_ modules   checked by the kernel's job
  a callee's interface Func_<g>.fsti         trusted only when a registered kernel proves the same contract, read
                                             against the same generated specification modules
  any other generated module                 checked by the kernel's job before its own modules

and refuses any of them that switches checking off. It writes `<out>/.dependencies` (the modules to check, in F*'s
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


def lexed(source):
    """The source with F* comments (`(* *)`, which nest, and `//` to the end of the line) blanked, and the same with
    string literals blanked too. A comment opener inside a string is no comment."""
    code, bare, at, depth = [], [], 0, 0
    while at < len(source):
        pair = source[at:at + 2]
        if depth:
            if pair == "(*":
                depth, at = depth + 1, at + 2
            elif pair == "*)":
                depth, at = depth - 1, at + 2
            else:
                at += 1
            code.append(" ")
            bare.append(" ")
        elif pair == "(*" and source[at + 2:at + 3] != ")":
            depth, at = 1, at + 2
            code.append(" ")
            bare.append(" ")
        elif pair == "//":
            end = source.find("\n", at)
            end = len(source) if end < 0 else end
            code.append(" ")
            bare.append(" ")
            at = end
        elif source[at] == '"':
            string = re.compile(r'"(?:\\.|[^"\\])*"', re.S).match(source, at)
            text = string.group(0) if string else source[at:]
            code.append(text)
            bare.append(" ")
            at += len(text)
        else:
            code.append(source[at])
            bare.append(source[at])
            at += 1
    if depth:
        code.append(" (* unclosed comment")
    return "".join(code), "".join(bare)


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
    code, bare = lexed(source)
    if code.endswith(" (* unclosed comment"):
        return "an unclosed comment"
    found = UNCHECKED_WORD.search(bare)
    if found:
        return found.group(0)
    if "contract dropped" in source:
        return "contract dropped"
    for pragma in PRAGMA.finditer(code):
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


def dependency_listing(directory, functions, fstar, pulse, cache):
    """F*'s `--dep full` listing of the files the kernels' own modules need, kept under the hash of the translation."""
    digest = hashlib.sha256(str(Path(fstar).resolve()).encode())
    for path in sorted(directory.glob("*.fst*")):
        digest.update(path.name.encode() + b"\0" + path.read_bytes() + b"\0")
    digest.update(" ".join(functions).encode())
    stored = cache / f"{digest.hexdigest()}.dep"
    if stored.is_file():
        return stored.read_text().split("\n")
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
    cache.mkdir(parents=True, exist_ok=True)
    stored.write_text("\n".join(files))
    return files


LIBRARY_NAMES = {}


def library_names(library):
    """The file names in F*'s library, read once."""
    if library not in LIBRARY_NAMES:
        LIBRARY_NAMES[library] = {path.name for path in library.rglob("*.fst*")}
    return LIBRARY_NAMES[library]


def generated_files(directory, listing, pulse, library):
    """The files of the listing that the translation generated, in F*'s order. A file elsewhere must be in PAL's Pulse
    library or F*'s own library, and no generated module may stand in for one of theirs."""
    inside, errors = [], []
    roots = [Path(pulse).resolve(), library.resolve()]
    for token in listing:
        path = (directory / token).resolve()
        if path.parent == directory.resolve():
            inside.append(path.name)
        elif not any(path.is_relative_to(root) for root in roots):
            errors.append(f"{token}: a module from outside the translation and the libraries")
    for name in inside:
        if (roots[0] / name).exists() or name in library_names(library):
            errors.append(f"{name}: a generated module named like a library module")
    return inside, errors


def interface_text(text, function):
    """The interface of `func_<function>` as a module states it: no module line, no comments, the body cut off.
    Returns the text and whether it says `divergent`."""
    code = lexed(text)[0]
    code = re.sub(r"^module [^\n]*\n", "", code, count=1)
    head = re.search(rf"^fn func_{re.escape(function)}\s*\(", code, re.MULTILINE)
    if head:
        body = re.compile(r"^\{\s*$", re.MULTILINE).search(code, head.end())
        code = code[:body.start()] if body else code
    divergent = bool(re.search(r"^divergent\s*$", code, re.MULTILINE))
    code = re.sub(r"^divergent\s*$", "", code, flags=re.MULTILINE)
    return re.sub(r"\s+", " ", code).strip(), divergent


def referenced_modules(directory, text, seen):
    """The generated modules that a text names, and the ones they name in turn."""
    for name in set(re.findall(r"\b([A-Z]\w*)\.", lexed(text)[1])) | set(re.findall(r"^open (\w+)", text, re.M)):
        if name not in seen and (directory / f"{name}.fst").is_file() and not name.startswith("Func"):
            seen.add(name)
            referenced_modules(directory, (directory / f"{name}.fst").read_text(), seen)
    return seen


def proved_interface(directory, function):
    """The interface under which a kernel's own job proves `function`."""
    for name in (f"Func_{function}.fsti", f"Func_{function}.fst", f"FuncImpl_{function}.fst"):
        path = directory / name
        if path.is_file() and re.search(rf"^fn func_{re.escape(function)}\s*\(", path.read_text(), re.MULTILINE):
            return path
    return None


def vouching_kernel(kernels, caller, function):
    """A registered kernel, other than the caller, that proves the contract the caller's interface `Func_<function>.fsti`
    states, read against identical generated modules, as (label, source); or None."""
    callee = caller["out"] / f"Func_{function}.fsti"
    wanted, weaker = interface_text(callee.read_text(), function)
    modules = referenced_modules(caller["out"], callee.read_text(), set())
    for kernel in kernels:
        if function not in kernel["functions"] or kernel is caller:
            continue
        proved = proved_interface(kernel["out"], function)
        if proved is None:
            continue
        stated, divergent = interface_text(proved.read_text(), function)
        if stated != wanted or (divergent and not weaker):
            continue
        same = all((kernel["out"] / f"{name}.fst").is_file() and
                   (kernel["out"] / f"{name}.fst").read_bytes() == (caller["out"] / f"{name}.fst").read_bytes()
                   for name in modules)
        if same:
            return kernel["label"], kernel["source"]
    return None


def plan_kernel(kernel, kernels, fstar, pulse, cache, library):
    directory, functions = kernel["out"], kernel["functions"]
    listing = dependency_listing(directory, functions, fstar, pulse, cache)
    files, errors = generated_files(directory, listing, pulse, library)
    own = set(own_modules(directory, functions))
    check, trust = [], []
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
                trust.append(f"{generated.group(2)} {vouch[0]} {vouch[1]}")
            continue
        construct = unchecked((directory / name).read_text())
        if construct:
            errors.append(f"{name}: {construct} switches checking off")
        if suffix == "fsti" and not (directory / f"{stem}.fst").is_file():
            errors.append(f"{name}: an interface without an implementation")
        elif suffix == "fst":
            check.append(name)
    if errors:
        return kernel["label"], errors
    (directory / ".dependencies").write_text("".join(f"{name}\n" for name in check))
    (directory / ".trust").write_text("".join(f"{line}\n" for line in trust))
    return kernel["label"], []


def plan(scratch, fstar, pulse, cache, jobs):
    library = fstar_library(fstar)
    library_names(library)
    kernels = []
    for line in (scratch / "kernels.tsv").read_text().splitlines():
        label, source, names = line.split("\t")
        kernels.append({"label": label, "source": source, "functions": names.split(), "out": scratch / label})
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        results = list(pool.map(lambda kernel: plan_kernel(kernel, kernels, fstar, pulse, cache, library), kernels))
    failures = [f"[pal] {label}: {error}" for label, errors in results for error in errors]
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
