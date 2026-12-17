"""Reject incomplete PAL translations before accepting any verification receipt."""

import json
from pathlib import Path
import re
import subprocess
import sys


# Anything that lets F* accept a module without proving it: admit, admitP, the tactics' tadmit, admit_smt_queries,
# assume and assume val, magic, unsafe_coerce, and lax checking. Whole words only, so that a function named
# `..._admit` is not one.
UNCHECKED_WORD = re.compile(r"\b(?:admit|admitP|admit_dump|tadmit|tadmit_t|admit_smt_queries|admit_except|assume|"
                            r"magic|unsafe_coerce|lax)\b")
# Options that switch checking off or turn a failed proof into a warning.
OPTIONS = re.compile(r"#(?:push|set|reset)-options\s*\"([^\"]*)\"")
UNCHECKED_OPTION = re.compile(r"admit|lax|warn_error|report_assumes|MLish")


def unchecked(source):
    """The first construct in an F* module that lets a false statement through, or None."""
    found = UNCHECKED_WORD.search(source)
    if found:
        return found.group(0)
    if "contract dropped" in source:
        return "contract dropped"
    for options in OPTIONS.finditer(source):
        if UNCHECKED_OPTION.search(options.group(1)):
            return options.group(0)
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
    # Check the same selected modules that the F* driver will verify.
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
                elif unchecked(source):
                    errors.append(f"{module.name}: {unchecked(source)} switches checking off")
    if errors:
        raise ValueError("\n".join(errors))


def registered_functions(launcher):
    """Every function that a `verify_kernel` line of the launcher proves."""
    text = re.sub(r"\\\n", " ", launcher.read_text())
    names = set()
    for line in re.findall(r"^verify_kernel\s+(.*)$", text, re.MULTILINE):
        names.update(name.strip('"') for name in line.split()[2:])
    return names


def generated_dependencies(directory, fstar, pulse, functions, registered):
    """The generated modules that F* loads unchecked when it checks the kernels' own modules.

    F* verifies only the modules named on its command line. Every other module of the translation that the kernels
    depend on, as F*'s own dependency analysis finds it, is returned here so that the caller checks it too. A callee's
    interface `Func_<name>.fsti` is the contract of another kernel, so it is not returned, but that kernel must be
    registered."""
    own = [f"{prefix}{function}.fst" for function in functions for prefix in ("Func_", "FuncImpl_")]
    own = [module for module in own if (directory / module).is_file()]
    result = subprocess.run([fstar, "--include", pulse, "--include", ".", "--dep", "full", *own], cwd=directory,
                            capture_output=True, text=True)
    if result.returncode != 0:
        raise ValueError(f"F* dependency analysis failed: {result.stdout}{result.stderr}")
    names = set()
    for listing in re.findall(r"^ALL_FSTI?_FILES=((?:[^\n]*\\\n)*[^\n]*)", result.stdout, re.MULTILINE):
        names.update(token for token in listing.replace("\\", " ").split() if "/" not in token)
    if not names:
        raise ValueError("F* dependency analysis listed no modules")
    errors, modules = [], set()
    for name in sorted(names):
        if not (directory / name).is_file():
            errors.append(f"{name}: listed by F* but not generated")
            continue
        stem = name.rsplit(".", 1)[0]
        callee = re.fullmatch(r"Func(?:Impl)?_(\w+)", stem)
        if callee and callee.group(1) in functions:
            continue
        if callee:
            if callee.group(1) not in registered:
                errors.append(f"{name}: the contract of {callee.group(1)}, which no kernel proves")
            continue
        implementation = directory / f"{stem}.fst"
        if not implementation.is_file():
            errors.append(f"{name}: an interface without an implementation")
            continue
        construct = unchecked(implementation.read_text())
        if construct:
            errors.append(f"{implementation.name}: {construct} switches checking off")
        modules.add(implementation.name)
    if errors:
        raise ValueError("\n".join(errors))
    return sorted(modules)


if __name__ == "__main__":
    if sys.argv[1] == "--dependencies":
        location, fstar, pulse, launcher = Path(sys.argv[2]), sys.argv[3], sys.argv[4], Path(sys.argv[5])
        try:
            print("\n".join(generated_dependencies(location, fstar, pulse, sys.argv[6:], registered_functions(launcher))))
        except (OSError, ValueError) as error:
            sys.exit(f"[pal] {location.name}: {error}")
        sys.exit(0)
    location = Path(sys.argv[1])
    try:
        check(location, sys.argv[2:])
    except (OSError, ValueError) as error:
        sys.exit(f"[pal] {location.name}: {error}")
