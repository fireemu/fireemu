"""Reject incomplete PAL translations before accepting any verification receipt."""

import json
from pathlib import Path
import re
import sys


UNPROVED = re.compile(r"\b(?:admit|assume|magic)\b|contract dropped")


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
                if not re.search(definition, source, re.MULTILINE) or UNPROVED.search(source):
                    errors.append(f"{module.name}: missing proof or dropped contract")
    if errors:
        raise ValueError("\n".join(errors))


if __name__ == "__main__":
    location = Path(sys.argv[1])
    try:
        check(location, sys.argv[2:])
    except (OSError, ValueError) as error:
        sys.exit(f"[pal] {location.name}: {error}")
