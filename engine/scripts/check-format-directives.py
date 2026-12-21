#!/usr/bin/env python3
"""Every format that reaches femu_format uses only the directives femu_format_directive knows.

femu_format refuses any other directive, so a `%x` in a message would lose the message, and in a key make all keys one.
"""
import pathlib
import re
import sys

KNOWN = {"s", "%", "d", "u", "zu", "ld", "lu", "lld", "llu", ".*s"}
MACROS = {"PRIu64": "llu", "PRId64": "lld", "PRIu32": "u", "PRId32": "d"}
WRAPPER = re.compile(r"^[^\n;{}/#]*?\b(\w+)\([^;{}()]*\.\.\.\)\s*\{(.*?)^\}", re.M | re.S)
MACRO = re.compile(r"^#define (\w+)\([^)]*\.\.\.\)((?:[^\n]*\\\n)*[^\n]*)", re.M)
DEFINE = re.compile(r"^#define (?:[^\n]*\\\n)*[^\n]*", re.M)
TOKEN = re.compile(r'"((?:[^"\\]|\\.)*)"|\b(PRI\w+)\b|[()]')


def arguments(text, start):
    """The format literals of the call whose arguments start at `start`, and the text between them."""
    depth, literals = 1, []
    for token in TOKEN.finditer(text, start):
        if token.group(0) == "(":
            depth += 1
        elif token.group(0) == ")":
            depth -= 1
            if depth == 0:
                return "".join(literals)
        elif token.group(2):
            literals.append(MACROS.get(token.group(2), "?" + token.group(2)))
        else:
            literals.append(token.group(1))
    return "".join(literals)


def faults(sources):
    found, calls, callers = [], 0, {}
    wrappers = {m.group(1) for text in sources.values() for m in WRAPPER.finditer(text) if "femu_format(" in m.group(2)}
    for path, text in sources.items():
        local, size = set(wrappers), -1
        while len(local) != size:
            size = len(local)
            local |= {m.group(1) for m in MACRO.finditer(text) if any(w + "(" in m.group(2) for w in local)}
        callers[path] = local
    for path, text in sources.items():
        defined = [m.span() for m in DEFINE.finditer(text)]
        for call in re.finditer(r"\b(" + "|".join(sorted(callers[path])) + r")\(", text) if callers[path] else ():
            end = text.find(")", call.end())
            if "..." in text[call.end():end] or any(a <= call.start() < b for a, b in defined):
                continue
            line = text.count("\n", 0, call.start()) + 1
            literal = arguments(text, call.end())
            calls += 1
            if not literal:
                found.append(f"{path}:{line}: {call.group(1)} without a literal format")
            at = literal.find("%")
            while at >= 0:
                rest = literal[at + 1:]
                directive = next((d for d in sorted(KNOWN, key=len, reverse=True) if rest.startswith(d)), None)
                if directive is None:
                    found.append(f"{path}:{line}: {call.group(1)} with %{rest[:6]}")
                    directive = ""
                at = literal.find("%", at + 1 + len(directive))
    return set().union(*callers.values()), calls, found


def main():
    good = 'static int w(int a, const char *f, ...) {\n  femu_format(a, f);\n}\nw(1, "%s %%x %" PRIu64 " %.*s", f(")%x"[0]));\n'
    if faults({"t": good.replace('f(")%x"[0])', "f(2)")})[1:] != (1, []) or len(faults({"t": good})[2]) != 1:
        sys.exit("check-format-directives: the check itself is broken")
    root = pathlib.Path(__file__).resolve().parent.parent
    files = [p for d in ("native", "tools") for p in (root / d).rglob("*") if p.suffix in (".c", ".h", ".inc")]
    wrappers, calls, found = faults({str(p.relative_to(root)): p.read_text(errors="replace") for p in files})
    if not wrappers or calls == 0:
        sys.exit("check-format-directives: no caller of femu_format found")
    print("\n".join(found) or f"check-format-directives: {calls} calls of {', '.join(sorted(wrappers))}, known directives only")
    sys.exit(1 if found else 0)


if __name__ == "__main__":
    main()
