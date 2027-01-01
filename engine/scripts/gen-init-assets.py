"""Refresh the compressed templates in femu_cli_init.c from its FEMU_NO_ZLIB literals."""
import ast
from pathlib import Path
import sys
import zlib


def render(raw):
    # Keep every build-specific schema URL in the literal prefix.
    out = []
    for name in ("reference_toml", "reference_jsonc"):
        data = raw.split(f"static const char {name}[] =\n")[1].split(";\n\n")[0]
        cut = data.index("\n", data.rindex("FEMU_INIT_SCHEMA_URL"))
        body = "".join(ast.literal_eval(line.strip()) for line in data[cut:].splitlines() if line.strip()).encode()
        packed = zlib.compress(body, 9)
        out.extend([
            f"static const char {name}_prefix[] =",
            data[:cut] + ";",
            f"static char {name}[sizeof({name}_prefix) + {len(body)}U];",
            f"static const unsigned char {name}_z[] = {{",
        ])
        for i in range(0, len(packed), 24):
            out.append("  " + ",".join(map(str, packed[i:i+24])) + ",")
        out.append("};")
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    path = Path(__file__).resolve().parents[1] / "tools/femu_cli_init.c"
    original = path.read_text()
    start = original.index("static const char reference_toml_prefix[]")
    end = original.index("#else", start)
    updated = original[:start] + render(original[end:]) + original[end:]
    if sys.argv[1:] == ["--check"]:
        if updated != original:
            sys.exit("Regenerate the reference templates with scripts/gen-init-assets.py")
    elif len(sys.argv) == 1:
        path.write_text(updated)
    else:
        sys.exit("usage: gen-init-assets.py [--check]")
