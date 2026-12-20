#!/usr/bin/env python3
"""Helper for prove-kernel.sh: generate a copy of verify-pal.sh registering only the named PAL kernels and their dependencies.

  prove-kernel.py select <launcher> <out-script> <stamps-in> <stamps-out> <label>... [--add <fn>...] [--translate-only]

- From <launcher>'s (scripts/verify-pal.sh) registry (`# femu-registry-begin`..`# femu-registry-end`), keep the named
  labels plus kernels whose source files are directly or transitively included by those translation units. Include
  closures come from `clang -MM` with the same INC and PAL_CPP as verify-pal.sh. `--add <fn>` also keeps kernels proving
  that function (when planning reports "no registered kernel proves this contract of <fn>").
- Bytes outside the registry are untouched (the script ID is computed from verify-pal.sh at $0, so changing anything
  outside breaks cache key consistency). Verified here.
- Writes <stamps-in> (existing stamp filenames, one per line) minus the named labels to <stamps-out>. Dependency kernels
  may reuse stamps; named kernels always run F* (F* itself checks .checked reuse by content).
- `--translate-only` strips planning/proving (schedule_kernels and femu_finish), ending after PAL translation and
  diagnostic checks (for tmtc --build-cmd so untranslatable mutants are classified as unbuildable). Writes no stamps.
- Prints kept labels (with target/dependency role) to stdout.
"""

import os
from pathlib import Path
import re
import shlex
import subprocess
import sys

BEGIN = "# femu-registry-begin"
END = "# femu-registry-end"


def split_launcher(text):
    begin = text.index(BEGIN)
    head_end = text.index("\n", begin) + 1
    end = text.index(END)
    return text[:head_end], text[head_end:end], text[end:]


def entries(registry):
    """Logical registry lines (preserving continuation lines) with label, source, and functions."""
    out, pending = [], []
    for line in registry.splitlines(keepends=True):
        pending.append(line)
        if line.rstrip("\n").endswith("\\"):
            continue
        logical = "".join(pending)
        pending = []
        joined = logical.replace("\\\n", " ").strip()
        if not joined.startswith("verify_kernel "):
            continue
        words = shlex.split(joined)
        out.append({"text": logical, "label": words[1], "src": os.path.normpath(words[2]), "fns": words[3:]})
    if pending:
        sys.exit("prove-kernel: a registry line ends with a continuation")
    return out


def shell_value(head, name):
    match = re.search(rf'^{name}="([^"]*)"$', head, re.MULTILINE)
    if not match:
        sys.exit(f"prove-kernel: {name}=\"...\" not found in the launcher")
    return match.group(1).split()


def include_closure(src, inc, cpp):
    """Files read by `src` (including itself), queried via clang's preprocessor with verify-pal.sh's flags."""
    clang = "/usr/bin/clang" if os.access("/usr/bin/clang", os.X_OK) else "clang"
    result = subprocess.run([clang, "-x", "c", "-MM", "-MT", "t", *inc, *cpp, src],
                            capture_output=True, text=True, check=False)
    if result.returncode != 0:
        sys.exit(f"prove-kernel: clang -MM {src} failed:\n{result.stderr}")
    words = result.stdout.replace("\\\n", " ").split(":", 1)[1].split()
    return {os.path.normpath(word) for word in words} | {os.path.normpath(src)}


def select(launcher, out_script, stamps_in, stamps_out, args):
    labels, added, rest, translate_only = [], [], list(args), False
    while rest:
        word = rest.pop(0)
        if word == "--translate-only":
            translate_only = True
        elif word == "--add":
            added.append(rest.pop(0))
        else:
            labels.append(word)
    if not labels:
        sys.exit("prove-kernel: name at least one kernel label")
    text = Path(launcher).read_text()
    head, registry, tail = split_launcher(text)
    kernels = entries(registry)
    by_label = {kernel["label"]: kernel for kernel in kernels}
    missing = [label for label in labels if label not in by_label]
    if missing:
        sys.exit(f"prove-kernel: not registered in {launcher}: {' '.join(missing)}")
    inc, cpp = shell_value(head, "INC"), shell_value(head, "PAL_CPP")
    closure = set()
    for label in labels:
        closure |= include_closure(by_label[label]["src"], inc, cpp)
    keep = set(labels)
    for kernel in kernels:
        if kernel["src"] in closure or any(fn in kernel["fns"] for fn in added):
            keep.add(kernel["label"])
    unknown = [fn for fn in added if not any(fn in kernel["fns"] for kernel in kernels)]
    if unknown:
        sys.exit(f"prove-kernel: no registered kernel proves {' '.join(unknown)}")
    chosen = "".join(kernel["text"] for kernel in kernels if kernel["label"] in keep)
    copy = head + chosen + tail
    outside = lambda s: s[:s.index("\n", s.index(BEGIN)) + 1] + s[s.index(END):]
    if outside(copy) != outside(text):
        sys.exit("prove-kernel: the copy differs from the launcher outside the registry")
    if translate_only:
        copy = head + chosen + END + "\necho \"prove-kernel: translated and checked, not proved\"\n"
    Path(out_script).write_text(copy)
    stamps = Path(stamps_in).read_text().split() if Path(stamps_in).exists() else []
    trusted = [stamp for stamp in stamps if stamp.split("@", 1)[0] not in labels]
    Path(stamps_out).write_text("".join(f"{stamp}\n" for stamp in trusted))
    for kernel in kernels:
        if kernel["label"] in keep:
            role = "target" if kernel["label"] in labels else "dependency"
            print(f"{role}\t{kernel['label']}\t{kernel['src']}")


if __name__ == "__main__":
    if len(sys.argv) < 6 or sys.argv[1] != "select":
        sys.exit(__doc__)
    select(*sys.argv[2:6], sys.argv[6:])
