#!/usr/bin/env python3
"""Deterministic TOML mutants for the differential check: `toml_mutate.py SEED COUNT OUT_DIR`.

Each mutant starts from a toml-test document (the comparison also runs it with `schemaVersion = 1` prepended, so
the reference reaches its value checks) and applies one to three edits: delete, duplicate or swap lines, insert a structural character,
splice a line from another document, or flip a byte."""
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SUITE = os.path.join(ROOT, "test/external/toml-test/tests")
ALPHABET = b"[]{}=.,\"' \t\n#-:+_0123456789eETZtfnaix\\u\r"


def corpus():
    out = []
    for base, _, names in os.walk(SUITE):
        for name in sorted(names):
            if name.endswith(".toml"):
                with open(os.path.join(base, name), "rb") as f:
                    out.append(f.read())
    return sorted(out)


def mutate(rng, doc, docs):
    lines = doc.split(b"\n")
    for _ in range(rng.randint(1, 3)):
        op = rng.randrange(7)
        if op == 0 and lines:
            del lines[rng.randrange(len(lines))]
        elif op == 1 and lines:
            i = rng.randrange(len(lines))
            lines.insert(i, lines[i])
        elif op == 2 and len(lines) > 1:
            i, j = rng.randrange(len(lines)), rng.randrange(len(lines))
            lines[i], lines[j] = lines[j], lines[i]
        elif op == 3:
            other = rng.choice(docs).split(b"\n")
            lines.insert(rng.randrange(len(lines) + 1), rng.choice(other))
        else:
            text = b"\n".join(lines)
            i = rng.randrange(len(text) + 1)
            if op == 4:
                text = text[:i] + bytes([rng.choice(ALPHABET)]) + text[i:]
            elif op == 5 and text:
                text = text[:i] + text[i + 1:]
            elif text:
                i = min(i, len(text) - 1)
                text = text[:i] + bytes([rng.choice(ALPHABET)]) + text[i + 1:]
            lines = text.split(b"\n")
    return b"\n".join(lines)


def main(seed, count, out_dir):
    rng = random.Random(int(seed))
    docs = corpus()
    os.makedirs(out_dir, exist_ok=True)
    for n in range(int(count)):
        with open(os.path.join(out_dir, f"m{n:06d}.toml"), "wb") as f:
            f.write(mutate(rng, rng.choice(docs), docs))


if __name__ == "__main__":
    main(*sys.argv[1:])
