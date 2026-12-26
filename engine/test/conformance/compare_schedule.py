"""Compare pure Functions parsers and fixed-offset next-run calculations."""
import ast
import csv
import hashlib
import json
import random
import re
import subprocess
import sys
from pathlib import Path

SPEC = "https://raw.githubusercontent.com/firebase/firebase-tools/v16.0.1/src/functions/env.spec.ts"
SHA = "3078fa53044b0c8a2742ce4ab0434436cdd449163e118537ffda1b44ecb4f290"


def upstream_inputs():
    # npm only ships lib/functions/env.js. Read literals from the matching test source without executing it.
    path = Path("build/schedule/env-16.0.1.spec.ts")
    if not path.exists():
        source = subprocess.check_output(["curl", "-fsSL", "--max-time", "30", SPEC])
    else:
        source = path.read_bytes()
    if hashlib.sha256(source).hexdigest() != SHA:
        raise SystemExit("Unexpected firebase-tools env.spec.ts digest")
    if not path.exists():
        path.write_bytes(source)
    literals = re.findall(r"^        input: (.*?),\n        want:", source.decode(), re.M | re.S)
    if len(literals) != 34:
        raise SystemExit(f"Unexpected fixture count {len(literals)}")
    return [ast.literal_eval('"' + s[1:-1].replace('"', r'\"').replace("\n", r"\n") + '"') if s.startswith("`") else ast.literal_eval(s) for s in literals]


def generate():
    rng = random.Random(560424)
    pick = rng.choice
    cron, groc, env = [], [], upstream_inputs()
    env.append("\nBAR###\nFOO=foo\n// not a comment\n=missing key\n")
    with Path("verification/pict/schedule-oracles.tsv").open() as table:
        rows = list(csv.DictReader(table, delimiter="\t"))
    if len(rows) != 20:
        raise SystemExit("Unexpected schedule matrix size")
    for row in rows:
        minute = dict(all="*", stepped="*/5", list="0,30", last="59")[row["Minute"]]
        day = dict(any="* *", first="1 *", last="31 *", leap="29 feb")[row["Day"]]
        weekday = dict(any="*", sunday="0", workweek="mon-fri")[row["Weekday"]]
        offset = dict(UTC=0, east=32400, west=-25200)[row["Offset"]]
        cron.append((f"{minute} 0 {day} {weekday}", offset, 1709164800))
        expr = dict(ordinal="1st friday of quarter 9:00", interval="every 5 minutes",
                    daily="every day 23:59")[row["Groc"]]
        groc.append((expr, offset, 1709164800))
        key = dict(normal="FOO", allowed="FIREBASE_SECRET_REF_A", reserved="PORT")[row["Key"]]
        quote = dict(plain="", single="'", double='"')[row["Quote"]]
        suffix = " # tail" if row["Comment"] == "yes" else ""
        env.append(f"{key}={quote}a\\nb{quote}{suffix}")
    for _ in range(512):
        offset = pick([0, -25200, 19800, 32400])
        after = rng.randrange(1600000000, 1900000000)
        minute = pick(["*", "0,15,45", "*/7", str(rng.randrange(61))])
        hour = pick(["*", "1-10", "*/3", str(rng.randrange(25))])
        date = pick(["* *", "1,15 *", "1-5 jan,jul", "28 feb"])
        weekday = pick(["*", "sun", "1,3", "tue-fri"])
        cron.append((f"{minute} {hour} {date} {weekday}", offset, after))
        clock = f"{rng.randrange(25):02}:{rng.randrange(61):02}"
        ordinal = pick(["1st", "second", "1st,5th"])
        day = pick(["monday", "friday", "wed,thu"])
        period = pick(["month", "quarter", "feb,aug"])
        groc.append((pick([f"every {rng.randrange(61)} minutes", f"every day {clock}",
                           f"every saturday {clock}", f"1,15 of jan,jul {clock}",
                           f"{ordinal} {day} of {period} {clock}"]), offset, after))
        key = pick(["FOO", "FOO_1", "_X", "KIT_VAR", "K_SERVICE", "bad"])
        quote = pick(["", '"', "'"])
        val = pick(["", "x y", "a#b", "例", "x\\ty", "x\\ny", str(rng.randrange(10000))])
        prefix = pick(["", "export ", "  "])
        suffix = pick(["", " # demo", "\nFOO=other"])
        env.append(f"{prefix}{key} = {quote}{val}{quote}{suffix}")
    return cron, groc, env


def run(command, data, count):
    output = subprocess.check_output(command, input=data, text=True).splitlines()
    if len(output) != count:
        raise SystemExit(f"{command[0]} returned {len(output)} of {count} rows")
    return output


def whitespace_inputs():
    spaces = dict(plain=" ", lf="\n", blank="\n \t\n", crlf="\r\n", unicode="\u3000\n\xa0")
    quotes = dict(single="'", double='"', bare="")
    with Path("verification/pict/dotenv-space.tsv").open() as table:
        rows = list(csv.DictReader(table, delimiter="\t"))
    if len(rows) != 15:
        raise SystemExit("Unexpected dotenv whitespace matrix size")
    for row in rows:
        gap = spaces[row["Space"]]
        q = quotes[row["Style"]]
        a, b, c = [gap if row["Position"] == p else " " for p in ("export", "key", "value")]
        yield f"export{a}FOO{b}={c}{q}x{q} # tail\nBAR=y"
    pick = random.Random(9112).choice
    gaps = [*spaces.values(), "", "\t", "\v", "\f", "\ufeff", "\u2028"]
    for _ in range(4096):
        prefix = pick(["", "export" + pick(gaps)])
        q = pick(["'", '"'])
        value = pick(["", "a#b", "a\nb", "例", "a\\nb", "a\\tb"])
        suffix = pick(["", " # tail", "\nBAR=y", "\nFOO=z"])
        yield f"{pick(gaps)}{prefix}FOO{pick(gaps)}={pick(gaps)}{q}{value}{q}{suffix}"


def main(cli, repo):
    cron, groc, env = generate()
    lines = [f"SCHED_NEXT\t{s.encode().hex()}\t{o}\t{a}\n" for s, o, a in cron + groc]
    lines.extend(f"DOTENV\t{s.encode().hex()}\n" for s in env)
    native = run([cli, "diff-m7"], "".join(lines), len(lines))
    reference = run(["build/schedule-oracle"], "".join(lines), len(lines))
    external = run(["build/cron-oracle"], "".join(f"{s}\t{o}\t{a}\n" for s, o, a in cron), len(cron))
    external.extend([None] * len(groc))
    external.extend(run(["node", "tools/schedule/env.cjs", repo], json.dumps(env), len(env)))
    known = json.loads(Path(__file__).with_name("schedule_known_differences.json").read_text())
    observed = []
    inputs = cron + groc + env
    for i, (c, rust, other) in enumerate(zip(native, reference, external)):
        if c != (other if i >= len(cron) + len(groc) else rust):
            raise SystemExit(f"Native mismatch at synthetic case {i}: {inputs[i]!r}, {c!r}, {rust!r}, {other!r}")
        if other is not None and rust != other:
            observed.append(dict(input=list(inputs[i]) if i < len(cron) else inputs[i], fireemu=rust, external=other))
    if any(not item.get("reason", "").strip() for item in known) or observed != [
            {k: v for k, v in item.items() if k != "reason"} for item in known]:
        raise SystemExit(f"Unexplained or stale schedule differences: {observed!r}")
    extra = list(whitespace_inputs())
    data = "".join(f"DOTENV\t{s.encode().hex()}\n" for s in extra)
    actual = run([cli, "diff-m7"], data, len(extra))
    expected = run(["node", "tools/schedule/env.cjs", repo], json.dumps(extra), len(extra))
    for i, (c, js) in enumerate(zip(actual, expected)):
        if c != js:
            raise SystemExit(f"Whitespace mismatch at synthetic case {i}: {extra[i]!r}, {c!r}, {js!r}")
    print(f"schedule: {len(cron)} cron, {len(groc)} groc, {len(env)+len(extra)} dotenv, "
          f"{len(lines)} Rust, {len(cron)+len(env)+len(extra)} external, {len(lines)+len(cron)+len(env)+len(extra)} checks, 0 failures")
    print(f"known differences: {len(known)}")


if __name__ == "__main__":
    main(*sys.argv[1:])
