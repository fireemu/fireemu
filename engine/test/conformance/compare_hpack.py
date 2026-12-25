#!/usr/bin/env python3
"""Checks the HPACK decoder against hpack-test-case (spec) and against h2 0.4.19 as the reference reads it.

Spec: the examples of RFC 7541 Appendix C (hpack-cases/rfc7541-appendix-c.json, extracted from the RFC text by
extract_rfc7541_examples.py), handwritten cases for representations the others lack (hpack-cases/handwritten.json)
and every story of every encoder in hpack-test-case (build/external/hpack-test-case, fetched by
test/external/fetch.sh) is decoded on one connection table; each block must give exactly the expected field list,
in order. Size updates in the suite stay within 4096 bytes, the SETTINGS_HEADER_TABLE_SIZE the server advertises
(nghttp2-16384-4096 names the encoder's own table size; its wire update is 4096).

Independent decoder: the same stories and mutants go to golang.org/x/net/http2/hpack (tools/conformance-oracle-go),
which decodes HPACK without HTTP checks. On every block both decoders give the same field list in wire order, or
both refuse it and stop.

Compatibility: the same stories, and mutants of them (one block changed, later blocks dropped), are given to
tools/conformance-oracle (h2's Codec, as hyper's server receives them). For every block:
  - h2 ends the connection exactly when the decoder does, or the case is a pinned difference;
  - when h2 resets the stream, the server does not accept the request;
  - when both decode the block and h2 keeps the fields, the fields agree after h2's normalization (pseudo-header
    fields in a fixed order, then regular fields grouped by name in order of first appearance).
Differences are pinned in hpack_known_differences.json by category, with the reason they are kept and the count
for the default run (20,000 mutants, seed 1); new categories or higher counts fail, and a lower count must be
re-pinned with --write-baseline, which keeps the reasons.
"""
import argparse
import collections
import csv
import json
import os
import random
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SUITE = os.path.join(ROOT, "build/external/hpack-test-case")
DRIVER = os.path.join(ROOT, "build/conformance/hpack_driver")
ORACLE = os.environ.get(
    "FEMU_CONFORMANCE_ORACLE",
    os.path.join(ROOT, "build/conformance-oracle/release/conformance-oracle"),
)
GO_ORACLE = os.path.join(ROOT, "build/conformance/conformance-oracle-go")
BASELINE = os.path.join(ROOT, "test/conformance/hpack_known_differences.json")
CASES = os.path.join(ROOT, "test/conformance/hpack-cases")
PICT_TABLE = os.path.join(ROOT, "verification/pict/hpack-conformance.tsv")
PSEUDO_ORDER = [":method", ":scheme", ":authority", ":path", ":protocol", ":status"]


def story_of(sid, story, source):
    cases = sorted(story["cases"], key=lambda c: c["seqno"])
    blocks = [c["wire"] for c in cases]
    expected = [[[k.encode().hex(), v.encode().hex()] for h in c["headers"] for k, v in h.items()] for c in cases]
    return {"id": sid, "blocks": blocks, "expected": expected, "table": story.get("table_size", 4096), "source": source}


def load_stories():
    stories = []
    for name in sorted(os.listdir(CASES)):
        with open(os.path.join(CASES, name), encoding="utf-8") as f:
            for story in json.load(f):
                stories.append(story_of(f"{name}/{story['description']}", story, "recorded"))
    for encoder in sorted(os.listdir(SUITE)):
        d = os.path.join(SUITE, encoder)
        if not os.path.isdir(d) or encoder in ("raw-data", "util") or encoder.startswith("."):
            continue
        for name in sorted(os.listdir(d)):
            if not name.endswith(".json"):
                continue
            with open(os.path.join(d, name), encoding="utf-8") as f:
                stories.append(story_of(f"{encoder}/{name}", json.load(f), "recorded"))
    return stories


def mutate(rng, story):
    blocks = list(story["blocks"])
    i = rng.randrange(len(blocks))
    raw = bytearray(bytes.fromhex(blocks[i]))
    op = rng.randrange(5)
    if op == 0 and raw:
        raw[rng.randrange(len(raw))] ^= 1 << rng.randrange(8)
    elif op == 1:
        raw.insert(rng.randrange(len(raw) + 1), rng.randrange(256))
    elif op == 2 and raw:
        del raw[rng.randrange(len(raw))]
    elif op == 3 and raw:
        del raw[rng.randrange(len(raw)):]
    else:
        raw[rng.randrange(len(raw) + 1):rng.randrange(len(raw) + 1)] = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 4)))
    blocks[i] = raw.hex()
    return blocks[: i + 1]


def run_tool(cmd, files):
    out = subprocess.run(cmd, input="\n".join(files) + "\n", capture_output=True, text=True, check=False)
    if out.returncode != 0:
        sys.exit(f"{cmd[0]} failed: {out.stderr[-2000:]}")
    return {json.loads(line)["file"]: json.loads(line) for line in out.stdout.splitlines() if line}


def normalize(fields):
    pseudo = {bytes.fromhex(n).decode("latin-1"): v for n, v in fields if bytes.fromhex(n).startswith(b":")}
    out = [[p.encode().hex(), pseudo[p]] for p in PSEUDO_ORDER if p in pseudo]
    groups = collections.OrderedDict()
    for n, v in fields:
        if not bytes.fromhex(n).startswith(b":"):
            groups.setdefault(n, []).append(v)
    for n, vs in groups.items():
        out.extend([n, v] for v in vs)
    return out


def _prefix_int(b, pos, bits):
    mask = (1 << bits) - 1
    value = b[pos] & mask
    pos += 1
    if value < mask:
        return value, pos
    shift = 0
    while True:
        x = b[pos]
        pos += 1
        value += (x & 0x7F) << shift
        shift += 7
        if not x & 0x80:
            return value, pos


def size_update_after_field(block_hex):
    """Whether a dynamic table size update (001xxxxx) follows a header field in the block (RFC 7541 section 4.2)."""
    b = bytes.fromhex(block_hex)
    pos = 0
    seen_field = False
    try:
        while pos < len(b):
            x = b[pos]
            if x & 0x80:
                _, pos = _prefix_int(b, pos, 7)
            elif x & 0xE0 == 0x20:
                if seen_field:
                    return True
                _, pos = _prefix_int(b, pos, 5)
                continue
            else:
                idx, pos = _prefix_int(b, pos, 6 if x & 0xC0 == 0x40 else 4)
                if idx == 0:
                    n, pos = _prefix_int(b, pos, 7)
                    pos += n
                n, pos = _prefix_int(b, pos, 7)
                pos += n
            seen_field = True
    except IndexError:
        return False
    return False


def block_classes(block_hex):
    """The representations a block contains and whether any of its strings is Huffman coded (to the first error)."""
    b = bytes.fromhex(block_hex)
    pos = 0
    reps = set()
    huffman = False
    try:
        while pos < len(b):
            x = b[pos]
            if x & 0x80:
                reps.add("indexed")
                _, pos = _prefix_int(b, pos, 7)
                continue
            if x & 0xE0 == 0x20:
                reps.add("sizeupdate")
                _, pos = _prefix_int(b, pos, 5)
                continue
            kind = "incremental" if x & 0xC0 == 0x40 else "never" if x & 0xF0 == 0x10 else "without"
            reps.add(kind)
            idx, pos = _prefix_int(b, pos, 6 if kind == "incremental" else 4)
            for _ in range(2 if idx == 0 else 1):
                huffman |= bool(b[pos] & 0x80)
                n, pos = _prefix_int(b, pos, 7)
                pos += n
    except IndexError:
        pass
    return reps, "yes" if huffman else "no"


def classify_connection_diff(block_hex, c_fields):
    """Names the reason h2 ends the connection on a block the decoder reads."""
    if c_fields == "hpack_error":
        return "decoder-error-h2-accepts"
    for n, v in c_fields:
        name = bytes.fromhex(n)
        value = bytes.fromhex(v)
        if name.startswith(b":"):
            if name not in [p.encode() for p in PSEUDO_ORDER]:
                return "h2-connection-error:unknown-pseudo"
            if name in (b":authority", b":scheme", b":path") and not _utf8(value):
                return "h2-connection-error:pseudo-not-utf8"
            if name == b":status" and not (len(value) == 3 and value.isdigit() and value[:1] != b"0"):
                return "h2-connection-error:bad-status"
            if name == b":method" and not _token(value):
                return "h2-connection-error:bad-method"
        else:
            if not name or not all(_tchar(b) and not (65 <= b <= 90) for b in name):
                return "h2-connection-error:bad-name"
            if any(b < 0x20 and b != 0x09 or b == 0x7F for b in value):
                return "h2-connection-error:bad-value"
    return "h2-connection-error:other"


def _utf8(b):
    try:
        b.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def _tchar(b):
    return chr(b) in "!#$%&'*+-.^_`|~" or chr(b).isalnum() and b < 128


def _token(b):
    return len(b) > 0 and all(_tchar(x) for x in b)


def table_probes(tmp, failures):
    """Observe the connection table through indexed reads on a new stream, including after RST_STREAM."""
    prefix = "828684010161"  # GET http / and :authority a, without indexing.
    probes = {}
    with open(os.path.join(ROOT, "verification/pict/hpack-table.tsv"), encoding="ascii") as f:
        for i, row in enumerate(csv.DictReader(f, delimiter="\t")):
            capacity = int(row["Capacity"])
            duplicate = row["DuplicateMethod"]
            index = int(row["Index"])
            # x:a and x:b occupy 34 bytes each. Duplicate :method is a stream error even after a regular header.
            # Signal the selected size on the wire as well as the SETTINGS upper bound.
            update = bytes([0x3f, 34 * capacity - 31]).hex()
            first = update + prefix + "4001780161"
            second = prefix + ("82" if duplicate == "before" else "") + "4001780162" + ("82" if duplicate == "after" else "")
            probe = prefix + bytes([128 + index]).hex()
            path = os.path.join(tmp, f"table{i}.hex")
            with open(path, "w", encoding="ascii") as out:
                out.write(f"table {34 * capacity}\n{first}\n{second}\n{probe}\n")
            probes[path] = (capacity, duplicate, index)
    decoded = run_tool([DRIVER], probes)
    reference = run_tool([ORACLE, "hpack"], probes)
    for path, (capacity, duplicate, index) in probes.items():
        c = decoded[path]["value"]
        r = reference[path]["value"]
        reset = duplicate != "none"
        missing = index > 61 + capacity
        scopes = ["accept", "stream" if reset else "accept", "connection" if missing else "accept"]
        if [b["server"] for b in c] != scopes or [b.get("error", "accept") for b in r] != scopes:
            failures.append(f"table {capacity}/{duplicate}/{index}: expected scopes {scopes}, got {c} and {r}")
            continue
        if reset and r[1] != {"error": "stream", "reason": 1, "stream": 3, "block": 1}:
            failures.append(f"table {capacity}/{duplicate}/{index}: wrong reset {r[1]}")
        if missing:
            # Same GOAWAY code difference as goaway-reason:compression-error-vs-1 in the existing corpus.
            if c[2]["fields"] != "hpack_error" or r[2] != {"error": "connection", "reason": 1, "block": 2}:
                failures.append(f"table {capacity}/{duplicate}/{index}: wrong eviction response {c[2]} and {r[2]}")
        else:
            expected = ["78", "62" if index == 62 else "61"]
            if c[2]["fields"][-1:] != [expected] or r[2]["fields"] != normalize(c[2]["fields"]):
                failures.append(f"table {capacity}/{duplicate}/{index}: expected {expected}, got {c[2]} and {r[2]}")
    return len(probes)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mutants", type=int, default=0)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--write-baseline", action="store_true")
    ap.add_argument("--report", type=int, default=5)
    args = ap.parse_args()

    stories = load_stories()
    failures = []
    diffs = collections.Counter()
    examples = {}
    rng = random.Random(args.seed)
    with tempfile.TemporaryDirectory(prefix="hpack-conformance-") as tmp:
        probe_count = table_probes(tmp, failures)
        cases = []
        for i, s in enumerate(stories):
            cases.append(("story", s, s["blocks"], os.path.join(tmp, f"s{i:05d}.hex")))
        # One mutant in ten edits an RFC or handwritten case, which use representations the recorded traffic lacks.
        spec_cases = [s for s in stories if s["id"].startswith(("rfc7541", "handwritten"))]
        for i in range(args.mutants):
            s = rng.choice(spec_cases) if rng.random() < 0.1 else rng.choice(stories)
            cases.append(("mutant", s, mutate(rng, s), os.path.join(tmp, f"m{i:06d}.hex")))
        for _, story, blocks, path in cases:
            with open(path, "w", encoding="ascii") as f:
                if story["table"] != 4096:
                    f.write(f"table {story['table']}\n")
                f.write("\n".join(b or "-" for b in blocks) + "\n")
        files = [c[3] for c in cases]
        c_out = run_tool([DRIVER], files)
        r_out = run_tool([ORACLE, "hpack"], files)
        g_out = run_tool([GO_ORACLE], files)

        spec_blocks = 0
        realized = set()
        go_blocks = 0
        h2_field_blocks = 0
        for kind, story, blocks, path in cases:
            c_blocks = c_out[path]["value"]
            r_blocks = r_out[path]["value"]
            g_blocks = g_out[path]["value"]
            source = story["source"] if kind == "story" else "mutant"
            # A mutant's earlier blocks are unchanged story blocks; only its last, edited block is a mutant block.
            for j in range(len(c_blocks)) if kind == "story" else [len(c_blocks) - 1]:
                c = c_blocks[j]
                outcome = "hpackerror" if c["fields"] == "hpack_error" else "accept" if c["server"] == "accept" else "reset"
                reps, huffman = block_classes(blocks[j])
                realized.update((source, r, huffman, outcome) for r in reps)
            for j in range(min(len(c_blocks), len(g_blocks))):
                go_blocks += 1
                want = "hpack_error" if g_blocks[j].get("error") else g_blocks[j]["fields"]
                if c_blocks[j]["fields"] == "hpack_error" and want != "hpack_error" and size_update_after_field(blocks[j]):
                    cat = "go-accepts-size-update-after-field"
                    diffs[cat] += 1
                    examples.setdefault(cat, f"{kind} {story['id']} block {j}: {blocks[j][:160]}")
                    break
                if c_blocks[j]["fields"] != want:
                    failures.append(f"go {kind} {story['id']} block {j}: decoder {str(c_blocks[j]['fields'])[:120]} go {str(want)[:120]}: {blocks[j][:160]}")
                    break
            else:
                if len(g_blocks) != len(c_blocks):
                    failures.append(f"go {kind} {story['id']}: {len(c_blocks)} blocks decoded, go {len(g_blocks)}")
            if len(r_blocks) != len(c_blocks) and not (r_blocks and r_blocks[-1].get("error") == "connection"):
                failures.append(f"compat {kind} {story['id']}: {len(c_blocks)} blocks decoded, h2 {len(r_blocks)}")
            if kind == "story":
                for j, want in enumerate(story["expected"]):
                    spec_blocks += 1
                    got = c_blocks[j]["fields"] if j < len(c_blocks) else "missing"
                    if got != want:
                        failures.append(f"spec {story['id']} block {j}: got {str(got)[:200]} want {str(want)[:200]}")
            for j in range(min(len(c_blocks), len(r_blocks))):
                c, r = c_blocks[j], r_blocks[j]
                # complete_h2_stream_headers maps server HPACK errors to GOAWAY(9)
                # and semantic errors to RST_STREAM(1). The h2 Codec validates only a subset of request semantics.
                c_conn = c["server"] == "connection"
                if c_conn != (c["fields"] == "hpack_error"):
                    failures.append(f"compat {kind} {story['id']} block {j}: HPACK and request decoder disagree on scope")
                if r.get("error"):
                    if r.get("block") != j or r.get("error") not in ("connection", "stream"):
                        failures.append(f"compat {kind} {story['id']} block {j}: unexpected h2 diagnostic {r}")
                    if r.get("error") == "stream" and (r.get("stream") != 2 * j + 1 or r.get("reason") != 1):
                        failures.append(f"compat {kind} {story['id']} block {j}: wrong stream or reset reason {r}")
                    if r.get("error") == "connection" and (j + 1 != len(r_blocks) or r.get("reason") is None):
                        failures.append(f"compat {kind} {story['id']} block {j}: incomplete or nonterminal GOAWAY {r}")
                r_conn = r.get("error") == "connection"
                if c_conn != r_conn:
                    if r_conn and r.get("reason") != 1:
                        failures.append(f"compat {kind} {story['id']} block {j}: unexpected h2 connection reason {r}")
                    cat = classify_connection_diff(blocks[j], c["fields"]) if r_conn else "decoder-error-h2-accepts"
                    diffs[cat] += 1
                    examples.setdefault(cat, f"{kind} {story['id']} block {j}: {blocks[j][:160]}")
                    break
                if c_conn:
                    # The server sends GOAWAY COMPRESSION_ERROR (0x9) for every HPACK error (RFC 9113 section 4.3).
                    if r.get("reason") != 9:
                        cat = f"goaway-reason:compression-error-vs-{r.get('reason')}"
                        diffs[cat] += 1
                        examples.setdefault(cat, f"{kind} {story['id']} block {j}: {blocks[j][:160]}")
                    break
                if r.get("error") == "stream":
                    if c["server"] == "accept":
                        failures.append(f"compat {kind} {story['id']} block {j}: h2 resets the stream, server accepts: {blocks[j][:160]}")
                    continue
                if "fields" in r and not r.get("over_size"):
                    h2_field_blocks += 1
                if "fields" in r and not r.get("over_size") and normalize(c["fields"]) != r["fields"]:
                    failures.append(f"compat {kind} {story['id']} block {j}: fields differ from h2: {blocks[j][:160]}")

    with open(PICT_TABLE, encoding="utf-8") as f:
        rows = [tuple(line.rstrip("\n").split("\t")) for line in f][1:]
    for row in rows:
        if row not in realized:
            failures.append(f"pict row not exercised: {' '.join(row)} (verification/pict/hpack-conformance.tsv)")

    entries = {}
    if os.path.exists(BASELINE):
        with open(BASELINE, encoding="utf-8") as f:
            entries = json.load(f)
    if args.write_baseline:
        entries = {cat: {"count": n, "why": entries.get(cat, {}).get("why", "TODO: explain")} for cat, n in sorted(diffs.items())}
        with open(BASELINE, "w", encoding="utf-8") as f:
            json.dump(entries, f, indent=2)
            f.write("\n")
    pinned = {cat: e["count"] for cat, e in entries.items()}
    for cat, e in entries.items():
        if not e.get("why") or e["why"].startswith("TODO"):
            failures.append(f"pinned difference {cat} has no reason")
    # Counts are pinned for the default run; other runs may only show pinned categories.
    default_run = (args.mutants, args.seed) == (20000, 1)
    for cat, n in sorted(diffs.items()):
        if cat not in pinned or (default_run and n > pinned[cat]):
            failures.append(f"difference {cat}: {n} cases, {pinned.get(cat, 0)} pinned; e.g. {examples[cat]}")
    stale = [cat for cat, n in pinned.items() if default_run and diffs.get(cat, 0) < n]
    for cat in stale:
        failures.append(f"pinned difference {cat} fell from {pinned[cat]} to {diffs.get(cat, 0)}: rerun with --write-baseline")

    for line in failures[: args.report]:
        print(line)
    print(f"hpack conformance: {len(stories)} stories (RFC 7541, handwritten, hpack-test-case), {spec_blocks} spec blocks, {args.mutants} mutants, "
          f"{len(rows)} PICT rows, {probe_count} dynamic table probes, "
          f"{go_blocks} blocks compared with Go, {h2_field_blocks} field lists compared with h2, "
          f"pinned differences {dict(sorted(diffs.items()))}, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
