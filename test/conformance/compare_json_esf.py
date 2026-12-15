"""Compare ESF values, source order and refusal bytes without starting a service."""
import csv
import json
import os
import random
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "differential"))
import firestore_rest_json_syntax as corpus

MODES = ("plain", "batch", "keys", "official")
TABLE = Path("build/conformance/json-esf.tsv")
DRIVER = "build/conformance/json_esf_driver"
ORACLE = sys.argv[1] if len(sys.argv) > 1 else "tools/diff-oracle/target/debug/femu-diff-oracle"


def pict(row):
    case, position, before, after, _ = row
    if case.startswith("depth"):
        n = int(case[5:])
        return b"[" * n + b"0" + b"]" * n
    if case == "empty":
        return b""
    if case == "invalidUTF8":
        return b'"\xff"'
    prefix, token = {
        "value": (b"", b"}"), "key": (b"{", b","), "colon": (b"{k", b"]"),
        "array": (b"[true", b"}"), "object": (b"{k:true", b"]"),
        "quote": (b'"', b"abc"), "escape": (b'"', b'\\q"'),
        "comma": (b"[1,", b"]"), "trailing": (b"{}", b"x"),
    }[case]
    if before == "split" and case in ("array", "object", "colon", "trailing"):
        prefix = {"array": b'[', "object": b'{k:', "colon": b'{', "trailing": b''}[case]
        prefix += '"€"'.encode() + b" " * 17
    else:
        length = 21 if before == "split" else int(before)
        prefix = prefix.ljust(length) if case not in ("quote", "escape") else prefix.rjust(length)
    if position == "first":
        prefix = prefix.lstrip()
    elif position == "eof":
        return prefix
    elif position in ("lf", "crlf"):
        prefix += b"\n" if position == "lf" else b"\r\n"
    if after == "split":
        token = token.ljust(19) + "€".encode()
    else:
        token = token.ljust(int(after))
    return prefix + token


def inputs():
    yield from corpus.SYNTAX_CASES.values()
    yield from corpus.LENIENT_ROUTE_BODIES.values()
    for *_, body in corpus.edge_cases():
        yield body
    yield from (path.read_bytes() for path in sorted(Path("test/fuzz/corpus/fs_json_syntax").glob("*")) if path.is_file())
    samples = [
        br"{'\u007a':'first',a:'a','\u007a':'last'}",
        br"{writes:[{}, {update:{fields:{z:1,a:2,z:3}}}]}",
        br"{writes:[{update:{fields:{z:1,a:2},fields:{k:1,j:2}}}]}",
        br"{'~/':[{b:1,a:0}],x:0}", b"{a:{z:1,x:2},a:0}",
        br'''{structuredQuery: {limit: 3,}, nullValue: 'it\'s', trueish: 1, $k_1: "a	b\q\v\u00e9\ud83d\ude00", nums: [-0, -12, 18446744073709551615, 1e2, 1.5, 1., -.5, 01.5,]}''',
        b"[true,false,null,{},[],1.125,1E-10]", b"{a: 'x', b: [1]} trailing",
        b'"abc\x00def"', b"1." + b"0" * 260, b"0.5e+3",
    ]
    yield b"{a{:1}"
    yield from samples
    yield from (b"true", b"false", b"null", b"{}", b"[]", b"tru", b"fals", b"nul",
                b"1e", b"1E", b"1e-", b"1E+", b"1.0", b"1.", b"-", b"-0", b"0", b"1", b"9",
                b"9223372036854775807", b"9223372036854775808", b"-9223372036854775808",
                b"{x", b"[abcd", b"[abcde", b'"abc', b'"abc\\', b'"a\\n',
                b"[" * 99 + b"{x:{", b"[" * 100 + b"]" * 100, b"{" + b"x:" + b"[" * 100)
    for n in (19, 20, 21, 63, 64, 65, 127, 128, 129, 255, 256, 257):
        yield b"}" + b"x" * (n - 1)
        yield b'"' + b"a" * n + b'"'
        yield b"1." + b"0" * (n - 2)
    for byte in range(128):
        yield b"{" + bytes([byte]) + b":1}"
        yield bytes([byte]) + b"true"
    for lead in (0xdf, 0xe0, 0xe1, 0xed, 0xef, 0xf0, 0xf1, 0xf4, 0xf5):
        for second in (0x7f, 0x80, 0x8f, 0x90, 0x9f, 0xa0, 0xbf, 0xc0):
            yield bytes([lead])
            yield bytes([lead, second])
            for third in (0x7f, 0x80, 0xbf, 0xc0):
                yield bytes([lead, second, third])
    for code in ("007f", "0080", "07ff", "0800", "d7ff", "d800", "dbff", "dc00", "dfff", "e000", "ffff"):
        escape = b'"\\u' + code.encode()
        yield escape + b'"'
        yield escape
        yield escape[:-1]
        for low in ("dbff", "dc00", "dfff", "e000"):
            pair = escape + b"\\u" + low.encode()
            yield pair
            yield pair[:-1]
            yield pair + b'"'
    for n in (1023, 1024, 1025):
        for suffix in (b"", "€".encode()):
            yield b"[" * 99 + b'{"' + b"k" * n + suffix + b'":['
    for *_, body in corpus.generate_random_cases(10000, 1):
        yield body
    rng = random.Random(88)
    for i in range(10000):
        body = rng.choice(samples)
        at = rng.randrange(len(body) + 1)
        replacement = bytes([rng.randrange(256)]) if i % 3 else str(i).encode()
        yield body[:at] + replacement + body[at + i % 2:]


def unhex(length, text):
    data = bytes.fromhex(text)
    if len(data) != int(length):
        raise ValueError("invalid frame size")
    return data


def order(events, mode, value):
    """Use the parser's preorder events so overwritten subtrees remain observable."""
    if mode == "plain":
        return None
    stack, batch, recorded = [], [], {}
    for event in events:
        depth, kind, size, key = event.split(":")
        del stack[int(depth):]
        path = ()
        if stack:
            parent, keys, base = stack[-1]
            segment = unhex(size, key).decode() if parent == "{" else len(keys)
            keys.append(segment)
            path = base + (segment,)
        keys = []
        stack.append((kind, keys, path))
        if path == ("writes",) and kind == "[":
            batch.clear()
        if kind == "{":
            recorded.setdefault(path, []).append(keys)
            if (len(path) == 4 and path[0] == "writes" and isinstance(path[1], int)
                    and path[2:] == ("update", "fields")):
                while len(batch) <= path[1]:
                    batch.append([])
                batch[path[1]] = keys
    if mode == "batch":
        return [list(dict.fromkeys(keys)) for keys in batch]
    all_keys, visible = {}, {}
    for path, lists in recorded.items():
        pointer = "".join("/" + str(k).replace("~", "~0").replace("/", "~1") for k in path)
        for keys in lists:
            if len(keys) > 1 and len(set(keys)) == len(keys):
                all_keys[pointer] = keys
    def walk(v, ptr):
        if isinstance(v, dict):
            if ptr in all_keys:
                visible[ptr] = all_keys[ptr]
            for k, child in v.items():
                walk(child, ptr + "/" + k.replace("~", "~0").replace("/", "~1"))
        elif isinstance(v, list):
            for i, child in enumerate(v):
                walk(child, f"{ptr}/{i}")
    walk(value, "")
    return [visible, [all_keys[p] for p in sorted(all_keys)]]


def decode(line, mode, native):
    *events, frame = line.split()
    tag, length, text = frame.split(":")
    data = unhex(length, text)
    if tag == "err":
        return tag, data
    value = json.loads(data)
    if native:
        value = [value, order(events, mode, value)]
    return tag, json.dumps(value, sort_keys=True, separators=(",", ":"))


def storage():
    # Both templates are private in fireemu-adapter-http. Read their literals directly,
    # including the Rust expression that determines the caret indentation.
    repo = Path(os.environ.get("FEMU_REFERENCE_REPO") or "../firebase-emulator")
    source = (repo / "crates/fireemu-adapter-http/src/storage.rs").read_text()
    brace, = re.findall(r'("Parse Error: Unexpected [^"]+")\.to_owned\(\)', source)
    colon, = re.findall(r'("Parse Error: Unexpected [^"]+"),\s*" "\.repeat\(rest\.len\(\)\)', source)
    words = ["", "a", "invalid-json", *("X" * n for n in (19, 20, 21, 1024, 1025))]
    frames = "".join(f"storage:{len(w)}:{w.encode().hex()}\n" for w in words)
    lines = subprocess.check_output([DRIVER], input=frames, text=True).splitlines()
    if len(words) != len(lines):
        raise ValueError("missing or extra Storage output")
    for w, line in zip(words, lines):
        expected = json.loads(colon).format(" " * len(w), rest=w) if w else json.loads(brace)
        if line != f"err:{len(expected)}:{expected.encode().hex()}":
            raise ValueError(f"Storage caret mismatch at length {len(w)}")
    print(f"Storage: {len(words)} refusal messages, 0 differences")


def main():
    start = time.monotonic()
    storage()
    with TABLE.open() as f:
        rows = list(csv.reader(f, delimiter="\t"))[1:]
    cases = [(row[-1], pict(row)) for row in rows]
    cases.extend((mode, body) for body in inputs() for mode in MODES)
    failures = accepted = 0
    for offset in range(0, len(cases), 1000):
        chunk = cases[offset:offset + 1000]
        frames = "".join(f"{mode}:{len(body)}:{body.hex()}\n" for mode, body in chunk)
        def run(*args):
            lines = subprocess.check_output(args, input=frames, text=True).splitlines()
            if len(lines) != len(chunk):
                raise ValueError("missing or extra output")
            return lines
        for (mode, body), c, rust in zip(chunk, run(DRIVER), run(ORACLE, "json-esf")):
            got, want = decode(c, mode, True), decode(rust, mode, False)
            accepted += want[0] == "ok"
            if got != want:
                if failures < 4:
                    print(mode, body.hex()[:150], repr(got)[:180], repr(want)[:180])
                failures += 1
    print(f"ESF: {len(cases)} cases ({len(rows)} PICT), {accepted} accepted, {failures} differences, {time.monotonic()-start:.2f}s")
    return int(failures != 0)


if __name__ == "__main__":
    sys.exit(main())
