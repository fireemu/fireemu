"""Compare parser results independently of HTTP response policy."""
import csv
import hashlib
import json
import os
from pathlib import Path
import random
import re
import subprocess
import sys

HERE = Path(__file__).parent
TABLE = Path("verification/pict/own-grammars.tsv")
BARE_WORD = re.compile(r"[ \t\n\f\r]*[^\s/\\\\;#={}\[\]:,\"']")
GSON_SHA = "57928d6e5a6edeb2abd3770a8f95ba44dce45f3b23b7a9dc2b309c581552a78b"


def gson():
    jars = Path.home().glob(".gradle/caches/modules-2/files-2.1/com.google.code.gson/gson/2.11.0/*/*.jar")
    jar = Path(os.environ.get("GSON_JAR") or next(jars, "build/gson-2.11.0.jar"))
    if not jar.exists() and "GSON_JAR" not in os.environ:
        subprocess.run(["curl", "-fsSL", "-o", jar,
                        "https://repo.maven.apache.org/maven2/com/google/code/gson/gson/2.11.0/gson-2.11.0.jar"], check=True)
    if hashlib.sha256(jar.read_bytes()).hexdigest() != GSON_SHA:
        raise ValueError("expected Gson 2.11.0")
    return ["java", "-cp", jar, "tools/OwnGson.java"]


def check_source():
    repo = Path(os.environ.get("FEMU_REFERENCE_REPO") or "../firebase-emulator")
    source = (repo / "crates/fireemu-adapter-http/src/identity_toolkit.rs").read_text()
    adapter = Path("tools/diff-oracle/src/own_auth.rs").read_text()
    for function in ("parse_lenient_gson_object", "quote_lenient_gson_keys", "gson_line_col", "scan_object_key", "scan_json_string", "skip_json_ws", "scan_json_number", "scan_json_value", "malformed_custom_attributes_message"):
        start = source.index(f"fn {function}(")
        if source[start:source.index("\n}", start) + 2] not in adapter:
            raise ValueError(f"Auth source changed for {function}")
    recordings = json.loads((repo / "conformance/auth-account-production.json").read_text())
    return recordings["programs"]["auth-account/admin/custom-attributes"]["steps"]


def cases(grammar):
    bodies = dict(object='{}', duplicate='{"z":1,"a":2,"z":3}', colon='{not json',
                  truncated='{"k":', invalidKey='{"山":1,\n"bad.key":0}',
                  number='-42', array='[true,false,null]', escaped=r'{"a":"\uD83D\uDE00"}')
    prefixes = dict(plain="", crlf="\r\n", space=" ")
    with TABLE.open() as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            if row["grammar"] == grammar:
                yield prefixes[row["prefix"]] + bodies[row["body"]]
    yield from ["", "null", "true", '"hi"', '{"a": [2.5,{},false,null]}', '{"a":1}x']
    rng = random.Random(794)
    for i in range(100):
        yield json.dumps({f"z{i}": [rng.randrange(-10000, 10000), "雪", i % 2 == 0], "a": {}},
                         ensure_ascii=False)
    if grammar == "auth":
        yield from ['[1,2]', '"text"', "{not json", "{a\n b", '{"a" 1}', "{x:1}", "{雪 x", "{_a9 $x", "{a\txyz"]
        yield from ['{a:"\x7f"}', '{a:"\u0080"}', '{"a":1e400', '1e400 x']
        yield from ["1e400", "-1E400", "1.2.3", "1e2e3", "trueX", "true1", "true-", "nullx", "TRUE", "False", "nULL", "1x", "1-2",
                    "01", "1.", "-", "NaN", "not json", "trueX y", "true x", "1 x", " x\n y", "a'b", 'a"b', "a<b", "x,",
                    "x:1", "x]", "x{", "1.2.3}", "x;", "x=1", "x\\y", '"a"b', "[1]2"]
        yield from ["\u3000", "\u00a0", "\v"]
        for n in (992, 993, 994):
            yield '{x:"' + "a" * n + '"}'
        for n in (64, 65):
            yield "{" + "a" * n + " b"
        for n in (1024, 1025):
            yield "{x y".ljust(n)
        return
    if grammar == "rtdb":
        yield from [r'{"\uD800":1}', r'{"d":{"b":{"p":"\uD800"}}}',
                    r'{"d":{"b":{"authvar":"\uD800"}}}', '{"x":1,"x":null}',
                    '{"x":{"a":1},"x":{"b":2}}', '{"x":1,".value":2}', '{".sv":"timestamp"}']
    for n in ((64, 65) if grammar == "event" else (512, 513)):
        yield "[" * n + "0" + "]" * n
    yield from ['{"x":{"z":1,"b":2,"z":3}}', '{"雪":"😀","a/b":null}', '{"a#":0}',
                '{".priority":0,".sv":"timestamp"}', "1e400", "-0", "1.", "01",
                "9223372036854775808", "18446744073709551615", "1e-300", '"abc\\',
                r'"\uD800"', '"\x00"', '"\\q"', "[]x", "true false", '{"a" 0}', '[1,]', '{"a":1,}']
    for _ in range(250):
        text = rng.choice(list(bodies.values()))
        i = rng.randrange(len(text))
        yield text[:i] + rng.choice(["", "}", "\\", '"', "\n", "0", ":"]) + text[i+1:]


def run(command, inputs):
    data = "".join(s.encode().hex() + "\n" for s in inputs)
    output = subprocess.run(command, input=data, capture_output=True, text=True, check=True)
    lines = output.stdout.splitlines()
    if len(lines) != len(inputs):
        raise ValueError(f"{command[0]} returned {len(lines)} rows for {len(inputs)} inputs")
    return [json.loads(line) for line in lines]


def same(left, right):
    # Python equality conflates true with 1 and discards the sign of floating zero.
    # A number outside the range of a double reads as an infinity on both sides.
    return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)


def main(native, oracle):
    recordings = check_source()
    known = json.loads((HERE / "own_grammars_known.json").read_text())
    total = failures = matched = words = 0
    for grammar in ("auth", "event", "rtdb"):
        inputs = list(dict.fromkeys(cases(grammar)))
        total += len(inputs)
        actual = run([native, grammar], inputs)
        references = {"rust": run([oracle, "own-grammars", grammar], inputs)}
        if grammar == "auth":
            references["gson"] = run(gson(), inputs)
            for case, raw in [("invalid-json", "{not json"), ("json-array", "[1,2]"),
                              ("json-string", '"text"'), ("json-null", "null")]:
                message = recordings[case]["body"]["error"]["message"]
                if "INVALID_CLAIMS : " + actual[inputs.index(raw)]["message"] != message:
                    raise ValueError(f"Firebase recording mismatch for {case}")
        for name, expected in references.items():
            for n, (text, c, ref) in enumerate(zip(inputs, actual, expected)):
                if same(c, ref):
                    continue
                # Production reads a bare word as Gson does. The reference calls it malformed, or trailing bytes
                # after the JSON value it starts with. C follows Gson, which checks these inputs as well.
                if (grammar == "auth" and name == "rust" and BARE_WORD.match(text) and ref["error"] == "malformed"
                        and same(c, references["gson"][n])):
                    words += 1
                    continue
                key = f"{grammar}/{name}/{text}"
                pin = known.pop(key, None)
                if pin and pin.get("reason", "").strip() and same(pin["native"], c) and same(pin["reference"], ref):
                    matched += 1
                    continue
                print(json.dumps([key, c, ref], ensure_ascii=True))
                failures += 1
        print(f"{grammar}: {len(inputs)} inputs against {', '.join(references)}")
    if not words:
        print("The reference now reads bare words as Gson does: drop BARE_WORD")
        failures += 1
    for key in known:
        print("Stale difference", repr(key))
        failures += 1
    print(f"Own grammars: {total} inputs, {matched} known, {words} bare words, {failures} unexplained")
    return int(bool(failures))


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
