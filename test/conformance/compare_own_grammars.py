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
REFUSED = "customAttributes must be a JSON object"
# Pieces of Gson's lenient grammar, whole and broken.
PIECES = ["{", "}", "[", "]", ",", ";", ":", "=", "=>", '"a"', "'b'", "x", "1", "-0", "01", "1e400", "1.5", "true", "NULL",
          "nul", "yes no", " ", "\n", "\r", "\t", "\f", "/*c*/", "/*\n*/", "//d\n", "#e\n", "/", "\\", r'"\u0041"',
          r'"\ud83d\ude00"', r'"\q"', r'"\u12g4"', r'"\u1', '"\\\'"', '"\\\n"', '"\n"', "あ", "😀", '"', "'", "*", "-", ".",
          "\ufeff", ")]}'\n", "\u2028", '"あ"', '{"k":', "[1,", "a:", '"a":']
WORDS = ["1", "-2.5", "yes", '"s"', "'t'", "true", "Null", "/*c*/3", r'"\n"', "é", "1e5", "[]", "{}", ""]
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


def lenient_value(rng, depth):
    """A text of Gson's lenient grammar."""
    kind = rng.random()
    if depth and kind < .3:
        return "{" + rng.choice(",;").join(
            rng.choice(["a", '"b"', "'c'", "1", "é"]) + rng.choice([":", "=", "=>", " : "]) + lenient_value(rng, depth - 1)
            for _ in range(rng.randrange(4))) + "}"
    if depth and kind < .5:
        return "[" + rng.choice([",", ";", " , "]).join(lenient_value(rng, depth - 1) for _ in range(rng.randrange(4))) + "]"
    return rng.choice(WORDS)


def lenient_texts(count, seed=20261217):
    rng = random.Random(seed)
    for _ in range(count):
        if rng.random() < .5:
            yield "".join(rng.choice(PIECES) for _ in range(rng.randrange(1, 12)))
            continue
        text = lenient_value(rng, 4)
        for _ in range(rng.randrange(3)):
            at = rng.randrange(len(text) + 1)
            text = text[:at] + rng.choice([*PIECES, ""]) + text[at + rng.randrange(2):]
        yield text


def boundary_texts():
    """Every escape at the edges of its range, as a value, as a name in a path, and in the text that a refusal quotes.

    A name without quotes sends the text past the strict parser, which answers first."""
    units = [0x1F, 0x20, 0x7F, 0x80, 0x9F, 0xA0, 0x7FF, 0x800, 0x2027, 0x2028, 0x2029, 0x202A, 0xD7FF, 0xE000, 0xFFFF]
    digits = [f"\\u123{chr(code)}" for code in range(0x21, 0x7F) if chr(code) not in "\"\\"]
    pairs = [f"\\u{high:04x}\\u{low:04x}" for high in (0xD800, 0xD801, 0xDBFF) for low in (0xDC00, 0xDC01, 0xDFFF)]
    letters = [f"\\{chr(code)}" for code in range(0x21, 0x7F)]
    raw = ["\x7f", "\x80", "\x9f", "\xa0", "\u07ff", "\u0800", "\u2027", "\u2028", "\u2029", "\u202a", "\uffff", "\U00010000", "\U0010ffff"]
    for piece in [f"\\u{unit:04x}" for unit in units] + [f"\\u{unit:04X}" for unit in units] + digits + pairs + letters + raw:
        yield from ["{a:'" + piece + "'}", "'" + piece + "'", "{'" + piece + "':[1,}"]
    for piece in raw:
        yield from ["{a:" + piece + "}", "{" + piece + " x", "[1,/*" + piece, "{a:1 //" + piece, piece]
    yield from ["/*", "/**", "/*/", "/***/1", "{a=", "{a=>", "{a=>1}", "{a=1}", "/", "{a:1}/", "#", "//", "{a:1}//", '{"":[1,}']
    yield from [")]}'", ")]}'\n", ")]}'\n{a:1}", " )]}'\n{a:1", ")]}'\n\n{a:1", "\ufeff", "\ufeff{a", "{a:'" + "x" * 2042 + "'}"]
    yield from ["1e", "1e+", "1e-", "1e+5", "1e-5", "e5", "1ee5"]


def check_production(native):
    """Production's own answers. A reserved name is refused by the account, not by the reader."""
    rows = json.loads((HERE / "custom_attributes_production.json").read_text())
    repo = Path(os.environ.get("FEMU_REFERENCE_REPO") or "../firebase-emulator")
    steps = json.loads((repo / "conformance/auth-account-production.json").read_text())
    steps = steps["programs"]["auth-account/admin/custom-attributes"]["steps"]
    for case, text in [("invalid-json", "{not json"), ("json-array", "[1,2]"), ("json-string", '"text"'), ("json-null", "null")]:
        rows.append({"input": text, "status": 400, "message": steps[case]["body"]["error"]["message"]})
    for row, answer in zip(rows, run([native, "auth"], [row["input"] for row in rows])):
        message = "INVALID_CLAIMS : " + answer["message"] if "message" in answer else None
        refused = None if row.get("message", "").startswith("FORBIDDEN_CLAIM") else row.get("message")
        if message != refused:
            raise ValueError(f"production answered {row}, C {answer}")
        if row.get("stored", row["input"]) != row["input"]:
            raise ValueError(f"production changed the stored text: {row}")
    return len(rows)


def plain(answer):
    """Leave out what is a matter of writing: 1 and 1.0, the order of names, and a name repeated in a quoted array."""
    head, mark, shown = answer.get("message", "").partition("Not a JSON Object: ")
    if shown.startswith('"'):
        return head, mark, shown
    value = answer["value"] if "value" in answer else json.loads(shown) if mark else None
    # C writes a number outside the range of a double as null.
    value = json.loads(json.dumps(value), parse_int=float, parse_constant=lambda name: None)
    return head, mark, json.dumps(value, sort_keys=True).replace("-0.0", "0.0")


def unsafe(text, accepted):
    """C does not read a text with these as Gson does: it refuses it in its own words."""
    text = re.sub(r"\\u[dD][89abAB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}", "", text)
    if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]|\\u[dD][89a-fA-F]|\\u.{0,3}[\U00010000-\U0010ffff]", text, re.S):
        return True
    # An escaped control character is a value like any other. Only a message does not show it.
    return not accepted and bool(re.search(r"\\u00|\\[bf]", text))


def compare_auth(native):
    # A control character in what a refusal quotes: the message is neither cut nor passed on.
    controls = ['{"a":"\\u12' + chr(code) + '4"}' for code in (0, 1, 27, 31, 127, 128, 133, 159)]
    controls += [f'{{a:{quote}{chr(code)}{quote}}}' for code in (0, 1, 8, 11, 12, 14, 31) for quote in ('"', "'")]
    controls += ["{a:b\x1f}", "{a\x1f:1}", '{a:"' + "x" * 2043 + '"}']
    halves = [r"\ud800", r"\udbff", r"\udc00", r"\udfff", r"\ud800x", r"\ud800\ud800\udc00", r"\ud800\u0041", r"\udc00\ud800", "\\ud800\U00010000"]
    controls += ['{a:"' + half + '"}' for half in halves]
    for text, answer in zip(controls, run([native, "auth"], controls)):
        if answer != {"message": REFUSED}:
            raise ValueError(f"{text!r} is answered with {answer}")
    texts = list(dict.fromkeys([*cases("auth"), *boundary_texts(), *lenient_texts(30000)]))
    objects = own = failures = 0
    for text, c, gson_answer in zip(texts, run([native, "auth"], texts), run(gson(), texts)):
        objects += "value" in gson_answer
        if c.get("message") == REFUSED and unsafe(text, "value" in gson_answer):
            own += 1
        elif plain(c) != plain(gson_answer):
            print(json.dumps([text, c, gson_answer]))
            failures += 1
    print(f"auth: {len(texts)} inputs against Gson ({objects} objects, {own} refused in C's own words), "
          f"{check_production(native)} production answers")
    return len(texts), failures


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
    lines = output.stdout.split("\n")[:-1]  # splitlines() also splits at U+2028
    if len(lines) != len(inputs):
        raise ValueError(f"{command[0]} returned {len(lines)} rows for {len(inputs)} inputs")
    return [json.loads(line) for line in lines]


def same(left, right):
    # Python equality conflates true with 1 and discards the sign of floating zero.
    # A number outside the range of a double reads as an infinity on both sides.
    return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)


def main(native, oracle):
    known = json.loads((HERE / "own_grammars_known.json").read_text())
    total, failures = compare_auth(native)
    matched = 0
    for grammar in ("event", "rtdb"):
        inputs = list(dict.fromkeys(cases(grammar)))
        total += len(inputs)
        actual = run([native, grammar], inputs)
        references = {"rust": run([oracle, "own-grammars", grammar], inputs)}
        for name, expected in references.items():
            for text, c, ref in zip(inputs, actual, expected):
                if same(c, ref):
                    continue
                key = f"{grammar}/{name}/{text}"
                pin = known.pop(key, None)
                if pin and pin.get("reason", "").strip() and same(pin["native"], c) and same(pin["reference"], ref):
                    matched += 1
                    continue
                print(json.dumps([key, c, ref], ensure_ascii=True))
                failures += 1
        print(f"{grammar}: {len(inputs)} inputs against {', '.join(references)}")
    for key in known:
        print("Stale difference", repr(key))
        failures += 1
    print(f"Own grammars: {total} inputs, {matched} known, {failures} unexplained")
    return int(bool(failures))


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
