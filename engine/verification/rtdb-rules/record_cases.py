#!/usr/bin/env python3
"""Records the reference's answers to rules files that no recording of the official emulator covers, as
test/data/rtdb/rules-load-cases.tsv (the table format of gen_load_records.py, source `case`).

  python3 verification/rtdb-rules/record_cases.py <femu-diff-oracle binary> > test/data/rtdb/rules-load-cases.tsv

The binary is the differential oracle built from this tree (verification/rtdb-rules/run-oracle.sh leaves it in
<work>/target/release/femu-diff-oracle); its `rtdb-rules-answers` mode answers as `PUT /.settings/rules.json` of the
reference does. The cases: hostile text (NUL, control characters, bytes that are not UTF-8, escapes JSON does not
have, surrogates written alone), nesting at the bounds, the limits of the diagnostics, and regular expressions on
both sides of the determinization guard.
"""

import json
import subprocess
import sys


def js(text):
    """`text` as a JSON string (ASCII only, so every other character is an escape)."""
    return json.dumps(text)


def read_rule(expr):
    return ('{"rules":{".read":' + js(expr) + "}}").encode()


def raw_rule(expr_bytes):
    """A `.read` whose string holds `expr_bytes` as they are."""
    return b'{"rules":{".read":"' + expr_bytes + b'"}}'


def cases():
    out = []

    def add(name, data):
        out.append((name, data if isinstance(data, bytes) else data.encode("utf-8", "surrogatepass")))

    # --- NUL and control characters ---
    for label, c in [("nul", "\x00"), ("soh", "\x01"), ("us", "\x1f"), ("del", "\x7f"), ("c1", "\x85")]:
        add("ctl-%s-raw-in-literal" % label, raw_rule(("'a%sb' == 'a'" % c).encode()))
        add("ctl-%s-escaped-in-literal" % label, read_rule("'a%sb' == 'a'" % c))
        add("ctl-%s-raw-in-expression" % label, raw_rule(("auth %s!= null" % c).encode()))
        add("ctl-%s-escaped-in-expression" % label, read_rule("auth %s!= null" % c))
        add("ctl-%s-raw-in-name" % label, raw_rule(("au%sth != null" % c).encode()))
        add("ctl-%s-raw-in-key" % label, ('{"rules":{"a%sb":{".read":true}}}' % c).encode())
        add("ctl-%s-escaped-in-key" % label, '{"rules":{"a\\u%04xb":{".read":true}}}' % ord(c))
        add("ctl-%s-escaped-in-wildcard" % label, '{"rules":{"$a\\u%04xb":{".read":true}}}' % ord(c))
        add("ctl-%s-raw-between-tokens" % label, ('{"rules":%s{".read":true}}' % c).encode())
        add("ctl-%s-raw-in-comment" % label, ('{"rules":/* %s */{".read":true}} // %s' % (c, c)).encode())
        add("ctl-%s-raw-in-index" % label, ('{"rules":{".indexOn":"a%sb"}}' % c).encode())
        add("ctl-%s-escaped-in-index" % label, '{"rules":{".indexOn":["a\\u%04xb"]}}' % ord(c))
        add("ctl-%s-in-regex" % label, read_rule("'a'.matches(/a%sb/)" % c))
        add("ctl-%s-first" % label, (c + '{"rules":{}}').encode())
        add("ctl-%s-last" % label, ('{"rules":{}}' + c).encode())
    add("ctl-newline-raw-in-literal", raw_rule(b"'a\nb' == 'a'"))
    add("ctl-newline-raw-in-expression", raw_rule(b"auth\n!= null &&\n foo"))
    add("ctl-cr-raw-in-expression", raw_rule(b"auth\r!= null &&\r foo"))
    add("ctl-crlf-then-error", b'{\r\n"rules":{\r\n".read":"foo"}}')
    add("ctl-tab-raw-in-expression", raw_rule(b"auth\t!= null && foo"))
    add("ctl-ff-vt-in-expression", read_rule("auth\x0b!=\x0cnull && foo"))
    add("ctl-ls-ps-in-expression", read_rule("auth\u2028!= null &&\u2029foo"))
    add("ctl-nbsp-bom-in-expression", read_rule("auth\u00a0!= null &&\ufefffoo"))
    add("ctl-format-in-name", read_rule("au\u200bth != null && f\u200eoo"))
    add("ctl-format-only", read_rule("\u200b"))
    add("ctl-bom-first", b'\xef\xbb\xbf{"rules":{".read":"foo"}}')
    add("ctl-bom-in-key", '{"rules":{"\ufeffa":{".read":"foo"}}}')
    add("ctl-space-kinds-between-tokens", '{\u00a0"rules"\u2003:\u3000{\u1680".read"\u2028:\u2029true\u0085}}')
    add("ctl-zero-width-between-tokens", '{"rules":\u200b{".read":true}}')

    # --- Bytes that are not UTF-8 (read as U+FFFD, one per maximal broken sequence) ---
    broken = [
        ("80", b"\x80"), ("bf", b"\xbf"), ("c0-80", b"\xc0\x80"), ("c1-bf", b"\xc1\xbf"), ("c2", b"\xc2"),
        ("e0-80-80", b"\xe0\x80\x80"), ("e0-a0", b"\xe0\xa0"), ("ed-a0-80", b"\xed\xa0\x80"),
        ("ed-bf-bf", b"\xed\xbf\xbf"), ("ef-bf", b"\xef\xbf"), ("f0-80-80-80", b"\xf0\x80\x80\x80"),
        ("f0-9f-98", b"\xf0\x9f\x98"), ("f0-9f", b"\xf0\x9f"), ("f4-90-80-80", b"\xf4\x90\x80\x80"),
        ("f5", b"\xf5\x80\x80\x80"), ("f8", b"\xf8\x88\x80\x80\x80"), ("fe", b"\xfe"), ("ff", b"\xff"),
        ("e2-82-then-ascii", b"\xe2\x82("), ("c2-then-c2", b"\xc2\xc2\xa9"),
    ]
    for label, data in broken:
        add("utf8-%s-in-literal" % label, raw_rule(b"'a" + data + b"b' == 'a' && foo"))
        add("utf8-%s-in-expression" % label, raw_rule(b"auth " + data + b" != null"))
        add("utf8-%s-in-key" % label, b'{"rules":{"a' + data + b'b":{".read":"foo"}}}')
        add("utf8-%s-in-key-twice" % label, b'{"rules":{"a' + data + b'":{},"a' + data + b'":{}}}')
        add("utf8-%s-between-tokens" % label, b'{"rules":' + data + b'{".read":true}}')
        add("utf8-%s-in-comment" % label, b'{"rules":/*' + data + b'*/{".read":"foo"}}')
        add("utf8-%s-at-end" % label, b'{"rules":{".read":"foo' + data)
        add("utf8-%s-alone" % label, data)
    add("utf8-fffd-and-broken-keys-collide", b'{"rules":{"\xef\xbf\xbd":{},"\xff":{}}}')
    add("utf8-valid-two-three-four", '{"rules":{"\u00e9":{},"\u20ac":{},"\U0001f600":{".read":"foo"}}}')
    add("utf8-valid-extremes", '{"rules":{"\u0080\u07ff\u0800\ud7ff\ue000\uffff\U00010000\U0010ffff":{".read":"foo"}}}')

    # --- Escapes of the JSON string ---
    for label, esc in [
        ("x", "\\x41"), ("short-u", "\\u12"), ("bad-u", "\\uZZZZ"), ("bad-u-last", "\\u004G"), ("slash", "\\/"),
        ("quote", "\\'"), ("zero", "\\0"), ("a", "\\a"), ("v", "\\v"), ("upper-u", "\\U0041"), ("u-plus", "\\u+041"),
        ("u-space", "\\u 041"), ("u-fullwidth", "\\u\uff10041"), ("b", "\\b"), ("f", "\\f"), ("n", "\\n"),
        ("r", "\\r"), ("t", "\\t"), ("bs", "\\\\"), ("dq", '\\"'), ("u-upper-hex", "\\u00E9"), ("u-nul", "\\u0000"),
    ]:
        add("esc-%s-in-rule" % label, '{"rules":{".read":"\'a%sb\' == \'a\' && foo"}}' % esc)
        add("esc-%s-in-key" % label, '{"rules":{"a%sb":{".read":"foo"}}}' % esc)
        add("esc-%s-in-index" % label, '{"rules":{".indexOn":"a%sb",".read":"foo"}}' % esc)
        add("esc-%s-in-rules-key" % label, '{"rul%ses":{}}' % esc)
    add("esc-backslash-at-end", '{"rules":{".read":"foo\\')
    add("esc-backslash-before-quote-at-end", '{"rules":{".read":"foo\\"')
    add("esc-u-at-end", '{"rules":{".read":"foo\\u00')
    add("esc-rules-key-escaped", '{"\\u0072ules":{".read":"foo"}}')
    add("esc-rule-key-escaped", '{"rules":{"\\u002eread":"foo"}}')
    add("esc-index-key-escaped", '{"rules":{"\\u002eindexOn":"a","\\u002eindexOn":"b"}}')

    # --- Surrogates written alone ---
    for label, esc in [
        ("high", "\\ud800"), ("high-max", "\\udbff"), ("low", "\\udc00"), ("low-max", "\\udfff"),
        ("pair", "\\ud83d\\ude00"), ("reversed", "\\ude00\\ud83d"), ("high-high", "\\ud83d\\ud83d"),
        ("high-then-char", "\\ud83dx"), ("high-then-escape", "\\ud83d\\u0041"), ("high-then-short", "\\ud83d\\u00"),
        ("high-then-bad", "\\ud83d\\uZZZZ"), ("upper", "\\uD83D\\uDE00"), ("high-low-low", "\\ud83d\\ude00\\ude00"),
    ]:
        add("sur-%s-in-literal" % label, '{"rules":{".read":"\'%s\' == \'a\' && foo"}}' % esc)
        add("sur-%s-in-literal-ok" % label, '{"rules":{".read":"\'%s\' == \'a\'"}}' % esc)
        add("sur-%s-as-name" % label, '{"rules":{".read":"a%s == 1"}}' % esc)
        add("sur-%s-after-error" % label, '{"rules":{".read":"\'%s\' + foo%s"}}' % (esc, esc))
        add("sur-%s-in-key" % label, '{"rules":{"k%s":{".read":"foo"}}}' % esc)
        add("sur-%s-in-key-ok" % label, '{"rules":{"k%s":{".read":true}}}' % esc)
        add("sur-%s-in-key-twice" % label, '{"rules":{"k%s":{},"k%s":{}}}' % (esc, esc))
        add("sur-%s-in-wildcard" % label, '{"rules":{"$k%s":{".read":"$k%s == \'a\' && foo"}}}' % (esc, esc))
        add("sur-%s-in-index" % label, '{"rules":{".indexOn":["k%s"]}}' % esc)
        add("sur-%s-in-regex" % label, '{"rules":{".read":"\'a\'.matches(/%s/)"}}' % esc)
        add("sur-%s-in-regex-class" % label, '{"rules":{".read":"\'a\'.matches(/^[%s-%s]$/i)"}}' % (esc, esc))
    add("sur-two-different-keys", '{"rules":{"\\ud800":{},"\\ud801":{}}}')
    add("sur-same-key-raw-fffd", '{"rules":{"\\ud800":{},"\ufffd":{}}}')
    add("sur-pair-and-raw-same-key", '{"rules":{"\\ud83d\\ude00":{},"\U0001f600":{}}}')
    add("sur-two-wildcards", '{"rules":{"$\\ud800":{},"$\\ud801":{}}}')
    add("sur-js-escape-lone", read_rule("'\\ud83d' == 'a' && foo"))
    add("sur-js-escape-lone-ok", read_rule("'\\ud83d'.length == 1"))
    add("sur-js-escape-pair", read_rule("'\\ud83d\\ude00'.length == 2"))
    add("sur-js-escape-in-name", read_rule("a\\ud83d == 1"))

    # --- Escapes of the expression's own strings ---
    for label, text in [
        ("x-short", "'\\x4'"), ("x-bad", "'\\xZZ'"), ("u-short", "'\\u41'"), ("u-brace", "'\\u{41}'"),
        ("octal", "'\\101'"), ("eight", "'\\8'"), ("zero", "'\\0'"), ("continuation", "'a\\\nb'"),
        ("continuation-cr", "'a\\\rb'"), ("newline", "'a\nb'"), ("unterminated", "'a"), ("unterminated-dq", '"a'),
        ("backslash-end", "'a\\"), ("nul", "'\\u0000'"), ("name-escape", "\\u0061uth"), ("name-bad-escape", "\\u00zzuth"),
        ("keyword-escape", "\\u0074rue"), ("regex-unterminated", "/a"), ("regex-newline", "/a\nb/"),
        ("regex-class-slash", "/[/]/"), ("regex-escaped-slash", "/\\//"), ("regex-flags", "/a/gi"),
        ("number-then-name", "1a"), ("hex-empty", "0x"), ("exponent-empty", "1e+"), ("dot-dot", "1..a"),
    ]:
        add("js-%s" % label, read_rule(text + " == 'a' && foo"))
        add("js-%s-alone" % label, read_rule(text))

    # --- Nesting at the bounds ---
    for depth in (1, 999, 1000, 1001, 1002, 1003):
        opened = '{"a":' * depth
        closed = "}" * depth
        add("depth-levels-%d-ok" % depth, '{"rules":' + opened + '{".read":true}' + closed + "}")
        add("depth-levels-%d-error" % depth, '{"rules":' + opened + '{".read":"foo"}' + closed + "}")
        add("depth-levels-%d-open" % depth, '{"rules":' + opened)
        wild = "".join('{"$w%d":' % i for i in range(depth))
        add("depth-wildcards-%d" % depth, '{"rules":' + wild + '{".read":"$w0 == $w%d"}' % (depth - 1) + closed + "}")
        add("depth-wildcards-%d-unknown" % depth, '{"rules":' + wild + '{".read":"$w0 == $w%d"}' % depth + closed + "}")
    for depth in (1, 2, 149, 150, 151, 298, 299, 300, 301, 302, 598, 599, 600, 601, 602, 603, 1200, 3000):
        forms = [
            ("parens", "(" * depth + "true" + ")" * depth),
            ("not", "!" * depth + "true"),
            ("negate", "-" * depth + "1 == 1"),
            ("and", "true" + " && true" * depth),
            ("or", "false" + " || true" * depth),
            ("add", "1" + " + 1" * depth + " == 1"),
            ("subtract", "1" + " - 1" * depth + " == 1"),
            ("compare", "1" + " < 1" * depth),
            ("parent", "data" + ".parent()" * depth + ".exists()"),
            ("child", "data" + ".child('a')" * depth + ".exists()"),
            ("member", "auth" + ".token" * depth + " == 1"),
            ("index", "auth" + "['a']" * depth + " == 1"),
            ("ternary", "true ? " * depth + "true" + " : false" * depth),
            ("ternary-tail", "true" + " ? true : true" * depth),
            ("array", "[" * depth + "1" + "]" * depth + " == 1"),
            ("argument", "data.child(" * depth + "'a'" + ".val())" * depth + ".exists()"),
            ("mixed", "!(" * depth + "true" + ")" * depth),
            ("parens-error", "(" * depth + "foo" + ")" * depth),
            ("parens-open", "(" * depth + "true"),
            ("regex-groups", "'x'.matches(/" + "(" * depth + "a" + ")" * depth + "/)"),
            ("regex-optional-groups", "'x'.matches(/" + "(" * depth + "a" + ")?" * depth + "/)"),
            ("regex-optionals", "'x'.matches(/a" + "?" * depth + "/)"),
            ("regex-stars", "'x'.matches(/^(a" + "*)*" * min(depth, 40) + "$/)"),
            ("regex-classes", "'x'.matches(/^" + "[ab]" * depth + "$/)"),
            ("regex-alternatives", "'x'.matches(/^(" + "|".join("a%d" % i for i in range(depth)) + ")$/)"),
            ("string-length", "'" + "a" * depth + "'.length == 1"),
            ("lone-surrogates", "'" + "\\ud83d" * depth + "' == 'a'"),
        ]
        for label, expr in forms:
            add("depth-%s-%d" % (label, depth), read_rule(expr))

    # --- The limits of the diagnostics: 64 errors, 4,096 expressions, 4,096 levels ---
    for count in (1, 2, 63, 64, 65, 66, 200):
        named = ",".join('"k%d":{".read":"foo%d"}' % (i, i) for i in range(count))
        add("diag-errors-%d" % count, '{"rules":{' + named + "}}")
        add("diag-errors-%d-and-root" % count, '{"rules":{".read":"bar",' + named + "}}")
        add("diag-errors-%d-below-wildcard" % count, '{"rules":{"$w":{' + named + '},"a":{".write":"baz"}}}')
        reverse = ",".join('"k%03d":{".read":"foo"}' % (count - i) for i in range(count))
        add("diag-errors-%d-reverse-keys" % count, '{"rules":{' + reverse + "}}")
        three = ",".join('"k%d":{".read":"r%d",".write":"w%d",".validate":"v%d"}' % (i, i, i, i) for i in range(count))
        add("diag-errors-%d-three-rules" % count, '{"rules":{' + three + "}}")
    for count in (4094, 4095, 4096, 4097):
        named = ",".join('"k%d":{".read":"%s"}' % (i, "foo" if i + 1 == count else "true") for i in range(count))
        add("diag-expressions-%d-last-fails" % count, '{"rules":{' + named + "}}")
        empty = ",".join('"k%d":{}' % i for i in range(count))
        add("diag-levels-%d-then-error" % count, '{"rules":{' + empty + ',"z":{".read":"foo"}}}')
        add("diag-levels-%d-error-first" % count, '{"rules":{".read":"foo",' + empty + "}}")
    chain = "".join('"k%d":{".write":"bar%d",' % (i, i) for i in range(70))
    add("diag-chain-70", '{"rules":{' + chain + '".read":"foo"' + "}" * 70 + "}}")
    add("diag-syntax-first-wins", '{"rules":{"b":{".read":"1 +"},"a":{".read":"foo"}}}')
    add("diag-syntax-after-check-errors", '{"rules":{"a":{".read":"foo"},"b":{".read":"bar"},"c":{".read":"1 +"}}}')
    add("diag-order-by-place-not-key", '{"rules":{"z":{".read":"foo"},"a":{".read":"bar"},"$w":{".read":"baz"},"m":{".read":"qux"}}}')
    add("diag-wildcard-first-in-file", '{"rules":{"$w":{".read":"baz"},"z":{".read":"foo"},"a":{".read":"bar"}}}')
    add("diag-same-line-two-lines", '{"rules":{"z":{\n".read":"foo"},"a":{".read":"bar"}}}')
    add("diag-nested-groups", '{"rules":{"z":{"y":{".read":"foo"},"b":{".write":"bar"}},"a":{"c":{".read":"baz"}}}}')
    add("diag-lone-surrogate-keys", '{"rules":{"\\ud801":{".read":"foo"},"\\ud800":{".read":"bar"},"a":{".read":"baz"}}}')

    # --- Regular expressions on both sides of the guard ---
    # (A determinization near the guard walks thousands of subsets, and a pattern that may start anywhere makes
    # each of them large: the table holds few of those, and the differential oracle runs the families at length.)
    items = ["a", "ab", "[ab]", "(a|b)", ".", "\\w", "\\W", "[^a]", "a?", "(ab|a)", "\\d", "(a*)", "(|a)", "[a-z]"]
    for index, item in enumerate(items):
        n = (4999, 5000, 5001)[index % 3]
        add("guard-exact-%s-%d" % (item, n), read_rule("'x'.matches(/^%s{%d}$/)" % (item, n)))
        add("guard-minimum-%s-%d" % (item, n + 1), read_rule("'x'.matches(/^%s{%d,}$/)" % (item, n + 1)))
        add("guard-up-to-%s-%d" % (item, n - 1), read_rule("'x'.matches(/^%s{0,%d}$/)" % (item, n - 1)))
        add("guard-ignore-case-%s-%d" % (item, n), read_rule("'x'.matches(/^%s{%d}$/i)" % (item, n)))
        add("guard-half-%s-%d" % (item, n // 2), read_rule("'x'.matches(/^%s{%d}$/)" % (item, n // 2)))
    for n in (4998, 4999, 5000, 5001, 5002):
        add("guard-literal-%d" % n, read_rule("'x'.matches(/^%s$/)" % ("a" * n)))
        add("guard-literal-then-class-%d" % n, read_rule("'x'.matches(/^%s[ab]$/)" % ("a" * n)))
        add("guard-literal-or-%d" % n, read_rule("'x'.matches(/^(%s|b)$/)" % ("a" * n)))
        add("guard-literal-optional-%d" % n, read_rule("'x'.matches(/^(%s)?$/)" % ("a" * n)))
        add("guard-literal-once-%d" % n, read_rule("'x'.matches(/^(%s){1}$/)" % ("a" * n)))
        add("guard-literal-empty-class-%d" % n, read_rule("'x'.matches(/^[b-a]%s$/)" % ("a" * n)))
        add("guard-count-%d" % n, read_rule("'x'.matches(/^a{%d}$/)" % n))
        add("guard-count-pair-%d" % n, read_rule("'x'.matches(/^(ab){%d}$/)" % (n // 2)))
    for n in (4998, 4999, 5000):
        add("guard-literal-floating-%d" % n, read_rule("'x'.matches(/%s/)" % ("a" * n)))
    for label, body in [
        ("empty", ""), ("anchors", "^$"), ("caret", "^"), ("dollar", "$"), ("dot-star", ".*"), ("count-zero", "^a{0}$"),
        ("count-max", "^a{2147483647}$"), ("count-over", "^a{2147483648}$"), ("count-huge", "^a{99999999999999999999}$"),
        ("count-max-nullable", "^(a?){2147483647}$"), ("count-max-minimum", "^a{2147483647,}$"),
        ("count-max-minimum-nullable", "^(a*){2147483647,}$"), ("count-reversed", "^a{3,2}$"),
        ("count-leading-zero", "^a{007}$"), ("count-stacked", "^a{70}{70}$"), ("count-stacked-over", "^a{71}{71}$"),
        ("count-nested", "^((a{10}){10}){50}$"), ("count-nested-over", "^((a{10}){10}){51}$"),
        ("range-to-ffff", "^[a-\uffff]$"), ("range-to-ffff-i", "^[a-\uffff]$/i"), ("range-to-fffe-i", "^[a-\ufffe]$/i"),
        ("range-all-i", "^[\u0001-\ufffe]{2}$/i"), ("range-reversed", "^[z-a]$"), ("range-reversed-i", "^[z-a]$/i"),
        ("letters-i", "^[a-zA-Z]{100}$/i"), ("kelvin-i", "^\u212a{3}$/i"), ("sharp-s-i", "^\u00df+$/i"),
        ("dotless-i", "^[\u0130\u0131]$/i"), ("supplementary", "^\U0001f600{2500}$"),
        ("supplementary-over", "^\U0001f600{2501}$"), ("supplementary-class", "^[\U0001f600]$"),
        ("not-word", "^\\W{2500}$"), ("not-digit-floating", "\\D{40}"), ("class-of-not-word", "^[\\W\\d]{100}$"),
        ("negated-class", "^[^a-z]{4999}$"), ("negated-class-over", "^[^a-z]{5001}$"),
        ("alternation-of-counts", "^(a{2000}|b{2000}|c{999})$"), ("alternation-of-counts-over", "^(a{2000}|b{2000}|c{1001})$"),
        ("blowup", "(a|b)*a(a|b){12}"), ("blowup-over", "(a|b)*a(a|b){13}"), ("blowup-anchored", "^(a|b)*a(a|b){11}$"),
        ("optional-chain", "^" + "a?" * 300 + "$"), ("optional-classes", "^" + "[ab]?" * 200 + "$"),
        ("star-of-star", "^((a*)*)*$"), ("plus-of-plus", "^((a+)+)+$"), ("empty-group-count", "^(){5001}$"),
        ("empty-alternatives", "^(|){5001}$"), ("nullable-over", "^(a|){5001}$"), ("nullable-at", "^(a|){5000}$"),
    ]:
        flags = ""
        if body.endswith("/i"):
            body, flags = body[:-2], "i"
        add("guard-%s" % label, read_rule("'x'.matches(/%s/%s)" % (body, flags)))
    return out


def escape(data):
    try:
        data.decode("utf-8")
        valid = True
    except UnicodeDecodeError:
        valid = False
    out = bytearray()
    for b in data:
        if b == 0x5C:
            out += b"\\\\"
        elif b == 0x09:
            out += b"\\t"
        elif b == 0x0A:
            out += b"\\n"
        elif b == 0x0D:
            out += b"\\r"
        elif b < 0x20 or b == 0x7F or (b >= 0x80 and not valid):
            out += b"\\x%02X" % b
        else:
            out.append(b)
    return bytes(out)


def main():
    oracle = sys.argv[1]
    rows = cases()
    names = [name for name, _ in rows]
    assert len(set(names)) == len(names), [n for n in names if names.count(n) > 1][:5]
    stdin = b"".join(data.hex().encode() + b"\n" for _, data in rows)
    answers = subprocess.run([oracle, "rtdb-rules-answers"], input=stdin, stdout=subprocess.PIPE, check=True)
    lines = answers.stdout.split(b"\n")
    assert len(lines) == len(rows) + 1, (len(lines), len(rows))
    out = sys.stdout.buffer
    for (name, data), line in zip(rows, lines):
        fields = line.split(b"\t")
        if fields[0] == b"ok":
            status, detail = b"200", b""
        else:
            assert fields[0] == b"err", line[:80]
            status, detail = b"400", bytes.fromhex(fields[1].decode())
        out.write(b"\t".join([b"case", name.encode(), b"", status, escape(data), escape(detail)]) + b"\n")


if __name__ == "__main__":
    main()
