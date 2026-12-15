"""Produce reproducible evaluation inputs without running either service."""
import csv
import json
import random
import sys

ROOT = "projects/p1/databases/(default)/documents"
VALUES = [{"nullValue": None}, {"doubleValue": "NaN"}, {"booleanValue": True},
          {"stringValue": "a"}, {"doubleValue": 1.5},
          *({"integerValue": str(i)} for i in range(-2, 5))]


def array(values):
    return {"arrayValue": {"values": values}}


def field(op, value):
    return {"fieldFilter": {"field": {"fieldPath": "v"}, "op": op, "value": value}}


def query(rng, op, direction, cursor, limit):
    value = rng.choice(VALUES)
    if op == "OR":
        filt = {"compositeFilter": {"op": "OR", "filters": [
            field("EQUAL", value), field("EQUAL", rng.choice(VALUES))]}}
    elif op in ("IN", "NOT_IN", "ANY"):
        filt = field("ARRAY_CONTAINS_ANY" if op == "ANY" else op, array(rng.sample(VALUES, 3)))
    else:
        filt = field("EQUAL" if op == "EQ" else "GREATER_THAN_OR_EQUAL", value)
    q = {"from": [{"collectionId": "items"}], "where": filt, "limit": int(limit),
         "orderBy": [{"field": {"fieldPath": "v"}, "direction": direction}]}
    if cursor != "none":
        q["startAt" if cursor == "start" else "endAt"] = {
            "values": [rng.choice(VALUES)], "before": rng.choice([True, False])}
    return ["query", q]


def rows(seed, rounds):
    rng = random.Random(seed)
    values = VALUES + [array(rng.sample(VALUES, 3)) for _ in range(4)] + VALUES[5:7]
    yield ["seed", [{"name": f"{ROOT}/items/d{i:02}", "fields": {"v": v}}
                    for i, v in enumerate(values)]]
    with open("verification/pict/query-eval.tsv") as table:
        cases = list(csv.reader(table, delimiter="\t"))[1:]
    for case in cases:
        yield query(rng, *case)
    for _ in range(rounds):
        yield query(rng, *(rng.choice(axis) for axis in zip(*cases)))
        now = rng.randrange(100)
        atom = rng.choice(["auth == null", "data.exists()", "root.hasChild('a')",
                           "data.val() == null", "auth != null", "data.isString()"])
        expr = f"({atom}) {rng.choice(['&&', '||'])} now {rng.choice(['<', '>=', '=='])} {rng.randrange(100)}"
        yield ["read", json.dumps({"rules": {".read": expr}}), now, None]
        instance = rng.randbytes(11).hex()
        yield ["condition", f"percent('s{rng.randrange(5)}') <= {rng.randrange(101)}", {}, instance]
        op = rng.choice([" >= 5", " < 5", " == 5", ".contains(['a'])",
                         ".notContains(['b'])", ".exactlyMatches(['abc'])"])
        yield ["condition", "app.customSignal['n']" + op,
               {"n": rng.choice(["abc", "b", " 5 ", 7, True, None])}, instance]
        text = "".join(rng.choices(["İ", "É", "ß", "ς", "Ａ", "字", "😀", "a", " ", "9"], k=8))
        for mode in ("index", "search", "upper", "lower"):
            yield [mode, text, None, None]
        zone = rng.choice(["UTC", "Asia/Tokyo", "America/New_York", "Europe/Paris", "Asia/Kathmandu"])
        instant = rng.randrange(946684800, 2145916800)
        for mode in ("extract", "trunc"):
            yield [mode, zone, instant, rng.choice(["hour", "day", "month", "year"])]
    with open("verification/pict/query-json5.tsv") as table:
        numbers = list(csv.reader(table, delimiter="\t"))[1:]
    for sign, kind, container, comma in numbers + [rng.choice(numbers) for _ in range(rounds)]:
        n = rng.randint(1, 255)
        value = {"integer": str(n), "hex": hex(n), "fraction": f".{n}",
                 "infinity": "Infinity", "nan": "NaN"}[kind]
        value = {"none": "", "plus": "+", "minus": "-"}[sign] + value
        if comma == "present":
            value += ","
        text = "{n:" + value + "}" if container == "object" else "[" + value + "]"
        yield ["json5", text, None, None]
    for _ in range(rounds):
        instance = rng.randbytes(11).hex()
        threshold = rng.randrange(101)
        expr = rng.choice([f"percent <= {threshold}", f"percent('group') > {threshold}",
                           f"percent('group') between {threshold} and 100"])
        yield ["condition", expr, {}, instance]
        op = rng.choice(["<", "<=", "==", "!=", ">", ">="])
        yield ["condition", f"app.customSignal['n'] {op} 5", {"n": rng.randrange(11)}, instance]
    for text in ["{a:1,}", "{a:0xff}", "{a:Infinity}", "{a:+1}", "{a:'//'}", "{/*a*/b:1}",
                 "[" * 32 + "]" * 32, "[" * 33 + "]" * 33]:
        yield ["json5", text, None, None]



def rule_case(rng, auth, action, kind):
    claims = None
    if auth != "guest":
        provider = "anonymous" if auth == "anonymous" else "password"
        claims = {"uid": rng.choice(["alice", "bob"]), "provider": provider,
                  "token": {"admin": rng.choice([True, False]), "firebase": {"sign_in_provider": provider}}}

    def tree(value):
        return {"users": {} if value is None else {"alice": value}, "enabled": enabled}

    enabled = rng.choice([True, False])
    number = rng.randrange(-1000, 1000)
    string = rng.choice(["Alice", "bob", "A1", "字", ""])
    old = {"number": number, "string": string, "absent": None}[kind]
    new = rng.choice([string, number + 1, None, {"score": number}])
    atoms = ["auth == null", "auth != null && auth.uid == $uid", "auth != null && auth.token.admin == true",
             "auth != null && auth.token.firebase.sign_in_provider == 'anonymous'",
             "root.child('enabled').val() == true", "data.exists()", "data.isNumber() && data.val() + 1 > 0",
             "data.isString() && data.val().toLowerCase().beginsWith('a')",
             "data.isString() && data.val().matches(/^[a-z]+$/i)"]
    if action == "read":
        atoms += ["query.orderByChild == 'score'", "query.limitToFirst != null && query.limitToFirst <= 5",
                  "query.orderByKey == true"]
    else:
        atoms += ["newData.hasChild('score')", "newData.isNumber() && newData.val() > data.val()",
                  "newData.isString() && newData.val().matches(/^A/)"]
    expr = f"({rng.choice(atoms)}) {rng.choice(['&&', '||'])} ({rng.choice(atoms)})"
    level = {"." + action: expr}
    if action == "validate":
        level[".write"] = True
    if rng.choice([True, False]):
        level[".indexOn"] = rng.choice(["score", ["score", "name"]])
    rules = {"rules": {"users": {"$uid": level}}}
    return ["rules", json.dumps(rules), [claims, tree(old), tree(new), rng.randrange(100), rng.randrange(12)], action]


def wide_rows(seed=794, rounds=20000):
    rng = random.Random(seed)
    values = VALUES + [{"integerValue": str(2**63 - 1)}, {"integerValue": "1"},
                       {"doubleValue": "Infinity"}, {"doubleValue": "-Infinity"},
                       array(VALUES[:4]), array(VALUES[4:])]
    docs = []
    for i, v in enumerate(values):
        for prefix in ("", "parents/p/"):
            docs.append({"name": f"{ROOT}/{prefix}wide/d{i:02}", "fields": {
                "v": v, "tag": {"integerValue": str(i % 3)}}})
    yield ["seed", docs]
    with open("verification/pict/query-wide.tsv") as table:
        cases = list(csv.reader(table, delimiter="\t"))[1:]
    axes = [sorted(set(a)) for a in zip(*cases)]
    for i in range(rounds + len(cases)):
        case = cases[i] if i < len(cases) else [rng.choice(axis) for axis in axes]
        auth, action, kind, op, size, order, cursor, scope, limit = case
        yield rule_case(rng, auth, action, kind)
        q = {"from": [{"collectionId": "wide", "allDescendants": scope == "group"}]}
        if op in ("IN", "NOT_IN", "ARRAY_CONTAINS_ANY"):
            q["where"] = field(op, array(rng.choices(VALUES, k=int(size))))
        elif op in ("range", "composite"):
            f = field(rng.choice(["GREATER_THAN", "LESS_THAN_OR_EQUAL"]), rng.choice(VALUES))
            if op == "composite":
                tag = field("EQUAL", {"integerValue": str(rng.randrange(3))})
                tag["fieldFilter"]["field"]["fieldPath"] = "tag"
                f = {"compositeFilter": {"op": "AND", "filters": [tag, f]}}
            q["where"] = f
        if limit != "all":
            q["limit"] = int(limit)
        if order != "implicit":
            q["orderBy"] = [{"field": {"fieldPath": "v"}, "direction": order.upper() + "ENDING"}]
        if cursor != "none":
            value = rng.choice(VALUES)
            if order == "implicit" and op not in ("range", "composite", "NOT_IN"):
                value = {"referenceValue": rng.choice(docs)["name"]}
            q["startAt" if cursor == "start" else "endAt"] = {
                "values": [value], "before": rng.choice([True, False])}
        yield ["wide", q]
        yield ["strict", q]
    for v in (values[12:14], values[14:15], values[15:16], values[14:16], VALUES[:2], VALUES[4:7]):
        yield ["wide", {"from": [{"collectionId": "wide"}], "where": field("IN", array(v))}]
    for value, pattern in [("aZ", "/^Az$/i"), ("Az", "/^aZ$/i"), ("a", "/^[A-Z]$/i"),
                           ("4", "/^[0-9]$/i"), ("a", "/^[a-a]$/i"), ("Z", "/^[^a]$/i"),
                           ("|", "/^(|)$/"), ("a", "/^(a|b)$/"), ("Alice", "/^A/"), ("bob", "/^[a-z]+$/i"), ("K", "/k/i"),
                           ("ſ", "/[a-z]/i"), ("a\nb", "/a.b/"), ("😀", "/^..$/"),
                           ("xyz", "/y/"), ("42", r"/^\d+$/"), ("A", r"/\W/")]:
        for prefix in ("", "!"):
            expr = f"{prefix}data.val().matches({pattern})"
            rules = {"rules": {"users": {"$uid": {".read": expr}}}}
            tree = {"users": {"alice": value}}
            yield ["rules", json.dumps(rules), [None, tree, tree, 0, 0], "read"]
    # Keep the pre-existing stream stable when extending the regex corpus.
    regex_rng = random.Random(seed)
    atoms = dict(ascii="/^[a-z]+$/i", unicode="/^😀$/", count="/^a{1,3}$/",
                 complement=r"/^\W$/", escape=r"/^\n$/", range="/^[A-z]$/i",
                 nested="/^a+?$/", units="/^..$/", shorthand=r"/^\d+$/",
                 operator="/^(|)$/", union="/^a|z$/")
    subjects = dict(empty="", ascii="a", number="42", emoji="😀", newline="\n", accented="Ä", pair="aa")
    with open("verification/pict/rtdb_matches.tsv") as table:
        matrix = list(csv.reader(table, delimiter="\t"))[1:]
    for i in range(len(matrix) + 2000):
        if i < len(matrix):
            atom, subject, negated, dialect = matrix[i]
            pattern, value = atoms[atom], subjects[subject]
        else:
            dialect = regex_rng.choice(["strict", "emulator"])
            negated = regex_rng.choice(["yes", "no"])
            value = "".join(regex_rng.choices("abcAz09!_Ä😀\n", k=regex_rng.randrange(6)))
            body = regex_rng.choice(["a", "[a-z]", "[^0-9]", "(a|z)", ".", "😀", r"\d", r"\W", r"\n"])
            repeat = regex_rng.choice(["", "*", "+", "?", "{2}", "{1,3}", "+?"])
            flag = regex_rng.choice(["", "i"]) if body.isascii() else ""
            pattern = f"/^{body}{repeat}$/{flag}"
        prefix = "!" if negated == "yes" else ""
        expr = f"{prefix}data.val().matches({pattern})"
        rules = {"rules": {"users": {"$uid": {".read": expr}}}}
        tree = {"users": {"alice": value}}
        yield ["rules_jar" if dialect == "emulator" else "rules", json.dumps(rules), [None, tree, tree, 0, 0], "read"]
    for pattern in ("/^[z-a]$/", "/^a{2,1}$/"):
        rules = {"rules": {"users": {"$uid": {".read": f"!data.val().matches({pattern})"}}}}
        tree = {"users": {"alice": "a"}}
        yield ["rules", json.dumps(rules), [None, tree, tree, 0, 0], "read"]
    # Official expr2 recordings 517, 511, 383 and 385 also run through the Rust evaluator.
    for value, pattern in [("ä", "/^Ä$/i"), ("Ｃ", "/^[ａ-ｚ]$/i"), ("a]", "/[[:alpha:]]/"), ("[]", "/[[:alpha:]]/")]:
        rules = {"rules": {"users": {"$uid": {".read": f"data.val().matches({pattern})"}}}}
        tree = {"users": {"alice": value}}
        yield ["rules_jar", json.dumps(rules), [None, tree, tree, 0, 0], "read"]
    for n in [2**53-1, 2**53, 2**53+1, 2**63-1, 2**63, 2**64-1]:
        for literal in [str(n), hex(n), str(n) + ".25"]:
            yield ["payload", "{n:" + literal + "}", None, None]
    for s in [r"'\x41\xFF'", r"'\v'", r"'\0'", r"'\q'", r"'\01'", r"'\x4'", r"'a\nb'", r"'\u0041'", r"'it\'s'", r"'\\'", "'字'", "'a\\\nb'"]:
        yield ["payload", "{a:0,a:" + s + "}", None, None]


if __name__ == "__main__":
    for row in rows(int(sys.argv[1]), int(sys.argv[2])):
        print(json.dumps(row, separators=(",", ":")))
