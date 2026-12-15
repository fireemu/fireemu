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


if __name__ == "__main__":
    for row in rows(int(sys.argv[1]), int(sys.argv[2])):
        print(json.dumps(row, separators=(",", ":")))
