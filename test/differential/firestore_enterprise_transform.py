"""Exercise Enterprise stage chains against the v0.79.3 public API."""
import csv
import pathlib
import random


def integer(n):
    return {"integerValue": str(n)}


def string(s):
    return {"stringValue": s}


def field(name):
    return {"fieldReferenceValue": name}


def mapping(**fields):
    return {"mapValue": {"fields": fields}}


def vector(*numbers):
    values = [{"doubleValue": float(n)} for n in numbers]
    return mapping(__type__=string("__vector__"), value={"arrayValue": {"values": values}})


def stage(name, *args, **options):
    result = {"name": name, "args": list(args)}
    if options:
        result["options"] = options
    return result


def function(name, *args):
    return {"functionValue": stage(name, *args)}


def nearest(call):
    """Plain findNearest over decimal vectors: the order and every bit of the distances."""
    tenths = random.Random(1216)
    def draw():
        return vector(*(tenths.randrange(-13, 14) / 10 for _ in range(3)))
    result = {}
    for i in range(40):
        result["vector", i] = call("PATCH", f"/vectors/v{i:02}", {"fields": {"vec": draw()}})[0]
    for measure in ("EUCLIDEAN", "COSINE", "DOT_PRODUCT"):
        for i in range(3):
            clause = {"vectorField": {"fieldPath": "vec"}, "queryVector": draw(), "distanceMeasure": measure,
                      "limit": 40, "distanceResultField": "d"}
            query = {"from": [{"collectionId": "vectors"}], "findNearest": clause}
            result["nearest", measure, i] = call("POST", ":runQuery", {"structuredQuery": query})
        for name, query_vector in (("far", vector(1e200, 3, 1e200)), ("wide", vector(1, 1))):
            odd = {**clause, "queryVector": query_vector}
            result["nearest-query", measure, name] = call("POST", ":runQuery", {"structuredQuery": {**query, "findNearest": odd}})
    return result


def cases(run, collection, patch):
    for name, n in (("a", 2), ("b", 1)):
        patch(name, dict(v=integer(n), title=string("Straße:ＣＡＦÉ 東京" if n == 2 else "cafe cafe"), nested=mapping(x=integer(n)), vec=vector(n),
                         values={"arrayValue": {"values": [integer(n), integer(0)]}}))
    v = field("v")
    limit = stage("limit", integer(1))
    tests = {
        "where": stage("where", function("greater_than", v, integer(1))),
        "add_fields": stage("add_fields", mapping(total=function("add", v, integer(3)))),
        "remove_fields": stage("remove_fields", field("nested")),
        "aggregate": stage("aggregate", mapping(n=function("count"), total=function("sum", v)), mapping()),
        "distinct": stage("distinct", mapping(k=integer(1))),
        "unnest": stage("unnest", field("values"), field("item"), index_field=field("idx")),
        "replace_with": stage("replace_with", field("nested")),
        "sample": stage("sample", integer(1), string("percent")),
        "union": stage("union", {"pipelineValue": {"stages": [collection, limit]}}),
        "find_nearest": stage("find_nearest", field("vec"), vector(1), string("euclidean"),
                              limit=integer(1), distance_field=field("d")),
    }
    result = {}
    with pathlib.Path("verification/pict/enterprise-transform.tsv").open() as table:
        for name, before, after in list(csv.reader(table, delimiter="\t"))[1:]:
            steps = ([limit] if before == "one" else []) + [tests[name]] + ([limit] if after == "one" else [])
            result[name, before, after] = run(steps)
    result["search"] = run([stage("search", query=function("document_matches", string("coffee")))])
    order = mapping(expression=function("score"), direction=string("descending"))
    for term in ("STRASSE", "cafe", "東", "cafe 東京", 'title:"東京"', '"cafe cafe"', "cafe -STRASSE", "cafe\u0301"):
        result["search", term] = run([stage("search", query=function("document_matches", string(term)),
                                           sort={"arrayValue": {"values": [order]}},
                                           add_fields=mapping(rank=function("score")))])
    for i in range(4):
        result["draw", i] = run([stage("sample", integer(1), string("documents"))])
        result["fraction", i] = run([stage("sample", {"doubleValue": 0.5}, string("percent"))])
    for value in (-0.1, 1.5, "NaN", "Infinity", "-Infinity"):
        result["percent-size", value] = run([stage("sample", {"doubleValue": value}, string("percent"))])
    for size, mode in ((-1, "documents"), (2, "percent")):
        result["bad-size", mode] = run([stage("sample", integer(size), string(mode))])
    for mode, size in (("other", integer(1)), ("documents", {"doubleValue": 1.5}), ("percent", string("50"))):
        result["bad-sample", mode] = run([stage("sample", size, string(mode))])
    for name, args in (
        ("minimum", [field("values")]),
        ("maximum", [v, integer(10)]),
        ("sum", [field("values")]),
        ("regex_find", [string("id=42"), string("id=([0-9]+)")]),
        ("regex_find_all", [string("a1b2"), string("[0-9]")]),
        ("array_get", [field("values"), integer(-1)]),
        ("map_keys", [field("nested")]),
        ("array_transform", [field("values"), string("x"), function("add", {"variableReferenceValue": "x"}, integer(1))]),
        ("map_get", [function("map", string("a.b"), v), string("a.b")]),
        ("if_error", [function("sqrt", integer(-1)), integer(42)]),
        ("coalesce", [field("missing"), v]),
        ("is_type", [v, string("number")]),
        ("dot_product", [field("vec"), vector(2)]),
        ("trim", [string("　text ")]),
        ("round", [integer(155), integer(-1)]),
        ("maximum_n", [field("values"), integer(1)]),
        ("pow", [v, integer(3)]),
        ("to_upper", [string("Straße")]),
        ("timestamp_to_unix_millis", [function("unix_micros_to_timestamp", integer(-1))]),
        ("timestamp_extract", [function("unix_seconds_to_timestamp", integer(1719835200)), string("hour"), string("America/New_York")]),
        ("timestamp_trunc", [function("unix_seconds_to_timestamp", integer(0)), string("day"), string("Asia/Tokyo")]),
    ):
        result["scalar", name] = run([stage("select", mapping(x=function(name, *args)))])
    # A compiler that fuses the multiply and the add of a sum changes about one in six of these in the last bit.
    tenths = random.Random(802)
    for op in ("dot_product", "cosine_distance", "euclidean_distance"):
        pairs = [[vector(*(tenths.randrange(1, 14) / 10 for _ in range(3))) for _ in range(2)] for _ in range(40)]
        result["distance", op] = run([stage("select", mapping(**{f"x{i}": function(op, *pair) for i, pair in enumerate(pairs)}))])
    # The stage refuses a zero vector on either side for every measure. A value that is no vector is another refusal.
    sides = {"zero": vector(0, 0), "usual": vector(3, 4), "other": vector(1), "text": string("x"), "missing": field("absent")}
    for measure in ("euclidean", "cosine", "dot_product"):
        for row, query in (("usual", "usual"), ("zero", "usual"), ("usual", "zero"), ("zero", "zero"), ("other", "usual"),
                           ("text", "usual"), ("missing", "usual"), ("zero", "other")):
            result["nearest-side", measure, row, query] = run([
                stage("add_fields", mapping(side=sides[row])),
                stage("find_nearest", field("side"), sides[query], string(measure), limit=integer(1), distance_field=field("d"))])
    result["empty"] = run([stage("sample", integer(0), string("documents")), tests["aggregate"]])
    result["chain"] = run([tests["add_fields"], tests["remove_fields"], tests["where"], tests["aggregate"]])
    for n in random.Random(793).sample(range(-100, 100), 8):
        result[n] = run([stage("select", mapping(x=function("multiply", v, integer(n))))])
    return result
