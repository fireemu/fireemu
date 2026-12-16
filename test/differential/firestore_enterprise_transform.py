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


def vector(n):
    return mapping(__type__=string("__vector__"), value={"arrayValue": {"values": [{"doubleValue": float(n)}]}})


def stage(name, *args, **options):
    result = {"name": name, "args": list(args)}
    if options:
        result["options"] = options
    return result


def function(name, *args):
    return {"functionValue": stage(name, *args)}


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
    result["empty"] = run([stage("sample", integer(0), string("documents")), tests["aggregate"]])
    result["chain"] = run([tests["add_fields"], tests["remove_fields"], tests["where"], tests["aggregate"]])
    for n in random.Random(793).sample(range(-100, 100), 8):
        result[n] = run([stage("select", mapping(x=function("multiply", v, integer(n))))])
    return result
