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
        patch(name, dict(v=integer(n), nested=mapping(x=integer(n)), vec=vector(n),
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
    result["empty"] = run([stage("sample", integer(0), string("documents")), tests["aggregate"]])
    result["chain"] = run([tests["add_fields"], tests["remove_fields"], tests["where"], tests["aggregate"]])
    for n in random.Random(793).sample(range(-100, 100), 8):
        result[n] = run([stage("select", mapping(x=function("multiply", v, integer(n))))])
    return result
