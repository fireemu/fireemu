"""Record Firestore probe responses. Run through scripts/with-port-lock.sh from the repo root.
Pass --reference PATH to record, or add --check --cli PATH for a live comparison.
Each profile/probe starts a fresh service. TSV columns are profile, probe, case, method,
path, request, status and response. Setup writes are replayed in order. gRPC rows use
hex protobuf requests and the status and decoded message trailers checked by the probes.
Only time metadata varies. The default seed and request order reproduce random sorts.
"""

import argparse
import base64
import csv
import hashlib
import http.client
import itertools
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
from contextlib import contextmanager
from pathlib import Path

from firestore_create_collection_id import server
from firestore_grpc_kindless_list import lf, take_varint, vf

DOCS = "/v1/projects/demo-n/databases/(default)/documents"
OUTPUT = Path("test/data/firestore/pipeline.tsv")
# JSON responses can contain two successive projections with 750 nested maps each.
sys.setrecursionlimit(20000)


def pipeline(*steps):
    return "POST", DOCS + ":executePipeline", {"structuredPipeline": {"pipeline": {"stages": list(steps)}}}


def stage(name, *args):
    return {"name": name, "args": list(args)}


def mapping(fields):
    return {"mapValue": {"fields": fields}}


def function(name, *args):
    return {"functionValue": stage(name, *args)}


def field_ref(path):
    return {"fieldReferenceValue": path}


def string_value(value):
    return {"stringValue": value}


ONE = {"integerValue": "1"}
FIELD_N = field_ref("n")
col = stage("collection", {"referenceValue": "/c"})
empty = stage("collection", {"referenceValue": "/empty"})
sel = stage("select", mapping({"n": FIELD_N}))


def from_collection(*steps):
    return pipeline(col, *steps)


# Upper argument counts used by the 0.80.2 probe, including its fallback for variadic functions.
ARITIES = {
    0: "autogen_document_id rand current_document current_timestamp",
    1: "namespace storage_size reverse length array_reverse array_length array_first array_last map_keys map_values map_entries document_id collection_id parent not exists is_absent is_error type unix_micros_to_timestamp unix_millis_to_timestamp unix_seconds_to_timestamp timestamp_to_unix_micros timestamp_to_unix_millis timestamp_to_unix_seconds to_lower to_upper char_length byte_length string_reverse abs minimum maximum sum negate floor ceil sqrt vector_length exp ln log10",
    2: "has_ancestor replace_document_id coalesce cmp get_field offset string_concat equal not_equal less_than less_than_or_equal greater_than greater_than_or_equal array if_absent if_null if_error switch_on array_concat array_get maximum_n minimum_n array_index_of_all array_first_n array_last_n map_remove map_merge map_get map and or xor nor is_type array_contains array_contains_all array_contains_any equal_any not_equal_any like regex_contains regex_match regex_find regex_find_all concat starts_with ends_with string_contains string_index_of string_repeat trim ltrim rtrim split add subtract multiply divide mod round pow dot_product euclidean_distance cosine_distance log trunc",
    3: "reference_slice array_filter conditional join array_slice array_index_of map_set timestamp_trunc timestamp_extract timestamp_add timestamp_subtract timestamp_diff string_replace_all string_replace_one substring",
    4: "array_transform",
}


def pipeline_review5(profile):
    requests = {}
    opt = function("add", ONE, ONE)
    opt["functionValue"]["options"] = {"k": ONE}
    var = lambda k: {"variableReferenceValue": k}
    order = lambda x, d="ascending": mapping({"expression": x, "direction": string_value(d)})

    def run(key, steps):
        requests[key] = pipeline(*steps)

    pipe = stage("collection", {"referenceValue": "/pipe"})
    select = lambda a: stage("select", mapping(a))
    remove = stage("remove_fields", field_ref("unused"))
    V = field_ref("v")
    cases = {
        "overlap": {"a": V, "a.b": V},
        "identity": {"__name__": field_ref("__name__")},
        "long": {"v." * 749 + "vv": V},
        "quoted": {"\x60" + "v" * 1499 + "\x60": V},
        "valid": {"a.b": V, "a.c": V},
    }
    cases.update(
        recorded={"m": V, "m.r": V},
        quotedLong={"`" + "v" * 1500 + "`": V},
        quotedIdentity={"`__name__`": field_ref("`__name__`")},
        duplicate={"a": V, "`a`": V},
        badAlias={"a..b": V},
    )
    with Path("verification/pict/pipeline-review5.tsv").open() as table:
        rows = list(csv.DictReader(table, delimiter="\t"))
    for src, label in [(pipe, "full"), (empty, "empty")]:
        for tail in [[], [remove]]:
            mode = "remove" if tail else "plain"
            for k, a in cases.items():
                run(k + " " + label + " " + mode, [src, select(a), *tail])
            run(
                "badPath " + label + mode,
                [src, *([sel] if tail else []), stage("remove_fields", field_ref("a..b"))],
            )
    for row in rows:
        if row["Profile"] == profile:
            assert "valid " + row["Source"] + " " + row["Tail"] in requests
    for depth in [22, 750]:
        run(
            "deep" + str(depth), [pipe, select({".".join(["a"] * depth): V}), stage("sort", order(field_ref("a")))]
        )
    for sign in ["Infinity", "-Infinity"]:
        run(
            sign,
            [
                empty,
                stage(
                    "sort",
                    order(
                        mapping(
                            {
                                "__type__": string_value("__vector__"),
                                "value": {"arrayValue": {"values": [{"doubleValue": sign}]}},
                            }
                        )
                    ),
                ),
            ],
        )
    for k, x in [
        ("options", opt),
        ("var", var("x")),
        ("score", function("score")),
        ("nope_fn", function("nope_fn")),
    ]:
        for step in [
            select({"s" if k == "score" else "x": x}),
            stage("distinct", mapping({"x": x})),
            stage("replace_with", x),
            stage("unnest", x, field_ref("item")),
            stage("sort", order(x)),
        ]:
            run(k + " " + step["name"], [col, step])
    for name in ["AND", "Equal"]:
        run(name, [col, select({"x": function(name, ONE, ONE)})])
    run("oom64", [pipe, select({"k" + str(i): V for i in range(64)}), stage("remove_fields", field_ref("k0"))])
    run("oom1", [col, sel, stage("remove_fields", FIELD_N)])
    limit = stage("limit", {"booleanValue": True})
    run("extra", [pipe, dict(limit, extra=1)])
    run("up", [pipe, stage("sort", order(V, "up"))])
    requests["selector"] = (
        "POST",
        DOCS + ":executePipeline",
        {"newTransaction": {"readOnly": {}}, "structuredPipeline": {"pipeline": {"stages": [pipe, limit]}}},
    )
    for high, names in ARITIES.items():
        for name in names.split():
            for count in [0, high + 1]:
                run("arity " + name + " " + str(count), [empty, select({"x": function(name, *([ONE] * count))})])
    field = lf

    def wire_stage(name, args):
        return field(1, name.encode()) + b"".join(field(2, arg) for arg in args)

    entry = lambda k, v: field(1, field(1, k) + field(2, v))
    sort = wire_stage(
        "sort", [field(6, entry(b"expression", field(19, b"v")) + entry(b"direction", field(17, b"up")))]
    )
    aliases = field(6, entry(b"n", field(19, b"n")))
    remove = wire_stage("remove_fields", [field(19, b"n")])
    project = wire_stage("select", [aliases])
    for label, steps in [("project-remove", [project, remove]), ("remove-project", [remove, project])]:
        msg = field(1, b"projects/demo-n/databases/(default)") + field(
            2, field(1, b"".join(field(1, x) for x in [wire_stage("collection", [field(5, b"/c")]), *steps]))
        )
        requests["grpc " + label] = ("GRPC", "/google.firestore.v1.Firestore/ExecutePipeline", msg)
    for key, s, extra in [
        ("selector", wire_stage("limit", [b"\x08\x01"]), field(6, field(2, b""))),
        ("up", sort, b""),
    ]:
        msg = (
            field(1, b"projects/demo-n/databases/(default)")
            + field(2, field(1, field(1, wire_stage("collection", [field(5, b"/pipe")])) + field(1, s)))
            + extra
        )
        requests["grpc " + key] = ("GRPC", "/google.firestore.v1.Firestore/ExecutePipeline", msg)
    return requests


def pipeline_sort(profile):
    requests = {}
    nested = lambda *a: {"pipelineValue": {"stages": list(a)}}
    opt = function("add", ONE, ONE)
    opt["functionValue"]["options"] = {"x": ONE}
    errors = {
        "variable": function("add", {"variableReferenceValue": "x"}, ONE),
        "nested": function("array", nested(col, stage("select", mapping({"x": ONE})))),
        "map": mapping({"a": FIELD_N}),
        "array": {"arrayValue": {"values": [FIELD_N]}},
        "options": opt,
        "unknown": function("nope", ONE),
        "arity": function("add", ONE),
    }
    bad = function("abs", string_value("bad"))
    expr = dict(
        errors,
        quotedAsc=field_ref("`__name__`"),
        quoted=field_ref("`__name__`"),
        name=field_ref("__name__"),
        path=field_ref("a..b"),
        rand=function("rand"),
        autogen=function("autogen_document_id"),
        add=function("add", FIELD_N, ONE),
        if_error=function("if_error", bad, ONE),
        is_error=function("is_error", bad),
        normal=FIELD_N,
    )
    arr = {"arrayValue": {"values": [ONE]}}
    var = lambda k: {"variableReferenceValue": k}
    expr.update(
        bound=function("array_transform", arr, string_value("x"), var("x")),
        index=function("array_transform", arr, string_value("x"), string_value("i"), var("i")),
        filtered=function("array_filter", arr, string_value("x"), function("equal", var("x"), ONE)),
        badAlias=function("array_transform", arr, ONE, ONE),
        wrongBinding=function("array_transform", arr, string_value("y"), var("x")),
        literalFn={"arrayValue": {"values": [function("rand")]}},
        emptyOptions={"functionValue": {"name": "add", "args": [ONE, ONE], "options": {}}},
    )
    deep = FIELD_N
    for i in range(99):
        deep = function("abs", deep)
        if i >= 97:
            expr["depth" + str(i + 3)] = deep
    order = lambda x, d="ascending", **kw: mapping(dict(expression=x, direction=string_value(d), **kw))
    sorts = {
        k: stage("sort", order(v, "descending" if k in ("quoted", "name") else "ascending"))
        for k, v in expr.items()
    }
    sorts.update(
        zero=stage("sort"),
        up=stage("sort", order(FIELD_N, "up")),
        nul=stage("sort", order(FIELD_N, "up\0x")),
        extra=stage("sort", order(FIELD_N, z=ONE)),
    )

    def run(key, steps):
        requests[key] = pipeline(*steps)

    rem = stage("remove_fields", field_ref("__name__"))
    for k, s in sorts.items():
        for pos, steps in {
            "plain": [col, s],
            "empty": [empty, s],
            "union": [col, stage("union", nested(col, s))],
            "where": [col, stage("where", function("equal", ONE, ONE)), s],
            "limit": [col, s, stage("limit", ONE)],
            "offset": [col, s, stage("offset", ONE)],
            "select": [col, s, sel],
            "remove": [col, s, rem],
            "projected": [col, sel, s],
            "removed": [col, rem, s],
            "afterLimit": [col, stage("limit", ONE), s],
            "afterOffset": [col, stage("offset", ONE), s],
            "repeated": [col, sorts["normal"], s],
            "branchThenSort": [col, stage("union", nested(col, s)), sorts["normal"]],
            "removeThenSelect": [
                col,
                stage("remove_fields", FIELD_N),
                s,
                stage("limit", {"integerValue": "2"}),
                stage("offset", ONE),
                sel,
            ],
            "selectThenRemove": [
                col,
                sel,
                s,
                stage("limit", {"integerValue": "2"}),
                stage("offset", ONE),
                stage("remove_fields", FIELD_N),
            ],
            "missingAlias": [col, s, rem, stage("select", mapping({"nested.value": field_ref("absent")}))],
            "combined": [
                col,
                s,
                stage("limit", {"integerValue": "2"}),
                stage("offset", ONE),
                sel,
                stage("remove_fields", field_ref("n")),
            ],
        }.items():
            run(k + " " + pos, steps)
    for k, x in errors.items():
        for src, label in [(col, "full"), (empty, "empty")]:
            for step in [
                stage("where", x),
                stage("select", mapping({"x": x})),
                stage("add_fields", mapping({"x": x})),
                stage("aggregate", mapping({"x": function("sum", x)}), mapping({})),
            ]:
                run(k + " in " + step["name"] + " " + label, [src, step])

    return requests


def pipeline_refusals_2(profile):
    requests = {}
    vec = lambda *v: mapping(
        {"__type__": {"stringValue": "__vector__"}, "value": {"arrayValue": {"values": list(v)}}}
    )
    dotted_path = lambda c, n: ".".join([c] * n)
    x = mapping({"__b__": ONE, "__a__": ONE})
    y = mapping({"__b__": ONE, "__a__": ONE})
    y["mapValue"]["extra"] = 1
    requests["extra none"] = from_collection(stage("select", mapping({"x": x})))
    requests["extra map"] = from_collection(stage("select", mapping({"x": y})))
    z = stage("select", mapping({"x": x}))
    z["extra"] = 1
    requests["extra stage"] = from_collection(z)
    requests["extra ok map"] = from_collection(
        stage("select", {"mapValue": {"fields": {"n": FIELD_N}, "extra": 1}})
    )
    z = stage("select", mapping({"n": FIELD_N}))
    z["extra"] = 1
    requests["extra ok stage"] = from_collection(z)
    BAD = {"timestampValue": "bad"}
    for n, a in {
        "distinct": [BAD, ONE],
        "aggregate": [BAD],
        "union": [BAD, ONE],
        "sample": [BAD],
        "unnest": [BAD],
        "remove_fields": [],
    }.items():
        requests["arity " + n] = from_collection(stage(n, *a))
    for g, h2 in {
        "geo": {"geoPointValue": {"latitude": 200, "longitude": 0}},
        "vec": vec(),
        "bytes": {"bytesValue": "*"},
        "int": {"integerValue": "x"},
        "two": {"integerValue": "1", "stringValue": "a"},
        "unk": {"fooValue": 1},
    }.items():
        requests["arity distinct " + g] = from_collection(stage("distinct", h2, ONE))
    z = stage("distinct", ONE, ONE)
    z["options"] = {"a": BAD}
    requests["arity options"] = from_collection(z)
    e = vec({"doubleValue": 1.0})
    e["mapValue"]["fields"]["__extra__"] = ONE
    requests["vec extra"] = from_collection(stage("select", mapping({"x": e})))
    e = mapping({"__type__": ONE, "__extra__": ONE})
    requests["tag bad extra"] = from_collection(stage("select", mapping({"x": e})))
    T = lambda f: (
        "POST",
        DOCS + ":commit",
        {
            "writes": [
                {
                    "transform": {
                        "document": DOCS[DOCS.index("projects") :] + "/c/t",
                        "fieldTransforms": [{"fieldPath": f, "increment": ONE}],
                    }
                }
            ]
        },
    )
    for n, f in {
        "name deep": "__name__." + dotted_path("a", 25),
        "type deep": "__x__." + dotted_path("a", 25),
        "late": dotted_path("a", 25) + ".__x__",
    }.items():
        requests["transform " + n] = T(f)
    P = lambda n: {"fieldReferenceValue": n}
    U = lambda a, b, *r: (
        "POST",
        DOCS + ":executePipeline",
        {
            "structuredPipeline": {
                "pipeline": {"stages": a + [stage("union", {"pipelineValue": {"stages": b}})] + list(r)}
            }
        },
    )
    asc = lambda f, d="ascending": mapping({"direction": {"stringValue": d}, "expression": P(f)})
    A = [{"name": "collection", "args": [{"referenceValue": "/a"}]}]
    AB = [{"name": "collection", "args": [{"referenceValue": "/a-b"}]}]
    requests["names"] = U(A, AB, stage("sort", asc("__name__")))
    requests["names desc"] = U(A, AB, stage("sort", asc("__name__", "descending")))
    W = {
        "fn": function("ascending", P("n")),
        "int": ONE,
        "empty": mapping({}),
        "no dir": mapping({"expression": P("n")}),
        "no expr": mapping({"direction": {"stringValue": "ascending"}}),
        "dir int": mapping({"direction": ONE, "expression": P("n")}),
        "dir bad": mapping({"direction": {"stringValue": "up"}, "expression": P("n")}),
        "extra": mapping({"direction": {"stringValue": "ascending"}, "expression": P("n"), "zz": ONE, "aa": ONE}),
        "expr const": mapping({"direction": {"stringValue": "ascending"}, "expression": {"stringValue": "q"}}),
        "expr fn": mapping(
            {"direction": {"stringValue": "descending"}, "expression": function("add", P("n"), ONE)}
        ),
        "expr nope": mapping({"direction": {"stringValue": "ascending"}, "expression": function("nope", ONE)}),
        "two dirs": mapping({"direction": {"stringValue": "up"}, "zz": ONE}),
    }
    for t, v in W.items():
        requests["sort " + t] = from_collection(stage("sort", v))
        requests["sort second " + t] = from_collection(stage("sort", asc("n"), v))
        requests["sort after where " + t] = from_collection(
            stage("where", function("equal", P("n"), ONE)), stage("sort", v)
        )
        requests["sort after limit " + t] = from_collection(stage("limit", ONE), stage("sort", v))
    requests["sort none"] = from_collection(stage("sort"))
    for t, r in {
        "sort name": stage("sort", asc("__name__")),
        "sort n": stage("sort", asc("n")),
        "where": stage("where", function("equal", P("n"), ONE)),
        "where name": stage("where", function("exists", P("__name__"))),
        "distinct": stage("distinct", mapping({"n": P("n")})),
        "aggregate": stage("aggregate", mapping({"k": function("count", P("__name__"))}), mapping({})),
        "offset": stage("offset", ONE),
        "limit": stage("limit", {"integerValue": "3"}),
        "select": stage("select", mapping({"q": P("__name__"), "n": P("n")})),
        "remove name": stage("remove_fields", P("__name__")),
        "add": stage("add_fields", mapping({"q": P("n")})),
    }.items():
        requests["mix doc+sel " + t] = U([col], [col, sel], r)
        requests["mix sel+doc " + t] = U([col, sel], [col], r)

    return requests


def deep_paths(profile):
    requests = {}
    R = DOCS[DOCS.index("projects") :]

    def nest(n, v):
        for _ in range(n):
            v = {"mapValue": {"fields": {"v": v}}}
        return v

    def commit(*w):
        return ("POST", DOCS + ":commit", {"writes": list(w)})

    for n in (19, 20, 21, 31, 32, 33, 40, 200):
        fp = ".".join(["v"] * n)
        d = R + f"/deep/d{n}"
        requests[f"seed {n}"] = commit({"update": {"name": d, "fields": {"k": {"integerValue": "1"}}}})
        requests[f"mask del {n}"] = commit(
            {"update": {"name": d, "fields": {}}, "updateMask": {"fieldPaths": [fp]}}
        )
        requests[f"mask set {n}"] = commit(
            {
                "update": {"name": d, "fields": {"v": nest(n - 1, {"integerValue": "7"})}},
                "updateMask": {"fieldPaths": [fp]},
            }
        )
        requests[f"time {n}"] = commit(
            {
                "transform": {
                    "document": d,
                    "fieldTransforms": [{"fieldPath": fp, "increment": {"integerValue": "1"}}],
                }
            }
        )
        requests[f"get {n}"] = ("GET", DOCS + f"/deep/d{n}?mask.fieldPaths={fp}", None)
        requests[f"full {n}"] = ("GET", DOCS + f"/deep/d{n}", None)
        for k, q in {
            "select": {"select": {"fields": [{"fieldPath": fp}]}},
            "order": {"orderBy": [{"field": {"fieldPath": fp}}]},
            "where": {
                "where": {
                    "fieldFilter": {"field": {"fieldPath": fp}, "op": "EQUAL", "value": {"integerValue": "1"}}
                }
            },
        }.items():
            requests[f"{k} {n}"] = (
                "POST",
                DOCS + ":runQuery",
                {"structuredQuery": {"from": [{"collectionId": "deep"}], **q}},
            )
    two = R + "/deep/two"
    requests["two"] = commit(
        {
            "update": {"name": two, "fields": {"k": {"integerValue": "1"}}},
            "updateMask": {"fieldPaths": [".".join(["v"] * 32 + ["a"]), ".".join(["v"] * 32 + ["b"])]},
        }
    )
    for k, (a, b) in {
        "doc+doc": ([col], [col]),
        "doc+sel": ([col], [col, sel]),
        "sel+doc": ([col, sel], [col]),
        "sel+sel": ([col, sel], [col, sel]),
    }.items():
        requests["union " + k] = (
            "POST",
            DOCS + ":executePipeline",
            {
                "structuredPipeline": {
                    "pipeline": {"stages": a + [{"name": "union", "args": [{"pipelineValue": {"stages": b}}]}]}
                }
            },
        )
    vec = lambda *v: mapping(
        {"__type__": {"stringValue": "__vector__"}, "value": {"arrayValue": {"values": list(v)}}}
    )
    dotted_path = lambda c, n: ".".join([c] * n)
    requests["r1 stale"] = from_collection(
        stage(
            "select",
            mapping(
                {
                    "a": function("is_error", mapping({"__x__": ONE})),
                    "b": function("divide", ONE, {"integerValue": "0"}),
                }
            ),
        )
    )
    for n in (33, 100, 400, 750):
        requests[f"r2 deep {n}"] = from_collection(stage("add_fields", mapping({dotted_path("a", n): FIELD_N})))
    for n in (33, 100, 400, 750):
        requests[f"r2 chain {n}"] = from_collection(
            stage("add_fields", mapping({dotted_path("a", n): FIELD_N})),
            stage("select", mapping({dotted_path("b", n): {"fieldReferenceValue": "a"}})),
        )
    requests["r2 sel 33"] = from_collection(stage("select", mapping({dotted_path("a", 33): FIELD_N})))
    requests["r3 extra map"] = from_collection(stage("select", {"mapValue": {"fields": {}, "extra": 1}}))
    requests["r3 map str"] = from_collection(stage("select", {"mapValue": "x"}))
    requests["r3 order"] = from_collection(stage("select", mapping({"x": mapping({"__b__": ONE, "__a__": ONE})})))
    requests["r4 -0"] = from_collection(stage("select", mapping({"x": vec({"doubleValue": -0.0})})))
    requests["s1 where"] = from_collection(stage("where", function("equal", FIELD_N, ONE)), stage("select", ONE))
    requests["s1 remove"] = from_collection(stage("remove_fields", FIELD_N), stage("select", ONE))
    requests["s1 second"] = from_collection(stage("select", mapping({"n": FIELD_N})), stage("select", ONE))
    requests["s2 agg"] = from_collection(stage("aggregate", mapping({"a": vec()})))
    requests["s2 distinct"] = from_collection(stage("distinct", {"timestampValue": "bad"}, ONE))
    requests["s3"] = from_collection(stage("select", mapping({})), stage("limit", {"booleanValue": True}))
    requests["s4 null"] = from_collection({"name": None, "args": []})
    requests["s4 empty"] = from_collection({"name": ""})
    requests["s5"] = from_collection(
        stage("select", mapping({dotted_path("v", 750) + ".a": FIELD_N, dotted_path("v", 750) + ".b": FIELD_N}))
    )
    requests["n1 where inf"] = from_collection(
        stage("where", function("equal", FIELD_N, vec({"doubleValue": "Infinity"})))
    )

    return requests


def plain_shapes(profile):
    requests = {}
    V2 = lambda vals: {
        "mapValue": {
            "fields": {"__type__": {"stringValue": "__vector__"}, "value": {"arrayValue": {"values": vals}}}
        }
    }
    ad = lambda *a: {"name": "add_fields", "args": list(a)}
    G = {"functionValue": {"name": "rand", "args": []}}
    D = {"doubleValue": 1}
    select = lambda a: {"name": "select", "args": [a]}
    for k, step in {
        "second": ad(mapping({"x": V2([D, FIELD_N, G])})),
        "second2": ad(mapping({"x": V2([D, G, FIELD_N])})),
        "arg2": {"name": "where", "args": [{"functionValue": {"name": "equal", "args": [D, V2([])]}}]},
        "two": {"name": "distinct", "args": [mapping({"a": FIELD_N}), mapping({"x": V2([])})]},
        "name-num": {"name": 5, "args": [mapping({"x": FIELD_N})]},
        "noname": {"args": [mapping({"x": FIELD_N})]},
        "sel-int": select({"integerValue": "1"}),
        "sel-empty": select({"mapValue": {}}),
        "sel-str": select({"mapValue": "x"}),
        "sel-extra": select({"mapValue": {"fields": {"x": FIELD_N}, "y": 1}}),
        "sel-fields-arr": select({"mapValue": {"fields": []}}),
        "sel-nofields": select({"mapValue": {"y": 1}}),
        "limit-str": {"name": "limit", "args": [{"stringValue": "1"}]},
        "limit-bad": {"name": "limit", "args": [{"integerValue": "x"}]},
        "limit-dbl": {"name": "limit", "args": [{"doubleValue": 1}]},
    }.items():
        requests[k] = from_collection(step)
    return requests


def plain_spelling(profile):
    requests = {}

    def V(k, v, sn, nul=False):
        if sn:
            k = {
                "fieldReferenceValue": "field_reference_value",
                "stringValue": "string_value",
                "mapValue": "map_value",
                "integerValue": "integer_value",
            }.get(k, k)
        d = {k: v}
        if nul:
            d["booleanValue"] = None
        return d

    for tag, sn, nul in (("camel", 0, 0), ("snake", 1, 0), ("null", 0, 1)):
        reference = V("fieldReferenceValue", "n", sn, nul)
        sel = {"name": "select", "args": [V("mapValue", {"fields": {"x": reference}}, sn)]}
        srt = {
            "name": "sort",
            "args": [
                V(
                    "mapValue",
                    {"fields": {"expression": reference, "direction": V("stringValue", "ascending", sn, nul)}},
                    sn,
                )
            ],
        }
        requests["select " + tag] = from_collection(sel)
        requests["sort " + tag] = from_collection(srt)
        requests["both " + tag] = from_collection(srt, sel)
        requests["remove " + tag] = from_collection({"name": "remove_fields", "args": [reference]})
        requests["extsort " + tag] = from_collection(
            {"name": "add_fields", "args": [{"mapValue": {"fields": {"y": reference}}}]}, srt
        )
        requests["fnsel " + tag] = from_collection(
            {
                "name": "add_fields",
                "args": [
                    {
                        "mapValue": {
                            "fields": {
                                "y": {
                                    "functionValue": {
                                        "name": "select",
                                        "args": [{"mapValue": {"fields": {"__type__": {"stringValue": "q"}}}}],
                                    }
                                }
                            }
                        }
                    }
                ],
            }
        )
        B2 = DOCS + ":batchWrite"
        W = lambda f: {"writes": [{"update": {"name": DOCS[DOCS.index("projects") :] + "/c/z", "fields": f}}]}
        requests["batch " + tag] = (
            "POST",
            B2,
            W({"a": {"bytes_value" if sn else "bytesValue": "YQ=="}, "b": {"stringValue": 1}}),
        )
    return requests


def aggregate_recorded_shape(profile):
    requests = {}
    agg = {
        "name": "aggregate",
        "args": [
            {
                "mapValue": {
                    "fields": {"c": {"functionValue": {"name": "count", "args": [{"fieldReferenceValue": "n"}]}}}
                }
            }
        ],
    }
    for n, x in (("absent", {}), ("options-null", {"options": None})):
        for mode, stages in (("limit", [{"name": "limit", "args": [{"integerValue": "1"}]}]), ("plain", [])):
            requests[mode + " " + n] = pipeline(col, *stages, {**agg, **x})
    return requests


def unary_malformed(profile):
    D = "projects/demo-oneof/databases/(default)"

    firestore = "google.firestore.v1.Firestore/"
    admin = "google.firestore.admin.v1.FirestoreAdmin/"
    operations = "google.longrunning.Operations/"
    methods = (
        [
            firestore + x
            for x in [
                "GetDocument",
                "ListDocuments",
                "UpdateDocument",
                "DeleteDocument",
                "BatchGetDocuments",
                "BeginTransaction",
                "Commit",
                "Rollback",
                "RunQuery",
                "ExecutePipeline",
                "RunAggregationQuery",
                "PartitionQuery",
                "Write",
                "Listen",
                "ListCollectionIds",
                "BatchWrite",
                "CreateDocument",
            ]
        ]
        + [operations + x for x in ["ListOperations", "GetOperation", "DeleteOperation", "CancelOperation"]]
        + [
            admin + x
            for x in [
                "CreateIndex",
                "ListIndexes",
                "GetIndex",
                "DeleteIndex",
                "GetField",
                "UpdateField",
                "ListFields",
                "ExportDocuments",
                "ImportDocuments",
                "BulkDeleteDocuments",
                "CreateDatabase",
                "GetDatabase",
                "ListDatabases",
                "UpdateDatabase",
                "DeleteDatabase",
            ]
        ]
    )
    BAD = {
        "wire1": vf(1, 1),
        "cut": b"\x0a\x05a",
        "tag": b"\x80",
        "len": b"\x0a\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01",
        "wire2": lf(1, D) + vf(2, 1),
        "nested8": lf(1, D + "/documents") + lf(8, b"\x08\x80"),
    }
    return {rpc + " " + n: ("GRPC", "/" + rpc, msg) for rpc in methods for n, msg in BAD.items()}


# google.firestore.v1.Value field numbers and the encoders of the scalar kinds.
SCALARS = {
    "nullValue": lambda v: vf(11, 0),
    "booleanValue": lambda v: vf(1, int(v)),
    "integerValue": lambda v: vf(2, int(v)),
    "doubleValue": lambda v: b"\x19" + struct.pack("<d", float(v)),
    "referenceValue": lambda v: lf(5, v),
    "stringValue": lambda v: lf(17, v),
    "bytesValue": lambda v: lf(18, base64.b64decode(v)),
    "fieldReferenceValue": lambda v: lf(19, v),
    "variableReferenceValue": lambda v: lf(22, v),
}


def wire_map(number, fields):
    return b"".join(lf(number, lf(1, key) + lf(2, wire_value(value))) for key, value in fields.items())


def wire_step(step):
    if set(step) - {"name", "args", "options"}:
        raise ValueError("no protobuf form")
    args = b"".join(lf(2, wire_value(arg)) for arg in step.get("args", []))
    return lf(1, step.get("name", "")) + args + wire_map(3, step.get("options", {}))


def wire_value(value):
    if len(value) != 1:
        raise ValueError("no protobuf form")
    ((kind, data),) = value.items()
    if kind in SCALARS:
        return SCALARS[kind](data)
    if kind == "mapValue":
        return lf(6, wire_map(1, data.get("fields", {})))
    if kind == "arrayValue":
        return lf(9, b"".join(lf(1, wire_value(item)) for item in data.get("values", [])))
    if kind == "functionValue":
        return lf(20, wire_step(data))
    if kind == "pipelineValue":
        return lf(21, b"".join(lf(1, wire_step(step)) for step in data.get("stages", [])))
    raise ValueError("no protobuf form")


def steps_of(request):
    method, path, body = request
    if method != "POST" or not path.endswith(":executePipeline") or set(body) != {"structuredPipeline"}:
        return None
    return body["structuredPipeline"].get("pipeline", {}).get("stages")


def in_union(requests):
    """The same steps in a branch, whose refusals must match those of the outer pipeline."""
    wrapped = {}
    for name, request in requests.items():
        steps = steps_of(request)
        if steps:
            wrapped["union " + name] = pipeline(empty, stage("union", {"pipelineValue": {"stages": steps}}))
    return wrapped


def over_grpc(requests):
    """The same steps as protobuf. Requests that only JSON can express are left out."""
    sent = {}
    for name, request in requests.items():
        steps = steps_of(request)
        # The C services carry a gRPC message as a C string, which ends at a NUL.
        if not steps or "\\u0000" in json.dumps(steps):
            continue
        try:
            stages = b"".join(lf(1, wire_step(step)) for step in steps)
        except (AttributeError, TypeError, ValueError):
            continue
        message = lf(1, "projects/demo-n/databases/(default)") + lf(2, lf(1, stages))
        sent["grpc " + name] = ("GRPC", "/google.firestore.v1.Firestore/ExecutePipeline", message)
    return sent


def everywhere(requests):
    inside = in_union(requests)
    return {**requests, **inside, **over_grpc(requests), **over_grpc(inside)}


def review5_elsewhere(profile):
    requests = pipeline_review5(profile)
    return {**in_union(requests), **over_grpc(requests)}


def sort_elsewhere(profile):
    requests = pipeline_sort(profile)
    return {**in_union(requests), **over_grpc(requests)}


PIPE = stage("collection", {"referenceValue": "/pipe"})
V = field_ref("v")
COUNT = function("count")
OUTPUT_NAMES = {
    "plain": ["a"],
    "two": ["a", "b"],
    "dup": ["a", "`a`"],
    "dup2": ["`a`", "a"],
    "parent": ["a", "a.b"],
    "child": ["a.b", "a"],
    "quoted parent": ["`x y`", "`x y`.b"],
    "sibling": ["a.c", "a.b"],
    "reserved": ["__x__"],
    "four underscores": ["____"],
    "reserved child": ["a.__x__"],
    "reserved parent": ["__x__.a"],
    "document name": ["__name__"],
    "nested": ["c.d", "b.a"],
    "reserved then bad": ["__x__", "a..b"],
    "bad then reserved": ["a..b", "__x__"],
    "empty": [""],
    "space": ["a b"],
    "long": ["a" * 1500],
    "longest": ["a" * 1499],
    "long then reserved": ["a" * 1500, "__x__"],
    "escape": ["`a\\`b`"],
    "escape parent": ["`a\\\\b`", "`a\\\\b`.c"],
    "quoted dot": ["`a.b`", "a.b"],
    "unterminated": ["`a"],
    "digit": ["1a"],
    "none": [],
}


def pipeline_names(profile):
    """Output names, empty maps, the order of two refusals, and the bounds on unions."""
    requests = {}

    def run(key, *steps):
        requests[key] = pipeline(*steps)

    for source, label in [(PIPE, "full"), (empty, "empty")]:
        for name, aliases in OUTPUT_NAMES.items():
            key, fields = label + " " + name, mapping({alias: V for alias in aliases})
            for step in ["select", "add_fields", "distinct"]:
                run(key + " " + step, source, stage(step, fields))
            run(key + " accumulator", source, stage("aggregate", mapping({a: COUNT for a in aliases}), mapping({})))
            run(key + " group", source, stage("aggregate", mapping({"n": COUNT}), fields))
            if len(aliases) == 1:
                run(key + " unnest", source, stage("unnest", V, field_ref(aliases[0])))
                indexed = dict(stage("unnest", V, field_ref("a")), options={"index_field": field_ref(aliases[0])})
                run(key + " index", source, indexed)
    grouped = mapping({"c": V, "b": V})
    run("shared name", PIPE, stage("aggregate", mapping({"b": COUNT, "a": COUNT, "c": COUNT}), grouped))
    select = lambda fields: stage("select", mapping(fields))
    steps = {
        "limit type": stage("limit", string_value("x")),
        "limit negative": stage("limit", {"integerValue": "-1"}),
        "offset negative": stage("offset", {"integerValue": "-1"}),
        "offset type": stage("offset", string_value("x")),
        "bad name": select({"a..b": V}),
        "reserved name": select({"__x__": V}),
        "empty select": select({}),
        "overlap": select({"a": V, "a.b": V}),
        "distinct bad": stage("distinct", mapping({"a..b": V})),
        "distinct empty": stage("distinct", mapping({})),
        "add reserved": stage("add_fields", mapping({"__x__": V})),
        "unknown function": select({"a": function("no_such", V)}),
        "function arity": select({"a": function("add", V)}),
        "valid": select({"a": V}),
        "one argument": stage("aggregate", mapping({"n": COUNT})),
        "where function": stage("where", function("no_such", V)),
        "sort without orders": stage("sort"),
        "unknown stage": stage("no_such"),
    }
    for first in ["empty select", "reserved name", "distinct empty", "unknown function", "limit negative", "offset type"]:
        for second in steps:
            run("then " + first + ", " + second, PIPE, steps[first], steps[second])
    run("three refusals", PIPE, steps["empty select"], steps["reserved name"], steps["limit negative"])
    run("empty add_fields", PIPE, stage("add_fields", mapping({})), steps["valid"])
    run("empty add_fields, reserved", PIPE, stage("add_fields", mapping({})), steps["reserved name"])
    for depth in [1, 7, 8, 9, 15, 16, 20, 30, 31, 32, 33, 34, 40]:
        inner = [PIPE, steps["valid"]]
        for _ in range(depth):
            inner = [empty, stage("union", {"pipelineValue": {"stages": inner}})]
        run(f"union depth {depth}", *inner)
    for count in [254, 255, 256]:
        limits = [stage("limit", {"integerValue": "5"})] * (count - 2)
        run(f"stages {count}", PIPE, *limits, stage("union", {"pipelineValue": {"stages": [PIPE]}}))
    requests = everywhere(requests)
    run("late source", PIPE, PIPE)
    return requests


VECTOR = mapping(
    {"__type__": string_value("__vector__"), "value": {"arrayValue": {"values": [{"doubleValue": 1.5}, {"doubleValue": 2.5}]}}}
)


def pipeline_values(profile):
    """Comparison of values that stages nest deeply, replace_with, find_nearest and each stage alone."""
    requests = {}

    def run(key, *steps):
        requests[key] = pipeline(*steps)

    A = field_ref("a")
    aggregate = lambda name, groups={}: stage("aggregate", mapping({"n": function(name, A)}), mapping(groups))
    uses = {
        "distinct": stage("distinct", mapping({"y": A})),
        "equal": stage("where", function("equal", A, A)),
        "less_than": stage("where", function("less_than", A, A)),
        "group": aggregate("count", {"y": A}),
        "count_distinct": aggregate("count_distinct"),
        "maximum": aggregate("maximum"),
        "array_agg_distinct": aggregate("array_agg_distinct"),
        "array_contains": stage("where", function("array_contains", function("array", A), A)),
        "sort": stage("sort", mapping({"expression": A, "direction": string_value("ascending")})),
        "logical_maximum": stage("add_fields", mapping({"z": function("logical_maximum", A, A)})),
    }
    for depth in [19, 20, 21, 22, 40]:
        for name, use in uses.items():
            run(f"depth {depth} {name}", PIPE, stage("select", mapping({".".join("a" * depth): V})), use)
    merged = stage("collection", {"referenceValue": "/merge"})
    literal = mapping({"x y": ONE, "a.b": ONE, "a": ONE, "n.m": ONE})
    for mode in [
        "full_replace",
        "merge_overwrite_existing",
        "merge_keep_existing",
        "merge_prefer_nest",
        "merge_prefer_parent",
    ]:
        for name, value in [("map", field_ref("o")), ("literal", literal), ("missing", field_ref("none"))]:
            run(f"replace {mode} {name}", merged, stage("replace_with", value, string_value(mode)))
    for path in ["d", "__x__", "a.__x__", "a.d", "`x y`", "a..b", "__name__", ""]:
        for source, label in [(stage("collection", {"referenceValue": "/vectors"}), "full"), (empty, "empty")]:
            nearest = stage("find_nearest", field_ref("e"), VECTOR, string_value("euclidean"))
            nearest["options"] = {"limit": ONE, "distance_field": field_ref(path)}
            run(f"distance field {label} {path}", source, nearest)
    option = {"k": ONE}
    for name, step in {
        "pipeline alias": stage("select", mapping({"a": {"pipelineValue": {}}})),
        "pipeline add_fields": stage("add_fields", mapping({"a": {"pipelineValue": {}}})),
        "two limits": stage("limit", ONE, ONE),
        "no limit": stage("limit"),
        "no offset": stage("offset"),
        "no select": stage("select"),
        "two selects": stage("select", mapping({"a": V}), mapping({"b": V})),
        "select type": stage("select", string_value("x")),
        "update": stage("update"),
        "delete": stage("delete"),
        "insert": stage("insert"),
        "sort option": dict(stage("sort", mapping({"expression": V, "direction": string_value("ascending")})), options=option),
        "limit option": dict(stage("limit", ONE), options=option),
        "select option": dict(stage("select", mapping({"a": V})), options=option),
        "late collection_group": stage("collection_group"),
        "late documents": stage("documents"),
        "late database": stage("database"),
        "upper case": stage("LIMIT", ONE),
        "no name": {"args": []},
    }.items():
        run(name, PIPE, step)
    return everywhere(requests)


def pipeline_branches(profile):
    """Branch sources, refusals left over from a branch, the reserved type tag, and deep values in comparisons."""
    requests = {}

    def run(key, *steps):
        requests[key] = pipeline(*steps)

    union = lambda *steps: stage("union", {"pipelineValue": {"stages": list(steps)}})
    select = lambda fields: stage("select", mapping(fields))
    limit = stage("limit", ONE)
    run("empty options", empty, union(dict(PIPE, options={})))
    run("null options", empty, union(dict(PIPE, options=None)))
    run("unknown option", empty, union(dict(PIPE, options={"k": ONE})))
    run("outer unknown option", dict(PIPE, options={"k": ONE}))
    run("outer empty options", dict(PIPE, options={}))
    empty_select, reserved, negative = select({}), select({"__x__": V}), stage("limit", {"integerValue": "-1"})
    for outer_name, outer in [
        ("add_fields", stage("add_fields", mapping({}))),
        ("select", empty_select),
        ("reserved", reserved),
    ]:
        for inner_name, inner in [("empty", [empty_select]), ("reserved", [reserved]), ("none", [])]:
            for last_name, last in [("negative", [negative]), ("plain", [])]:
                name = f"leftover {outer_name} {inner_name} {last_name}"
                run(name, PIPE, outer, union(PIPE, *inner, *last))
                run(name + " after", PIPE, union(PIPE, *inner, *last), outer)
    bad_limit = stage("limit", string_value("x"))
    tag = {"__type__": V}
    run("type tag, limit", PIPE, select(tag), bad_limit)
    for step in ["select", "add_fields", "distinct"]:
        run(f"type tag {step}", PIPE, stage(step, mapping(tag)))
        run(f"type tag {step}, limit", PIPE, stage(step, mapping(tag)), bad_limit)
        run(f"type tag {step}, bad name", PIPE, stage(step, mapping({"a..b": V, **tag})))
        run(f"type tag {step}, reserved", PIPE, stage(step, mapping({"__a__": V, **tag})))
    run("type tag accumulator", PIPE, stage("aggregate", mapping({"__type__": COUNT}), mapping({})))
    run("type tag group", PIPE, stage("aggregate", mapping({"n": COUNT}), mapping(tag)))
    run("type tag group, bad name", PIPE, stage("aggregate", mapping({"n": COUNT}), mapping({"a..b": V, **tag})))
    A = field_ref("a")
    order = mapping({"expression": A, "direction": string_value("ascending")})
    nest = lambda value: select({".".join("a" * 700): value})
    for depth in [1, 2, 3]:
        nested = [nest(V if i == 0 else A) for i in range(depth)]
        for name, use in {
            "sort": stage("sort", order),
            "distinct": stage("distinct", mapping({"y": A})),
            "equal": stage("where", function("equal", A, A)),
            "remove": stage("remove_fields", A),
        }.items():
            run(f"nested {depth} {name}", PIPE, *nested, use, stage("limit", {"integerValue": "0"}))
    return everywhere(requests)


def pipeline_sources(profile):
    def ref(path):
        return {"referenceValue": path}

    cases = {}
    table = Path("verification/pict/pipeline_sources.tsv").read_text().splitlines()
    for row in table[1:]:
        mode, placement, transport, name = row.split()
        if mode != profile:
            continue
        defaults = {
            "collection": [ref("/p/a/c")],
            "documents": [ref("/c/b"), ref("/missing/x"), ref("/c/a")],
            "collection_group": [ref(""), string_value("c")],
            "database": [],
        }[name]
        variants = {"valid": defaults, "none": [], "extra": defaults + [ref("/c/a")],
                    "type": [string_value("/c")] + defaults[1:]}
        if name != "database":
            paths = ["", "/", "c", "/c", "/c/a", "/missing/a", "/c/", "//c", "/😀//c",
                     "/😀/./c", "/../a", "/__x__", "/c/__x__/c", "/😀/a", "/😀",
                     "/" + "a" * 1500, "/" + "a" * 1501, "/c/" + "a" * 1501 + "/c",
                     "/c/a" * 100 + "/c", "/c/a" * 101 + "/c", "/p/a/c/z", "/c/__x__", "/c/.",
                     "/c/..", "/__x__/a", "/c/" + "a" * 1501, "/p/a" * 101,
                     "/____", "/____/a/c", "/c/____", "/____/a", "/c/____/c", "/____/____/____",
                     "/" + "a" * 1499, "/c/" + "a" * 1500,
                     "/_", "/__", "/___", "/c/___", "/c/a/__x__", "/c/a/..", "/c/a/" + "a" * 1501, "/c/a/b/..", "/ｆ//c"]
            # a nested strict pipeline reads these as full document names
            here = DOCS[len("/v1/"):]
            paths += [here, here + "/", here + "/c/a", here + "/cg/a", here + "/c", here + "x/c/a", here + "/__x__/a", here + "/c/__x__",
                      here + "/c/a/__x__/b", here + "/c//a", here + "/c/a" * 100, here + "/c/a" * 101, here[:-len("/documents")],
                      here.replace("(default)", "other") + "/c/a", here.replace("demo-n", "other") + "/c/a",
                      here.replace("demo-n", "demo-fs-query-index").replace("(default)", "entpipe1"),
                      here.replace("documents", "document") + "/c/a", "projects", "projects/", "project", "projectsx",
                      "projects/demo-n", "projects/demo-n/databases", "projects/demo-n/databases/", "éprojects"]
            for i, path in enumerate(paths):
                variants[f"path{i}"] = [ref(path)] + (defaults[1:] if name == "collection_group" else [])
        if name == "collection_group":
            for i, key in enumerate(["", "c/d", "__x__", "missing", "x" * 1501, ".", "..", "____", "x" * 1500]):
                variants[f"id{i}"] = [ref(""), string_value(key)]
            # the ancestor is checked and then ignored: production reads every collection of the id
            for i, path in enumerate(("/p/a", "/p/b", "/p/none", "/c/a")):
                variants[f"ancestor{i}"] = [ref(path), string_value("c")]
            variants["short"] = [ref("")]
            variants["bad id"] = [ref(""), ref("/c")]
        if name == "documents":
            # which argument is named: the first that repeats an earlier one, unless one before it is wrong
            a, b, d, e = (ref("/c/" + key) for key in "abde")
            here = DOCS[len("/v1/"):]
            several = [[a, a, b], [b, a, a], [b, a, d, a, b], [d, b, a, b, d, a], [e, d, b, a, d], [a, a, a], [b, a, b, a],
                       [a, ref("/c")], [a, b, ref("/c/")], [a, a, ref("/c")], [a, ref("/c"), a], [a, ref("")],
                       [a, string_value("/c/b")], [a, b, V], [a, ref("/c"), V], [V, a], [string_value("/c/a"), V],
                       [ref("/c/aa"), a, ref("/c/a/d/x")], [a, ref("/c/a/d/x"), a], [a, ref(here + "/c/b")],
                       [ref(here + "/c/b"), a], [ref(here + "/c/b"), ref(here + "/c/a"), ref(here + "/c/b")],
                       [ref(here + "/c/a"), ref("projects")], [ref(here + "/c/a"), ref("project")]]
            for i, args in enumerate(several):
                variants[f"several{i}"] = args
        wrong = {
            "collection": [[ref("/____")], [ref("/____/a/c")], [ref("/c/")], [string_value("/c")], [],
                           [ref("/c"), ref("/c")], [ref("/____"), ref("/c")]],
            "documents": [[ref("/____/a")], [ref("/c/____")], [],
                          [ref("/c")], [string_value("/c/a")], [ref("/c/a"), ref("/c/a")]],
            "collection_group": [[ref("")], [], [ref(""), string_value("c/d")], [ref(""), ref("/c")], [ref("/c"), string_value("c")]],
            "database": [[ref("/c/a")]],
        }[name]
        later = [stage("limit", string_value("x")), stage("limit"), stage("nothing"), stage("select", mapping({})),
                 stage("select", mapping({"__x__": V})), stage("where", function("nothing")), stage("sort"),
                 stage("limit", {"integerValue": "-1"}), dict(stage("limit", ONE), options={"k": ONE})]
        options = dict(stage(name, *defaults), options={"bad": string_value("x")})
        requests = {name + " " + k: pipeline(stage(name, *args)) for k, args in variants.items()}
        for (i, args), (j, after) in itertools.product(enumerate(wrong), enumerate(later)):
            requests[f"{name} wrong {i} before {j}"] = pipeline(stage(name, *args), after)
        requests[name + " option"] = pipeline(options)
        source = stage(name, *defaults)
        requests[name + " with union"] = pipeline(source, stage("union", {"pipelineValue": {"stages": [empty]}}))
        requests[name + " missing query"] = pipeline(source, stage("search"))
        query = function("document_matches", string_value("test"))
        requests[name + " late missing query"] = pipeline(source, stage("limit", ONE), stage("search"))
        for (i, one), (j, other) in itertools.product(enumerate([stage("search"), dict(stage("search"), options={"query": query})]),
                                                     enumerate([stage("limit", {"integerValue": "-1"}), stage("select", mapping({})),
                                                                stage("select", mapping({"__x__": V})), stage("search")])):
            requests[f"{name} search {i} before {j}"] = pipeline(source, one, other)
            requests[f"{name} search {i} after {j}"] = pipeline(source, other, one)
        requests[name + " late search"] = pipeline(source, stage("limit", ONE), dict(stage("search"), options={"query": query}))
        if placement == "outer" and transport != "gRPC":
            for key in [" none", " with union"] if name == "database" else [" with union"]:
                method, path, body = requests[name + key]
                requests[name + key + " in a transaction"] = method, path, dict(body, newTransaction={"readOnly": {}})
        requests[name + " with search"] = pipeline(source, dict(stage("search"), options={"query": query}))
        if placement == "union":
            requests = in_union(requests)
        if name == "database" and (placement == "union" or transport != "gRPC"):
            # Here the reference silently leaves out every nested document. A unit test holds what is right.
            requests = {key: request for key, request in requests.items() if not key.endswith((" valid", " none"))}
        if transport == "gRPC":
            requests = over_grpc(requests)
        cases.update(requests)
    return cases


ODD_FIELDS = {
    "a`b": {"integerValue": "1"},
    "a\\b": {"mapValue": {"fields": {"c`": {"integerValue": "2"}, "c": {"integerValue": "3"}}}},
    "a.b": {"mapValue": {"fields": {"d": {"integerValue": "4"}}}},
    "a": {"mapValue": {"fields": {"b": {"integerValue": "5"}, "`": {"integerValue": "6"}}}},
    "s": string_value("x"),
    "z": {"integerValue": "0"},
    "u": {"nullValue": None},
}


def pipeline_expressions(profile):
    """Operand types, null propagation, missing fields, and refusals before and during row evaluation."""
    requests = {}

    def run(key, *steps):
        requests[key] = pipeline(*steps)

    odd = stage("collection", {"referenceValue": "/odd"})
    select = lambda fields: stage("select", mapping(fields))
    constants = {
        "s": string_value("x"),
        "i": ONE,
        "n": {"nullValue": None},
        "a": {"arrayValue": {"values": [ONE]}},
        "m": mapping({"k": ONE}),
        "t": {"booleanValue": True},
        "f": {"booleanValue": False},
        "r": FIELD_N,
    }
    constants.update(x=field_ref("missing"), u=field_ref("u"), S=field_ref("s"))
    sort = lambda value: stage("sort", mapping({"expression": value, "direction": string_value("ascending")}))
    for name, valid in {"string_concat": "ss", "array_concat": "aa", "map_merge": "mm", "map_remove": "ms", "switch_on": "ti"}.items():
        for kinds in dict.fromkeys([valid, "ii", "in", "ni", "ir", "ri", "fi", "sii", "fii", "tin", "ini", "min", "nmi",
                                    valid[0] + "i", valid[0] + "n", valid[0] + "x", "x" + valid[1], "i" + valid[1]]):
            call = function(name, *(constants[kind] for kind in kinds))
            for label, source in [("rows", odd), ("none", empty)]:
                run(f"{name} {kinds} {label}", source, select({"x": call}))
    for name in "abs sqrt negate add subtract multiply divide mod".split():
        unary = name in ARITIES[1].split()
        for kinds in (["S", "u", "x", "m"] if unary else ["Si", "iS", "Su", "uS", "xS", "Sx", "in", "ns", "sn", "mi"]):
            call = function(name, *(constants[kind] for kind in kinds))
            run(f"sort {name} {kinds}", odd, sort(call))
            run(f"catch {name} {kinds}", odd, sort(function("if_error", call, ONE)))
    for names, kinds in [
        ("array_length array_first array_last array_reverse map_keys map_values map_entries document_id collection_id parent not", "sinx"),
        ("abs sqrt negate floor ceil exp ln log10 to_lower to_upper char_length byte_length string_reverse", "smnx"),
        ("unix_micros_to_timestamp unix_millis_to_timestamp unix_seconds_to_timestamp timestamp_to_unix_micros timestamp_to_unix_millis timestamp_to_unix_seconds", "snx"),
    ]:
        for name, kind in itertools.product(names.split(), kinds):
            call = function(name, constants[kind])
            run(f"{name} {kind}", odd, select({"x": call}))
            run(f"empty {name} {kind}", empty, select({"x": call}))
    for name in "add subtract multiply divide mod pow round map_get array_get array_concat map_merge map_remove string_concat starts_with ends_with string_contains regex_match regex_find regex_find_all regex_contains like".split():
        for kinds in ["si", "is", "ns", "sn", "xs", "mx"]:
            call = function(name, *(constants[kind] for kind in kinds))
            run(f"select {name} {kinds}", odd, select({"x": call}))
        call = function(name, field_ref("s"), ONE)
        run(f"where {name}", odd, stage("where", call))
        run(f"distinct {name}", odd, stage("distinct", mapping({"x": call})))
        run(f"aggregate {name}", odd, stage("aggregate", mapping({"x": function("sum", call)}), mapping({})))
    # One representative per operand rule, including a valid unit or direction when checking a different position.
    constants.update(d={"doubleValue": 0.5}, y={"bytesValue": "YQ=="}, v=VECTOR, h=string_value("day"),
                     q=string_value("first"), T={"timestampValue": "1970-01-01T00:00:01Z"},
                     g={"geoPointValue": {"latitude": 1.0, "longitude": 2.0}},
                     R={"referenceValue": "projects/demo-n/databases/(default)/documents/c/a"})
    for names, examples in [
        ("namespace storage_size length reverse minimum maximum sum", "i n x"),
        ("exists is_absent", "s i d t n y m a v"),
        ("array_length", "y T g R v"),
        ("to_upper to_lower", "y"),
        ("and or xor nor", "ti fi it nt ni"),
        ("array_contains array_contains_any array_contains_all equal_any not_equal_any", "si as an na ax xa"),
        ("maximum_n minimum_n array_first_n array_last_n", "si as ns ad ax"),
        ("array_slice", "sii asi ais ani"),
        ("array_index_of_all", "si ai as ax"),
        ("array_index_of", "siq aii aiS aiq"),
        ("join", "sss ass ais asi ans"),
        ("array_filter", "isi asi"),
        ("array_transform", "aSii"),
        ("map", "is ms Ss mS"),
        ("map_set", "isi mii mni nsi msi"),
        ("is_type", "ii iS"),
        ("concat", "is si yi ai ns"),
        ("get_field offset has_ancestor replace_document_id cmp", "si ni"),
        ("reference_slice", "sii rii"),
        ("string_repeat string_index_of trim ltrim rtrim split", "is si sn ys"),
        ("string_replace_one string_replace_all substring", "iss sis ssi snn"),
        ("timestamp_add timestamp_subtract", "ihi Tsi Ths Thn"),
        ("timestamp_diff", "iTh Tih TTs"),
        ("timestamp_trunc timestamp_extract", "ih Tsi Thi"),
        ("log trunc round divide mod", "ii id di sn"),
        ("dot_product cosine_distance euclidean_distance", "iv vi vn"),
        ("vector_length", "i x"),
        ("conditional", "isi nsi"),
    ]:
        for name, kinds in itertools.product(names.split(), examples.split()):
            call = function(name, *(constants[kind] for kind in kinds))
            run(f"types {name} {kinds}", odd, select({"x": call}))
            if name in ("exists", "is_absent", "map", "map_set", "join", "is_type", "array_index_of", "timestamp_add", "array_contains_all"):
                run(f"static {name} {kinds}", empty, select({"x": call}))
    for name in ("exists", "is_absent"):
        run(f"{name} embedded control", odd, select({"x": function(name, string_value("a\x00b\nc"))}))
    # Syntax is checked in both branches. Evaluation only visits the selected branch.
    for kind, inner in [("wrong", function("array_length", constants["s"])), ("unknown", function("string_concat", ONE, ONE))]:
        for name, args in [
            ("conditional", [constants["t"], ONE, inner]),
            ("if_error", [inner, ONE]),
            ("if_null", [ONE, inner]),
            ("if_absent", [ONE, inner]),
            ("coalesce", [ONE, inner]),
            ("switch_on", [constants["f"], inner, ONE]),
        ]:
            for label, source in [("rows", odd), ("none", empty)]:
                run(f"branch {name} {kind} {label}", source, select({"x": function(name, *args)}))
    run("nested constant", empty, select({"x": function("map_merge", mapping({}), function("array", ONE))}))
    run("nested sum", col, stage("aggregate", mapping({"x": function("sum", function("sum", FIELD_N))}), mapping({})))
    table = Path(__file__).resolve().parents[2] / "verification/pict/pipeline_expression.tsv"
    with table.open() as rows:
        for row in csv.DictReader(rows, delimiter="\t"):
            if row["Profile"] != profile:
                continue
            expr = function("array_concat", field_ref("s"), constants["n"])
            op = row["Stage"]
            step = {
                "select": select({"x": expr}),
                "where": stage("where", expr),
                "sort": sort(expr),
                "aggregate": stage("aggregate", mapping({"x": function("sum", expr)}), mapping({})),
                "distinct": stage("distinct", mapping({"x": expr})),
            }[op]
            case = {f"pict {op} {row['Rows']}": pipeline(odd if row["Rows"] == "yes" else empty, step)}
            requests.update(over_grpc(case) if row["Transport"] == "GRPC" else case)
    probes = {}

    def probe(label, expr):
        for rows, source in [("rows", odd), ("none", empty)]:
            probes[f"operand {label} {rows}"] = pipeline(source, select({"x": expr}))

    for inner in ("document_id", "not", "string_concat"):
        bad = function(inner, ONE, ONE) if inner == "string_concat" else function(inner, ONE)
        for op, args in [
            ("is_error", [bad]), ("if_error", [bad, ONE]),
            ("and", [constants["f"], bad]), ("or", [constants["t"], bad]),
            ("nor", [constants["t"], bad]), ("xor", [constants["t"], bad]),
            ("conditional", [constants["t"], ONE, bad]), ("switch_on", [constants["f"], bad, ONE]),
            ("coalesce", [ONE, bad]), ("if_null", [ONE, bad]), ("if_absent", [ONE, bad]),
        ]:
            probe(f"{op} {inner}", function(op, *args))
    for op in ("and", "or", "nor", "xor"):
        deciding = constants["f" if op == "and" else "t"]
        for inner in ("not", "string_concat"):
            bad = function(inner, field_ref("z")) if inner == "not" else function(inner, field_ref("z"), ONE)
            probe(f"{op} row {inner} last", function(op, deciding, bad))
            probe(f"{op} row {inner} first", function(op, bad, deciding))
            for order, expr in [("last", function(op, deciding, bad)), ("first", function(op, bad, deciding))]:
                probes[f"operand where {op} {inner} {order}"] = pipeline(odd, stage("where", expr))
                probes[f"operand sort {op} {inner} {order}"] = pipeline(odd, sort(expr))
    deep = ONE
    for _ in range(18):
        deep = {"arrayValue": {"values": [deep]}}
    for op in ("exists", "is_absent"):
        for label, value in [("del", string_value("a\x7fb")), ("c1", string_value("a\u0085b")),
                             ("quote", string_value('a"b')), ("long", string_value("x" * 8192)), ("deep", deep)]:
            probe(f"{op} {label}", function(op, value))
    constants["b"] = string_value("bad")
    for op, cases in [
        ("split", "y"), ("array_contains_all", "in ni"), ("substring", "iin"),
        ("array_get", "ad"), ("array_first_n", "ad"), ("timestamp_subtract", "ibi ihi"),
        ("trunc", "id s"), ("map_set", "nii"),
    ]:
        for kinds in cases.split():
            probe(f"{op} {kinds}", function(op, *(constants[k] for k in kinds)))
    requests.update(probes)
    requests.update(over_grpc(probes))
    return {**requests, **over_grpc({k: v for k, v in requests.items() if k.startswith(("sort ", "where ", "types exists v", "types is_absent v"))})}


def expression_edges(profile):
    """Operand values at the edges of a rule: key types, positions, letters, literals inside a refused operand."""
    requests = {}
    odd = stage("collection", {"referenceValue": "/odd"})
    null, yes, no = {"nullValue": None}, {"booleanValue": True}, {"booleanValue": False}
    integer = lambda n: {"integerValue": str(n)}
    double = lambda x: {"doubleValue": x}
    array = lambda *items: {"arrayValue": {"values": list(items)}}
    text = string_value
    data = lambda encoded: {"bytesValue": encoded}
    ref = {"referenceValue": "projects/demo-n/databases/(default)/documents/c/a"}
    instant = {"timestampValue": "1970-01-01T00:00:01Z"}
    point = {"geoPointValue": {"latitude": 1.0, "longitude": 2.0}}
    s, u, missing, n = field_ref("s"), field_ref("u"), field_ref("missing"), field_ref("n")
    one, two = integer(1), integer(2)

    def probe(label, expr, sources=(("rows", odd), ("none", empty))):
        for rows, source in sources:
            requests[f"edge {label} {rows}"] = pipeline(source, stage("select", mapping({"x": expr})))

    # Keys that only a row decides: the stages that group or order accept them where select does not.
    keys = {"s": s, "u": u, "missing": missing, "i": one, "t": yes, "n": null, "d": double(0.5), "T": instant,
            "y": data("YQ=="), "r": ref, "g": point, "a": array(one), "upper": function("to_upper", s),
            "sum": function("add", one, one), "not": function("not", yes), "null": function("if_null", null, null)}
    for label, key in keys.items():
        for kind, args in [("only", [key, one]), ("second", [text("k"), one, key, two]), ("first", [key, one, text("k"), two]),
                           ("absent value", [text("k"), missing, key, two])]:
            call = function("map", *args)
            requests[f"edge map {label} {kind} sort"] = pipeline(odd, stage("sort", mapping({"expression": call, "direction": text("ascending")})))
            requests[f"edge map {label} {kind} distinct"] = pipeline(odd, stage("distinct", mapping({"x": call})))
            requests[f"edge map {label} {kind} group"] = pipeline(odd, stage("aggregate", mapping({"c": function("count")}), mapping({"x": call})))
            requests[f"edge map {label} {kind} catch"] = pipeline(odd, stage("select", mapping({"x": function("if_error", call, one)})))
    # A key or a value that the function around the map binds.
    bound = {"variableReferenceValue": "v"}
    for label, body in {"key": function("map", bound, one), "value": function("map", text("k"), bound),
                        "second key": function("map", text("k"), one, bound, two), "late literal": function("map", one, one, bound, two),
                        "inner": function("map", text("k"), function("map", bound, one))}.items():
        for name in ("array_transform", "array_filter"):
            for of, values in (("text", array(text("a"), text("b"))), ("long", array(one)), ("none", array())):
                probe(f"{name} map {label} {of}", function(name, values, text("v"), body))
    unknown = function("no_such_function", one)
    for label, fields in {"key then unknown": {"a": function("map", s, one), "b": unknown},
                          "type then key": {"a": function("map", one, function("map", s, two))},
                          "key then type": {"a": function("map", s, function("map", one, two))},
                          "two": {"a": function("map", one, one), "b": function("map", s, one)},
                          "second": {"a": function("map", text("k"), one), "b": function("map", s, one)},
                          "third": {"a": one, "b": function("map", text("k"), one, text("j"), two), "c": function("map", text("k"), one, one, two)}}.items():
        for name in ("select", "add_fields", "distinct"):
            requests[f"edge map order {label} {name}"] = pipeline(odd, stage(name, mapping(fields)))
    items = array(integer(10), integer(20), integer(30))
    for at in (-(2**63), -4, -3, -1, 0, 2, 3, 4, 2**63 - 1):
        for name in ("array_get", "offset"):
            probe(f"{name} {at}", function(name, items, integer(at)))
        for name in ("array_first_n", "array_last_n", "maximum_n", "minimum_n"):
            probe(f"{name} {at}", function(name, items, integer(at)))
        for start, count in ((0, at), (at, 1), (at, 2)):
            probe(f"reference_slice {start} {count}", function("reference_slice", ref, integer(start), integer(count)))
            probe(f"array_slice {start} {count}", function("array_slice", items, integer(start), integer(count)))
            probe(f"substring {start} {count}", function("substring", text("abc"), integer(start), integer(count)))
        for name in ("round", "trunc", "pow", "log"):
            for value in (integer(1250), integer(-1250), double(12.5), double(-12.5), two):
                probe(f"{name} {at} {next(iter(value.values()))}", function(name, value, integer(at)))
    # Places around the limits of the two kinds of numbers.
    for at in (-400, -309, -308, -20, -19, -18, -17, -16, -15, -3, -2, -1, 1, 14, 15, 16, 300, 308, 309, 400):
        for value in (integer(1250), integer(2**63 - 1), integer(-(2**63)), double(12.5), double(-1.005), double(1e300), double(5e-324),
                      double("NaN"), double("Infinity"), double("-Infinity"), double(-0.0)):
            for name in ("round", "trunc"):
                probe(f"{name} {at} {next(iter(value.values()))}", function(name, value, integer(at)), (("rows", odd),))
    # Every function of numbers, at the special values of both kinds.
    numbers = {str(v): double(v) for v in ("NaN", "Infinity", "-Infinity", -0.0, 0.0, 5e-324, 1e300, 2.5, -2.5, 0.5, 710.5, -745.5)}
    numbers.update({str(v): integer(v) for v in (2**63 - 1, -(2**63), 0, 2, -1, 7)})
    on_row = (("rows", odd),)
    for name in ("abs", "ceil", "floor", "round", "trunc", "sqrt", "exp", "ln", "log", "log10", "negate",
                 "unix_seconds_to_timestamp", "unix_millis_to_timestamp", "unix_micros_to_timestamp"):
        for label, value in numbers.items():
            probe(f"{name} alone {label}", function(name, value), on_row)
    for name in ("timestamp_add", "timestamp_subtract"):
        for label, value in numbers.items():
            for unit in ("microsecond", "day"):
                probe(f"{name} amount {unit} {label}", function(name, instant, text(unit), value), on_row)
    for name in ("add", "subtract", "multiply", "divide", "mod", "pow", "log"):
        for left, right in itertools.product(numbers, repeat=2):
            probe(f"{name} of {left} {right}", function(name, numbers[left], numbers[right]), on_row)
    for name in ("sum", "maximum", "minimum"):
        for left, right in itertools.product(numbers, repeat=2):
            probe(f"{name} of {left} {right}", function(name, array(numbers[left], numbers[right])), on_row)
    ends = {f"{sec}.{nanos}": {"timestampValue": time} for sec, nanos, time in (
        ("first", 0, "0001-01-01T00:00:00Z"), ("last", 9, "9999-12-31T23:59:59.999999999Z"), ("before 1970", 5, "1969-12-31T23:59:59.500000001Z"),
        ("1970", 0, "1970-01-01T00:00:00Z"), ("now", 1, "2026-12-17T01:02:03.000001Z"))}
    for seconds in (-62135596801, -62135596800, 253402300799, 253402300800):
        for name, scale in (("seconds", 1), ("millis", 1000), ("micros", 1000000)):
            for off in (-1, 0, 1, scale - 1):
                probe(f"unix {name} {seconds} {off}", function(f"unix_{name}_to_timestamp", integer(seconds * scale + off)), on_row)
    for label, instant_at in ends.items():
        for name in ("seconds", "millis", "micros"):
            probe(f"to unix {name} {label}", function(f"timestamp_to_unix_{name}", instant_at), on_row)
        for unit in ("microsecond", "millisecond", "second", "minute", "hour", "day"):
            for count in (-(2**63), -1, 0, 1, 2**63 - 1):
                for name in ("timestamp_add", "timestamp_subtract"):
                    probe(f"{name} {label} {unit} {count}", function(name, instant_at, text(unit), integer(count)), on_row)
            for other, second in ends.items():
                probe(f"timestamp_diff {label} {other} {unit}", function("timestamp_diff", instant_at, second, text(unit)), on_row)
    for key in ("k", "z", "", "kk"):
        for label, container in [("one", mapping({"k": one})), ("two", mapping({"a": two, "k": one})), ("empty", mapping({}))]:
            for name in ("get_field", "map_get"):
                probe(f"{name} {label} {key}", function(name, container, text(key)))
    for encoded in ("YQ==", "eg==", "QQ==", "Wg==", "YA==", "ew==", "QA==", "Ww==", "", "YXo=", "MWEy", "MTIz", "4w==", "YWI="):
        for name in ("to_upper", "to_lower"):
            probe(f"{name} bytes {encoded}", function(name, data(encoded)))
    values = {"i": one, "d": double(0.5), "s": text("a"), "n": null, "t": yes, "a": array(one), "y": data("YQ==")}
    for left, right in itertools.product(values, repeat=2):
        both = array(values[left], values[right])
        probe(f"join {left}{right}", function("join", both, text(",")))
        probe(f"join {left}{right} null text", function("join", both, text(","), text("-")))
        probe(f"join {left}{right} null delimiter", function("join", both, null))
        for found in "isn":
            probe(f"index_of_all {left}{right} {found}", function("array_index_of_all", both, values[found]))
            for direction in ("first", "last", "first ", ""):
                probe(f"index_of {left}{right} {found} {direction}", function("array_index_of", both, values[found], text(direction)))
        for other in values:
            probe(f"concat {left}{right}{other}", function("concat", values[left], values[right], values[other]))
            probe(f"string_concat {left}{right}{other}", function("string_concat", values[left], values[right], values[other]))
    truths = {"t": yes, "f": no, "n": null, "x": missing, "u": u, "i": one, "s": s}
    for op in ("and", "or", "xor", "nor"):
        for kinds in map("".join, itertools.product("tfnxi", repeat=3)):
            probe(f"{op} {kinds}", function(op, *(truths[k] for k in kinds)), (("rows", odd),))
        for kinds in map("".join, itertools.product("tfnxuis", repeat=2)):
            call = function(op, *(truths[k] for k in kinds))
            requests[f"edge {op} where {kinds}"] = pipeline(odd, stage("where", call))
            requests[f"edge {op} catch {kinds}"] = pipeline(odd, stage("select", mapping({"x": function("if_error", call, text("caught"))})))
        for kind in truths:
            probe(f"{op} one {kind}", function(op, truths[kind]))
    for name in ("null array boolean bytes timestamp geo_point number int32 int64 float64 decimal128 map reference string vector "
                 "max_key min_key object_id regex bson_timestamp double NULL").split() + ["", "nul", "nulls"]:
        for label, value in (("i", one), ("n", null), ("missing", missing)):
            probe(f"is_type {name} {label}", function("is_type", value, text(name)))
    units = ("microsecond millisecond second minute hour day week isoweek month quarter year isoyear dayofweek dayofyear "
             "week(monday) week(sunday) days").split() + ["", "day,", "hour, day"]
    for unit in units:
        probe(f"trunc unit {unit}", function("timestamp_trunc", instant, text(unit)))
        probe(f"extract part {unit}", function("timestamp_extract", instant, text(unit)))
        probe(f"add unit {unit}", function("timestamp_add", instant, text(unit), one))
        probe(f"diff unit {unit}", function("timestamp_diff", instant, instant, text(unit)))

    def nested(depth, wrap):
        value = one
        for _ in range(depth):
            value = wrap(value)
        return value

    operands = {
        "false": no, "true": yes, "null": null, "zero": double(0.0), "minus zero": double(-0.0), "0.001": double(0.001),
        "0.0009": double(0.0009), "1e7": double(1e7), "9999999": double(9999999.0), "-0.001": double(-0.001), "-1e7": double(-1e7),
        "nan": double("NaN"), "infinity": double("Infinity"), "lowest": integer(-2**63), "time": instant, "point": point,
        "bytes": data("YQ=="), "reference": ref, "map empty": mapping({}), "map one": mapping({"k": no}),
        "map two": mapping({"k": one, "l": text("v")}), "array empty": array(), "array two": array(one, no),
        "array mixed": array(text("a"), null, double(0.5), mapping({"k": one})), "call": function("add", one, n),
        "call nested": function("add", function("multiply", n, two), one), "call none": function("current_timestamp"),
        "array of unobserved": array(instant), "map of unobserved": mapping({"k": instant}), "array field": array(n, one),
    }
    for label, value in operands.items():
        for op in ("exists", "is_absent"):
            probe(f"{op} {label}", function(op, value))
            requests[f"edge where {op} {label}"] = pipeline(odd, stage("where", function(op, value)))
    for depth in (31, 32, 33, 34):
        probe(f"exists array depth {depth}", function("exists", nested(depth, array)), (("none", empty),))
    for depth in (14, 15, 16, 17, 18, 30, 31, 32, 33):
        probe(f"add depth {depth}", function("string_concat", nested(depth, lambda v: function("add", v, one)), one))
    for name in ("sum", "average", "minimum", "maximum", "count", "array_agg"):
        for inner in ("sum", "maximum", "abs", "array_length"):
            for label, value in (("n", n), ("s", s), ("missing", missing), ("one", one)):
                requests[f"edge {name} of {inner} {label}"] = pipeline(
                    col, stage("aggregate", mapping({"x": function(name, function(inner, value))}), mapping({})))
    wire = {k: v for k, v in requests.items() if k.startswith(("edge exists", "edge is_absent", "edge where exists", "edge and where", "edge xor where"))}
    return {**requests, **over_grpc(wire)}


def typed(kind, value):
    return {kind + "Value": value}


# One value of every kind at the edges of what a document stores: (label, value).
def edge_values():
    array = lambda *items: typed("array", {"values": list(items)})
    fields = lambda **items: typed("map", {"fields": items})
    vector = lambda *items: fields(__type__=typed("string", "__vector__"), value=array(*items))
    double = lambda item: typed("double", item)
    times = ["1970-01-01T00:00:00Z", "0001-01-01T00:00:00Z", "9999-12-31T23:59:59.999999999Z", "2026-12-17T01:02:03.1Z",
             "2026-12-17T01:02:03.123456789Z", "2026-12-17T10:02:03.5+09:00", "1969-12-31T23:59:59.000000999Z", "2026-12-17t01:02:03z",
             "10000-01-01T00:00:00Z", "2026-12-17T01:02:60Z", "2026-12-31T23:59:60Z", "9999-12-31T23:59:60Z", "0000-01-01T00:00:60Z",
             "2026-12-17T01:02:60.5Z", "2026-12-17T01:02:60+00:00", "2026-12-17t01:02:60Z", "2026-13-17T01:02:60Z", "2026-12-17T01:02:61Z"]
    bytes_ = ["", "AP8=", "_-8", "YQ", "a*", "AA\r\nEC", "YQ=", "YWI==", "YWJjZ", "+-/_", "YQ==\n", "Y=Q", "Zm9v\nYmFy", "x" * 1100 + "\n"]
    references = ["projects/demo-n/databases/(default)/documents/c/a", "projects/demo-n/databases/(default)", "projects/p/databases/d/documents/c/a",
                  "c/a", "projects/demo-n/databases/(default)/documents/c", ""]
    yield from ((f"double {v}", double(v)) for v in ("NaN", "Infinity", "-Infinity", -0.0, 5e-324, 1e300, 0.1, 1e21))
    yield from ((f"integer {v}", typed("integer", str(v))) for v in (0, 2**53 + 1, 2**63 - 1, -(2**63)))
    yield from ((f"time {v}", typed("timestamp", v)) for v in times)
    yield from ((f"bytes {i}", typed("bytes", v)) for i, v in enumerate(bytes_))
    yield from ((f"reference {v}", typed("reference", v)) for v in references)
    yield from ((f"string {i}", typed("string", v)) for i, v in enumerate(("", "a\0b", "e\u0301", "\U0001f600", "\u2028")))
    yield from ((f"point {v}", typed("geoPoint", v)) for v in (
        {"latitude": 1.5, "longitude": -0.0}, {"latitude": 90}, {"latitude": 90.1, "longitude": 0}, {"longitude": 180.5}))
    yield from [
        ("null", typed("null", None)), ("true", typed("boolean", True)), ("empty array", array()), ("empty map", fields()),
        ("array", array(typed("integer", "1"), typed("timestamp", times[4]))), ("nested array", array(array(typed("integer", "1")))),
        ("map", fields(b=typed("integer", "1"), a=typed("timestamp", times[4]))), ("map of reference", fields(z=typed("reference", "c"), b=typed("reference", "d"))),
        ("map in array", array(fields(a=array(typed("bytes", "+-"))))), ("vector", vector(double(1.0), double(2.5))),
        ("vector of integers", vector(typed("integer", "1"))), ("vector of NaN", vector(double("NaN"))), ("empty vector", vector()),
    ]
    root = "projects/demo-n/databases/(default)/documents/"
    # Only the shape of a stored reference counts: these may name what no document can be called.
    yield from ((f"reference {label}", typed("reference", name)) for label, name in {
        "dot id": root + "c/..", "reserved": root + "__x__/a", "line break": root + "c/a\nb", "line break in a collection": root + "c\nb", "bad project": "projects/BAD_P/databases/(default)/documents/c/a",
        "bad database": "projects/p/databases/B D/documents/c/a", "no project": "projects//databases/d/documents/c/a", "no database": "projects/p/databases//documents/c/a", "wrong word": "projects/p/databases/d/document/c/a",
        "slash first": "/" + root + "c/a", "slash last": root + "c/a/", "empty pair": root + "c/a//", "three": root + "c/a/b", "long id": root + "c/" + "x" * 1501, "102 levels": root + "/".join(["w"] * 204)}.items())
    yield from ((f"more bytes {value!r}", typed("bytes", value)) for value in ("+_", "/-", "/_", "AA\r", "AA\n", "a*\n", "AAA", "A"))
    broken, sound = typed("bytes", "AA\n"), typed("bytes", "AA")
    yield from [("second item broken", array(sound, broken)), ("second key broken", fields(a=sound, b=broken)), ("two broken", array(fields(a=broken), broken))]
    yield from ((f"more time {value}", typed("timestamp", value)) for value in ("2026-12-17 01:02:60Z", "2026-12-17T01:02:60z", "2026-12-17T01:0260ZZ", "2026-12-17T01:02:59Z"))


# The recorded refusals of search hold for the exact options over one collection, whatever the word searched for.
# A count of the wrong kind is left out: the reference says that the option does not exist (pipeline_transform_known_differences.json).
def search_refusals(_profile):
    find = lambda *words: function("document_matches", *map(string_value, words))
    score, number = function("score"), lambda n: {"integerValue": str(n)}
    order = lambda direction, by=score: typed("array", {"values": [mapping({"expression": by, "direction": string_value(direction)})]})
    rank = mapping({"rank": score})
    options = {
        "depth zero": {"retrieval_depth": number(0)},
        "depth and limit": {"retrieval_depth": number(0), "limit": number(1)}, "depth and language": {"retrieval_depth": number(0), "language_code": string_value("auto")},
        "auto": {"language_code": string_value("auto")}, "not a language": {"language_code": string_value("not a language")}, "other language": {"language_code": string_value("no such one")},
        "auto and limit": {"language_code": string_value("auto"), "limit": number(1)}, "ascending": {"sort": order("ascending"), "add_fields": rank}, "ascending alone": {"sort": order("ascending")},
        "ascending named": {"sort": order("ascending"), "add_fields": mapping({"other": score})}, "ascending twice": {"sort": order("ascending"), "add_fields": mapping({"rank": score, "r": score})},
        "by field": {"sort": order("descending", V), "add_fields": rank}, "unknown option": {"retrieval_depth": number(0), "x": number(1)},
    }
    nested = find("a")
    for _ in range(15):
        nested = function("or", nested)
    requests = {}
    for label, extra in options.items():
        for word, query in {"word": find("fox"), "other word": find("东京 x"), "empty word": find(""), "two words": find("a", "b"), "bad query": find("AND"), "open quote": find("\"a"), "either": function("or", find("cedar"), find("mango")), "quoted": function("or", string_value("\"\\\n\x01é"), function("and")), "number": function("or", {"integerValue": "1"}), "long": function("or", find("x" * 4097)), "deep": nested,
               "past 1024": function("or", find("x" * 1025)), "longest string": function("or", find("x" * 4096)),
               "past the text": function("or", find("x" * 4096), find("y" * 4096)), "delete and C1": function("or", string_value("\x7f\u0080\u009f")),
               "no name": function("or", function("")), "63 arguments": function("or", *[string_value("a")] * 63),
               "64 arguments": function("or", *[string_value("a")] * 64)}.items():
            requests[f"{label} {word}"] = pipeline(stage("collection", {"referenceValue": "/c"}), dict(stage("search"), options={"query": query, **extra}))
        for source, path in {"nested": "/c/a/d", "reserved": "/__x__", "no slash": "c", "other": "/other"}.items():
            requests[f"{label} from {source}"] = pipeline(stage("collection", {"referenceValue": path}), dict(stage("search"), options={"query": find("fox"), **extra}))
        search = dict(stage("search"), options={"query": find("fox"), **extra})
        requests[f"{label} then limit"] = pipeline(stage("collection", {"referenceValue": "/c"}), search, stage("limit", ONE))
        requests[f"{label} without args"] = pipeline(stage("collection", {"referenceValue": "/c"}), {"name": "search", "options": search["options"]})
    return requests | over_grpc(requests)


def run_query(collection, **members):
    return "POST", DOCS + ":runQuery", {"structuredQuery": {"from": [{"collectionId": collection}], "select": {"fields": [{"fieldPath": "__name__"}]}, **members}}


def field_filter(path, op, value):
    return {"fieldFilter": {"field": {"fieldPath": path}, "op": op, "value": value}}


# Each value written by every REST route, read back, and used in filters and cursors.
def stored_values(_profile):
    cases = {}
    root = DOCS.removeprefix("/v1/")
    for at, (label, value) in enumerate(edge_values()):
        write = lambda route, v: {"update": {"name": f"{root}/{route}/k{at:03}", "fields": {"v": v}}}
        cases[f"{label} patch"] = "PATCH", f"{DOCS}/v/k{at:03}", {"fields": {"v": value}}
        cases[f"{label} create"] = "POST", f"{DOCS}/create?documentId=k{at:03}", {"fields": {"v": typed("map", {"fields": {"x": value}})}}
        cases[f"{label} batch"] = "POST", DOCS + ":batchWrite", {"writes": [write("batch", typed("array", {"values": [typed("map", {"fields": {"x": value}})]}))]}
        cases[f"{label} commit"] = "POST", DOCS + ":commit", {"writes": [write("commit", value)]}
        union = {"fieldPath": "u", "appendMissingElements": {"values": [value, value]}}
        cases[f"{label} union"] = "POST", DOCS + ":commit", {"writes": [{"transform": {"document": f"{root}/commit/k{at:03}", "fieldTransforms": [union]}}]}
        cases[f"{label} read"] = "GET", f"{DOCS}/commit/k{at:03}", None
        for op in ("EQUAL", "LESS_THAN_OR_EQUAL"):
            cases[f"{label} {op}"] = run_query("v", where=field_filter("v", op, value))
        cases[f"{label} IN"] = run_query("v", where=field_filter("v", "IN", typed("array", {"values": [value, typed("integer", "77")]})))
        for end in ("startAt", "endAt"):
            cases[f"{label} {end}"] = run_query("v", orderBy=[{"field": {"fieldPath": "v"}}], **{end: {"values": [value]}})
        cases[f"{label} second"] = run_query("v", orderBy=[{"field": {"fieldPath": "v"}}, {"field": {"fieldPath": "n"}}], startAt={"values": [typed("null", None), value]})
        removal = {"fieldPath": "u", "removeAllFromArray": {"values": [value]}}
        cases[f"{label} remove"] = "POST", DOCS + ":commit", {"writes": [{"transform": {"document": f"{root}/commit/k{at:03}", "fieldTransforms": [removal]}}]}
    cases["order"] = run_query("v", orderBy=[{"field": {"fieldPath": "v"}}])
    return cases


# References used as document names: in filters on __name__ and in cursors that stand where __name__ is ordered.
def name_references(_profile):
    database = DOCS.removeprefix("/v1/").removesuffix("/documents")
    names = {
        "document": "/documents/c/a", "deep": "/documents/c/a/s/x", "absent": "/documents/z/q", "collection": "/documents/c", "deep collection": "/documents/c/a/s",
        "root": "/documents", "root slash": "/documents/", "database": "", "trailing": "/documents/c/a/", "double": "/documents/c//a", "dot": "/documents/./a",
        "dots": "/documents/c/..", "reserved": "/documents/__x__/a", "reserved id": "/documents/c/__x__", "line break": "/documents/c/a\nb",
        "long collection": "/documents/" + "x" * 1400, "long id": "/documents/c/" + "x" * 1501, "no documents": "/other/c/a",
    }
    names = {label: database + name for label, name in names.items()}
    names.update({"empty": "", "relative": "c/a", "slashes": "////", "other database": "projects/demo-n/databases/d2/documents/c/a",
                  "other project": "projects/p2/databases/(default)/documents/c/a", "other collection": "projects/p2/databases/d/documents/c",
                  "control": "projects/a\nb/databases/d/documents/c/a", "c1 control": "projects/a\u0085b/databases/d/documents/c/a", "nbsp": "projects/a\u00a0b/databases/d/documents/c/a",
                  "160 bytes": "p" * 160, "161 bytes": "p" * 161, "project prefix": "projects/demo/databases/(default)/documents/c/a"})
    cases = {}
    for label, name in names.items():
        value = typed("reference", name)
        for op in ("EQUAL", "LESS_THAN", "GREATER_THAN_OR_EQUAL", "NOT_EQUAL", "IN", "NOT_IN"):
            items = {"values": [typed("reference", database + "/documents/c/b"), value]}
            cases[f"{label} {op}"] = run_query("c", where=field_filter("__name__", op, typed("array", items) if op.endswith("IN") else value))
        for end in ("startAt", "endAt"):
            cases[f"{label} {end}"] = run_query("c", orderBy=[{"field": {"fieldPath": "__name__"}}], **{end: {"values": [value], "before": True}})
        for count in (1, 2, 3):
            cases[f"{label} {count} values"] = run_query("c", orderBy=[{"field": {"fieldPath": "n"}}], startAt={"values": [value] * count})
    key = typed("reference", database + "/documents/c/a")
    cases["not a key"] = run_query("c", where=field_filter("__name__", "EQUAL", typed("string", "a")))
    cases["array for a key"] = run_query("c", where=field_filter("__name__", "EQUAL", typed("array", {"values": [key]})))
    cases["foreign key in an array"] = run_query("c", where=field_filter("__name__", "EQUAL", typed("array", {"values": [typed("reference", "c/a")]})))
    cases["mixed list"] = run_query("c", where=field_filter("__name__", "IN", typed("array", {"values": [typed("string", "a"), typed("reference", "c/a")]})))
    cases["string cursor"] = run_query("c", orderBy=[{"field": {"fieldPath": "__name__"}}], startAt={"values": [typed("string", "a")]})
    return cases


PROBES = [
    pipeline_review5,
    pipeline_sort,
    pipeline_refusals_2,
    deep_paths,
    plain_shapes,
    plain_spelling,
    aggregate_recorded_shape,
    unary_malformed,
    review5_elsewhere,
    sort_elsewhere,
    pipeline_names,
    pipeline_values,
    pipeline_branches,
    pipeline_sources,
    pipeline_expressions,
    expression_edges,
    stored_values,
    name_references,
    search_refusals,
]


@contextmanager
def enterprise(binary, profile, reference):
    with tempfile.TemporaryDirectory() as tmp:
        ready = Path(tmp, "ready")
        config = Path(tmp, "config.json")
        config.write_text(
            json.dumps({"schemaVersion": 1, "profile": profile, "firestore": {"edition": "enterprise"}})
        )
        args = [
            binary,
            "up",
            "--config",
            config,
            "--project",
            "demo-n",
            "--only",
            "firestore",
            "--ready-file",
            ready,
            "--firestore-port",
            "0",
            "--http-port",
            "0",
            "--owner-stdin",
        ]
        if reference:
            args += ["--ui-port", "0", "--hub-port", "0", "--logging-port", "0"]
        child = subprocess.Popen(args, cwd=tmp, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 10
            while not ready.exists():
                if child.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError(binary)
                time.sleep(0.02)
            yield json.loads(ready.read_text())["environment"]["FIRESTORE_EMULATOR_HOST"]
        finally:
            child.stdin.close()
            try:
                child.wait(5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


# Keys that are not plain names, for stages that merge one map into another.
MERGED = {
    "v": ONE,
    "a": mapping({"b": {"integerValue": "7"}}),
    "o": mapping({"x y": ONE, "a.b": ONE, "v": {"integerValue": "9"}, "p": mapping({"q": ONE}), "`": ONE, "b\\c": ONE}),
}


def seeds(probe):
    if probe == unary_malformed:
        return {}
    docs = [("c/a", "k", "1")]
    if probe != aggregate_recorded_shape:
        docs.extend([("c/a", "n", "2"), ("c/b", "n", "1")])
    if probe in (pipeline_review5, review5_elsewhere, pipeline_names, pipeline_values, pipeline_branches):
        docs.append(("pipe/a", "v", "42"))
    if probe == pipeline_sources:
        docs.extend([("p/a/c/z", "n", "3"), ("c-/a", "n", "4")])
        docs.extend([(f"p/{parent}/c/{name}", "n", "5") for parent in "ba" for name in ["x", "y", "w"]])
    if probe == pipeline_refusals_2:
        docs.extend([("a?documentId=q", "n", "1"), ("a-b?documentId=q", "n", "1")])
    writes = {
        "seed " + path + " " + key: (
            "POST" if "?" in path else "PATCH",
            DOCS + "/" + path,
            {"fields": {key: {"integerValue": value}}},
        )
        for path, key, value in docs
    }
    if probe == pipeline_values:
        writes["seed merge/a"] = ("PATCH", DOCS + "/merge/a", {"fields": MERGED})
        writes["seed vectors/a"] = ("PATCH", DOCS + "/vectors/a", {"fields": {"e": VECTOR}})
    if probe in (pipeline_expressions, expression_edges):
        writes = {"seed c/a n": writes["seed c/a n"], "seed odd/a": ("PATCH", DOCS + "/odd/a", {"fields": ODD_FIELDS})}
    return writes


def encode(x):
    return json.dumps(x, separators=(",", ":"))


def members(data):
    """The fields of a message as (number, its bytes with the tag, the payload of a length-delimited field)."""
    at = 0
    while at < len(data):
        start = at
        tag, at = take_varint(data, at)
        payload = None
        if tag & 7 == 2:
            size, at = take_varint(data, at)
            payload = data[at : at + size]
            at += size
        elif tag & 7 == 0:
            _, at = take_varint(data, at)
        else:
            at += 8 if tag & 7 == 1 else 4
        yield tag >> 3, data[start:at], payload


def in_key_order(entries):
    """Map entries ordered by key: protobuf gives their order no meaning, and the reference's changes per run."""
    parts = [{number: payload for number, _, payload in members(entry)} for entry in entries]
    return [lf(1, p.get(1, b"")) + lf(2, ordered_value(p.get(2, b""))) for p in sorted(parts, key=lambda p: p.get(1, b""))]


def ordered_value(value):
    """A Value whose maps are in key order."""
    out = b""
    for number, raw, payload in members(value):
        if number == 6:
            raw = lf(6, b"".join(lf(1, e) for e in in_key_order(e for _, _, e in members(payload))))
        elif number == 9:
            raw = lf(9, b"".join(lf(1, ordered_value(e)) for _, _, e in members(payload)))
        out += raw
    return out


def ordered_document(document):
    fields = list(members(document))
    names = [raw for number, raw, _ in fields if number == 1]
    return b"".join(names + [lf(2, e) for e in in_key_order(e for number, _, e in fields if number == 2)])


def pipeline_documents(body):
    """The documents of ExecutePipelineResponse frames in hex, without their create and update times."""
    documents = []
    while body:
        compressed, size = struct.unpack(">BI", body[:5])
        if compressed or len(body) < 5 + size:
            raise ValueError(body[:64])
        for number, _, document in members(body[5 : 5 + size]):
            if number == 2:
                documents.append(ordered_document(document).hex())
        body = body[5 + size :]
    return ",".join(documents)


OPEN = {}


def send(host, method, path, data):
    if method == "GRPC":
        raw = subprocess.run(
            [
                "curl",
                "-sS",
                "--max-time",
                "10",
                "--http2-prior-knowledge",
                "-D",
                "/dev/stderr",
                "-H",
                "content-type: application/grpc",
                "-H",
                "te: trailers",
                "-H",
                "Authorization: Bearer owner",
                "--data-binary",
                "@-",
                "http://" + host + path,
            ],
            input=struct.pack(">BI", 0, len(data)) + data,
            capture_output=True,
            check=True,
        )
        headers = {
            k.lower(): urllib.parse.unquote(v)
            for k, sep, v in (line.partition(": ") for line in raw.stderr.decode().splitlines())
            if sep
        }
        status = int(headers["grpc-status"])
        if status == 0 and path.endswith("/ExecutePipeline"):
            return status, pipeline_documents(raw.stdout)
        return status, headers.get("grpc-message", "")
    # One connection per service: a new one for each request runs out of local ports.
    conn = OPEN.get(host)
    if conn is None:
        for old in OPEN.values():
            old.close()
        OPEN.clear()
        conn = OPEN[host] = http.client.HTTPConnection(host, timeout=10)
    try:
        conn.request(
            method, path, encode(data), {"Authorization": "Bearer owner", "Content-Type": "application/json"}
        )
        resp = conn.getresponse()
        return resp.status, json.loads(resp.read())
    except BaseException:
        OPEN.pop(host).close()
        raise


def collect(binary, reference):
    rows = {}
    for profile in ("emulator", "strict"):
        seen = set()
        for probe in PROBES:
            group = probe.__name__.replace("_", "-")
            start = server if probe == unary_malformed else enterprise
            with start(binary, profile, reference) as host:
                setup = seeds(probe)
                cases = probe(profile)
                dropped = 0
                for name, (method, path, data) in {**setup, **cases}.items():
                    request = data.hex() if method == "GRPC" else encode(data)
                    # Probes with their own document sets must retain requests also run against the common seeds.
                    key = (probe if probe in (aggregate_recorded_shape, pipeline_sources, pipeline_expressions, expression_edges, stored_values, name_references) else None, method, path, request)
                    if name not in setup and key in seen:
                        dropped += 1
                        continue
                    seen.add(key)
                    status, body = send(host, method, path, data)
                    if name in setup and status != 200:
                        raise RuntimeError((group, name, status, body))
                    rows[profile, group, name] = (method, path, request, status, normalize(body))
                # The next service may be given the same port.
                if host in OPEN:
                    OPEN.pop(host).close()
            print(
                profile,
                group,
                len(cases) - dropped,
                "cases,",
                dropped,
                "duplicates,",
                len(setup),
                "setup",
                flush=True,
            )
    return rows


TIMES = {"executionTime", "commitTime", "readTime", "updateTime", "createTime"}


def normalize(value):
    if isinstance(value, list):
        return [normalize(item) for item in value]
    if isinstance(value, dict):
        return {
            key: "@time"
            if key in TIMES and isinstance(item, str) and re.fullmatch(r"\d{4}-\d\d-\d\dT[\d:.]+Z", item)
            else normalize(item)
            for key, item in sorted(value.items())
        }
    return value


# ~count:length:literal expands to count repetitions of the next length bytes.
PATTERNS = ['{"mapValue":{"fields":{"' + key + '":' for key in "abv"] + [
    '{"functionValue":{"name":"abs","args":[',
    "]}}",
    "}",
    "a.",
    "b.",
    "v.",
    "v",
]
RUNS = re.compile("|".join("(?:" + re.escape(p) + "){8,}" for p in PATTERNS))


def compact(text):
    if "~" in text:
        raise ValueError(text)

    def pack(match):
        run = match.group()
        unit = next(p for p in PATTERNS if run.startswith(p))
        return f"~{len(run) // len(unit)}:{len(unit)}:{unit}"

    return RUNS.sub(pack, text)


def render(version, rows):
    lines = [f"# {version}\t{len(rows)}"]
    for key, (method, path, request, status, body) in rows.items():
        lines.append(
            "\t".join((*key, method, compact(path), compact(request), str(status), compact(encode(body))))
        )
    return "\n".join(lines) + "\n"


def list_recording(recording):
    """The data inventory names every recording with its hash (test/conformance/check_data_sources.py)."""
    inventory = Path("test/conformance/oracle_sources.json")
    sources = json.loads(inventory.read_text())
    files = sources["data"]["files"]
    files[str(OUTPUT)] = {"sha256": hashlib.sha256(recording).hexdigest()}
    sources["data"]["files"] = dict(sorted(files.items()))
    inventory.write_text(json.dumps(sources, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", default=os.environ.get("FEMU_FIREEMU_REFERENCE"), type=Path)
    parser.add_argument("--cli", default=Path("build/femu_cli"), type=Path)
    parser.add_argument("--output", default=OUTPUT, type=Path)
    parser.add_argument("--check", action="store_true", help="compare the two live binaries without writing")
    args = parser.parse_args()
    if not args.reference:
        parser.error("set FEMU_FIREEMU_REFERENCE or pass --reference")
    ref = args.reference.resolve()
    version = subprocess.check_output([ref, "--version"], text=True).strip()
    rows = collect(ref, True)
    if args.check:
        actual = collect(args.cli.resolve(), False)
        differences = 0
        for key, expected in rows.items():
            if encode(expected) != encode(actual[key]):
                differences += 1
                print(*key, "reference", encode(expected[3:]), "cli", encode(actual[key][3:]))
        print(len(rows), "rows,", differences, "differences")
        return int(bool(differences))
    recording = render(version, rows).encode()
    args.output.write_bytes(recording)
    if args.output == OUTPUT:
        list_recording(recording)
    print(args.output, len(rows), "rows")


if __name__ == "__main__":
    sys.exit(main())
