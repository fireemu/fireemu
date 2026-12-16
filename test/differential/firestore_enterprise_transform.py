"""Exercise Enterprise stage chains against the v0.80.2 public API."""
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
    values = [{"doubleValue": n if isinstance(n, str) else float(n)} for n in numbers]
    return mapping(__type__=string("__vector__"), value={"arrayValue": {"values": values}})


def stage(name, *args, **options):
    result = {"name": name, "args": list(args)}
    if options:
        result["options"] = options
    return result


def function(name, *args):
    return {"functionValue": stage(name, *args)}


def nearest(call, grpc_run):
    """Plain findNearest over decimal vectors: the order and every bit of the distances."""
    tenths = random.Random(1216)
    def draw():
        return vector(*(tenths.randrange(-13, 14) / 10 for _ in range(3)))
    result = {}
    for i in range(40):
        result["vector", i] = call("PATCH", f"/vectors/v{i:02}", {"fields": {"vec": draw()}})[0]
    assert call("PATCH", "/zeros/a", {"fields": {"vec": vector(0, 0, 0)}})[0] == 200
    for method in ("RunQuery", "RunAggregationQuery"):
        for side in ("zero-query", "zero-document"):
            result[method, side] = grpc_run((method, side))
    for measure in ("EUCLIDEAN", "COSINE", "DOT_PRODUCT"):
        for i in range(3):
            clause = {"vectorField": {"fieldPath": "vec"}, "queryVector": draw(), "distanceMeasure": measure,
                      "limit": 40, "distanceResultField": "d"}
            query = {"from": [{"collectionId": "vectors"}], "findNearest": clause}
            result["nearest", measure, i] = call("POST", ":runQuery", {"structuredQuery": query})
            rows = [row["document"]["fields"]["d"] for row in result["nearest", measure, i][1] if "document" in row]
            assert len(rows) == 40 or measure == "COSINE"
            bound = rows[len(rows) // 2]
            near = {**query, "findNearest": {**clause, "distanceThreshold": float(next(iter(bound.values())))}}
            result["threshold", measure, i] = call("POST", ":runQuery", {"structuredQuery": near})
            kept = sum("document" in row for row in result["threshold", measure, i][1])
            assert len(rows) // 2 < kept < len(rows), (measure, kept)
        for name, query_vector in (("far", vector(1e200, 3, 1e200)), ("wide", vector(1, 1)), ("zero", vector(0, 0, 0)),
                                   ("empty", vector()), ("nan", vector("NaN")), ("infinite", vector("Infinity")),
                                   ("max", vector(*([1] * 2048))), ("over", vector(*([1] * 2049)))):
            odd = {**clause, "queryVector": query_vector}
            result["nearest-query", measure, name] = call("POST", ":runQuery", {"structuredQuery": {**query, "findNearest": odd}})
        for size in (1, 2048):
            mixed = vector(*(["NaN"] if size == 1 else [1]*size))
            mixed["mapValue"]["fields"]["value"]["arrayValue"]["values"].insert(0, string("x"))
            odd = {**clause, "queryVector": mixed}
            result["mixed", measure, size] = call("POST", ":runQuery", {"structuredQuery": {**query, "findNearest": odd}})
        result["zero-doc", measure] = call("POST", ":runQuery", {"structuredQuery": {**query, "from": [{"collectionId": "zeros"}]}})
    return result


def cases(run, collection, patch, grpc_run):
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
    bad = stage("sample", integer(1), string("other"))
    probes = {
        "sample-three": [stage("sample", integer(1), string("documents"), string("extra"))],
        "sample-one": [stage("sample", string("x"))],
        "distinct-string": [stage("distinct", string("x"))],
        "union-map": [stage("union", mapping())],
        "remove-map": [stage("remove_fields", mapping())],
        "aggregate-map": [stage("aggregate", mapping())],
        "aggregate-int": [stage("aggregate", mapping(), integer(1))],
        "aggregate-count": [stage("aggregate", mapping(c=function("count")), integer(1))],
        "aggregate-string": [stage("aggregate", string("x"), mapping())],
        "aggregate-limit": [limit, stage("aggregate", mapping(c=function("count", field("n"))))],
        "aggregate-maps": [stage("aggregate", mapping(c=function("count")), mapping(), mapping())],
        "distinct-maps": [stage("distinct", mapping(k=field("g")), mapping(j=field("g")))],
        "mode-map": [stage("sample", integer(1), mapping())],
        "mode-string": [stage("sample", string("x"), string("other"))],
        "size-map": [stage("sample", mapping(), string("documents"))],
        "size-nan": [stage("sample", {"doubleValue": "NaN"}, string("percent"))],
        "mode-double": [stage("sample", {"doubleValue": 0.5}, string("other"))],
        "null-unnest": [stage("unnest", dict(field("values"), pipelineValue=None), field("item"))],
        "null-replace": [stage("replace_with", dict(field("nested"), pipelineValue=None))],
        "null-search": [stage("search", query=dict(function("document_matches", string("coffee")), pipelineValue=None))],
        "mode-alias": [stage("replace_with", {"field_reference_value": "nested"}, {"string_value": "full_replace"})],
        "key": [stage("where", integer(1), **{"a"*257: integer(1)})],
        "size": [stage("sample", integer(-1), string("documents")), stage("where")],
        "precedence": [stage("where", tests["union"]["args"][0]), stage("distinct")],
        "mode-first": [bad, stage("where")],
        "mode-option": [stage("sample", *bad["args"], other=integer(1))],
        "null": [stage("where", dict(tests["where"]["args"][0], pipelineValue=None))],
        "args-null": [{"name": "distinct", "args": None}],
        "args-null-where": [{"name": "where", "args": None}],
        "options-null": [{"name": "distinct", "args": [], "options": None}],
        "options-null-valid": [dict(tests["where"], options=None)],
        "snake": [stage("remove_fields", {"field_reference_value": "nested"})],
        "map": [stage("add_fields", {"map_value": {"fields": {"x": integer(1)}}})],
        "mode": [stage("sample", {"integer_value": "1"}, {"string_value": "percent"})],
    }
    for label, text in (("long", "a"*255+"界"), ("cut", "a"*1023+"界"), ("control", "a\r\n\0b")):
        probes["sample-"+label] = [stage("sample", integer(1), string(text))]
        probes["language-"+label] = [stage("search", query=function("document_matches", string("coffee")), language_code=string(text))]
    for label, steps in probes.items():
        result["rest", label] = run(steps)
        result["grpc", label] = grpc_run(steps)
    for key, step in shapes(tests):
        result[key] = run([step]) if key[0] == "rest" else grpc_run(step)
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


def shapes(tests):
    tests = dict(tests, search=stage("search", query=function("document_matches", string("coffee"))))
    bounds = dict(limit=integer(-1), offset=integer(-1), retrieval_depth=integer(0), sort={"arrayValue": {"values": []}},
                  add_fields=mapping(), select=mapping(), language_code=string("auto"), query_enhancement=string("enabled"),
                  query=function("document_matches", integer(1)), distance_field=string("d"), index_field=string("i"))
    with pathlib.Path("verification/pict/pipeline_shapes.tsv").open() as table:
        for name, fault, transport in list(csv.reader(table, delimiter="\t"))[1:]:
            base = tests[name]
            args, options = base["args"], base.get("options", {})
            variants = {}
            if fault == "count":
                if len(args) > 1:
                    variants["none"] = stage(name, **options)
                if args:
                    variants["short"] = stage(name, *args[:-1], **options)
                if name == "replace_with":
                    variants["excess"] = stage(name, *args, string("full_replace"), integer(1))
                elif name != "remove_fields":
                    variants["long"] = stage(name, *args, integer(1), **options)
            elif fault == "type":
                for i, arg in enumerate(args):
                    bad = string("other") if "integerValue" in arg else integer(1)
                    variants[i] = stage(name, *args[:i], bad, *args[i+1:], **options)
                if name in ("where", "replace_with", "unnest"):
                    variants["pipeline"] = stage(name, tests["union"]["args"][0], *args[1:], **options)
                if name == "unnest":
                    variants["alias"] = stage(name, args[0], string("i"), **options)
                if name == "remove_fields":
                    variants["second"] = stage(name, args[0], integer(1))
                if name == "search":
                    variants["query"] = stage(name, query=function("other"))
                if name == "sample":
                    variants["mode"] = stage(name, integer(1), string("other"))
                if name == "find_nearest":
                    variants["array"] = stage(name, args[0], {"arrayValue": {"values": [integer(1)]}}, args[2], **options)
                    variants["map"] = stage(name, args[0], mapping(), args[2], **options)
                    variants["measure"] = stage(name, *args[:2], string("other"), **options)
            elif fault == "unknown":
                variants["unknown"] = stage(name, *args, **options, **{'bad"\n': integer(1)})
            else:
                for key in bounds if name == "search" else options:
                    if name == "search" and key in ("distance_field", "index_field"):
                        continue
                    opts = dict(options)
                    if fault == "missing":
                        opts.pop(key, None)
                    elif fault == "wrong":
                        opts[key] = string("x") if key in ("offset", "limit", "retrieval_depth") else integer(1)
                    else:
                        opts[key] = bounds[key]
                        if key == "limit":
                            variants["zero"] = stage(name, *args, **dict(options, limit=integer(0)))
                    variants[key] = stage(name, *args, **opts)
            if name == "replace_with" and fault == "type":
                variants["mode"] = stage(name, args[0], integer(1))
            assert variants, (name, fault, transport)
            for label, step in variants.items():
                yield (transport, name, fault, label), step


def grpc_diagnostic(host, directory, step):
    import struct
    from firestore_grpc_kindless_list import lf, vf
    from firestore_map_content import grpc

    def entries(tag, items):
        return b''.join(lf(tag, lf(1, k) + lf(2, value(v))) for k, v in items.items())

    def value(item):
        (key, v), = ((k, x) for k, x in item.items() if x is not None)
        key = {"field_reference_value": "fieldReferenceValue", "map_value": "mapValue",
               "string_value": "stringValue", "integer_value": "integerValue"}.get(key, key)
        if key == "functionValue":
            return lf(20, wire(v))
        if key == "pipelineValue":
            return lf(21, b"".join(lf(1, wire(x)) for x in v["stages"]))
        if key == 'integerValue':
            return vf(2, int(v))
        if key == 'doubleValue':
            return b'\x19' + struct.pack('<d', float(v))
        if key == 'mapValue':
            return lf(6, entries(1, v['fields']))
        if key == 'arrayValue':
            return lf(9, b''.join(lf(1, value(x)) for x in v['values']))
        return lf({'referenceValue': 5, 'stringValue': 17, 'fieldReferenceValue': 19}[key], v)

    def wire(item):
        return lf(1, item["name"]) + b"".join(lf(2, value(x)) for x in (item["args"] or [])) + entries(3, item.get("options") or {})

    db = "projects/demo-pipeline/databases/(default)"
    if isinstance(step, tuple):
        method, side = step
        stored = side == "zero-document"
        nearest = lf(1, lf(2, "vec")) + lf(2, value(vector(int(stored), 0, 0))) + vf(3, 2) + lf(4, vf(1, 1))
        query = lf(2, lf(2, "zeros" if stored else "vectors")) + lf(9, nearest)
        if method == "RunAggregationQuery":
            query = lf(1, query) + lf(3, lf(1, b""))
        data = lf(1, db + "/documents") + lf(2, query)
    else:
        method = "ExecutePipeline"
        steps = [stage("collection", {"referenceValue": "/items"})] + (step if isinstance(step, list) else [step])
        data = lf(1, db) + lf(2, lf(1, b"".join(lf(1, wire(x)) for x in steps)))
    code, msg, _ = grpc(host, method, data, directory)
    trailers = {k.lower(): v.strip() for k, _, v in (line.partition(':') for line in (directory / 'headers').read_text().splitlines())}
    return code, msg, trailers.get('grpc-status-details-bin'), trailers.get('fireemu-code')
