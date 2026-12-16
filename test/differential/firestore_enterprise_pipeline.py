import argparse, csv, hashlib, json, pathlib, random, subprocess, tempfile, time, urllib.request, urllib.error

import firestore_enterprise_pipeline_options as options
import firestore_enterprise_pipeline_remove as removal
import firestore_enterprise_pipeline_sort as sorting
import firestore_enterprise_pipeline_transactions as transactions

import firestore_enterprise_transform as transform

parser = argparse.ArgumentParser(description="Compare Enterprise REST pipeline behavior with the Rust reference.")
parser.add_argument("native", type=pathlib.Path)
parser.add_argument("reference", type=pathlib.Path)
parser.add_argument("--double-only", action="store_true")
parser.add_argument("--offset-only", action="store_true")
parser.add_argument("--remove-only", action="store_true")
parser.add_argument("--sort-name-only", action="store_true")
parser.add_argument("--transform-only", action="store_true")
cli_args = parser.parse_args()
BINARIES = [str(cli_args.reference.resolve()), str(cli_args.native.resolve())]

def request(host, method, path, body):
    req = urllib.request.Request('http://' + host + path, data=body if isinstance(body, bytes) else json.dumps(body).encode(), method=method, headers={'Content-Type':'application/json', 'Authorization':'Bearer owner'})
    try:
        with urllib.request.urlopen(req, timeout=15) as r: return r.status, json.load(r)
    except urllib.error.HTTPError as e: return e.code, json.load(e)

def case(binary, profile):
    with tempfile.TemporaryDirectory() as d:
        ready = pathlib.Path(d)/'ready'
        config = pathlib.Path(d)/'config.json'
        config.write_text(json.dumps({'schemaVersion':1,'profile':profile,'daemon':{'clockStart':'2026-08-29T12:01:00Z'},'firestore':{'edition':'enterprise','apiMode':'native'}}))
        if cli_args.transform_only:
            catalog = pathlib.Path(d) / "indexes.json"
            spec = {"indexType": "TOKENIZED", "matchType": "MATCH_GLOBALLY"}
            field = {"fieldPath": "title", "searchConfig": {"textSpec": {"indexSpecs": [spec]}}}
            index = {"name": "projects/demo-pipeline/databases/(default)/collectionGroups/items/indexes/words",
                     "queryScope": "COLLECTION", "fields": [field]}
            catalog.write_text(json.dumps({"schemaVersion": 1, "indexes": [{"index": index, "xFirebaseTestd": {"state": "READY"}}]}))
            settings = json.loads(config.read_text())
            settings["firestore"]["textIndexDefinitionFile"] = str(catalog)
            config.write_text(json.dumps(settings))
        cmd = [binary,'up','--only','firestore','--project','demo-pipeline','--ready-file',str(ready),'--owner-stdin','--http-port','0','--firestore-port','0','--config',str(config)]
        if binary == BINARIES[0]: cmd += ['--ui-port','0','--hub-port','0','--logging-port','0']
        child = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(500):
                if ready.exists(): break
                if child.poll() is not None: raise RuntimeError(('start', binary, child.returncode))
                time.sleep(.02)
            host = json.loads(ready.read_text())['environment']['FIRESTORE_EMULATOR_HOST']
            path='/v1/projects/demo-pipeline/databases/(default)/documents'
            for name, n in [('a',2),('b',1)]:
                doc = removal.document(n) if cli_args.remove_only else {'fields':{'v':{'integerValue':str(n)}}}
                if cli_args.sort_name_only:
                    doc = sorting.document(n)
                code, _ = request(host,'PATCH',path+'/items/'+name,doc)
                assert code == 200, (binary, code)
            collection={'name':'collection','args':[{'referenceValue':'/items'}]}
            def run(stage): return request(host,'POST',path+':executePipeline',{'structuredPipeline':{'pipeline':{'stages':[collection]+stage}}})
            if cli_args.double_only:
                results = {}
                for d in (.007814407348632812, -.007814407348632812, 1000000.0004882812,
                          -1000000.0004882812, 1000000000000000.25, 5e-324, 2.**-24, 1e7, 2., -0.):
                    args = [{"stringValue": "abc"}, {"doubleValue": d}]
                    fn = {"functionValue": {"name": "substring", "args": args}}
                    status, body = run([{"name": "select", "args": [{"mapValue": {"fields": {"x": fn}}}]}])
                    assert status in (400, 501) and "Cannot coerce Float64" in str(body), (d, status, body)
                    results[str(d)] = body
                return results
            if cli_args.transform_only:
                def patch(name, fields):
                    assert request(host, "PATCH", path + "/items/" + name, {"fields": fields})[0] == 200
                def grpc_run(step):
                    return transform.grpc_diagnostic(host, pathlib.Path(d), step)
                results = transform.cases(run, collection, patch, grpc_run)
                results["snake-source"] = request(host, "POST", path + ":executePipeline", {
                    "structured_pipeline": {"pipeline": {"stages": [
                        transform.stage("collection", {"reference_value": "/items", "pipeline_value": None}),
                        transform.stage("where", {"function_value": transform.stage("greater_than", {"field_reference_value": "v"}, {"integer_value": "1"})})
                    ]}}})
                results.update(transform.nearest(lambda method, suffix, body: request(host, method, path + suffix, body), grpc_run))
                one, nan = {"doubleValue": 1}, {"doubleValue": "NaN"}
                for label, elements in (("finite", [one]), ("infinite", [{"doubleValue": "Infinity"}]), ("empty", []),
                                        ("nan", [one, nan]), ("wide", [one] * 2049), ("wide nan", [nan] * 2049)):
                    vector = transform.mapping(__type__=transform.string("__vector__"), value={"arrayValue": {"values": elements}})
                    for use, expr in (("literal", vector), ("length", transform.function("vector_length", vector)),
                                      ("dot", transform.function("dot_product", vector, vector))):
                        if label == "infinite" and use != "literal":
                            continue  # Strict has only the plain literal on record.
                        status, body = run([transform.stage("limit", {"integer_value": "1"}),
                                            transform.stage("select", {"map_value": {"fields": {"x": expr}}})])
                        # Strict says why a refusal is unrecorded in its own words.
                        results["vector", label, use] = status, None if status == 501 else body
                # The type tag is judged before any document is read, so an empty collection refuses it too.
                tag, array = transform.string("__vector__"), lambda *e: {"arrayValue": {"values": list(e)}}
                whole, ref = {"integerValue": "1"}, {"fieldReferenceValue": "v"}
                tagged = {
                    "text": dict(__type__=tag, value=array(transform.string("x"))), "integer": dict(__type__=tag, value=array(whole)),
                    "mixed": dict(__type__=tag, value=array(one, whole)), "missing": dict(__type__=tag), "scalar": dict(__type__=tag, value=one),
                    "extra": dict(__type__=tag, value=array(one), z=one), "other tag": dict(__type__=transform.string("x"), z=one),
                    "element reference": dict(__type__=tag, value=array(ref)), "value reference": dict(__type__=tag, value=ref)}
                for kind, value in dict(null=None, boolean=True, integer="1", double=1, timestamp="2026-01-01T00:00:00Z", bytes="YQ==",
                                        reference="projects/demo-pipeline/databases/(default)/documents/items/a",
                                        geoPoint={"latitude": 1, "longitude": 2}, array={}, map={}).items():
                    tagged["tag is " + kind] = dict(__type__={kind + "Value": value})
                for label, fields in tagged.items():
                    literal = transform.mapping(**fields)
                    for place in ("/items", "/nothing"):
                        for use, value in (("literal", literal), ("argument", transform.function("map_keys", literal)), ("nested", array(literal))):
                            stages = [{"name": "collection", "args": [{"referenceValue": place}]},
                                      transform.stage("add_fields", transform.mapping(x=value))]
                            status, body = request(host, "POST", path + ":executePipeline", {"structuredPipeline": {"pipeline": {"stages": stages}}})
                            results["tag", label, place, use] = status, None if status == 501 else body
                for name in ("select", "add_fields"):
                    status, body = run([transform.stage(name, transform.mapping(__type__=transform.string("x")))])
                    results["tag", name] = status, None if status == 501 else body
                for op in ("regex_find", "regex_find_all"):
                    for subject, pattern in (("aa", "a*"), ("aab", "a*"), ("aé", "a|$"), ("é界", "a*"), ("aaé界", "(a+)?"), ("éa", "(a+)?")):
                        expr = transform.function(op, transform.string(subject), transform.string(pattern))
                        response = run([transform.stage("select", transform.mapping(x=expr))])
                        if response[0] != 200:
                            raise AssertionError((op, subject, pattern, response))
                        results[op, subject, pattern] = response
                return results
            sort={'name':'sort','args':[{'mapValue':{'fields':{'direction':{'stringValue':'ascending'},'expression':{'fieldReferenceValue':'v'}}}}]}
            badsort={'name':'sort','args':[{'functionValue':{'name':'ascending','args':[{'fieldReferenceValue':'v'}]}}]}
            limit={'name':'limit','args':[{'integerValue':'1'}]}
            select={'name':'select','args':[{'mapValue':{'fields':{'nested.value':{'fieldReferenceValue':'absent'}}}}]}
            empty={'name':'select','args':[{'mapValue':{'fields':{}}}]}
            result = {}
            if cli_args.remove_only:
                offset = {"name": "offset", "args": [{"integerValue": "1"}]}
                empty = {"name": "offset", "args": [{"integerValue": "2"}]}
                def drop(key):
                    return {"name": "remove_fields", "args": [{"fieldReferenceValue": key}]}

                def order(key, direction):
                    fields = {"direction": {"stringValue": direction}, "expression": {"fieldReferenceValue": key}}
                    return {"name": "sort", "args": [{"mapValue": {"fields": fields}}]}

                diagnostics = pathlib.Path(__file__).resolve().parents[2] / "verification/pict/enterprise-pipeline-diagnostics.tsv"
                with diagnostics.open() as handle:
                    for row in csv.DictReader(handle, delimiter="\t"):
                        if row["Profile"] != profile:
                            continue
                        proto = row["Spelling"] == "proto"
                        key = "structured_pipeline" if proto else "structuredPipeline"
                        valid = {key: {"pipeline": {"stages": [collection]}}}
                        empty_pipeline = {"pipeline": {"stages": []}}
                        fault = row["Fault"]
                        def stage_options(options):
                            return {key: {"pipeline": {"stages": [{**collection, "options": options}]}}}

                        stamp_key = "read_time" if proto else "readTime"
                        bad_time = "2026-99-99T00:00:00Z"
                        body = {
                            "none": valid,
                            "secondStage": {key: {"pipeline": {"stages": [collection, {**limit, "options": {"k": 3}}]}}},
                            "timestampOption": stage_options({"k": {"timestampValue": bad_time}}),
                            "unknownProject": valid, "missingDbEmpty": {key: empty_pipeline},
                            "nullStructured": {key: {**valid[key], "options": None}},
                            "nullStage": stage_options(None),
                            "stageEntry": stage_options({"k": 3}),
                            "stageEmpty": stage_options({"k": {}}),
                            "nested": {key: {**valid[key], "options": {"k": {"mapValue": {"fields": {"x": 3}}}}}},
                            "nestedArray": stage_options({"k": {"arrayValue": {"values": [{}]}}}),
                            "badInteger": {key: {**valid[key], "options": {"k": {"integerValue": "bad"}}}},
                            "commitText": {**valid, "auto_commit_transaction" if proto else "autoCommitTransaction": "true"},
                            "badTime": {**valid, stamp_key: bad_time},
                            "badTimeEmpty": {key: empty_pipeline, stamp_key: bad_time},
                            "badTransaction": {**valid, "transaction": "!!!"},
                            "badTransactionEmpty": {key: empty_pipeline, "transaction": "!!!"},
                            "missingDb": valid, "invalidDb": valid, "missingDbMalformed": {key: {"pipeline": 3}},
                            "nul": {key: empty_pipeline, "a\0b": 1, "zz": 2},
                            "array": [], "number": 3, "null": None,
                            "stage": {key: {"pipeline": {"stages": [3]}}},
                            "member": {key: {"pipeline": {"stages": [collection, {"name": "limit", "bogus": 1}]}}},
                            "options": {key: {**empty_pipeline, "options": 3}},
                            "entry": {key: {**empty_pipeline, "options": {"k": 3}}},
                            "missing": {key: {}}, "absent": {},
                            "recorded": {**valid, "bogus": 1},
                            "read": {key: empty_pipeline, "read_time" if proto else "readTime": "2026-01-01T00:00:00Z"},
                        }[fault]
                        database = "missing" if fault.startswith("missingDb") else "BAD" if fault == "invalidDb" else "(default)"
                        target = path.replace("(default)", database) + ":executePipeline"
                        if fault == "unknownProject":
                            target = target.replace("demo-pipeline", "other-project")
                        label = f"diagnostic_{row['Spelling']}_{fault}"
                        assert label not in result, row
                        result[label] = request(host, "POST", target, body)
                option_values = diagnostics.with_name("enterprise-pipeline-option-values.tsv")
                with option_values.open() as handle:
                    for row in csv.DictReader(handle, delimiter="\t"):
                        if row["Profile"] != profile:
                            continue
                        kind, other = row["Value"], row["Other"]
                        structured = {"pipeline": {"stages": [collection]}}
                        if kind == "pipeline":
                            keys = ("structuredPipeline", "structured_pipeline")
                            value = structured
                        elif kind == "read":
                            keys = ("readTime", "read_time")
                            value = "2026-01-01T00:00:00Z"
                        else:
                            keys = ("autoCommitTransaction", "auto_commit_transaction")
                            value = {"trueText": "true", "falseText": "false", "trueBool": True,
                                     "falseBool": False, "invalid": "TRUE", "null": None}[kind]
                        key, alias = keys if row["Spelling"] == "camel" else reversed(keys)
                        members = [(key, value)]
                        if other == "nullBefore":
                            members.insert(0, (alias, None))
                        elif other == "nullAfter":
                            members.append((alias, None))
                        elif other != "absent":
                            members.append((key if other.startswith("duplicate") else alias, other.endswith("True")))
                        if kind != "pipeline":
                            members.insert(0, ("structuredPipeline", structured))
                        selector = row["Selector"]
                        if selector in ("past", "future", "historical"):
                            stamp = {"past": "2026-01-01T00:00:00Z", "future": "2027-01-01T00:00:00Z",
                                     "historical": "2026-08-29T12:01:00Z"}[selector]
                            members.append(("readTime" if row["Spelling"] == "camel" else "read_time", stamp))
                        elif selector != "none":
                            if selector.endswith("Mismatch"):
                                members.append(("database", "projects/demo-pipeline/databases/other"))
                            if selector != "newMismatch":
                                members.append(("transaction", "AQ=="))
                            if selector != "transactionMismatch":
                                members.append(("newTransaction" if row["Spelling"] == "camel" else "new_transaction", {}))
                        # Keep repeated keys intact through the HTTP transport.
                        raw = "{" + ",".join(json.dumps(k) + ":" + json.dumps(v) for k, v in members) + "}"
                        result["option_values_" + "_".join(row.values())] = request(host, "POST", path + ":executePipeline", raw.encode())
                result.update(options.compare(request, host, path, profile))
                result.update(transactions.compare(request, host, path, profile))
                original = run([])
                table = pathlib.Path(__file__).resolve().parents[2] / "verification/pict/enterprise-pipeline-envelope.tsv"
                with table.open() as handle:
                    for row in csv.DictReader(handle, delimiter="\t"):
                        if row["Profile"] != profile:
                            continue
                        shape, layer = row["Shape"], row["Layer"]
                        pipeline = {"stages": [collection]}
                        structured = {"pipeline": pipeline}
                        root = {"structuredPipeline": structured}
                        if shape == "extra":
                            {"root": root, "structured": structured, "pipeline": pipeline}[layer]["bogus"] = 1
                        else:
                            obj, key = {"structured": (root, "structuredPipeline"), "pipeline": (structured, "pipeline"),
                                        "stages": (pipeline, "stages")}[layer]
                            if shape == "missing":
                                del obj[key]
                            else:
                                obj[key] = {"null": None, "text": "x", "scalar": 3, "array": [], "object": {}}[shape]
                        result["envelope_" + layer + "_" + shape] = request(host, "POST", path + ":executePipeline", root)
                for key in ("bogus", "extra"):
                    for count, sequence in enumerate(([], [collection], [collection, limit])):
                        root = {"structuredPipeline": {"pipeline": {"stages": sequence}}, key: 1}
                        result[f"unknown_{key}_{count}"] = request(host, "POST", path + ":executePipeline", root)
                for label, extra in (("boundary", {"x" * 1024: 1}), ("cut", {"x" * 1023 + "日": 1}),
                                     ("multiple", {"aa": 1, "zz": 2}), ("options", {"bogus": 1})):
                    structured = {"pipeline": {"stages": [collection]}}
                    if label == "options":
                        structured["options"] = {"key": {"integerValue": "1"}}
                    result["unknown_" + label] = request(host, "POST", path + ":executePipeline",
                                                        {"structuredPipeline": structured, **extra})
                table = table.with_name("enterprise-pipeline-request-options.tsv")
                with table.open() as handle:
                    for row in csv.DictReader(handle, delimiter="\t"):
                        if row["Profile"] != profile:
                            continue
                        proto = row["Spelling"] == "proto"
                        root = {"structured_pipeline" if proto else "structuredPipeline": {"pipeline": {"stages": [collection]}}}
                        if row["Database"] != "absent":
                            root["database"] = {"same": "projects/demo-pipeline/databases/(default)", "null": None,
                                                "other": "projects/demo-pipeline/databases/other"}[row["Database"]]
                        if row["Tags"] != "absent":
                            tags = {"request_tags" if proto else "requestTags": ["batch"]}
                            root["request_options" if proto else "requestOptions"] = {"empty": {}, "value": tags, "null": None}[row["Tags"]]
                        if row["Selector"] != "absent":
                            selector = {"read": "read_time" if proto else "readTime", "transaction": "transaction",
                                        "new": "new_transaction" if proto else "newTransaction"}[row["Selector"]]
                            root[selector] = None
                        if row["Commit"] != "absent":
                            root["auto_commit_transaction" if proto else "autoCommitTransaction"] = json.loads(row["Commit"])
                        result["options_" + "_".join(row.values())] = request(host, "POST", path + ":executePipeline", root)
                for row in removal.sources("rest"):
                    if row["Profile"] != profile:
                        continue
                    if row["Source"] == "collection":
                        assert original[0] == 200 and len(original[1][0]["results"]) == 2, original
                        result["source_collection"] = original
                    else:
                        pipeline = {} if row["Source"] == "omitted" else {"stages": None if row["Source"] == "null" else []}
                        result["source_" + row["Source"]] = request(
                            host, "POST", path + ":executePipeline", {"structuredPipeline": {"pipeline": pipeline}})
                for row in removal.cases():
                    if row["Profile"] != profile:
                        continue
                    if "Between" in row:
                        stages = removal.chain(row, drop, lambda n: offset if n == 1 else empty, limit, order)
                    else:
                        remove = {"name": "remove_fields", "args": [{"fieldReferenceValue": k} for k in removal.paths(row)]}
                        stages = removal.plan(row, remove, offset, empty)
                    status, body = run(stages)
                    assert status == 200, (binary, row, status, body)
                    result["_".join(row.values())] = body
                assert run([]) == original
                rng = random.Random(793)
                for i in range(8):
                    key = f"x{rng.getrandbits(32)}"
                    value = {"integerValue": str(rng.randint(-(1 << 63), (1 << 63) - 1))}
                    fields = {"v": {"mapValue": {"fields": {key: value, "keep": value}}}, "keep": value}
                    code, _ = request(host, "PATCH", path + "/items/b", {"fields": fields})
                    assert code == 200
                    remove = {"name": "remove_fields", "args": [{"fieldReferenceValue": "v." + key}]}
                    status, body = run([limit, remove])
                    assert status == 200
                    assert body[0]["results"][0]["fields"] == {"v": {"mapValue": {"fields": {"keep": value}}}, "keep": value}
                    result[f"siblings_{i}"] = body
                    status, body = run([remove, limit, drop("keep")])
                    assert status == 200 and body[0]["results"][0]["fields"] == {"v": {"mapValue": {"fields": {"keep": value}}}}
                    result[f"chain_{i}"] = body
                result["sort_first"] = run([sort, remove])
                assert result["sort_first"][0] == 200
                for i, invalid in enumerate(([], [{"integerValue": "1"}])):
                    result[f"refused_{i}"] = run([empty, {"name": "remove_fields", "args": invalid}])
                # No stored value is 32 levels deep, so the path removes nothing. C does not read a path that long.
                deep = {"name": "remove_fields", "args": [{"fieldReferenceValue": ".".join(["v"] * 32)}]}
                assert run([empty, deep])[0] == (501 if binary == BINARIES[1] else 200)
                if binary == BINARIES[1]:
                    for unsupported in ([remove, select], [select, remove]):
                        assert run(unsupported)[0] == 501
                return result
            if cli_args.sort_name_only:
                for name, n in [("aa", 4), ("z", 3)]:
                    code, _ = request(host, "PATCH", path + "/items/" + name, sorting.document(n))
                    assert code == 200, (binary, code)
                offset = {"name": "offset", "args": [{"integerValue": "1"}]}
                project = {"name": "select", "args": [{"mapValue": {"fields": {"v": {"fieldReferenceValue": "v"}}}}]}
                def argument(name, direction):
                    fields = {"direction": {"stringValue": direction}, "expression": {"fieldReferenceValue": name}}
                    return {"mapValue": {"fields": fields}}
                table = pathlib.Path(__file__).resolve().parents[2] / "verification/pict/enterprise-pipeline-sort-name.tsv"
                with table.open() as handle:
                    for row in csv.DictReader(handle, delimiter="\t"):
                        if row["Profile"] != profile:
                            continue
                        ordering = {"name": "sort", "args": [argument(*key) for key in sorting.keys(row)]}
                        plans = {"full": [ordering], "window": [offset, ordering, limit], "after": [ordering, offset],
                                 "projected": [project, ordering], "projectLast": [ordering, project],
                                 "singleton": [limit, ordering], "empty": [{"name": "offset", "args": [{"integerValue": "4"}]}, ordering]}
                        status, body = run(plans[row["Plan"]])
                        assert status == 200, (binary, row, status, body)
                        result["_".join(row.values())] = body
                for name, n in [("a", 2), ("b", 1), ("aa", 4), ("z", 3)]:
                    doc = sorting.document(n)
                    doc["fields"]["src"] = {"mapValue": {"fields": {"k": {"integerValue": str(n)}}}}
                    code, _ = request(host, "PATCH", path + "/items/" + name, doc)
                    assert code == 200, (binary, code)
                result.update(sorting.projected_cases(run, profile, argument, badsort, table.with_name("enterprise-pipeline-projected.tsv")))
                rng = random.Random(689)
                for n in range(5, 13):
                    doc = sorting.document(n)
                    if n % 3:
                        doc["fields"]["src"] = {"mapValue": {"fields": {"k": {"integerValue": str(rng.randrange(-2, 3))}}}}
                    code, _ = request(host, "PATCH", path + "/items/r" + str(n), doc)
                    assert code == 200, (binary, code)
                cases = sorting.projected_cases(run, profile, argument, badsort, table.with_name("enterprise-pipeline-projected.tsv"))
                result.update({"random_" + key: value for key, value in cases.items()})
                return result
            offsets = pathlib.Path(__file__).resolve().parents[2] / "verification/pict/enterprise-pipeline-offset.tsv"
            with offsets.open() as handle:
                for row in csv.DictReader(handle, delimiter="\t"):
                    if row["Profile"] != profile:
                        continue
                    offset = {"name": "offset", "args": [{"integerValue": row["Offset"]}]}
                    plans = {"only": [offset], "beforeLimit": [offset, limit], "afterLimit": [limit, offset],
                             "beforeSort": [offset, sort], "afterSort": [sort, offset],
                             "repeated": [offset, offset, offset], "select": [select, offset]}
                    status, body = run(plans[row["Order"]])
                    if isinstance(body, list):
                        for item in body:
                            item.pop("executionTime", None)
                            for doc in item.get("results", []):
                                doc.pop("createTime", None)
                                doc.pop("updateTime", None)
                    result["offset_" + row["Order"] + "_" + row["Offset"]] = [status, body]
            if cli_args.offset_only:
                return result
            overlap={'name':'select','args':[{'mapValue':{'fields':{'m':{'fieldReferenceValue':'v'},'m.r':{'fieldReferenceValue':'v'}}}}]}
            status, _ = request(host, 'PATCH', path + '/solo/a', {'fields': {'v': {'integerValue': '1'}}})
            assert status == 200
            options_table = pathlib.Path(__file__).resolve().parents[2] / 'verification/pict/enterprise-pipeline-options.tsv'
            with options_table.open(newline='') as handle:
                options_rows = list(csv.DictReader(handle, delimiter='\t'))
            for row in options_rows:
                if row['Profile'].lower() != profile: continue
                ref = '/solo' if row['Collection'] == 'One' else '/empty'
                source = {'name': 'collection', 'args': [{'referenceValue': ref}]}
                steps = [source]
                if row['Location'] == 'SelectStage':
                    steps.append({'name': 'select', 'args': [{'mapValue': {'fields': {'out': {'fieldReferenceValue': 'v'}}}}], 'options': {}})
                if row['Location'] == 'SourceStage': source['options'] = {}
                structured = {'pipeline': {'stages': steps}}
                if row['Location'] == 'Structured': structured['options'] = {}
                status, body = request(host, 'POST', path + ':executePipeline', {'structuredPipeline': structured})
                if isinstance(body, list):
                    for item in body:
                        item.pop('executionTime', None)
                        for doc in item.get('results', []): doc.pop('createTime', None); doc.pop('updateTime', None)
                result['options_' + row['Location'] + '_' + row['Collection']] = [status, body]
            for where in ('structured', 'stage'):
                source = {'name': 'collection', 'args': [{'referenceValue': '/items'}]}
                structured_options = {'pipeline': {'stages': [source]}}
                if where == 'structured': structured_options['options'] = {}
                else: source['options'] = {}
                status, body = request(host, 'POST', path + ':executePipeline', {'structuredPipeline': structured_options})
                if isinstance(body, list):
                    for item in body:
                        item.pop('executionTime', None)
                        for doc in item.get('results', []): doc.pop('createTime', None); doc.pop('updateTime', None)
                result['empty_options_' + where] = [status, body]
            status, body = run([empty, limit])
            result['empty_then_limit'] = [status, body]
            limit_invalid = {'name': 'limit', 'args': [{'stringValue': 'x'}]}
            status, body = run([badsort, limit_invalid])
            result['old_sort_then_bad_limit'] = [status, body]
            for n in (64, 65, 66):
                args = {'mapValue': {'fields': {'alias' + str(i): {'fieldReferenceValue': 'v'} for i in range(n)}}}
                status, body = run([{'name': 'select', 'args': [args]}])
                if isinstance(body, list):
                    for item in body: item.pop('executionTime', None)
                result['select' + str(n)] = [status, body]
                if n == 65:
                    args['mapValue']['fields']['__x__'] = args['mapValue']['fields'].pop('alias0')
                    status, body = run([{'name': 'select', 'args': [args]}])
                    result['select65_reserved'] = [status, body]
            for label, stage in [('limit',limit),('sort',sort),('old-sort',badsort),('nested',select),('empty',empty),('overlap',overlap)]:
                status, body = run([stage])
                if isinstance(body,list):
                    for item in body:
                        item.pop('executionTime',None)
                        for doc in item.get('results',[]): doc.pop('createTime',None); doc.pop('updateTime',None)
                result[label]=[status, body]
            for name in ('a','b'):
                status, _ = request(host,'PATCH',path+'/large/'+name,{'fields':{'v':{'stringValue':'x'*(600*1024)}}})
                assert status == 200, (binary,status)
            collection['args'][0]['referenceValue']='/large'
            status, body=run([])
            result['batch']=[status,len(body),[len(x.get('results',[])) for x in body]]
            for label, geopoint in (
                ('geo_boundary', {'geoPointValue': {'latitude': 0, 'longitude': 0}}),
                ('nested_geo_boundary', {'mapValue': {'fields': {'a': {'arrayValue': {'values': [
                    {'geoPointValue': {'latitude': 0, 'longitude': 1}},
                    {'geoPointValue': {'latitude': 1, 'longitude': 0}},
                    {'geoPointValue': {'latitude': 0, 'longitude': 0}}]}}}}}),
            ):
                lo, hi = 523000, 525000
                while lo < hi:
                    size = (lo + hi + 1) // 2
                    payload = {'fields': {'v': {'stringValue': 'x' * size}, 'geo': geopoint}}
                    for name in ('a', 'b'):
                        status, _ = request(host, 'PATCH', path + '/large/' + name, payload)
                        assert status == 200
                    status, body = run([])
                    assert status == 200
                    if len(body) == 1: lo = size
                    else: hi = size - 1
                result[label] = lo
            return result
        finally:
            child.stdin.close()
            try: child.wait(5)
            except subprocess.TimeoutExpired:
                child.terminate()
                try: child.wait(5)
                except subprocess.TimeoutExpired: child.kill(); child.wait(5)

def digest(response):
    return hashlib.sha256(json.dumps(response, sort_keys=True).encode()).hexdigest()


checks = known_total = 0
pins = {"cases": {}, "reasons": {}}
if cli_args.transform_only:
    pins = json.loads(pathlib.Path(__file__).with_name("pipeline_transform_known_differences.json").read_text())
for profile in ('emulator', 'strict'):
    reference, native = (case(binary, profile) for binary in BINARIES)
    if reference.keys() != native.keys():
        raise AssertionError(f"{profile}: different case sets")
    known = pins["cases"].pop(profile, {})
    matched = 0
    for k in reference:
        if reference[k] == native[k]:
            print(profile, k, 'match')
            continue
        pin = known.pop(str(k), None)
        if (pin and pins["reasons"][pin["reason"]].strip()
                and digest(reference[k]) == pin["reference"] and digest(native[k]) == pin["native"]):
            matched += 1
            print(profile, k, 'known', pin["reason"])
            continue
        print(profile, k, 'DIFF')
        print('RUST', json.dumps(reference[k]))
        print('C   ', json.dumps(native[k]))
        raise AssertionError("Enterprise REST pipeline results differ")
    if known:
        raise AssertionError(f"{profile}: stale differences {list(known)}")
    if cli_args.transform_only:
        checks += len(reference)
        known_total += matched
        print(f"{profile}: {len(reference)} cases, {matched} known differences")
if pins["cases"]:
    raise AssertionError("stale pipeline profiles")
if cli_args.transform_only:
    print(f"known differences: {known_total}")
    print(f"{checks} checks, 0 failures")
