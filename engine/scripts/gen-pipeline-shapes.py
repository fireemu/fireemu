#!/usr/bin/env python3
"""Extract observed stage and literal refusals and direct vector exceptions."""

import argparse
import json
from pathlib import Path
import re

TABLE = Path(__file__).resolve().parents[1] / "native/services/femu_pipeline_shapes.inc"
REFUSALS = ("Stage 'collection_group(", "Stage 'documents(", "Expected collection_name ", "Expected ancestor ",
            "Expected collection_id ", "Expected paths[", "Document path name ", "Duplicate path ", "Collection id ",
            "The kind / collection group ", "The query kind ", "The 'score' function", "Invalid property path ", "The field reference '",
            "The request is invalid because the '", "Stage 'sort(", "Expected ordering[", "Order ", "Expected Order.direction ",
            "Unsupported direction ", "The function ", "Stage 'aggregate(", "Stage 'distinct(", "Expected accumulators ", "Expected groups ",
            "Expected limit ", "The 'limit(...)' cannot ", "The 'offset(...)' cannot ", "Expected fields to be ", "Field __type__ ", "Vector ",
            "Value type is not supported: ", "field name '", "The 'select(...)' stage requires",
            "Stage 'select':", "Stage 'add_fields':", "Stage 'distinct':", "Stage 'aggregate':", "Stage 'unnest':", "The nested field reference '",
            "The 'add_fields(...)' stage", "The 'distinct(...)' stage", "The 'aggregate(...)' stage", "The 'union(...)' stage",
            "Index field `", "Invalid empty property path", "The argument ", "map key", "map_set keys ", "Cannot join non-string types.",
            "The 'element_alias' argument", "log(...) base", "timestamp_trunc(...) given an invalid timezone", "timestamp_extract(...) given an invalid timezone")
# A function's own refusal of a value: "abs(...) cannot be used on ...".
VALUE_REFUSAL = re.compile(r"[a-z_0-9]+\(\.\.\.\) ")


def plain(name):
    return bool(re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]{0,99}", name)) and not re.fullmatch(r"__.*__", name)


def call(stage):
    yield stage["name"]
    for arg in stage.get("args", []):
        yield from value(arg)
    yield ")"


def value(arg):
    (kind, inner), = arg.items()
    yield kind
    if kind == "fieldReferenceValue":
        yield "*" if all(map(plain, inner.split("."))) else "=" + inner
    elif kind == "mapValue":
        for key, child in inner.get("fields", {}).items():
            yield "*" if plain(key) else "=" + key
            yield from value(child)
        yield "}"
    elif kind == "arrayValue":
        for child in inner.get("values", []):
            yield from value(child)
        yield "]"
    elif kind == "functionValue":
        yield from call(inner)


def exact(arg):
    """A value of a search option, which counts as written. Protobuf keeps no map order, so keys are sorted."""
    (kind, inner), = arg.items()
    yield kind
    if kind == "mapValue":
        for key, child in sorted(inner.get("fields", {}).items()):
            yield "=" + key
            yield from exact(child)
        yield "}"
    elif kind == "arrayValue":
        for child in inner.get("values", []):
            yield from exact(child)
        yield "]"
    elif kind == "functionValue":
        yield inner["name"]
        for child in inner.get("args", []):
            yield from exact(child)
        yield ")"
    elif isinstance(inner, str):
        yield "=" + inner
    else:
        raise ValueError(arg)


def searches(reference):
    """The refused searches of one collection, per transport. The word that a lone document_matches looks for is free."""
    requests = json.loads((reference / "conformance/fs-ent-text-refusal-requests.json").read_text())
    production = json.loads((reference / "conformance/fs-ent-text-production.json").read_text())["programs"]
    for program in requests["programs"]:
        for step in program["steps"]:
            answer = production[program["id"]]["steps"][step["id"]]
            if step.get("transport") == "grpc":
                refused, message = answer.get("transport") == "grpc" and answer.get("code") == 3, answer.get("message")
            else:
                body = answer.get("body")
                error = (body[0] if isinstance(body, list) else body or {}).get("error", {})
                refused, message = answer.get("status") == 400 and error.get("status") == "INVALID_ARGUMENT", error.get("message")
            if not refused:
                continue
            collection, search = step["body"]["structuredPipeline"]["pipeline"]["stages"]
            if collection["name"] != "collection" or search["name"] != "search" or search["args"] or collection.get("options"):
                raise ValueError(step)
            tokens = list(exact({"mapValue": {"fields": search["options"]}}))[1:]
            lone = tokens.index("=query") + 1
            if tokens[lone:lone + 3] == ["functionValue", "document_matches", "stringValue"] and tokens[lone + 4] == ")":
                tokens[lone + 3] = "*"
            yield message, step.get("transport") == "grpc", tuple(tokens)


def functions(reference):
    """Resolve the reference's registry entries, including named module constants."""
    source = reference / "crates/fireemu-core-firestore/src/pipeline_exec"
    core = source.with_suffix(".rs").read_text()
    table = core.split("const FUNCTIONS: &[Function] = &[", 1)[1].split("\n];", 1)[0]
    modules = {name: (source / f"{name}.rs").read_text() for name in ("logic", "scalar")}
    names = {}
    # A registry item ends with a comma at the outer indentation level. Reject
    # unknown syntax, including entries that do not start with an identifier.
    entries = re.split(r"(?m)^    (?=[^\s)}])", table)
    if entries[0].strip():
        raise ValueError(entries[0])
    for entry in entries[1:]:
        entry = entry.strip()
        if not entry.endswith(","):
            raise ValueError(entry)
        constant = re.fullmatch(r"(logic|scalar)::(\w+),", entry)
        module_source = core
        if constant:
            module, key = constant.groups()
            module_source = modules[module]
            entry = module_source.split(f"const {key}: Function =", 1)[1].split(";", 1)[0]
        name = re.search(r'"([a-z_0-9]+)"', entry)
        if not name or name[1] in names:
            raise ValueError(f"Unexpected registry entry: {entry}")
        entry = entry.strip()
        helper = re.match(r'(comparison|document_function)\(\s*"\w+",\s*"([^"]+)"', entry)
        if helper:
            body = core.split("const fn " + helper[1] + "(", 1)[1].split("\n}", 1)[0]
            count = int(re.search(r'arity: Arity::Exact\((\d+)\)', body)[1])
            names[name[1]] = (count, count, helper[2], "")
            continue
        if not re.match(r'(?:Function \{|(?:array_access_function|map_family_function|function)\()', entry):
            raise ValueError(entry)
        arity = re.search(r'Arity::(Exact|Between|AtLeast|Any|Pairs)(?:\((\d+)(?:, (\d+))?\))?,\s*'
                          r'(?:(?:returns_boolean: )?(?:true|false),\s*)?(?:signature: )?("[^"]*"|\w+),', entry)
        if not arity:
            raise ValueError(entry)
        kind, low, high, signature = arity.groups()
        if not signature.startswith('"'):
            signature = re.search(r'const ' + signature + r': &str =\s*("[^"]+");', module_source)[1]
        signature = json.loads(signature)
        minimum = int(low) if kind not in ("Any", "Pairs") else 0
        maximum = int(high) if kind == "Between" else minimum if kind == "Exact" else None
        options = ""
        for text, start, end in re.findall(r'\(\s*"([^"]+)",\s*(\d+),\s*(\d+|usize::MAX),?\s*\)', entry):
            stop = "+∞)" if end == "usize::MAX" else end + "]"
            options += f"\n- {text} with [{start}..{stop} argument(s)."
        if not signature and not options and name[1] not in ("array", "map", "array_reverse", "array_transform"):
            raise ValueError(entry)
        names[name[1]] = (minimum, maximum, signature, options)
    if not {"add", "equal", "and"} <= names.keys():
        raise ValueError("Incomplete pipeline function registry")
    return sorted(names.items())


def generate(reference):
    def read(part):
        path = reference / "conformance" / f"fs-ent-pipeline-{part}.json"
        return json.loads(path.read_text(encoding="utf-8"))["programs"]

    production = read("production")
    rows, direct = set(), set()
    for program in read("requests"):
        for step in program["steps"]:
            if step["rpc"] != "executePipeline":
                continue
            answer = production.get(program["id"], {}).get("steps", {}).get(step["id"], {})
            stages = step.get("body", {}).get("structuredPipeline", {}).get("pipeline", {}).get("stages", [])
            if answer.get("status") == 200:
                for stage in stages:
                    if stage["name"] != "select":
                        continue
                    for arg in stage.get("args", []):
                        for literal in arg.get("mapValue", {}).get("fields", {}).values():
                            fields = literal.get("mapValue", {}).get("fields", {})
                            if fields.get("__type__") == {"stringValue": "__vector__"}:
                                items = fields["value"]["arrayValue"]["values"]
                                if len(items) == 1 and items[0].get("doubleValue") in ("Infinity", "-Infinity"):
                                    direct.add(items[0]["doubleValue"])
                continue
            if answer.get("status") != 400:
                continue
            body = answer["body"]
            error = (body[0] if isinstance(body, list) else body).get("error", {})
            message = error.get("message", "")
            if error.get("status") != "INVALID_ARGUMENT" or not (message.startswith(REFUSALS) or VALUE_REFUSAL.match(message)):
                continue
            # The request's own database stands for the recorded one.
            message = message.replace("projects/demo-fs-query-index/databases/entpipe1", "projects/~/databases/~")
            if stages and all(stage.get("options", {}) == {} for stage in stages):
                rows.add((message, tuple(token for stage in stages for token in call(stage))))
    if not rows or not direct:
        raise ValueError("Missing pipeline evidence")
    registry = dict(functions(reference))
    registry["geo_distance"] = (2, 2, "geo_distance(x: lat_lng, y: lat_lng): float64", "")
    for message, tokens in rows:
        refusal = re.match(r"The function '(.+)' (?:takes |does not accept )", message)
        if not refusal:
            continue
        name = re.match(r"\w+", refusal[1])[0]
        # Accumulators and production-only functions have their own signatures.
        context_only = {"bit_not", "bit_left_shift", "bit_right_shift", "document_matches", "matches"}
        if name in context_only or ("aggregate" in tokens and name in {"count", "count_distinct", "minimum", "sum"}):
            intervals = re.findall(r"\[(\d+)\.\.(\d+|\+∞)", message)
            if not intervals:
                raise ValueError(message)
            count = int(re.search(r"(?:but |does not accept )(\d+)", message)[1])
            if any(int(a) <= count and (b == "+∞" or count <= int(b)) for a, b in intervals):
                raise ValueError(message)
            continue
        if name not in registry:
            raise ValueError(f"Missing declaration for {name}")
        low, high, signature, options = registry[name]
        count = int(re.search(r"(?:but |does not accept )(\d+)", message)[1])
        if options:
            expected = f"The function '{name}' does not accept {count} argument(s). Valid options are:{options}"
        else:
            interval = f"[{low}..{high}]" if high is not None else f"[{low}..+∞)"
            verb = "was" if count == 1 else "were"
            expected = f"The function '{signature}' takes {interval} argument(s), but {count} {verb} provided."
        if expected != message or (low <= count and (high is None or count <= high)):
            raise ValueError(f"Registry mismatch: {message} vs {expected}")
    width = max(tokens.count("*") + sum(t.startswith("=") for t in tokens) for _, tokens in rows)
    lines = ["/* Generated by scripts/gen-pipeline-shapes.py. */",
             "typedef struct { const char *name; unsigned low, high; const char *signature, *options; } fs_function_spec_t;",
             "static const fs_function_spec_t fs_pipeline_functions[] = {",
             *(f'  {{"{name}", {low}, {high if high is not None else "UINT32_MAX"}, {json.dumps(signature)}, {json.dumps(options)}}},'
               for name, (low, high, signature, options) in registry.items()),
             "};",
             f"enum {{ FS_SHAPE_MAX_FIELDS = {width} }};",
             "static const char *const fs_direct_infinities[] = {" + ", ".join(map(json.dumps, sorted(direct))) + "};",
             "static const struct { const char *message; const char *const *tokens; } fs_recorded_shapes[] = {"]
    for message, tokens in sorted(rows):
        if any("\0" in text for text in (message, *tokens)):
            raise ValueError("NUL in fixture")
        pattern = ", ".join(json.dumps(token, ensure_ascii=False) for token in tokens)
        lines.append('  {' + json.dumps(message, ensure_ascii=False) + ', (const char *const[]){' + pattern + ', NULL}},')
    lines += ["};", "static const struct { const char *message; bool grpc; const char *const *tokens; } fs_recorded_searches[] = {"]
    for message, grpc, tokens in sorted(searches(reference)):
        pattern = ", ".join(json.dumps(token, ensure_ascii=False) for token in tokens)
        lines.append(f'  {{{json.dumps(message, ensure_ascii=False)}, {str(grpc).lower()}, (const char *const[]){{{pattern}, NULL}}}},')
    return "\n".join([*lines, "};", ""])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", required=True, type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    result = generate(args.reference)
    if args.check:
        if TABLE.read_bytes() != result.encode():
            raise SystemExit(f"Stale {TABLE}")
    else:
        TABLE.write_bytes(result.encode())
