"""Compare Enterprise pipeline option names after successful Value decoding."""

import csv
from pathlib import Path


def compare(request, host, path, profile):
    result = {}
    table = Path(__file__).resolve().parents[2] / "verification/pict/enterprise-pipeline-option-names.tsv"
    source = {"name": "collection", "args": [{"referenceValue": "/items"}]}
    integer = {"integerValue": "1"}
    text = {"stringValue": "auto"}
    field = {"fieldReferenceValue": "v"}
    mapping = {"mapValue": {"fields": {"v": field}}}
    order = {"mapValue": {"fields": {"direction": {"stringValue": "ascending"}, "expression": field}}}
    args = {"limit": integer, "offset": integer, "sort": order, "select": mapping,
            "remove_fields": field, "where": {"booleanValue": True},
            "add_fields": mapping, "distinct": mapping, "aggregate": mapping}

    def record(label, body):
        key = "option_names_" + label
        assert key not in result, key
        result[key] = request(host, "POST", path + ":executePipeline", body)

    with table.open() as handle:
        for row in csv.DictReader(handle, delimiter="\t"):
            if row["Profile"] != profile:
                continue
            proto = row["Spelling"] == "proto"
            location = row["Location"]
            name = {"unknown": "k", "escaped": 'a"\\\n\0日', "empty": "", "indexMode": "index_mode"}[row["Key"]]
            value = {"integer": integer, "text": {"string_value": "auto"} if proto else text,
                     "field": field, "map": mapping}[row["Value"]]
            stages = [dict(source)]
            structured = {"pipeline": {"stages": stages}}
            if location not in ("structured", "collection"):
                params = [args[location]]
                if location == "aggregate":
                    params.append({"mapValue": {"fields": {}}})
                stages.append({"name": location, "args": params})
            target = structured if location == "structured" else stages[-1]
            target["options"] = {name: value}
            record("_".join(row.values()), {"structured_pipeline" if proto else "structuredPipeline": structured})

    unknown = {"k": integer}
    for label, structured, extra in (
        ("absent", {"options": unknown}, {}),
        ("empty", {"pipeline": {"stages": []}, "options": unknown}, {}),
        ("commit", {"pipeline": {"stages": [source]}, "options": unknown}, {"autoCommitTransaction": True}),
        ("value_first", {"pipeline": {"stages": [{**source, "options": {"x": 1}}]}, "options": unknown}, {}),
        ("structured_first", {"pipeline": {"stages": [{**source, "options": {"x": text}}]}, "options": unknown}, {}),
        ("ordered", {"pipeline": {"stages": [{**source, "options": {"z": integer, "a": field}}]}}, {}),
        ("stage_first", {"pipeline": {"stages": [{**source, "options": {"z": text}},
                                                  {"name": "limit", "args": [integer], "options": {"a": text}}]}}, {}),
        ("mixed", {"pipeline": {"stages": [source]}, "options": {"index_mode": text, "x": integer}}, {}),
    ):
        record(label, {"structuredPipeline": structured, **extra})
    return result
