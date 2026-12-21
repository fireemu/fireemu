"""Check transaction ownership and pinned reads with each server's own opaque tokens."""

import base64
import csv
from pathlib import Path


def compare(request, host, path, profile):
    def post(method, body):
        return request(host, "POST", path + ":" + method, body)

    def execute(source, **options):
        collection = {"name": "collection", "args": [{"referenceValue": "/" + source}]}
        return post("executePipeline", {"structuredPipeline": {"pipeline": {"stages": [collection]}}, **options})

    result = {}
    table = Path(__file__).resolve().parents[2] / "verification/pict/enterprise-pipeline-transactions.tsv"
    with table.open() as handle:
        for row in csv.DictReader(handle, delimiter="\t"):
            if row["Profile"] != profile:
                continue
            source, kind = row["Source"], row["Selector"]
            proto = row["Spelling"] == "proto"
            auto = row["Commit"] == "auto"
            name = "tx_" + "_".join(row.values())
            existing = kind.startswith("existing")
            fresh = kind.startswith("new")
            mode = {}
            if kind.endswith("RO"):
                mode = {"readOnly": {}}
            elif kind.endswith("RW"):
                mode = {"readWrite": {}}
            elif kind.endswith("Old"):
                mode = {"readOnly": {"readTime": "2026-08-29T12:01:00Z"}}
            token = None
            if existing:
                code, opened = post("beginTransaction", {"options": mode})
                assert code == 200, (name, opened)
                token = opened["transaction"]
            if fresh:
                if proto:
                    mode = {k.replace("readOnly", "read_only").replace("readWrite", "read_write"):
                            {key.replace("readTime", "read_time"): val for key, val in v.items()} for k, v in mode.items()}
                options = {"new_transaction" if proto else "newTransaction": mode}
            else:
                options = {"transaction": token if existing else "AQ==" if kind == "invalid" else ""}
            options["auto_commit_transaction" if proto else "autoCommitTransaction"] = auto
            code, answer = execute(source, **options)
            if code == 200 and fresh and not auto:
                token = answer[0]["transaction"]
                assert base64.b64decode(token, validate=True)
                answer[0]["transaction"] = "<new>"
            result[name] = [code, answer]
            if token:
                result[name].append(execute(source, transaction=token))
                result[name].append(post("rollback", {"transaction": token}))
                result[name].append(execute(source, transaction=token))
    errors = table.with_name("enterprise-pipeline-tx-errors.tsv")
    with errors.open() as handle:
        for row in csv.DictReader(handle, delimiter="\t"):
            if row["Profile"] != profile:
                continue
            proto = row["Spelling"] == "proto"
            fault, source = row["Fault"], row["Source"]
            target = path.replace("(default)", "missing") if source == "missing" else path
            collection = {"name": "collection", "args": [{"referenceValue": "/items"}]}
            stages = [] if source == "empty" else [collection]
            structured = {"pipeline": {"stages": stages}}
            body = {"structured_pipeline" if proto else "structuredPipeline": structured}
            tx_name = "new_transaction" if proto else "newTransaction"
            times = {"past": "2024-01-01T00:00:00Z", "future": "2030-01-01T00:00:00Z", "badTime": "2026-99-99T00:00:00Z"}
            if fault in times:
                body[tx_name] = {"read_only" if proto else "readOnly": {"read_time" if proto else "readTime": times[fault]}}
            elif fault == "badRetry":
                body[tx_name] = {"read_write" if proto else "readWrite": {"retry_transaction" if proto else "retryTransaction": '!"!'}}
            else:
                key = "bytes_value" if proto else "bytesValue"
                payloads = {"bytes": "!!!", "padding": "AA====", "mixed": "-/", "url": "-_",
                            "space": "AA\n", "lone": "A", "nullBytes": None}
                if fault in payloads:
                    value = {key: payloads[fault]}
                elif fault in ("latitude", "longitude"):
                    value = {"geo_point_value" if proto else "geoPointValue": {fault: 181}}
                elif fault == "nullStamp":
                    value = {"timestamp_value" if proto else "timestampValue": None}
                else:
                    value = {"arrayValue": {"values": [{"mapValue": {"fields": {"x": {key: "!"}}}}]}}
                if fault == "badArg":
                    stages.append({"name": "limit", "args": [value]})
                else:
                    structured["options"] = {"k": value}
            label = "tx_error_" + "_".join(row.values())
            assert label not in result
            result[label] = request(host, "POST", target + ":executePipeline", body)
    source = {"name": "collection", "args": [{"referenceValue": "/items"}]}
    for label, value in (
        ("null_literal", {"nullValue": None}),
        ("geo_boundary", {"geoPointValue": {"latitude": -90, "longitude": 180}}),
        ("nested_geo", {"mapValue": {"fields": {"a": {"geoPointValue": {"longitude": -181}}}}}),
        ("bytes_only_padding", {"bytesValue": "====="}),
        ("bytes_std", {"bytesValue": "+/8="}),
        ("bytes_embedded_pad", {"bytesValue": "AA=AA"}),
        ("bytes_bad_before_retry", {"bytesValue": "AA=AA"}),
        ("geo_null_lat", {"geoPointValue": {"latitude": None}}),
    ):
        body = {"structuredPipeline": {"pipeline": {"stages": [{**source, "options": {"k": value}}]}}}
        if label == "bytes_bad_before_retry":
            body["newTransaction"] = {"readWrite": {"retryTransaction": "!"}}
        result["tx_control_" + label] = post("executePipeline", body)
    result["tx_control_stage_arg_bad_geo"] = post("executePipeline", {
        "structuredPipeline": {"pipeline": {"stages": [
            source, {"name": "limit", "args": [{"geoPointValue": {"latitude": 181}}]},
        ]}}
    })
    result["tx_control_fn_val_bad_geo"] = post("executePipeline", {
        "structuredPipeline": {"pipeline": {"stages": [
            source, {"name": "limit", "args": [{"functionValue": {"name": "add", "args": [{"geoPointValue": {"longitude": 181}}]}}]},
        ]}}
    })
    result["tx_control_limit_null_sibling"] = post("executePipeline", {
        "structuredPipeline": {"pipeline": {"stages": [
            source, {"name": "limit", "args": [{"integerValue": "1", "stringValue": None}]},
        ]}}
    })
    result["tx_control_collection_null_sibling"] = post("executePipeline", {
        "structuredPipeline": {"pipeline": {"stages": [
            {"name": "collection", "args": [{"referenceValue": "/items", "stringValue": None}]},
        ]}}
    })
    return result
