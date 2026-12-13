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
    return result
