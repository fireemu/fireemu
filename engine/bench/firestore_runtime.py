"""Run with portctl.py run --service fs-bench -- python3 engine/bench/firestore_runtime.py engine/build/femu_cli."""
import http.client
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time

PROJECT = "demo-runtime"
ROOT = f"projects/{PROJECT}/databases/(default)/documents"


def run(cli):
    with tempfile.TemporaryDirectory() as work:
        indexes = [{"collectionGroup": "indexed", "queryScope": "COLLECTION",
                    "fields": [{"fieldPath": name, "order": "ASCENDING"} for name in ("rank", f"x{i}")]}
                   for i in range(32)]
        Path(work, "indexes.json").write_text(json.dumps({"indexes": indexes, "fieldOverrides": []}))
        Path(work, "firebase.json").write_text(json.dumps({"firestore": {"indexes": "indexes.json"}}))
        subprocess.run([str(Path(cli).resolve()), "exec", "--only", "firestore", "--project", PROJECT,
                        "--firestore-port", os.environ["PORT"], "--logging-port", "0", "--http-port", "0",
                        "--", sys.executable, str(Path(__file__).resolve()), "--client"], cwd=work, check=True)


def measure(label, count, operation):
    times = []
    for i in range(count):
        start = time.perf_counter_ns()
        operation(i)
        times.append(time.perf_counter_ns() - start)
    print(f"{label} n={count} median_us={statistics.median(times)/1000:.2f} ops_s={count*1e9/sum(times):.2f}", flush=True)


def client():
    conn = http.client.HTTPConnection(os.environ["FIRESTORE_EMULATOR_HOST"], timeout=30)

    def request(path, body=None):
        conn.request("POST" if body else "GET", "/v1/" + ROOT + path, body,
                     {"Authorization": "Bearer owner", "Content-Type": "application/json"})
        response = conn.getresponse()
        result = json.loads(response.read())
        if response.status != 200:
            raise RuntimeError(result)
        return result

    def write(group, i, value):
        return {"update": {"name": f"{ROOT}/{group}/{i}", "fields": {"rank": {"integerValue": str(value)}}}}

    def commit(i):
        result = request(":commit", json.dumps({"writes": [write("rows", f"{i:04}", i // 4)]}))
        assert len(result["writeResults"]) == 1

    def mixed(i):
        request(":commit", json.dumps({"writes": [write("hot", 0, i)]}))
        assert int(request("/hot/0")["fields"]["rank"]["integerValue"]) == i

    try:
        measure("commit", 4096, commit)
        measure("write+read", 512, mixed)
        for label, bound in [("offset", {"offset": 2048}),
                             ("cursor", {"startAt": {"values": [{"integerValue": "511"}], "before": False}})]:
            query = {"from": [{"collectionId": "rows"}], "limit": 32,
                     "orderBy": [{"field": {"fieldPath": "rank"}, "direction": "ASCENDING"}], **bound}
            body = json.dumps({"structuredQuery": query})

            def select(_):
                rows = request(":runQuery", body)
                assert [r["document"]["name"] for r in rows if "document" in r] == [f"{ROOT}/rows/{i}" for i in range(2048, 2080)]

            measure(label, 80, select)
        for label, aggregate, expected in [("count", {"count": {}}, 4096),
                                           ("sum", {"sum": {"field": {"fieldPath": "rank"}}}, 2095104)]:
            body = json.dumps({"structuredAggregationQuery": {
                "structuredQuery": {"from": [{"collectionId": "rows"}]},
                "aggregations": [{"alias": "total", **aggregate}]}})

            def fold(_):
                rows = request(":runAggregationQuery", body)
                assert int(rows[0]["result"]["aggregateFields"]["total"]["integerValue"]) == expected

            measure(label, 40, fold)
        for method in ("commit", "batchWrite"):
            def batch(i):
                writes = [write("indexed", j, i) for j in range(64)]
                for item in writes:
                    item["update"]["fields"]["x0"] = {"integerValue": "1"}
                result = request(":" + method, json.dumps({"writes": writes}))
                assert len(result["writeResults"]) == len(writes)
                if method == "batchWrite":
                    assert len(result["status"]) == len(writes) and all(not s.get("code") for s in result["status"])

            measure(method + "-64", 64, batch)
    finally:
        conn.close()


if __name__ == "__main__":
    if sys.argv[1] == "--client":
        client()
    else:
        run(sys.argv[1])
