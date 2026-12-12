"""Match the session selected by awaitIdle, including a missing or deleted name."""

from contextlib import closing
import csv
from http.client import HTTPConnection
import json
from pathlib import Path
import sys
import tempfile
from urllib.parse import urlsplit

from functions_await_options import ROOT, sample, unique_keys

TABLE = ROOT / "verification/pict/functions-named-wait.tsv"
SESSIONS = "/v1/sessions/"
OWNED = "demo-owned"
PEER = "demo-peer"
NAMES = {"Owned": "a", "Peer": "peer", "Default": "default", "Gone": "gone", "Absent": "missing",
         "Encoded": "%61", "Empty": "", "Nested": "a/extra"}


def wait_body(row):
    values = {"All": "all", "Runnable": "runnable", "Invalid": 1, "Yes": True, "No": False}
    options = {"scope": row["Scope"], "includeBroker": row["Broker"], "compact": row["Compact"]}
    return {"timeoutSeconds": 0, **{k: values[v] for k, v in options.items() if v != "Omitted"}}


def exercise(info, rows, broker, enabled, root):
    host = urlsplit(info["controlUrl"]).netloc
    headers = {"Content-Type": "application/json", "Authorization": "Bearer " + info["controlToken"]}
    seen = {}

    def request(method, path, body=None):
        with closing(HTTPConnection(host, timeout=10)) as client:
            payload = body if isinstance(body, str) else json.dumps(body)
            client.request(method, "/v1/sessions" + path, payload, headers)
            response = client.getresponse()
            return response.status, json.loads(response.read(), object_pairs_hook=unique_keys)

    for name, project in (("a", OWNED), ("peer", PEER), ("gone", "demo-gone")):
        assert request("POST", "", {"name": name, "project": project})[0] == 200
    assert request("DELETE", "/gone", {})[0] == 200
    for i, row in enumerate(rows):
        seen[f"{i} {row}"] = request("POST", "/" + NAMES[row["Target"]] + ":awaitIdle", wait_body(row))
    for name in ("a", "gone", "a/foo", "a:b", 'bad"name'):
        for data in ("{", "{}"):
            seen[name, data] = request("POST", "/" + name + ":awaitIdle?x=y", data)
    for suffix in ("/functions", "/pubsub/topics/events:publish", "/pubsub/topics/"):
        seen[suffix] = request("POST", "/a" + suffix, {"messages": [{"data": "YQ=="}]})
    return seen


def main():
    native, reference, sdk = (Path(arg).resolve() for arg in sys.argv[1:])
    with TABLE.open(newline="") as stream:
        table = list(csv.DictReader(stream, delimiter="\t"))
    failures = 0
    for profile in ("strict", "emulator"):
        for enabled in (False, True):
            rows = [row for row in table if row["Profile"] == profile and (row["Runtime"] == "Enabled") == enabled]
            with tempfile.TemporaryDirectory(prefix="femu-named-wait-") as tmp:
                root = Path(tmp)
                rust = sample(reference, True, sdk, root / "rust", profile, rows, enabled, exercise)
                actual = sample(native, False, sdk, root / "native", profile, rows, enabled, exercise)
            for label, expected in rust.items():
                if json.dumps(actual[label], sort_keys=True) != json.dumps(expected, sort_keys=True):
                    failures += 1
                    print(profile, enabled, label, expected, actual[label], flush=True)
            print(f"{profile} functions={enabled}: {len(rust)} responses with {len(rows)} PICT rows", flush=True)
    assert not failures, failures


if __name__ == "__main__":
    main()
