"""Compare ordered reload diagnostics, stable reads and Enterprise search publication."""
from contextlib import contextmanager
import csv
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from firestore_rest_h2c import DOCS, PROJECT, h1_request, stop_server
from firestore_enterprise_transform import function, stage, string


TEMPLATE = "service cloud.firestore { match /databases/{db}/documents/{doc=**} { allow read: if %s; } }"
PATH = DOCS + "/items/missing"


@contextmanager
def server(binary, mode, indexes=False):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        rules, config, ready = (root / name for name in ("firestore.rules", "config.json", "ready"))
        rules.write_text(TEMPLATE % "false")
        settings = {"schemaVersion": 1, "rules": {"source": str(rules)}}
        catalog = root / "indexes.json"
        if indexes:
            catalog.write_text(definition("title"))
            settings["firestore"] = {"edition": "enterprise", "apiMode": "native", "indexFile": str(catalog)}
        config.write_text(json.dumps(settings))
        child = subprocess.Popen([binary, "up", "--log-verbosity", mode, "--only", "firestore", "--project", PROJECT, "--config", str(config),
                                  "--http-port", "0", "--firestore-port", "0", "--hub-port", "0", "--logging-port", "0",
                                  "--ready-file", str(ready), "--owner-stdin"], stdin=subprocess.PIPE,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 10
            while not ready.exists() or not ready.stat().st_size:
                if child.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("startup failed")
                time.sleep(0.01)
            port = int(json.loads(ready.read_text())["environment"]["FIRESTORE_EMULATOR_HOST"].rsplit(":", 1)[1])
            os.set_blocking(child.stderr.fileno(), False)
            yield port, catalog if indexes else rules, child
        finally:
            stop_server(child)


def observe(binary, mode):
    with server(binary, mode) as (port, rules, child):
        def warnings():
            lines = (child.stderr.read() or b"").decode().splitlines()
            return [line.replace(str(rules), "<rules>") for line in lines if "warning: Firestore rules reload" in line]

        before = h1_request(port, "GET", PATH)[0]
        if mode == "info":
            rules.unlink()
        else:
            rules.write_text("" if mode == "silent" else "bad")
        time.sleep(1.4)
        messages = [warnings()]
        time.sleep(1.1)
        messages.append(warnings())
        if mode != "info":
            rules.write_text("\nservice cloud.firestore { match /x { allow read: if ; } }")
            time.sleep(2.2)
            messages.append(warnings())
        missing = h1_request(port, "GET", PATH)[0]
        rules.write_text(TEMPLATE % "true")
        deadline = time.monotonic() + 6
        while True:
            after = h1_request(port, "GET", PATH)[0]
            if after != before or time.monotonic() >= deadline:
                break
            time.sleep(0.1)
        messages.append(warnings())
        return before, missing, after, messages


def stable(binary, mode, timestamp, length):
    with server(binary, mode) as (port, rules, _):
        # In the same-length case only a digest can detect the second write when mtime is restored.
        rules.write_text(TEMPLATE % ("false" if length == "same" else "true "))
        modified = rules.stat().st_mtime_ns
        time.sleep(0.89)
        early = h1_request(port, "GET", PATH)[0]
        rules.write_text(TEMPLATE % ("true " if length == "same" else "false "))
        stamp = modified if timestamp == "same" else modified + 1_000_000_000
        os.utime(rules, ns=(stamp, stamp))
        time.sleep(0.45)
        interim = h1_request(port, "GET", PATH)[0]
        rules.write_text(TEMPLATE % "true")
        time.sleep(1.35)
        return early, interim, h1_request(port, "GET", PATH)[0]


def definition(name):
    spec = {"indexType": "TOKENIZED", "matchType": "MATCH_GLOBALLY"}
    field = {"fieldPath": name, "searchConfig": {"textSpec": {"indexSpecs": [spec]}}}
    return json.dumps({"indexes": [{"collectionGroup": "items", "queryScope": "COLLECTION", "fields": [field]}], "fieldOverrides": []})


def search(binary):
    with server(binary, "info", True) as (port, catalog, child):
        def request(method, path, data):
            headers = [("Authorization", "Bearer owner"), ("Content-Type", "application/json")]
            code, _, body = h1_request(port, method, path, headers, json.dumps(data).encode())
            return code, json.loads(body)

        for name in ("title", "summary"):
            code, _ = request("PATCH", DOCS + "/items/" + name, {"fields": {name: string("coffee")}})
            if code != 200:
                raise AssertionError(("patch", name, code))
        stages = [stage("collection", {"referenceValue": "/items"}), stage("search", query=function("document_matches", string("coffee")))]
        results = []
        invalid = definition("summary").replace('"items"', json.dumps("items\0suffix"))
        for edit in (None, definition("summary"), "{", definition("title"), invalid):
            if edit is not None:
                catalog.write_text(edit)
                time.sleep(1.45)
            code, body = request("POST", DOCS + ":executePipeline", {"structuredPipeline": {"pipeline": {"stages": stages}}})
            results.append((code, [doc["name"].rsplit("/", 1)[1] for page in body for doc in page.get("results", [])]))
        warnings = [line.replace(str(catalog), "<indexes>") for line in (child.stderr.read() or b"").decode().splitlines()
                    if "warning: Firestore index reload" in line]
        return results, warnings


def compare(probe, expected, *args):
    reference = probe(sys.argv[2], *args)
    native = probe(sys.argv[1], *args)
    if native != reference or reference != expected:
        raise AssertionError((probe.__name__, args, native, reference, expected))


if __name__ == "__main__":
    prefix = "warning: Firestore rules reload failed; keeping the last-known-good rules: "
    for mode in ("info", "quiet", "silent"):
        if mode == "info":
            messages = [["warning: Firestore rules reload scan failed: <rules>: No such file or directory (os error 2)"], [], []]
        else:
            initial = "at least one `service` block" if mode == "silent" else "`service`"
            messages = [[prefix + "1:1: expected " + initial], [], [prefix + "2:53: expected expression, found `;`"], []]
        compare(observe, (403, 403, 404, messages), mode)
    with Path("verification/pict/reload-stable.tsv").open() as table:
        rows = list(csv.reader(table, delimiter="\t"))[1:]
    for row in rows:
        compare(stable, (403, 403, 404), *row)
    prefix = "warning: Firestore index reload failed; keeping the last-known-good indexes: "
    warnings = [prefix + "<indexes>: EOF while parsing an object at line 1 column 1",
                prefix + "identifier contains a control character at byte offset 5"]
    compare(search, ([(200, [name]) for name in ("title", "summary", "summary", "title", "title")], warnings))
    print(f"Stable reload: {len(rows)} PICT rows and 5 search results, 0 differences")
    print("Reload supervisor: 12 checks, 0 differences")
