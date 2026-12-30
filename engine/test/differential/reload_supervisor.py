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
def server(binary, mode, indexes=False, initial=None, profile=None, edition="enterprise"):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        rules, config, ready = (root / name for name in ("firestore.rules", "config.json", "ready"))
        rules.write_text(TEMPLATE % "false")
        settings = {"schemaVersion": 1, "rules": {"source": str(rules)}}
        catalog = root / "indexes.json"
        if indexes:
            catalog.write_text(initial or definition("title"))
            settings["firestore"] = {"edition": edition, "apiMode": "native", "indexFile": str(catalog)}
        if profile:
            firebase = root / "firebase.json"
            firebase.write_text(json.dumps({"firestore": {"indexes": "indexes.json"}}))
            del settings["firestore"]["indexFile"]
            settings.update(firebaseJson=str(firebase), profile=profile, productionExact=profile == "strict")
        config.write_text(json.dumps(settings))
        child = subprocess.Popen([binary, "up", "--log-verbosity", mode, "--only", "firestore", "--project", PROJECT, "--config", str(config),
                                  "--http-port", "0", "--firestore-port", "0", "--hub-port", "0", "--logging-port", "0",
                                  "--ready-file", str(ready), "--owner-stdin"], stdin=subprocess.PIPE,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 10
            while not ready.exists() or not ready.stat().st_size:
                if profile and child.poll() is not None:
                    yield None, catalog, child
                    return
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


def fifo(binary):
    with tempfile.TemporaryDirectory() as directory:
        rules = Path(directory) / "rules"
        os.mkfifo(rules)
        config = rules.with_name("config.json")
        config.write_text(json.dumps({"schemaVersion": 1, "rules": {"source": str(rules)}}))
        for option, path in (("--config", config), ("--config", rules), ("--firebase-json", rules)):
            result = subprocess.run([binary, "up", "--only", "firestore", "--project", PROJECT, option, str(path)],
                                    capture_output=True, timeout=2)
            if not (result.returncode > 0 and str(rules).encode() in result.stderr):
                raise AssertionError(option)
    with server(binary, "info") as (port, rules, child):
        pipe = rules.with_name("pipe")
        os.mkfifo(pipe)
        pipe.replace(rules)
        time.sleep(1.3)
        if b"Firestore rules reload scan failed" not in (child.stderr.read() or b""):
            raise AssertionError('Missing FIFO scan warning')
        status = h1_request(port, "GET", PATH)[0]
        if status != 403:
            raise AssertionError('FIFO replaced active rules')
        rules.unlink()
        rules.write_text(TEMPLATE % "true")
        time.sleep(1.6)
        status = h1_request(port, "GET", PATH)[0]
        if status != 404:
            raise AssertionError('Rules did not recover after FIFO')


def notes(child, catalog, warnings=None):
    lines = (child.stderr.read() or b"").decode().replace(str(catalog), "<indexes>").splitlines()
    if warnings is not None:
        warnings.extend(line for line in lines if "warning: Firestore index reload" in line)
    return [line for line in lines if "searchConfig" in line or "fireemu-lexical-v1" in line]


def search_notes(binary, mode, count, profile):
    indexes = [json.loads(definition("title").replace('"items"', json.dumps(group)))["indexes"][0]
               for group in ("items", "other")[:int(count)]]
    # Ordinary composite indexes must never contribute to the search count.
    indexes.append({"collectionGroup": "items", "queryScope": "COLLECTION",
                    "fields": [{"fieldPath": field, "order": "ASCENDING"} for field in ("title", "summary")]})
    with server(binary, mode, True, json.dumps({"indexes": indexes}), profile) as (port, catalog, child):
        if not port:
            raise AssertionError("Missing Firestore port")
        stages = [stage("collection", {"referenceValue": "/items"}), stage("search", query=function("document_matches", string("coffee")))]
        data = json.dumps({"structuredPipeline": {"pipeline": {"stages": stages}}}).encode()
        result = [notes(child, catalog)]
        for _ in range(2):
            headers = [("Authorization", "Bearer owner"), ("Content-Type", "application/json")]
            code = h1_request(port, "POST", DOCS + ":executePipeline", headers, data)[0]
            result.append((code, notes(child, catalog)))
        return result


def check_notes():
    with Path("verification/pict/search-notes.tsv").open() as table:
        rows = list(csv.reader(table, delimiter="\t"))[1:]
    for row in rows:
        expected = search_notes(sys.argv[2], *row)
        actual = search_notes(sys.argv[1], *row)
        if actual != expected:
            raise AssertionError((row, actual, expected))
    print(f"Search notes: {len(rows)} PICT rows, 0 differences")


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
        results, warnings = [], []
        startup = notes(child, catalog)
        if not (len(startup) == 1 and "searchConfig" in startup[0]):
            raise AssertionError('Missing startup search warning')
        invalid = definition("summary").replace('"items"', json.dumps("items\0suffix"))
        for edit in (None, definition("summary"), "{", definition("title"), invalid):
            if edit is not None:
                catalog.write_text(edit)
                time.sleep(1.45)
                expected = startup if edit in (definition("summary"), definition("title")) else []
                if notes(child, catalog, warnings) != expected:
                    raise AssertionError('Unexpected reload search notes')
            code, body = request("POST", DOCS + ":executePipeline", {"structuredPipeline": {"pipeline": {"stages": stages}}})
            messages = notes(child, catalog, warnings)
            if edit is None:
                if not (len(messages) == 1 and "fireemu-lexical-v1" in messages[0]):
                    raise AssertionError('Missing lexical search note')
            else:
                if messages:
                    raise AssertionError("Unexpected search notes")
            results.append((code, [doc["name"].rsplit("/", 1)[1] for page in body for doc in page.get("results", [])]))
        return results, warnings


def identifier(binary, kind, key, phase, profile):
    value = {"dot": ".", "parent": "..", "reserved": "__foo__", "nul": "items\0suffix",
             "control": "é\n", "long": "界" * 501}[kind]
    candidate = json.loads(definition("summary"))
    bad = json.loads(definition("title"))["indexes"][0]
    del bad["collectionGroup"]
    bad[key] = value
    candidate["indexes"].append(bad)
    edit = json.dumps(candidate)
    with server(binary, "info", True, edit if phase == "startup" else None, profile) as (port, catalog, child):
        result = None
        if port:
            headers = [("Authorization", "Bearer owner"), ("Content-Type", "application/json")]
            for name in ("title", "summary"):
                data = {"fields": {name: string("coffee")}}
                code, _, _ = h1_request(port, "PATCH", DOCS + "/items/" + name, headers, json.dumps(data).encode())
                if code != 200:
                    raise AssertionError(code)
            stages = [stage("collection", {"referenceValue": "/items"}), stage("search", query=function("document_matches", string("coffee")))]
            data = {"structuredPipeline": {"pipeline": {"stages": stages}}}

            def query():
                code, _, body = h1_request(port, "POST", DOCS + ":executePipeline", headers, json.dumps(data).encode())
                return code, [doc["name"].rsplit("/", 1)[1] for page in json.loads(body) for doc in page.get("results", [])]

            if phase == "reload":
                before = query()
                child.stderr.read()  # Isolate the edit from startup and first-query notes.
                catalog.write_text(edit)
                time.sleep(1.45)
            diagnostics = child.stderr.read() or b""
            result = query()
            if phase == "reload" and before != result:
                raise AssertionError((kind, profile, before, result))
        else:
            diagnostics = child.stderr.read()
    lines = diagnostics.decode().replace(str(catalog), "<indexes>").splitlines()
    return child.returncode, result, lines


def identifiers():
    with Path("verification/pict/text-identifiers.tsv").open() as table:
        rows = list(csv.reader(table, delimiter="\t"))[1:]
    for row in rows:
        reference = identifier(sys.argv[2], *row)
        native = identifier(sys.argv[1], *row)
        expected = (200, ["title"]) if row[3] == "emulator" else (501, [])
        outcome = (1, None) if row[2] == "startup" else (0, expected)
        if native != reference or reference[:2] != outcome or len(reference[2]) != 1:
            raise AssertionError((row, native, reference, outcome))
    print(f"Enterprise text identifiers: {len(rows)} PICT rows, 0 differences")


def compare(probe, expected, *args):
    reference = probe(sys.argv[2], *args)
    native = probe(sys.argv[1], *args)
    if native != reference or reference != expected:
        raise AssertionError((probe.__name__, args, native, reference, expected))


def startup_diagnostics():
    bad = "BAD\n\r\x1b[31m"
    cases = {
        "indexPath": None,
        "queryScope": {"indexes": [{"collectionGroup": "items", "queryScope": bad,
                                    "fields": [{"fieldPath": name, "order": "ASCENDING"} for name in ("a", "b")]}]},
        "fieldPath": {"fieldOverrides": [{"collectionGroup": "items", "fieldPath": bad, "ttl": "x"}]},
    }
    known = json.loads(Path(__file__).with_name("reload_supervisor_known.json").read_text())
    if cases.keys() != known.keys():
        raise AssertionError("Unexpected or obsolete startup diagnostic pin")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        firebase = root / "firebase.json"
        for name, document in cases.items():
            path = bad + ".json" if document is None else "indexes.json"
            firebase.write_text(json.dumps({"firestore": {"indexes": path}}))
            if document is not None:
                (root / path).write_text(json.dumps(document))
            pin = known[name]
            if not pin["reason"] or pin["native"] == pin["reference"]:
                raise AssertionError(name)
            for role, binary in (("reference", sys.argv[2]), ("native", sys.argv[1])):
                result = subprocess.run([binary, "up", "--only", "firestore", "--project", PROJECT,
                                         "--firebase-json", str(firebase), "--owner-stdin"],
                                        input=b"", capture_output=True, timeout=10)
                if result.returncode != 1 or result.stderr != pin[role].replace("<dir>", directory).encode():
                    raise AssertionError((name, role, result.returncode, result.stderr))
    print(f"Startup diagnostics: {len(cases)} known differences, 0 unexpected")


def ttl_reload(binary, document, profile):
    from ttl_cases import check
    initial = {"indexes": [{"collectionGroup": "items", "queryScope": "COLLECTION",
                            "fields": [{"fieldPath": f, "order": "ASCENDING"} for f in ("title", "summary")]}],
               "fieldOverrides": [{"collectionGroup": "items", "fieldPath": "expires", "ttl": True, "indexes": []}]}
    with server(binary, "info", True, json.dumps(initial), profile, "standard") as (port, catalog, child):
        check(port, child.stderr.read())
        groups = DOCS.removesuffix("/documents") + "/collectionGroups/"

        def read(suffix):
            code, _, body = h1_request(port, "GET", groups + suffix, [("Authorization", "Bearer owner")])
            check(code == 200, (suffix, code, body))
            return json.loads(body)

        def snapshot():
            indexes = read("items/indexes")["indexes"]
            field = read("items/fields/expires")
            check(indexes and field["ttlConfig"]["state"] == "ACTIVE", (indexes, field))
            # A refused file must not install the valid TTL rows that precede the faulty one.
            check("ttlConfig" not in read("first/fields/expire"), "partial TTL install")
            return indexes, field

        before = snapshot()
        child.stderr.read()
        catalog.write_text(document)
        deadline = time.monotonic() + 6
        data = b""
        while b"\n" not in data and time.monotonic() < deadline:
            time.sleep(0.03)
            data += child.stderr.read() or b""
        check(data.startswith(b"warning: Firestore index reload failed; keeping the last-known-good indexes: "), data)
        check(snapshot() == before, "indexes or TTL changed after a refused reload")
        check(child.poll() is None, "server exited")
        return data.replace(os.fsencode(catalog), b"indexes.json")


def check_ttl_reload():
    import ttl_cases
    rows = list(ttl_cases.cases("reload"))
    known = 0
    for fault, document in rows:
        profile = "strict" if fault.startswith("strict") else "emulator"
        native = ttl_reload(sys.argv[1], document, profile)
        reference = ttl_reload(sys.argv[2], document, profile)
        known += ttl_cases.compare(fault, native, reference, "reload")
    print(f"TTL reload: {len(rows)} cases, {known} known differences, 0 unexpected")


def control_indexes(binary, profile):
    """An index of the control API, its build and its number outlive every edit of the index file."""
    with server(binary, "info", True, profile=profile) as (_, catalog, child):
        info = json.loads((catalog.parent / "ready").read_text())
        control = int(info["controlUrl"].rstrip("/").rsplit(":", 1)[1])
        headers = [("Authorization", "Bearer " + info["controlToken"]), ("Content-Type", "application/json")]
        base = "/v1/sessions/default/firestore/text-indexes"

        def call(method, path, body=None):
            code, _, answer = h1_request(control, method, base + path, headers, json.dumps(body or {}).encode())
            if code != 200:
                raise AssertionError((method, path, code, answer))
            return json.loads(answer)

        def add(name, field):
            path = f"projects/{PROJECT}/databases/(default)/collectionGroups/items/indexes/{name}"
            config = {"textSpec": {"indexSpecs": [{}]}}
            call("POST", "", {"index": {"name": path, "fields": [{"fieldPath": field, "searchConfig": config}]}})
            call("POST", f"/{name}:failBuild", {"reason": "kept " + name})
            return call("GET", "/" + name)

        def edit(*fields):
            entries = [json.loads(definition(field))["indexes"][0] for field in fields]
            catalog.write_text(json.dumps({"indexes": entries, "fieldOverrides": []}))

        def wait(done):
            deadline = time.monotonic() + 6
            while not done():
                if time.monotonic() >= deadline or child.poll() is not None:
                    raise AssertionError((profile, call("GET", ""), child.stderr.read()))
                time.sleep(0.03)

        def field(name):
            return next((e["fields"][0]["fieldPath"] for e in call("GET", "")["indexes"] if e["id"] == name), None)

        kept = add("api", "body")
        first = call("GET", "/file-text-0")["build"]["generation"]
        edit("summary")
        wait(lambda: field("file-text-0") == "summary")
        if call("GET", "/api") != kept or call("GET", "/file-text-0")["build"]["generation"] <= kept["build"]["generation"]:
            raise AssertionError((profile, first, kept, call("GET", "")))
        # The file may not take over a name that the control API holds: exact production behavior refuses the edit.
        taken = add("file-text-1", "own")
        before = call("GET", "")
        child.stderr.read()
        edit("title", "other")
        output = bytearray()

        def said():
            output.extend(child.stderr.read() or b"")
            return (b"already defined" if profile == "strict" else b"skipped 1 text index") in output

        wait(said)
        if call("GET", "/file-text-1") != taken or call("GET", "/api") != kept:
            raise AssertionError((profile, call("GET", "")))
        if (call("GET", "") == before) != (profile == "strict") or field("file-text-0") != ("summary" if profile == "strict" else "title"):
            raise AssertionError((profile, before, call("GET", "")))


if __name__ == "__main__":
    for exactness in (None, "strict"):
        control_indexes(sys.argv[1], exactness)
    print("Control API text indexes: kept across index file edits in both profiles")
    check_ttl_reload()
    startup_diagnostics()
    fifo(sys.argv[1])
    print("FIFO startup rejection, reload response and recovery passed")
    check_notes()
    identifiers()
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
