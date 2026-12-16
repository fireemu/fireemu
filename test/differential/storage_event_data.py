"""Compare Firebase upload, replacement and deletion events delivered to both Storage SDK generations."""

import argparse
import csv
import json
import os
from pathlib import Path
import random
import re
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from urllib.parse import quote, urlsplit

from functions_outbox_records import ROOT, SESSION, wait_for
from resources_session_scope import call
from storage_gcs_cancel_id import request


HEADER_FIELDS = ("contentType", "cacheControl", "contentEncoding", "contentLanguage", "contentDisposition")
PROJECT = "demo-storage-events"
BUCKET = PROJECT + ".appspot.com"
OBJECTS = f"/v0/b/{BUCKET}/o"
TABLE = ROOT / "verification/pict/storage-event-data.tsv"
RETRIES = ROOT / "verification/pict/functions-event-trace.tsv"
FINAL = ("google.storage.object.finalize", "google.cloud.storage.object.v1.finalized")
DELETE = ("google.storage.object.delete", "google.cloud.storage.object.v1.deleted")
ARCHIVE = ("google.storage.object.archive", "google.cloud.storage.object.v1.archived")
METADATA = ("google.storage.object.metadataUpdate", "google.cloud.storage.object.v1.metadataUpdated")
FIXTURE = r"""
const {appendFileSync} = require("node:fs");
const v1 = require("firebase-functions/v1").storage.bucket(bucket).object();
const v2 = require("firebase-functions/v2/storage");
const record = row => appendFileSync(events, JSON.stringify(row) + "\n");
const legacy = (data, ctx) => record({api: 1, type: ctx.eventType, resource: ctx.resource, params: ctx.params,
                                    id: ctx.eventId, time: ctx.timestamp, traceparent: ctx.traceparent, data});
const attempts = new Map();
const current = ({specversion, id, source, subject, type, time, bucket, data, context, object, traceparent}) => {
  record({api: 2, specversion, id, source, subject, type, time, bucket, data, context, object, traceparent});
  const [prefix, trigger, failures] = data.name.split("-");
  if (prefix === "retry" && type.endsWith("." + trigger)) {
    const count = (attempts.get(id) || 0) + 1;
    attempts.set(id, count);
    if (count <= Number(failures)) throw new Error("retry this delivery");
  }
};
exports.createOne = v1.onFinalize(legacy);
exports.createTwo = v2.onObjectFinalized({bucket, retry: true}, current);
exports.removeOne = v1.onDelete(legacy);
exports.removeTwo = v2.onObjectDeleted({bucket, retry: true}, current);
exports.updateOne = v1.onMetadataUpdate(legacy);
exports.updateTwo = v2.onObjectMetadataUpdated({bucket}, current);
exports.archiveOne = v1.onArchive(legacy);
exports.archiveTwo = v2.onObjectArchived({bucket}, current);
"""


def upload(host, name, route, disposition, payload, text="absent", content_type="text/plain"):
    path = OBJECTS + "?name=" + quote(name, safe="")
    meta = {"contentType": content_type, "metadata": {"tag": payload.hex()}}
    single = {"cache": "cacheControl", "encoding": "contentEncoding", "language": "contentLanguage"}
    if text in single:
        meta[single[text]] = ""
    elif text != "absent":
        meta.update(cacheControl="no-store" if text == "filled" else "",
                    contentEncoding="" if text == "empty" else "identity")
        if text != "mixed":
            meta["contentLanguage"] = "en" if text == "filled" else ""
    if disposition != "absent":
        meta["contentDisposition"] = "" if disposition == "empty" else disposition
    if route == "media":
        headers = {"Content-Type": "text/plain"}
    elif route == "multipart":
        headers = {"Content-Type": "multipart/related; boundary=part", "x-goog-upload-protocol": "multipart"}
        payload = (b"--part\r\nContent-Type: application/json\r\n\r\n" + json.dumps(meta).encode() +
                   b"\r\n--part\r\nContent-Type: text/plain\r\n\r\n" + payload + b"\r\n--part--\r\n")
    else:
        headers = {"x-goog-upload-protocol": "resumable", "x-goog-upload-command": "start",
                   "Content-Type": "application/json"}
        status, response, body = request(host, "POST", path, json.dumps(meta).encode(), headers)
        assert status == 200, (route, status, body)
        address = urlsplit(response["x-goog-upload-url"])
        path = address.path + "?" + address.query
        headers = {"x-goog-upload-protocol": "resumable", "x-goog-upload-command": "upload, finalize",
                   "x-goog-upload-offset": "0"}
        if route == "split":
            status, _, body = request(host, "POST", path, payload, {**headers, "x-goog-upload-command": "upload"})
            assert status == 200, (route, status, body)
            headers.update({"x-goog-upload-command": "finalize", "x-goog-upload-offset": str(len(payload))})
            payload = b""
    status, _, body = request(host, "POST", path, payload, headers)
    assert status == 200, (route, status, body)
    return json.loads(body)


def check_trace(event, profile, traces, parents):
    if profile != "strict" or event["api"] != 2:
        assert "traceparent" not in event, (profile, event["api"])
        return
    value = event.pop("traceparent", None)
    assert isinstance(value, str), (profile, event["type"], "missing traceparent")
    match = re.fullmatch(r"00-([0-9a-f]{32})-([0-9a-f]{16})-01", value)
    assert match, value
    trace, parent = match.groups()
    assert int(trace, 16) and int(parent, 16), value
    assert trace not in traces and parent not in parents, "delivery reused a trace or parent ID"
    traces.add(trace)
    parents.add(parent)


def shared_put_cases(profile, host, shared, drain, advance):
    with (TABLE.parent / "storage-shared-put.tsv").open(newline="") as stream:
        cases = [case for case in csv.DictReader(stream, delimiter="\t") if case["Profile"] == profile]
    assert cases
    observations = []
    rng = random.Random(427)
    for i, case in enumerate(cases):
        name = f"put-{i}" + ("/é +" if case["Name"] == "escaped" else "")
        encoded = quote(name, safe="")
        short = f"/b/{BUCKET}/o/{encoded}"
        path = "/storage/v1" + short
        target = short if case["Path"] == "short" else path
        update = case["Update"]
        payload = rng.getrandbits(96).to_bytes(12, "big")
        callbacks = []
        if update != "missing":
            status, _, raw = request(host, "POST", f"/upload/storage/v1/b/{BUCKET}/o?uploadType=media&name={encoded}", payload)
            assert status == 200, (case, status)
            original = json.loads(raw)
            created = drain()
            check_pair(created, FINAL, original)
            callbacks.extend(created)
            advance()
        if update == "stale":
            target += "?ifGenerationMatch=0"
        document = {"contentType": "" if update == "empty" else "text/custom", "metadata": {"tag": "changed"}}
        body = {"omitted": b"{}", "malformed": b" "}.get(update, json.dumps(document).encode())
        status, headers, raw = request(shared, "PUT", target, body, {"Content-Type": "application/json"})
        events = drain()
        read_status, _, readback = request(host, "GET", path)
        if update == "missing":
            assert status == read_status == 404 and not events, (case, status, read_status)
        else:
            assert read_status == 200, (case, read_status)
            saved = json.loads(readback)
            assert saved["generation"] == original["generation"], (case, status, len(events))
            for listener in {host, shared}:
                code, _, data = request(listener, "GET", path + "?alt=media")
                assert (code, data) == (200, payload), (case, code, data)
            if status == 200:
                assert int(saved["metageneration"]) == int(original["metageneration"]) + 1
                check_pair(events, METADATA, saved)
                callbacks.extend(events)
            else:
                assert saved == original and not events, (case, status)
        if status == 200:
            response = json.loads(raw)
            for key in ("selfLink", "mediaLink"):
                response[key] = response[key].replace(shared, host)
            assert response == saved, (case, response, saved)
            for key in ("selfLink", "mediaLink"):
                response[key] = response[key].replace(host, "storage")
        else:
            response = raw
        observations.append((case, status, headers.get("Content-Type"), response, callbacks))
        advance()
    return observations


def shared_empty_cases(profile, host, shared, drain, advance, capture):
    with (TABLE.parent / "storage-shared-empty.tsv").open(newline="") as stream:
        cases = [case for case in csv.DictReader(stream, delimiter="\t") if case["Profile"] == profile]
    assert cases
    rng = random.Random(431)
    for i, case in enumerate(cases):
        name = f"shared-empty-{i}"
        path = f"/storage/v1/b/{BUCKET}/o/{name}"
        route, initial = case["Upload"], case["Initial"]
        disposition = "attachment" if initial == "text" else ""
        content_type = "text/plain" if initial == "text" else ""
        payload = rng.getrandbits(64).to_bytes(8, "big")
        if route.startswith("fb"):
            created = upload(shared, name, route[2:].lower(), disposition, payload,
                             "filled" if initial == "text" else initial, content_type)
        else:
            endpoint = host if route == "dedicated" else shared
            doc = {"name": name, "contentType": content_type, "contentDisposition": disposition,
                   "contentEncoding": "" if initial == "empty" else "identity",
                   "contentLanguage": "en" if initial == "text" else "",
                   "cacheControl": "no-cache" if initial == "text" else ""}
            raw = json.dumps(doc).encode()
            base = f"/upload/storage/v1/b/{BUCKET}/o"
            if route == "resumable":
                status, headers, _ = request(endpoint, "POST", base + "?uploadType=resumable", raw,
                                             {"Content-Type": "application/json"})
                assert status == 200, (case, status)
                target = urlsplit(headers["Location"])
                status, _, body = request(endpoint, "PUT", target.path + "?" + target.query, payload,
                                          {"Content-Range": "bytes 0-7/8"})
            else:
                data = (b"--part\r\nContent-Type: application/json\r\n\r\n" + raw +
                        b"\r\n--part\r\nContent-Type: image/png\r\n\r\n" + payload + b"\r\n--part--\r\n")
                status, _, body = request(endpoint, "POST", base + "?uploadType=multipart", data,
                                          {"Content-Type": "multipart/related; boundary=part"})
            assert status == 200, (case, status, body)
            created = json.loads(body)
        for action in (FINAL, METADATA):
            if action == FINAL:
                resource = created
            else:
                patch = {"keep": {}, "clear": {"contentDisposition": None}, "empty": {"contentDisposition": ""},
                         "text": {"contentDisposition": "inline"}}[case["Patch"]]
                status, _, body = request(shared, "PATCH", path, json.dumps(patch).encode(), {"Content-Type": "application/json"})
                assert status == 200, (case, status, body)
                resource = json.loads(body)
            observed = capture(action, drain(), name)
            for listener in (host, shared):
                status, _, body = request(listener, "GET", path)
                assert status == 200, (case, status)
                for obj in (resource, json.loads(body)):
                    headers = {key: obj[key] for key in HEADER_FIELDS if key in obj}
                    assert headers == observed, (case, action, headers, observed)
            advance()
        status, _, _ = request(shared if case["Remove"] == "shared" else host, "DELETE", path)
        assert status == 204, (case, status)
        assert capture(DELETE, drain(), name) == observed, case


def exercise(descriptor, events, profile, rows, retries, reference):
    control = descriptor["controlUrl"].split("/v1", 1)[0].rstrip("/")
    token = descriptor["controlToken"]
    host = descriptor["environment"]["FIREBASE_STORAGE_EMULATOR_HOST"]

    previous_id = None
    traces, parents = set(), set()

    def retry_pending():
        if not events.stat().st_size:
            return False
        status, _, result = call(control, SESSION + ":awaitIdle", token, method="POST",
                                 payload={"scope": "all", "timeoutSeconds": 0})
        assert status == 504, result
        details = result["diagnostics"] if "diagnostics" in result else result["error"]["status"]
        return details["retryWaiting"] == 1

    def drain(retry=False, failed=False):
        nonlocal previous_id
        if failed:
            wait_for(retry_pending, "retry was not scheduled")
        else:
            status, _, result = call(control, SESSION + ":awaitIdle", token, method="POST",
                                     payload={"scope": "runnable", "timeoutSeconds": 10})
            assert status == 200 and result["idle"], result
        records = [json.loads(line) for line in events.read_text().splitlines()]
        events.write_text("")
        # The starting offset belongs to the session. Only new events advance the 17-digit sequence.
        for event in records:
            check_trace(event, profile, traces, parents)
            event_id = event.pop("id")
            assert re.fullmatch(r"[1-9][0-9]{16}", event_id)
            if event["api"] == 2:
                assert event["context"].pop("eventId") == event_id
            if retry:
                assert int(event_id) == previous_id, "retry changed event ID"
            elif previous_id is not None:
                assert (int(event_id) - previous_id) % 90000000000000000 == 61803398874989483
            previous_id = int(event_id)
        return records

    def advance(seconds=1):
        status, _, result = call(control, SESSION + "/clock:advance", token, method="POST", payload={"seconds": seconds})
        assert status == 200, result

    # Rust serves Storage only on its dedicated listener. The native Firestore listener also accepts these requests.
    shared = host if reference else descriptor["environment"]["FIRESTORE_EMULATOR_HOST"]
    puts = shared_put_cases(profile, host, shared, drain, advance)
    fields = ("contentType", "cacheControl", "contentEncoding", "contentLanguage")
    samples = []

    def capture(kind, pair, name):
        assert len(pair) == 2 and pair[0]["data"] == pair[1]["data"] == pair[1]["object"]
        assert tuple(event["type"] for event in pair) == kind
        data = pair[0]["data"]
        assert data["name"] == name
        samples.append({key: data[key] for key in HEADER_FIELDS if key in data})
        return samples[-1]

    shared_empty_cases(profile, host, shared, drain, advance, capture)

    with (TABLE.parent / "storage-event-type.tsv").open(newline="") as stream:
        type_cases = [case for case in csv.DictReader(stream, delimiter="\t") if case["Profile"] == profile]
    assert type_cases and (reference or shared != host), profile
    for i, case in enumerate(type_cases):
        name = f"event-type-{i}"
        endpoint = shared if case["Listener"] == "shared" else host
        text, action = case["Text"], case["Action"]
        resource = upload(host, name, "resumable", "absent", b"type", text, "" if text == "empty" else "text/plain")
        capture(FINAL, drain(), name)
        assert samples[-1]["contentType"] == resource["contentType"], (case, samples[-1])
        if action == "overwrite":
            upload(endpoint, name, "media", "absent", b"new")
            pair = drain()
            capture(DELETE, pair[:2], name)
            capture(FINAL, pair[2:], name)
        elif action != "delete":
            update = {} if action == "keep" else dict.fromkeys(fields, None if action == "clear" else "")
            verb = "PUT" if action == "put" else "PATCH"
            status, _, body = request(endpoint, verb, f"/storage/v1/b/{BUCKET}/o/{name}", json.dumps(update).encode(),
                                      {"Content-Type": "application/json"})
            assert status == 200, (case, status, body)
            capture(METADATA, drain(), name)
            assert samples[-1]["contentType"] == json.loads(body)["contentType"], (case, samples[-1])
        status, _, body = request(endpoint, "DELETE", OBJECTS + "/" + name)
        assert status == 204, (case, status, body)
        capture(DELETE, drain(), name)
        advance()

    # Media reads leave a tokenless GCS generation unchanged. Its first Firebase metadata read mints a token.
    gcs = f"/upload/storage/v1/b/{BUCKET}/o?uploadType=media&name=gcs"
    status, _, body = request(host, "POST", gcs, b"control")
    assert status == 200, body
    uploaded = json.loads(body)
    path = OBJECTS + "/gcs"
    status, _, body = request(host, "GET", path + "?alt=media")
    assert (status, body) == (200, b"control")
    first = drain()
    advance()
    status, _, body = request(host, "GET", path)
    assert status == 200, body
    minted = json.loads(body)
    assert minted["metageneration"] == "2" and "contentDisposition" not in minted
    update = drain()
    advance()
    status, _, body = request(host, "GET", path)
    assert status == 200 and json.loads(body) == minted and not drain()
    check_pair(first, FINAL, uploaded)
    check_pair(update, METADATA, minted, "minted")
    # Record each initial v1/v2 pair and fail just the selected v2 handler. The retry retains every event field.
    attempts = []
    for row in retries:
        name = f"retry-{row['Trigger']}-{row['Failures']}"
        resource = upload(host, name, "media", "absent", b"retry")
        for trigger, types in (("finalized", FINAL), ("deleted", DELETE)):
            if trigger == "deleted":
                status, _, body = request(host, "DELETE", OBJECTS + "/" + name)
                assert status == 204 and body == b""
            failures = int(row["Failures"]) if row["Trigger"] == trigger else 0
            pair = drain(failed=failures > 0)
            for i in range(failures):
                advance(10 << i)
                assert drain(retry=True, failed=i + 1 < failures) == pair[1:], (row, i)
            check_pair(pair, types, resource, "retry")
            attempts.append(pair)

    outcomes = []
    rng = random.Random(793)
    for row in rows:
        if row["Profile"] == "strict":
            policy = {"versioning": {"enabled": row["Versioning"] == "enabled"}}
            status, _, body = request(host, "PATCH", f"/storage/v1/b/{BUCKET}", json.dumps(policy).encode(),
                                      {"Content-Type": "application/json"})
            assert status == 200 and json.loads(body)["versioning"] == policy["versioning"], body
        name = {"plain": "a.txt", "path": "dir/b c.txt", "unicode": "dir/é +.txt"}[row["Name"]]
        old = upload(host, name, "multipart", "attachment", b"old")
        created = drain()
        advance()
        new = upload(host, name, row["Upload"], row["Disposition"], rng.getrandbits(96).to_bytes(12, "big"), row["Text"])
        replaced = drain()
        path = OBJECTS + "/" + quote(name, safe="")
        status, _, body = request(host, "GET", path)
        assert status == 200, body
        stored = json.loads(body)
        assert stored["generation"] == new["generation"] and stored["contentDisposition"] == new["contentDisposition"]
        advance()
        status, _, body = request(host, "DELETE", path)
        assert status == 204 and body == b"", (status, body)
        removed = drain()
        assert int(old["generation"]) < int(new["generation"]), row
        assert old["downloadTokens"] != new["downloadTokens"], row
        assert len(replaced) == 4, (row, len(replaced))
        check_pair(created, FINAL, old, "old")
        if row["Versioning"] == "enabled":
            check_pair(replaced[:2], FINAL, new, "new")
            check_pair(replaced[2:], ARCHIVE, old, "old")
            check_pair(removed, ARCHIVE, new, "new")
        else:
            check_pair(replaced[:2], DELETE, old, "old")
            check_pair(replaced[2:], FINAL, new, "new")
            check_pair(removed, DELETE, new, "new")
        old["downloadTokens"], new["downloadTokens"] = "old", "new"
        outcomes.append((old, new, created, replaced, removed))
    if profile == "emulator" and not reference:
        # Rust does not implement XML multipart uploads. Check both native SDK generations after the paired cases.
        path = f"/{BUCKET}/xml-parts"
        status, _, raw = request(host, "POST", path + "?uploads", headers={"x-goog-storage-class": "COLDLINE"})
        if status != 200:
            raise AssertionError(("initiate", status))
        uid = ET.fromstring(raw).findtext("{*}UploadId")
        target = path + "?uploadId=" + quote(uid, safe="")
        status, headers, _ = request(host, "PUT", target + "&partNumber=1", b"part")
        if status != 200:
            raise AssertionError(("part", status))
        body = f'<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{headers["etag"]}</ETag></Part></CompleteMultipartUpload>'
        status, completed, _ = request(host, "POST", target, body.encode())
        if status != 200:
            raise AssertionError(("complete", status))
        events_seen = drain()
        if tuple(event["type"] for event in events_seen) != FINAL:
            raise AssertionError("missing multipart finalize callbacks")
        for event in events_seen:
            data = event["data"]
            if data["name"] != "xml-parts" or "md5Hash" in data or "crc32c=" + data["crc32c"] != completed["x-goog-hash"]:
                raise AssertionError("incorrect multipart finalize checksum")
            if data["storageClass"] != "COLDLINE":
                raise AssertionError("incorrect multipart finalize storage class")
    minted["downloadTokens"] = "minted"
    return (minted, first, update, attempts, puts), samples, outcomes


def check_pair(pair, types, resource, label=None):
    assert len(pair) == 2 and pair[0]["data"] == pair[1]["data"], (types, len(pair))
    for api, event in enumerate(pair, 1):
        assert (event["api"], event["type"]) == (api, types[api - 1]), (types, event["type"])
        data = event["data"]
        if api == 2:
            assert event.pop("object") == data
        for key in ("name", "generation", "metageneration", "timeCreated", "updated"):
            assert data[key] == resource[key], (key, data[key], resource[key])
        for key in ("contentDisposition", "contentLanguage", "cacheControl"):
            assert (key in data) == (key in resource) and data.get(key) == resource.get(key), (key, data, resource)
        if label is not None:
            assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
                                resource["downloadTokens"])
            assert data["metadata"]["firebaseStorageDownloadTokens"] == resource["downloadTokens"]
            data["metadata"]["firebaseStorageDownloadTokens"] = label


def sample(root, binary, reference, modules, port, profile, rows, retries):
    source = root / "functions"
    source.mkdir(parents=True)
    (root / "home").mkdir()
    (source / "node_modules").symlink_to(modules, target_is_directory=True)
    (source / "package.json").write_text('{"name":"storage-events","main":"index.cjs"}')
    events = root / "events"
    events.touch()
    (source / "index.cjs").write_text(f"const bucket={json.dumps(BUCKET)}, events={json.dumps(str(events))};\n" + FIXTURE)
    ready, config, log = root / "ready", root / "settings.json", root / "daemon.log"
    config.write_text(json.dumps({
        "schemaVersion": 1, "profile": profile, "appCheck": {"enabled": False},
        "daemon": {"clock": "frozen", "clockStart": "2026-02-01T08:00:00.123456789Z"},
        "functions": {"source": "functions", "maxGlobalConcurrency": 1},
    }))
    args = [binary, "up", "--only", "functions,storage,firestore", "--project", PROJECT, "--config", config,
            "--owner-stdin", "--ready-file", ready, "--http-port", "0", "--firestore-port", "0",
            "--functions-port", str(port), "--tasks-port", "0", "--storage-port", "0", "--ui-port", "auto"]
    if reference:
        args += ["--eventarc-port", "0", "--hub-port", "auto", "--logging-port", "0"]
    else:
        args += ["--runner-script", ROOT / "tools/runner-node/femu_runner.mjs"]
    env = {"PATH": os.environ["PATH"], "HOME": str(root / "home"), "LANG": "C"}
    # A reference built outside a release package finds its Node runner only through this variable.
    env.update({key: os.environ[key] for key in ("FIREEMU_RUNNER_NODE",) if key in os.environ})
    if not reference:
        env.update({key: os.environ[key] for key in ("TMT_C_TRACE_DIR", "TMT_C_MUTANT") if key in os.environ})
    with log.open("w") as output:
        child = subprocess.Popen(args, cwd=root, env=env, stdin=subprocess.PIPE, stdout=output, stderr=subprocess.STDOUT)
        try:
            wait_for(lambda: ready.is_file() or child.poll() is not None, binary.name)
            if not ready.is_file():
                raise AssertionError(log.read_text())
            return exercise(json.loads(ready.read_text()), events, profile, rows, retries, reference)
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=8)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    parser.add_argument("node_modules", type=Path)
    parser.add_argument("--functions-port", type=int, default=0)
    args = parser.parse_args()
    with TABLE.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    with RETRIES.open(newline="") as stream:
        retry_rows = list(csv.DictReader(stream, delimiter="\t"))
    for profile in ("strict", "emulator"):
        cases = [row for row in rows if row["Profile"] == profile]
        retries = [row for row in retry_rows if row["Profile"] == profile]
        assert retries
        with tempfile.TemporaryDirectory(prefix="storage-events-") as scratch:
            root = Path(scratch)
            rust_control, rust_headers, rust = sample(root / "rust", args.reference.resolve(), True, args.node_modules.resolve(),
                                        args.functions_port, profile, cases, retries)
            native_control, native_headers, native = sample(root / "native", args.native.resolve(), False, args.node_modules.resolve(),
                                            args.functions_port, profile, cases, retries)
            assert rust_control == native_control, (profile, rust_control, native_control)
            assert len(rust_headers) == len(native_headers)
            for index, (expected, actual) in enumerate(zip(rust_headers, native_headers)):
                assert expected == actual, (profile, index, expected, actual)
            assert len(cases) == len(rust) == len(native) > 0
            for row, expected, actual in zip(cases, rust, native):
                assert expected == actual, (row, expected, actual)
            repeated = sum(int(row["Failures"]) for row in retries)
            count = 8 * len(cases) + 4 + 4 * len(retries) + repeated + 2 * len(rust_headers)
            count += sum(len(record[-1]) for record in rust_control[-1])
            print(f"{profile} matched {len(cases)} Firebase object lifecycles and {count} SDK callbacks including {repeated} retries")


if __name__ == "__main__":
    main()
