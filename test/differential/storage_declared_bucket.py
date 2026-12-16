"""Exercise empty Storage buckets and their rule selection through the public CLI."""

import argparse
import csv
import http.client
import json
from pathlib import Path
import random
import socket
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

from storage_gcs_cancel_id import request
from storage_max_object_bytes import PROJECT, launch_command


TABLE = Path(__file__).resolve().parents[2] / "verification/pict/storage-declared-bucket.tsv"
JSON = {"Content-Type": "application/json"}
ALLOW = "rules_version = '2'; service firebase.storage { match /b/{bucket}/o { match /{path=**} { allow read, write: if true; } } }"
DENY = ALLOW.replace("true", "false")
TARGETS = [{"target": "assets", "rules": "allow.rules"}, {"target": "locked", "rules": "deny.rules"}]
MAPPING = {"assets": ["primary.bucket", "sibling.bucket", "empty.bucket"], "locked": ["denied.bucket"],
           "unused": ["unused.bucket"]}


def anonymous_upload(host, name):
    conn = http.client.HTTPConnection(host, timeout=5)
    try:
        conn.request("POST", f"/v0/b/{name}/o?name=test", b"abc", {"Content-Type": "application/octet-stream"})
        response = conn.getresponse()
        response.read()
        return response.status
    finally:
        conn.close()


def bucket(host, name, enabled=None):
    path = f"/storage/v1/b/{name}"
    if enabled is None:
        status, _, body = request(host, "GET", path)
    else:
        payload = json.dumps({"versioning": {"enabled": enabled}}).encode()
        status, _, body = request(host, "PATCH", path, payload, JSON)
    value = json.loads(body)
    if status != 200:
        return status, value
    return status, {k: value.get(k) for k in ("name", "kind", "versioning")}


def exercise(host, name, case):
    enabled = case["Versioning"] == "enabled"
    before = bucket(host, name)
    changed = bucket(host, name, enabled)
    after = bucket(host, name)
    other = bucket(host, "empty.bucket")
    uploaded = anonymous_upload(host, name)
    return before, changed, after, other, uploaded


def replace_rules(host):
    def replace(source):
        payload = json.dumps({"rules": {"files": [{"name": "rules", "content": source}]}}).encode()
        return request(host, "PUT", "/internal/setRules", payload, JSON)[0]
    return (replace("invalid"), bucket(host, "empty.bucket")[0], anonymous_upload(host, "denied.bucket"),
            replace(DENY), bucket(host, "empty.bucket")[0], anonymous_upload(host, "primary.bucket"))


def control_transition(desc, host, reference, profile):
    def control(method):
        status, _, body = request(urlsplit(desc["controlUrl"]).netloc, method, "/v1/storage/rules",
                                  headers={"Authorization": "Bearer " + desc["controlToken"]})
        assert status == 200, (method, status)
        return json.loads(body)

    if not reference:
        shared = desc["environment"]["FIRESTORE_EMULATOR_HOST"]
        assert anonymous_upload(shared, "primary.bucket") == 200
        assert anonymous_upload(shared, "denied.bucket") == 403
        assert anonymous_upload(shared, "unknown.bucket") == (403 if profile == "strict" else 200)
    return (control("GET"), control("DELETE"), control("GET"), bucket(host, "empty.bucket")[0],
            anonymous_upload(host, "denied.bucket"))


def run(binary, reference, profile, style, storage, mapping, action=None, only="storage", port=0, spill=False):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        folder = root / "project"
        folder.mkdir()
        fb, ready, config = folder / "firebase.json", root / "ready.json", root / "config.json"
        (folder / "allow.rules").write_text(ALLOW)
        (folder / "deny.rules").write_text(DENY)
        (folder / "invalid.rules").write_text("invalid")
        fb.write_text(json.dumps({} if style in ("absent", "empty") else {"storage": storage}))
        if mapping is not None:
            rc = {"projects": {"alias": PROJECT, "default": PROJECT}, "targets": {
                PROJECT: {"storage": mapping}, "demo-other": {"storage": {"assets": ["foreign.bucket"]}}}}
            (folder / ".firebaserc").write_text(json.dumps(rc))
        canonical = {"schemaVersion": 1, "profile": profile, "storage": {
            "rules": str(folder / "deny.rules"), "buckets": ["canonical.bucket"]}}
        if style == "empty":
            del canonical["storage"]
        if spill:
            canonical["storage"]["spillObjectBytes"] = 64
        command = launch_command(binary, config, ready, reference)
        idx = command.index("--only")
        if only is None:
            del command[idx:idx + 2]
        else:
            command[idx + 1] = only
        idx = command.index("--storage-port")
        if port is None:
            del command[idx:idx + 2]
        else:
            command[idx + 1] = str(port)
        if style == "reference":
            canonical["firebaseJson"] = "project/firebase.json"
        else:
            command += ["--firebase-json", fb]
        if style == "alias":
            command[command.index("--project") + 1] = "alias"
        elif style == "default":
            i = command.index("--project")
            del command[i:i + 2]
        config.write_text(json.dumps(canonical))
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as child:
            try:
                deadline = time.monotonic() + 15
                while not ready.exists():
                    if child.poll() is not None:
                        if child.returncode <= 0:
                            raise AssertionError((binary, child.stderr.read()))
                        if action is None:
                            errors = child.stderr.read()
                            assert b"error:" in errors and b"Sanitizer" not in errors, errors
                            error = errors.decode().strip().splitlines()[-1]
                            if str(folder) in error:
                                return "invalid rules" if "invalid.rules" in error else "missing rules"
                            return error
                        raise AssertionError((style, profile, binary, child.stderr.read()))
                    if time.monotonic() >= deadline:
                        raise AssertionError(binary)
                    time.sleep(.01)
                if action is None:
                    return "started"
                desc = json.loads(ready.read_text())
                return action(desc, desc["environment"].get("FIREBASE_STORAGE_EMULATOR_HOST"))
            finally:
                child.stdin.close()
                try:
                    child.wait(8)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(8)
                if ready.exists() or action is not None:
                    if child.returncode != 0:
                        raise AssertionError((binary, child.stderr.read()))


def invalid_cases():
    yield None, MAPPING, "must be an object or an array"
    yield [], MAPPING, "at least one target"
    yield [42], MAPPING, "storage[0] must be an object"
    yield {}, MAPPING, "storage.rules is required"
    yield TARGETS[0], MAPPING, "valid only when storage is an array"
    yield [{"rules": "allow.rules"}], MAPPING, "target is required"
    yield [dict(TARGETS[0], bucket="primary.bucket")], MAPPING, "unknown key"
    for target in ("", 1, None, ["assets"]):
        yield [dict(TARGETS[0], target=target)], MAPPING, "target is required"
    yield [TARGETS[0], dict(TARGETS[1], rules="invalid.rules")], MAPPING, "invalid rules"
    yield [TARGETS[0]] * 2, MAPPING, "declares target"
    yield TARGETS, None, "no .firebaserc"
    for mapping in ({}, {"assets": ["a"]}, dict(MAPPING, assets=[]), dict(MAPPING, assets="primary.bucket")):
        yield TARGETS, mapping, "must be a non-empty array"
    for resource in (1, "", None, ["bucket"]):
        yield TARGETS, dict(MAPPING, assets=[resource]), "must be a non-empty string"
    for resource in ("Uppercase", "x" * 223):
        yield TARGETS, dict(MAPPING, assets=[resource]), "not a valid bucket name"
    for names in (["a", "a"], ["denied.bucket"]):
        yield TARGETS, dict(MAPPING, assets=names), "belongs to more than one target"
    yield TARGETS, dict(MAPPING, assets=[f"b{i}" for i in range(1024)]), "more than 1024 Storage buckets"


def observations(binary, reference, rows):
    results = {}
    for profile, style in sorted({(r["Profile"], r["Config"]) for r in rows}):
        selected = [r for r in rows if (r["Profile"], r["Config"]) == (profile, style)]
        storage = {"rules": "allow.rules"} if style == "global" else TARGETS
        names = []
        for case in selected:
            key = case["Bucket"]
            name = "assets" if key == "target" else key + ".bucket"
            names.append(name)

        def probe(desc, host):
            return ([exercise(host, name, row) for name, row in zip(names, selected)],
                    replace_rules(host) if style == "targets" else
                    control_transition(desc, host, reference, profile) if style == "alias" else None)

        results[profile, style] = run(binary, reference, profile, style, storage, MAPPING, probe,
                                      only="storage,firestore" if style == "alias" else "storage")
    def ports(desc, host):
        env = desc["environment"]
        if not host and "FIRESTORE_EMULATOR_HOST" in env:
            shared = anonymous_upload(env["FIRESTORE_EMULATOR_HOST"], "primary.bucket")
            assert shared == 400, shared
        return (host is not None, "STORAGE_EMULATOR_HOST" in env,
                bucket(host, "empty.bucket")[0] if host else None,
                anonymous_upload(host, "denied.bucket") if host else None)

    for only in (None, "storage", "storage:assets", "auth,storage", "auth", "firestore"):
        results["ports", only] = run(binary, reference, "emulator", "targets", TARGETS, MAPPING, ports, only)
    with socket.socket() as occupied:
        occupied.bind(("127.0.0.1", 0))
        for port in (None, occupied.getsockname()[1]):
            results["ports", "implicit" if port is None else "occupied"] = run(
                binary, reference, "emulator", "absent", None, None, ports, "auth", port)
    def no_files(desc, host):
        assert host == "127.0.0.1:9199", host
        assert host != desc["environment"].get("FIRESTORE_EMULATOR_HOST")
        return anonymous_upload(host, "primary.bucket")

    results["empty", "default"] = run(binary, reference, "emulator", "empty", None, None, no_files, port=None)
    missing = {"rules": "missing.rules"}
    for i, (storage, mapping) in enumerate(((missing, MAPPING), ([dict(missing, target="assets")], MAPPING))):
        results["unselected", i] = run(binary, reference, "strict", "targets", storage, mapping, only="auth")
        results["invalid", f"selected-{i}"] = run(binary, reference, "strict", "targets", storage, mapping)
    results["invalid", "unresolved"] = run(binary, reference, "strict", "targets", TARGETS, {}, only="auth")
    rng = random.Random(46)
    names = sorted({f"bucket-{x}" for x in rng.sample(range(10**8), 1022)} | {"a", "z" * 222})
    targets = [{"target": f"t{i}", "rules": "allow.rules" if i % 2 else "deny.rules"} for i in range(64)]
    mapping = {f"t{i}": names[i::64] for i in range(64)}

    def boundary(desc, host):
        return [(bucket(host, names[i])[0], anonymous_upload(host, names[i])) for i in (0, 1, 63, 64, 1022, 1023)]

    results["boundary", "full"] = run(binary, reference, "emulator", "targets", targets, mapping, boundary)
    results["invalid", "targets"] = run(binary, reference, "emulator", "targets",
        targets + [{"target": "extra", "rules": "allow.rules"}], dict(mapping, extra=["extra"]))
    for i, (storage, mapping, diagnostic) in enumerate(invalid_cases()):
        result = run(binary, reference, "strict", "targets", storage, mapping)
        assert diagnostic in result, (i, diagnostic, result)
        results["invalid", i] = result
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path, nargs="?")
    args = parser.parse_args()
    with TABLE.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    expected = observations(args.reference.resolve(), True, rows) if args.reference else None
    actual = observations(args.native.resolve(), False, rows)
    if expected is not None:
        differences = [(k, expected[k], value) for k, value in actual.items() if expected[k] != value]
        assert not differences, (len(differences), differences[:2])
    for (profile, style), result in actual.items():
        if profile == "empty":
            assert result == 200, result
            continue
        if profile == "ports":
            enabled = style in (None, "storage", "storage:assets", "auth,storage")
            assert result == ((True, True, 200, 403) if enabled else (False, False, None, None)), (style, result)
            continue
        if profile == "unselected":
            assert result == "started", (style, result)
            continue
        if profile == "boundary":
            assert result == [(200, 403), (200, 200), (200, 200), (200, 403), (200, 403), (200, 200)], result
            continue
        if profile == "invalid":
            assert result.startswith("error: ") or result in ("missing rules", "invalid rules"), (style, result)
            continue
        values, transitions = result
        if style == "alias":
            assert transitions == ({"loaded": True, "source": None, "targeted": True}, {"loaded": False},
                                   {"loaded": False, "source": None, "targeted": False}, 404,
                                   400 if profile == "strict" else 200), transitions
        elif transitions is not None:
            assert transitions == (400, 200, 403, 200, 404, 403), transitions
        selected = [r for r in rows if (r["Profile"], r["Config"]) == (profile, style)]
        for case, value in zip(selected, values):
            key = case["Bucket"]
            targeted = style not in ("global", "absent")
            mapped = targeted and key in ("primary", "sibling", "denied")
            status = 200 if mapped or (profile == "strict" and key == "canonical") else 404
            assert [r[0] for r in value[:3]] == [status] * 3, (case, value)
            if status == 200:
                assert value[0][1]["versioning"] is None, (case, value)
                assert value[2][1]["versioning"] == {"enabled": case["Versioning"] == "enabled"}, (case, value)
            assert value[3][0] == (200 if targeted else 404), (case, value)
            upload = 403 if style == "absent" or (mapped and key == "denied") else (
                400 if profile == "strict" and targeted and not mapped else 200)
            assert value[4] == upload, (case, value)
    print(f"{sum(len(v[0]) for k, v in actual.items() if k[0] in ('strict', 'emulator'))} bucket cases, "
          f"{sum(k[0] == 'invalid' for k in actual)} startup refusals and "
          f"{sum(k[0] == 'ports' for k in actual)} service selections passed")


if __name__ == "__main__":
    main()
