"""Exercise empty Storage buckets and their rule selection through the public CLI."""

import argparse
import csv
import http.client
import json
from pathlib import Path
import random
import subprocess
import tempfile
import time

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


def run(binary, reference, profile, style, storage, mapping, action=None):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        folder = root / "project"
        folder.mkdir()
        fb, ready, config = folder / "firebase.json", root / "ready.json", root / "config.json"
        (folder / "allow.rules").write_text(ALLOW)
        (folder / "deny.rules").write_text(DENY)
        (folder / "invalid.rules").write_text("invalid")
        fb.write_text(json.dumps({} if style == "absent" else {"storage": storage}))
        if mapping is not None:
            rc = {"projects": {"alias": PROJECT, "default": PROJECT}, "targets": {
                PROJECT: {"storage": mapping}, "demo-other": {"storage": {"assets": ["foreign.bucket"]}}}}
            (folder / ".firebaserc").write_text(json.dumps(rc))
        canonical = {"schemaVersion": 1, "profile": profile, "storage": {
            "rules": str(folder / "deny.rules"), "buckets": ["canonical.bucket"]}}
        command = launch_command(binary, config, ready, reference)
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
                        assert child.returncode > 0, (binary, child.stderr.read())
                        if action is None:
                            errors = child.stderr.read()
                            assert b"error:" in errors and b"Sanitizer" not in errors, errors
                            return "rejected"
                        raise AssertionError((style, profile, binary, child.stderr.read()))
                    assert time.monotonic() < deadline, binary
                    time.sleep(.01)
                if action is None:
                    return "started"
                env = json.loads(ready.read_text())["environment"]
                return action(env["FIREBASE_STORAGE_EMULATOR_HOST"])
            finally:
                child.stdin.close()
                try:
                    child.wait(8)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(8)
                if ready.exists() or action is not None:
                    assert child.returncode == 0, (binary, child.stderr.read())


def invalid_cases():
    for invalid in (None, [], [42], {}, {"rules": "allow.rules", "target": "assets"}, [{"rules": "allow.rules"}],
                    [dict(TARGETS[0], bucket="primary.bucket")], [dict(TARGETS[0], target="")],
                    [dict(TARGETS[0], rules="invalid.rules")], [dict(TARGETS[0], rules="missing")], [TARGETS[0]] * 2,
                    [{"target": f"t{i}", "rules": "deny.rules"} for i in range(65)]):
        yield invalid, MAPPING
    for invalid in (None, {}, {"assets": ["a"]}, dict(MAPPING, assets=[]), dict(MAPPING, assets="primary.bucket"),
                    dict(MAPPING, assets=[1]), dict(MAPPING, assets=[""]), dict(MAPPING, assets=["Uppercase"]),
                    dict(MAPPING, assets=["x" * 223]), dict(MAPPING, assets=["a", "a"]),
                    dict(MAPPING, assets=["denied.bucket"]), dict(MAPPING, assets=[f"b{i}" for i in range(1024)])):
        yield TARGETS, invalid


def observations(binary, reference, rows, quick):
    results = {}
    for profile, style in sorted({(r["Profile"], r["Config"]) for r in rows}):
        if quick and style != "targets":
            continue
        selected = [r for r in rows if (r["Profile"], r["Config"]) == (profile, style)]
        storage = {"rules": "allow.rules"} if style == "global" else TARGETS
        names = []
        for case in selected:
            key = case["Bucket"]
            name = "assets" if key == "target" else key + ".bucket"
            names.append(name)

        def probe(host):
            return ([exercise(host, name, row) for name, row in zip(names, selected)],
                    replace_rules(host) if style == "targets" else None)

        results[profile, style] = run(binary, reference, profile, style, storage, MAPPING, probe)
    if not quick:
        rng = random.Random(46)
        names = sorted({f"bucket-{x}" for x in rng.sample(range(10**8), 1022)} | {"a", "z" * 222})
        targets = [{"target": f"t{i}", "rules": "allow.rules" if i % 2 else "deny.rules"} for i in range(64)]
        mapping = {f"t{i}": names[i::64] for i in range(64)}
        results["boundary", "full"] = run(binary, reference, "emulator", "targets", targets, mapping,
            lambda host: [(bucket(host, names[i])[0], anonymous_upload(host, names[i]))
                          for i in (0, 1, 63, 64, 1022, 1023)])
        results["invalid", "targets"] = run(binary, reference, "emulator", "targets",
            targets + [{"target": "extra", "rules": "allow.rules"}], dict(mapping, extra=["extra"]))
    for i, (storage, mapping) in enumerate(invalid_cases()):
        results["invalid", i] = run(binary, reference, "strict", "targets", storage, mapping)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path, nargs="?")
    parser.add_argument("--quick", action="store_true")
    args = parser.parse_args()
    with TABLE.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    expected = observations(args.reference.resolve(), True, rows, args.quick) if args.reference else None
    actual = observations(args.native.resolve(), False, rows, args.quick)
    if expected is not None:
        differences = [(k, expected[k], value) for k, value in actual.items() if expected[k] != value]
        assert not differences, (len(differences), differences[:2])
    for (profile, style), result in actual.items():
        if profile == "boundary":
            assert result == [(200, 403), (200, 200), (200, 200), (200, 403), (200, 403), (200, 200)], result
            continue
        if profile == "invalid":
            assert result == "rejected", (style, result)
            continue
        values, transitions = result
        if transitions is not None:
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
    print(f"{sum(len(v[0]) for k, v in actual.items() if k[0] in ('strict', 'emulator'))} bucket cases and "
          f"{sum(k[0] == 'invalid' for k in actual)} startup refusals passed")


if __name__ == "__main__":
    main()
