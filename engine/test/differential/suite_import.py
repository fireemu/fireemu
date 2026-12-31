"""Restore an exit snapshot through every nonempty selection of the four data services."""

from contextlib import contextmanager
import csv
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from cli_auth_file_roundtrip import ACCOUNT, HEADERS, PROJECT, ROOT, ROUTE


@contextmanager
def daemon(binary, root, services, *flags, refused=False):
    ready = root / "ready"
    args = [binary, "up", "--project", PROJECT, "--only", ",".join(services), "--owner-stdin",
            "--ready-file", ready, "--config", "settings.json", "--hub-port", "0", "--logging-port", "0",
            "--http-port", "0", "--storage-port", "0", "--firestore-port", "0", "--database-port", "0", *flags]
    with subprocess.Popen(args, cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          env=dict(os.environ, TMPDIR=str(root))) as proc:
        try:
            deadline = time.monotonic() + 10
            while not ready.exists() and proc.poll() is None and time.monotonic() < deadline:
                time.sleep(.02)
            if refused:
                if proc.poll() not in (1, 2) or ready.exists():
                    raise AssertionError("Expected exit status 1 or 2 without a ready file")
                yield None
                return
            if not ready.exists():
                raise AssertionError(proc.communicate(timeout=5))
            env = json.loads(ready.read_text())["environment"]

            def call(name, method, path, body=None, expected=200):
                key = name.upper() + "_EMULATOR_HOST"
                conn = http.client.HTTPConnection(env[key if name == "firestore" else "FIREBASE_" + key], timeout=5)
                try:
                    conn.request(method, path, body, HEADERS)
                    response = conn.getresponse()
                    data = response.read()
                    assert response.status == expected, (name, response.status, data)
                    return data
                finally:
                    conn.close()

            yield call
        finally:
            output = proc.communicate(timeout=10)[0]
        if proc.returncode != 0 or ready.exists():
            raise AssertionError(output)


def macos_acl(binary, root):
    parent = root / "acl"
    parent.mkdir()
    subprocess.run(["chmod", "+a", "everyone allow add_file", parent], check=True)
    result = subprocess.run([binary, "up", "--project", PROJECT, "--only", "auth", "--owner-stdin",
                             "--export-on-exit", "acl/refused"], cwd=root, input=b"", capture_output=True, timeout=10)
    assert result.returncode != 0 and (b"unsupported export destination" in result.stderr or b"extended ACL entry" in result.stderr), result
    assert not (parent / "refused").exists()
    subprocess.run(["chmod", "-N", parent], check=True)
    subprocess.run(["chmod", "+a", "everyone deny delete,directory_inherit,only_inherit", parent], check=True)
    try:
        with daemon(binary, root, ["auth"], "--export-on-exit", "acl/new/snapshot"):
            pass
        for path in (parent / "new", parent / "new/snapshot"):
            assert "deny delete" not in subprocess.check_output(["ls", "-lde", path], text=True)
    finally:
        subprocess.run(["chmod", "-RN", parent], check=True)


def storage_snapshot(binary, root):
    config = {"schemaVersion": 1, "profile": "strict", "appCheck": {"enabled": False},
              "storage": {"buckets": ["declared-bucket"]}}
    (root / "settings.json").write_text(json.dumps(config))
    declared = "/storage/v1/b/declared-bucket"
    bucket = f"/storage/v1/b/{PROJECT}.appspot.com"
    holds = ("temporaryHold", "eventBasedHold")
    cases = {}
    with daemon(binary, root, ["storage"], "--export-on-exit", "holds") as call:
        for temporary in (None, False, True):
            for event in (None, False, True):
                name = f"object{len(cases)}"
                values = {k: v for k, v in zip(holds, (temporary, event)) if v is not None}
                cases[name] = values
                call("storage", "POST", "/upload" + bucket + "/o?uploadType=media&name=" + name, b"x")
                if values:
                    call("storage", "PATCH", bucket + "/o/" + name, json.dumps(values))
        patch = {"storageClass": "COLDLINE", "defaultEventBasedHold": True,
                 "website": {"mainPageSuffix": "index.html"},
                 "lifecycle": {"rule": [{"action": {"type": "Delete"}, "condition": {"age": 30}}]},
                 "retentionPolicy": {"retentionPeriod": "600"},
                 "softDeletePolicy": {"retentionDurationSeconds": "1209600"}}
        call("storage", "PATCH", bucket, json.dumps(patch))
        call("storage", "PATCH", declared, '{"storageClass":"NEARLINE","softDeletePolicy":{"retentionDurationSeconds":"0"}}')
        before = json.loads(call("storage", "GET", bucket))
    directory = root / "holds/storage_export"
    path = directory / "buckets.json"
    archive = json.loads(path.read_text())
    saved = next(b for b in archive["buckets"] if b["id"] == PROJECT + ".appspot.com")
    objects = [json.loads(file.read_text()) for file in (directory / "metadata").glob("*.json")]
    assert {obj["name"]: {k: obj[k] for k in holds if k in obj} for obj in objects} == cases
    with daemon(binary, root, ["storage"], "--import", "holds") as call:
        empty = json.loads(call("storage", "GET", declared))
        assert empty["storageClass"] == "NEARLINE" and empty["softDeletePolicy"]["retentionDurationSeconds"] == "0"
        assert empty["defaultEventBasedHold"] is False
        after = json.loads(call("storage", "GET", bucket))
        for key in [*patch, "timeCreated", "updated"]:
            assert saved[key] == before[key] == after[key], (key, saved, before, after)
        fresh = call("storage", "POST", "/upload" + bucket + "/o?uploadType=media&name=fresh", b"x")
        assert json.loads(fresh)["eventBasedHold"] is True
        for name, values in cases.items():
            obj = bucket + "/o/" + name
            meta = json.loads(call("storage", "GET", obj))
            assert {k: meta[k] for k in holds if k in meta} == values, (name, meta)
            if any(values.values()):
                call("storage", "DELETE", obj, expected=403)
                call("storage", "PATCH", obj, json.dumps(dict.fromkeys(holds, False)))
            call("storage", "DELETE", obj, expected=204)
    website = "index.html"
    for depth in range(2, 66):
        website = {"nested": website}
        if depth < 63:
            continue
        saved["website"] = website
        path.write_text(json.dumps(archive))
        with daemon(binary, root, ["storage"], "--import", "holds", "--export-on-exit", f"depth{depth}",
                    refused=depth > 64) as call:
            if call:
                assert json.loads(call("storage", "GET", bucket))["website"] == website
        if depth <= 64:
            exported = json.loads((root / f"depth{depth}/storage_export/buckets.json").read_text())
            assert next(b for b in exported["buckets"] if b["id"] == saved["id"])["website"] == website
    saved["website"] = patch["website"]
    saved["storageClass"] = "BOGUS"
    path.write_text(json.dumps(archive))
    with daemon(binary, root, ["storage"], "--import", "holds", refused=True):
        pass
    old = [{"id": saved["id"], "uniformBucketLevelAccess": True},
           {"id": "declared-bucket", "uniformBucketLevelAccess": False}]
    path.write_text(json.dumps({"buckets": old}))
    with daemon(binary, root, ["storage"], "--import", "holds", "--export-on-exit", "legacy") as call:
        legacy = json.loads(call("storage", "GET", bucket))
        assert legacy["iamConfiguration"]["uniformBucketLevelAccess"]["enabled"] is True
        assert legacy["storageClass"] == "STANDARD"
    exported = json.loads((root / "legacy/storage_export/buckets.json").read_text())
    assert sorted(exported["buckets"], key=lambda b: b["id"]) == sorted(old, key=lambda b: b["id"])


def run(binary):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        storage_snapshot(binary, root)
        (root / "settings.json").write_text('{"schemaVersion":1,"appCheck":{"enabled":false}}')
        if sys.platform == "darwin":
            macos_acl(binary, root)
        doc = f"/v1/projects/{PROJECT}/databases/(default)/documents/items/one"
        named = doc.replace("(default)", "other")
        ttl = f"/v1/projects/{PROJECT}/databases/other/collectionGroups/logs/fields/end?updateMask=ttlConfig"
        bucket = f"/storage/v1/b/{PROJECT}.appspot.com/o"
        # Another project's default buckets, which uploads accept, and an object over 16 MiB.
        others = [f"/storage/v1/b/other-proj.{suffix}/o" for suffix in ("appspot.com", "firebasestorage.app")]
        large = bytes(range(256)) * (17 * 4096)
        item = f"/item.json?ns={PROJECT}"
        auth_config = f"/emulator/v1/projects/{PROJECT}/config"
        with daemon(binary, root, ["auth", "firestore", "storage", "database"], "--export-on-exit", "snapshot") as call:
            privacy = "enableImprovedEmailPrivacy"
            original = json.loads(call("auth", "GET", auth_config))["emailPrivacyConfig"][privacy]
            call("auth", "PATCH", auth_config, json.dumps({"emailPrivacyConfig": {privacy: not original}}))
            call("auth", "POST", ROUTE + ":batchCreate", json.dumps({"users": [ACCOUNT]}))
            call("auth", "POST", f"/identitytoolkit.googleapis.com/v2/projects/{PROJECT}/tenants",
                 json.dumps({"displayName": "example-org"}))
            call("auth", "POST", "/identitytoolkit.googleapis.com/v1/accounts:sendOobCode?key=fake-api-key",
                 json.dumps({"requestType": "VERIFY_EMAIL", "email": ACCOUNT["email"], "returnOobLink": True}))
            call("firestore", "PATCH", doc, '{"fields":{"value":{"integerValue":"42"}}}')
            call("firestore", "POST", f"/v1/projects/{PROJECT}/databases?databaseId=other",
                 '{"locationId":"nam5","type":"FIRESTORE_NATIVE"}')
            call("firestore", "PATCH", named, '{"fields":{"value":{"integerValue":"44"}}}')
            call("firestore", "PATCH", ttl, '{"ttlConfig":{"expirationOffset":"60s"}}')
            call("storage", "POST", "/upload" + bucket + "?uploadType=media&name=sample", b"binary\0data")
            call("storage", "PATCH", bucket + "/sample", '{"metadata":{"key":"value"},"contentType":"text/plain"}')
            for other in others:
                call("storage", "POST", "/upload" + other + "?uploadType=media&name=foreign", other.encode())
            call("storage", "POST", "/upload" + bucket + "?uploadType=media&name=large", large)
            call("database", "PUT", item, "43")
            call("database", "PUT", item + "-default-rtdb", "45")
        with (ROOT / "verification/pict/suite_import.tsv").open() as table:
            for row in csv.DictReader(table, delimiter="\t"):
                enabled = [name for name in row if row[name] == "yes"]
                extra = ["--export-on-exit", "restored"] if len(enabled) == 4 else []
                with daemon(binary, root, enabled, "--import", "snapshot", *extra) as call:
                    if "auth" in enabled:
                        assert json.loads(call("auth", "GET", auth_config))["emailPrivacyConfig"][privacy] != original
                        users = call("auth", "POST", ROUTE + ":lookup", json.dumps({"localId": [ACCOUNT["localId"]]}))
                        assert json.loads(users)["users"][0]["email"] == ACCOUNT["email"]
                    if "firestore" in enabled:
                        assert json.loads(call("firestore", "GET", doc))["fields"]["value"]["integerValue"] == "42"
                        assert json.loads(call("firestore", "GET", named))["fields"]["value"]["integerValue"] == "44"
                    if "storage" in enabled:
                        meta = json.loads(call("storage", "GET", bucket + "/sample"))
                        assert meta["contentType"] == "text/plain" and meta["metadata"]["key"] == "value"
                        assert call("storage", "GET", bucket + "/sample?alt=media") == b"binary\0data"
                        for other in others:
                            assert call("storage", "GET", other + "/foreign?alt=media") == other.encode()
                        assert call("storage", "GET", bucket + "/large?alt=media") == large
                    if "database" in enabled:
                        assert json.loads(call("database", "GET", item)) == 43
                        assert json.loads(call("database", "GET", item + "-default-rtdb")) == 45

        fields = "fireemu-firestore-field-config.json"
        assert json.loads((root / "restored" / fields).read_text()) == json.loads((root / "snapshot" / fields).read_text())

        blob = next((root / "snapshot/storage_export/blobs").iterdir())
        blob.write_bytes(b"short")
        with daemon(binary, root, ["auth", "storage"], "--import", "snapshot", refused=True):
            pass
        with daemon(binary, root, ["auth"], "--import", "snapshot") as call:
            users = call("auth", "POST", ROUTE + ":lookup", json.dumps({"localId": [ACCOUNT["localId"]]}))
            assert json.loads(users)["users"][0]["email"] == ACCOUNT["email"]
        manifest = root / "snapshot/firebase-export-metadata.json"
        manifest.write_text('{"version":"1","storage":{"path":"../snapshot/storage_export"}}')
        with daemon(binary, root, ["storage"], "--import", "snapshot", refused=True):
            pass
        manifest.write_text('{"version":"1","database":{"path":"database_export"}}')
        with daemon(binary, root, ["firestore", "database"], "--import", "snapshot") as call:
            assert json.loads(call("database", "GET", item)) == 43


if __name__ == "__main__":
    for executable in sys.argv[1:]:
        run(Path(executable).resolve())
