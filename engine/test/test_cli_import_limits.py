"""Check that --import names the limit it refuses an export for, and --export-on-exit what it leaves out."""

from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

PROJECT = "demo-limits"
BUCKET = f"{PROJECT}.appspot.com"
HEADERS = {"Content-Type": "application/json", "Authorization": "Bearer owner"}
OBJECTS = 10001
MIB = 1024 * 1024


@contextmanager
def daemon(cli, root, services, *flags):
    """Run the suite, and yield a client and a list that receives the output once it has stopped."""
    ready, output = root / "ready", []
    args = [cli, "up", "--profile", "emulator", "--project", PROJECT, "--only", services, "--owner-stdin", "--ready-file", ready,
            "--hub-port", "0", "--logging-port", "0", "--http-port", "0", "--storage-port", "0", *flags]
    with subprocess.Popen(args, cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          env=dict(os.environ, TMPDIR=str(root))) as proc:
        try:
            deadline = time.monotonic() + 60
            while not ready.exists() and proc.poll() is None and time.monotonic() < deadline:
                time.sleep(.02)
            env = json.loads(ready.read_text())["environment"] if ready.exists() else None

            def call(name, method, path, body=None, headers=None, header=None):
                conn = http.client.HTTPConnection(env[f"FIREBASE_{name}_EMULATOR_HOST"], timeout=30)
                try:
                    conn.request(method, path, json.dumps(body) if isinstance(body, dict) else body, dict(HEADERS, **(headers or {})))
                    response = conn.getresponse()
                    data = response.read()
                    assert response.status == 200, (method, path, response.status, data)
                    return response.headers[header] if header else data
                finally:
                    conn.close()

            yield (call if env else None), output
        finally:
            output.append(proc.communicate(timeout=60)[0].decode())
    assert (proc.returncode == 0) == (env is not None), (proc.returncode, output)


def refused(cli, root, services, snapshot, message):
    with daemon(cli, root, services, "--import", snapshot) as (call, output):
        assert call is None, f"{snapshot} was imported"
    line = f"error: --import {snapshot}: {message}"
    assert line in output[0].splitlines(), (line, output[0])
    assert "cannot restore" not in output[0] and "cannot read export" not in output[0], output[0]


def sparse(path, size):
    with path.open("wb") as file:
        file.truncate(size)


def run(cli, root):
    media = f"/upload/storage/v1/b/{BUCKET}/o?uploadType=media&name="
    objects = f"/storage/v1/b/{BUCKET}/o"
    account = {"localId": "ordinary-account", "email": "ordinary@example.test"}
    accounts = f"/identitytoolkit.googleapis.com/v1/projects/{PROJECT}/accounts"

    # A clean export warns about nothing.
    with daemon(cli, root, "auth,storage", "--export-on-exit", "small") as (call, output):
        call("AUTH", "POST", accounts + ":batchCreate", {"users": [account]})
        call("STORAGE", "POST", media + "sample", b"body")
        call("STORAGE", "POST", objects + "/joined/compose", {"sourceObjects": [{"name": "sample"}] * 32})
        call("STORAGE", "POST", objects + "/base/compose", {"sourceObjects": [{"name": "joined"}] * 32})
        call("STORAGE", "POST", objects + "/extended/compose", {"sourceObjects": [{"name": "base"}, {"name": "sample"}]})
        cold = f"/{BUCKET}/cold"
        started = call("STORAGE", "POST", cold + "?uploads", headers={"x-goog-storage-class": "COLDLINE"}).decode()
        upload = re.search("<UploadId>(.+)</UploadId>", started)[1]
        etag = call("STORAGE", "PUT", f"{cold}?partNumber=1&uploadId={upload}", b"body", header="ETag")
        call("STORAGE", "POST", f"{cold}?uploadId={upload}", "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber>"
             f"<ETag>{etag}</ETag></Part></CompleteMultipartUpload>")
        assert json.loads(call("STORAGE", "GET", objects + "/cold"))["storageClass"] == "COLDLINE"
    assert "warning:" not in output[0], output[0]

    # The storage class survives a round trip, and what an export leaves out is named at exit.
    with daemon(cli, root, "auth,storage", "--import", "small", "--export-on-exit", "again") as (call, output):
        assert json.loads(call("STORAGE", "GET", objects + "/cold"))["storageClass"] == "COLDLINE"
        assert json.loads(call("STORAGE", "GET", objects + "/sample"))["storageClass"] == "STANDARD"
        assert json.loads(call("STORAGE", "GET", objects + "/extended"))["componentCount"] == 1025
        joined = json.loads(call("STORAGE", "GET", objects + "/joined"))
        assert joined["componentCount"] == 32 and "md5Hash" not in joined
        full = json.loads(call("STORAGE", "POST", objects + "/full/compose", {"sourceObjects": [{"name": "joined"}] * 32}))
        assert full["componentCount"] == 1024 and "md5Hash" not in full
        call("STORAGE", "PATCH", f"/storage/v1/b/{BUCKET}", {"versioning": {"enabled": True}})
        call("STORAGE", "POST", media + "sample", b"newer")
        call("AUTH", "POST", f"/identitytoolkit.googleapis.com/v2/projects/{PROJECT}/oauthIdpConfigs?oauthIdpConfigId=oidc.example",
             {"clientId": "client", "issuer": "https://issuer.example.test", "enabled": True})
    warnings = [line for line in output[0].splitlines() if line.startswith("warning: ")]
    assert len(warnings) == 2, output[0]
    assert "omitted 1 noncurrent generation(s), 1 bucket(s) with versioning configuration (" in warnings[0], warnings
    assert "(1 OIDC, 0 SAML, 0 default provider(s))" in warnings[1], warnings

    # More objects than the former fixed cap of 10,000.
    many = root / "many"
    shutil.copytree(root / "small", many)
    metadata, blobs = many / "storage_export/metadata", many / "storage_export/blobs"
    model = next(doc for doc in (json.loads(path.read_text()) for path in metadata.iterdir()) if doc["name"] == "sample")
    for i in range(OBJECTS):
        (metadata / f"many-{i}.json").write_text(json.dumps(dict(model, name=f"many/{i}")))
        (blobs / f"many-{i}").write_bytes(b"body")
    with daemon(cli, root, "storage", "--import", "many") as (call, output):
        for i in (0, OBJECTS - 1):
            assert call("STORAGE", "GET", objects + f"/many%2F{i}?alt=media") == b"body"

    # An object over its profile's limit, a section over its cumulative bytes, and an account file over its own limit.
    heavy = root / "heavy"
    shutil.copytree(root / "small", heavy)
    for path in (heavy / "storage_export/metadata").iterdir():
        path.write_text(json.dumps(dict(json.loads(path.read_text()), size=1024 * MIB)))
    only = heavy / "storage_export/metadata/only.json"
    for path in only.parent.iterdir():
        path.rename(only) if not only.exists() else path.unlink()
    refused(cli, root, "storage", "heavy", "storage: the object of metadata/only.json holds 1073741824 bytes, "
            "which exceeds the 268435456 byte object limit")
    sparse(only, 1024 * MIB + 1)
    refused(cli, root, "storage", "heavy", "storage: the section exceeds the 1073741824 byte cumulative import limit")
    crowded = root / "crowded"
    shutil.copytree(root / "small", crowded)
    sparse(next(crowded.rglob("accounts.json")), 64 * MIB + 1)
    refused(cli, root, "auth", "crowded", "accounts.json exceeds the 67108864 byte per-file import limit")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        run(Path(sys.argv[1]).resolve(), Path(directory))
