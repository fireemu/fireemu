"""Compare the Hub's configuration, discovery, control routes and locator lifetime."""

import csv
import errno
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

from cli_auth_file_roundtrip import running
from config_show_functions import RUNNER, config_row, http_function

from fixed_ports import bind_fixed

TABLE = Path(__file__).resolve().parents[2] / "verification/pict/daemon_hub.tsv"
PROJECT = "demo-hub-test"
KEY = "FIREBASE_EMULATOR_HUB"


def config_cases(binaries):
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        for daemon, hub in [(None, None), (0, None), (65535, None), (4321, {"port": 4422}),
                            (None, {"host": "::1", "port": 0}), (None, {"host": "localhost"})]:
            cfg = {"schemaVersion": 1}
            if daemon is not None:
                cfg["daemon"] = {"hubPort": daemon}
            if hub is not None:
                cfg["firebaseJson"] = "firebase.json"
                (root / "firebase.json").write_text(json.dumps({"emulators": {"hub": hub}}))
            (root / "settings.json").write_text(json.dumps(cfg))
            left, right = [config_row(binary, root, "daemon.hubPort") for binary in binaries]
            assert left == right, (left, right)


def exercise(binary, reference, mode, ui, origin, port):
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        ready = root / "ready.json"
        locator = root / f"hub-{PROJECT}.json"
        if mode == "live":
            locator.write_text(json.dumps({"pid": os.getpid()}))
            locator.chmod(0o600)
        if mode in ("empty", "corrupt"):
            locator.write_text("{" if mode == "corrupt" else "")
        if mode == "stale":
            locator.write_text('{"pid":2147483647}')
            locator.chmod(0o600)
        functions = mode in ("functions", "strict-bucket")
        cfg = {"schemaVersion": 1, "appCheck": {"enabled": False}}
        selection = "auth" if mode == "export" else "auth,firestore,storage,database,pubsub"
        if mode == "suite":
            cfg["firestore"] = {"indexFile": "indexes.json"}
            (root / "indexes.json").write_text(json.dumps({"indexes": [], "fieldOverrides": [
                {"collectionGroup": "items", "fieldPath": "expires", "ttl": True, "indexes": []}]}))
            selection = "auth,firestore,storage,database,pubsub"
        if functions:
            source = root / "codebase"
            source.mkdir()
            runner = RUNNER
            if mode == "strict-bucket":
                cfg.update(profile="strict", storage={"defaultBucket": "firebasestorage.app"})
                runner = 'import os, pathlib\npathlib.Path("worker.json").write_text(os.environ["FIREBASE_CONFIG"])\n' + RUNNER
            (source / "runner.py").write_text(runner)
            (source / "package.json").write_text('{"name":"fixture"}')
            (source / "discovery.json").write_text(json.dumps({"functions": [http_function("probe")]}))
            cfg["functions"] = {"source": "codebase", "runner": [sys.executable, "runner.py"]}
            selection = "functions,storage" if mode == "strict-bucket" else "functions"
        args = [binary, "up", "--config", "settings.json", "--project", PROJECT, "--only", selection,
                "--owner-stdin", "--ready-file", ready, "--http-port", "0", "--firestore-port", "0",
                "--storage-port", "0", "--database-port", "0", "--pubsub-port", "0",
                "--functions-port", "0", "--tasks-port", "0", "--ui-port", ui]
        args += ["--logging-port", "0"]
        if reference:
            args += ["--eventarc-port", "0"]
        if mode == "firebase":
            cfg.update(firebaseJson="firebase.json", daemon={"hubPort": 0})
            (root / "firebase.json").write_text(json.dumps({"emulators": {"hub": {"host": "::1", "port": port}}}))
        elif mode == "daemon":
            cfg["daemon"] = {"hubPort": port}
        elif mode not in ("default", "busy"):
            args += ["--hub-port", "0", "--hub-port", {"explicit": str(port), "conflict": "4400",
                                                       "disabled": "0"}.get(mode, "auto")]
        (root / "settings.json").write_text(json.dumps(cfg))
        log = root / "log"
        with log.open("wb") as output:
            proc = subprocess.Popen(args, cwd=root, stdin=subprocess.PIPE, stdout=output, stderr=output,
                                    env=dict(os.environ, TMPDIR=d))
        try:
            deadline = time.monotonic() + 15
            while not ready.exists() and proc.poll() is None and time.monotonic() < deadline:
                time.sleep(.02)
            if mode == "conflict":
                if proc.poll() != 1 or ready.exists():
                    raise AssertionError(log.read_text())
                diagnostic = log.read_text()
                assert "127.0.0.1:4400" in diagnostic and os.strerror(errno.EADDRINUSE) in diagnostic, diagnostic
                return "conflict"
            if not ready.exists():
                raise AssertionError(log.read_text())
            info = json.loads(ready.read_text())
            addr = info["environment"].get(KEY)
            if mode in ("disabled", "busy") or (mode == "default" and not addr):
                assert addr is None and not locator.exists()
                return "disabled"
            assert addr and locator.is_file()
            endpoint = urlsplit("http://" + addr)
            assert endpoint.hostname == ("::1" if mode == "firebase" else "127.0.0.1")
            assert endpoint.port
            if mode == "default":
                assert endpoint.port == 4400
            elif mode in ("firebase", "explicit", "daemon"):
                assert endpoint.port == port
            private = json.loads(locator.read_text())
            if mode == "live":
                assert private == {"pid": os.getpid()}
                return "live"
            assert private["pid"] == proc.pid and private["origins"] == ["http://" + addr]
            assert private["fireemuControlToken"] == info["controlToken"]
            assert private["fireemuControlUrl"] == info["controlUrl"]
            assert private["fireemuEnvironment"] == info["environment"]
            assert private["fireemuEnvironment"][KEY] == addr
            assert locator.stat().st_mode & 0o077 == 0
            token = {"Authorization": "Bearer " + info["controlToken"]}

            def call(method, path, headers=None, body=None):
                conn = http.client.HTTPConnection(endpoint.hostname, endpoint.port, timeout=5)
                try:
                    conn.request(method, path, body, headers or {})
                    response = conn.getresponse()
                    data = response.read()
                    return response.status, json.loads(data) if data else None
                finally:
                    conn.close()

            if mode == "strict-bucket":
                expected = PROJECT + ".firebasestorage.app"
                assert json.loads((source / "worker.json").read_text())["storageBucket"] == expected
                assert call("POST", "/_admin/export", token, '{"path":"snapshot"}')[0] == 200
                buckets = json.loads((root / "snapshot/storage_export/buckets.json").read_text())["buckets"]
                assert [bucket["id"] for bucket in buckets] == [expected]
            status, public = call("GET", "/")
            assert status == 200 and public == {"version": private["version"], "pid": proc.pid,
                "origins": ["http://" + addr], "host": endpoint.hostname, "port": endpoint.port}
            status, entries = call("GET", "/emulators")
            assert status == 200 and entries["hub"]["port"] == endpoint.port
            for name, item in entries.items():
                host, number = item["host"], item["port"]
                assert 0 < number <= 65535 and item == {"name": name, "host": host, "port": number, "pid": proc.pid,
                    "listen": [{"address": host, "family": "IPv6" if ":" in host else "IPv4", "port": number}]}
            results = [sorted((name, item["host"]) for name, item in entries.items())]
            headers = {"local": {"Origin": "http://localhost:5000"}, "foreign": {"Origin": "https://example.org"},
                       "absent": {}}[origin]
            results.append(call("GET", "/missing", headers))
            results.append(call("GET", "/emulators", {"Origin": "null"}))
            results.append(call("GET", "/", {"Host": "example.org"}))
            for action in ("disable", "enable"):
                path = f"/functions/{action}BackgroundTriggers"
                results.append(call("PUT", path, headers))
                reply = call("PUT", path, token)
                if functions:
                    assert reply == (200, {"enabled": action == "enable"})
                results.append(reply)
            preflight = {"Origin": "http://localhost:5000", "Access-Control-Request-Method": "PUT",
                         "Access-Control-Request-Headers": "Authorization, Content-Type"}
            results.append(call("OPTIONS", path, preflight))
            results.append(call("PUT", path, dict(token, Origin="http://localhost", **{"Sec-Fetch-Site": "cross-site"})))
            if mode == "suite":
                def seed(name, method, path, body, expected=200):
                    item = entries[name]
                    conn = http.client.HTTPConnection(item["host"], item["port"], timeout=5)
                    try:
                        conn.request(method, path, body, {"Authorization": "Bearer owner", "Content-Type": "application/json"})
                        response = conn.getresponse()
                        assert response.status == expected, (name, response.status, response.read())
                    finally:
                        conn.close()

                seed("storage", "PATCH", f"/storage/v1/b/{PROJECT}.appspot.com",
                     b'{"versioning":{"enabled":true},"iamConfiguration":{"uniformBucketLevelAccess":{"enabled":true}}}')
                seed("storage", "POST", f"/upload/storage/v1/b/{PROJECT}.appspot.com/o?uploadType=media&name=sample", b"old")
                seed("storage", "POST", f"/upload/storage/v1/b/{PROJECT}.appspot.com/o?uploadType=media&name=sample", b"content")
                seed("database", "PUT", f"/item.json?ns={PROJECT}", b"42")
                seed("firestore", "PATCH", f"/v1/projects/{PROJECT}/databases/(default)/documents/items/one",
                     b'{"fields":{"value":{"integerValue":"42"}}}')
                seed("firestore", "POST", f"/v1/projects/{PROJECT}/databases?databaseId=other",
                     b'{"locationId":"nam5","type":"FIRESTORE_NATIVE"}')
                seed("firestore", "POST", f"/v1/projects/{PROJECT}/databases?databaseId=emptydb",
                     b'{"locationId":"nam5","type":"FIRESTORE_NATIVE"}')
                seed("firestore", "PATCH", f"/v1/projects/{PROJECT}/databases/(default)/collectionGroups/logs/fields/end?updateMask=ttlConfig",
                     b'{"ttlConfig":{}}')
                seed("firestore", "PATCH", f"/v1/projects/{PROJECT}/databases/other/documents/items/two",
                     b'{"fields":{"value":{"integerValue":"43"}}}')
                (root / "suite").mkdir(mode=0o700)
                result = call("POST", "/_admin/export", token, '{"path":"suite"}')
                assert result[0] == 200, result
                results.append(result)
                directory = root / "suite"
                results.append(json.loads((directory / "firebase-export-metadata.json").read_text()))
                databases = results[-1]["fireemu"]["firestoreDatabases"]
                assert [entry["database"] for entry in databases] == ["emptydb", "other"]
                assert (directory / databases[0]["metadata_file"]).is_file()
                assert (directory / databases[0]["path"] / "all_namespaces/all_kinds/output-0").read_bytes() == b""
                assert (directory / "firestore_export/all_namespaces/all_kinds/output-0").stat().st_size > 0
                output_size = (directory / "firestore_export/all_namespaces/all_kinds/output-0").stat().st_size
                overall_raw = (directory / "firestore_export/firestore_export.overall_export_metadata").read_bytes()
                pos, recs = 0, []
                while pos < len(overall_raw):
                    rlen = int.from_bytes(overall_raw[pos + 4:pos + 6], "little")
                    recs.append(overall_raw[pos + 7:pos + 7 + rlen])
                    pos += 7 + rlen
                assert len(recs) == 2 and recs[0] == b"\x33", (len(recs), recs[:1])
                rec_body = recs[1]

                def read_varint(buf, pos):
                    val = 0
                    shift = 0
                    while True:
                        b = buf[pos]
                        pos += 1
                        val |= (b & 0x7F) << shift
                        if not (b & 0x80):
                            return val, pos
                        shift += 7

                def field_varint(buf, target):
                    pos = 0
                    while pos < len(buf):
                        tag, pos = read_varint(buf, pos)
                        num, wire = tag >> 3, tag & 7
                        if wire == 0:
                            val, pos = read_varint(buf, pos)
                            if num == target:
                                return val
                        elif wire == 2:
                            ln, pos = read_varint(buf, pos)
                            sub = buf[pos:pos + ln]
                            pos += ln
                            if num == target:
                                return sub
                        else:
                            raise AssertionError(f"unexpected wire type {wire}")
                    raise AssertionError(f"field {target} missing")

                oentry = field_varint(rec_body, 1)
                assert field_varint(oentry, 4) == output_size, (field_varint(oentry, 4), output_size)
                assert [f.read_bytes() for f in (directory / "storage_export/blobs").iterdir()] == [b"content"]
                assert json.loads((directory / f"database_export/{PROJECT}.json").read_text()) == {"item": 42}
                assert result[1]["storageOmitted"]["noncurrentGenerations"] == 1 and result[1]["warnings"]
                # The frozen Rust exporter predates the IaC fields covered by suite_import.py.
                manifest = json.loads((directory / "storage_export/buckets.json").read_text())
                manifest["buckets"] = [{key: b[key] for key in ("id", "uniformBucketLevelAccess")}
                                       for b in manifest["buckets"]]
                results.append(manifest)
                results.append(json.loads((directory / "fireemu-firestore-field-config.json").read_text()))
                named = (directory / "firestore_export_other/all_namespaces/all_kinds/output-0").read_bytes()
                assert b"dev~" + PROJECT.encode() in named and b"two" in named and b"other" not in named
                seed("firestore", "PATCH", f"/v1/projects/{PROJECT}/databases/other/collectionGroups/logs/fields/end?updateMask=ttlConfig",
                     b'{"ttlConfig":{"expirationOffset":"60s"}}')
                fields = f"/v1/projects/{PROJECT}/databases/(default)/collectionGroups/logs/fields"
                seed("firestore", "PATCH", fields + "/end?updateMask=ttlConfig", b'{"ttlConfig":null}')
                seed("firestore", "PATCH", fields + "/__name__?updateMask=ttlConfig", b'{"ttlConfig":{}}', 400)
                seed("database", "PUT", f"/item.json?ns={PROJECT}", b"43")
                (directory / "keep").mkdir()
                (directory / "keep/file").write_text("mine")
                second = call("POST", "/_admin/export", token, '{"path":"suite"}')
                assert second == result, second
                policies = json.loads((directory / "fireemu-firestore-field-config.json").read_text())
                assert policies["version"] == 2
                assert all(field["field"] != "end" for db in policies["databases"] if db["database"] == "(default)"
                           for field in db["ttlFields"])
                results.append(policies)
                assert (directory / "keep/file").read_text() == "mine"
                assert json.loads((directory / f"database_export/{PROJECT}.json").read_text()) == {"item": 43}
            if mode == "export":
                (root / "file").write_text("preserved")
                (root / "link").symlink_to(root / "file")
                for body in ('{"path":"file"}', '{"path":"link"}', "", "{", "{}", '{"path":false}', '{"path":""}', '{"path":"/"}', "x" * 65537):
                    results.append(call("POST", "/_admin/export", token, body))
                results.append(call("POST", "/_admin/export", {}, "{}"))
                results.append(call("POST", "/_admin/export", dict(token, Origin="http://localhost"), "{}"))
                results.append(call("POST", "/_admin/export", token, '{"path":"out"}'))
                assert (root / "out/firebase-export-metadata.json").is_file()
                (root / "out/keep").write_text("mine")
                if not reference:
                    (root / "out/storage_export").write_text("user data")
                boundary = '{"path":"out"}'.ljust(65536)
                reply = call("POST", "/_admin/export", token, boundary)
                assert reply[0] == 200, reply
                assert (root / "out/keep").read_text() == "mine"
                if not reference:
                    assert (root / "out/storage_export").read_text() == "user data"
                    long_path = "x" * 6000
                    failure = call("POST", "/_admin/export", token, json.dumps({"path": long_path}))
                    assert failure[0] == 500 and long_path + ": cannot prepare" in failure[1]["message"]
                (root / "private").mkdir()
                (root / "alias").symlink_to("private")
                assert call("POST", "/_admin/export", token, '{"path":"alias/ok"}')[0] == 200
                (root / "dangling").symlink_to("missing")
                assert call("POST", "/_admin/export", token, '{"path":"dangling/refused"}')[0] == 500
                assert not (root / "missing").exists()
                (root / "shared").mkdir()
                (root / "shared/alias").symlink_to("../private")
                (root / "shared").chmod(0o777)
                assert call("POST", "/_admin/export", token, '{"path":"shared/alias/refused"}')[0] == 500
                assert not (root / "private/refused").exists()
                for extra, status in [(token, 413), ({}, 403), (dict(token, Origin="https://example.org"), 403)]:
                    for framing in [{"Content-Length": "65537"}, {"Content-Length": "20000000"}, {"Transfer-Encoding": "chunked"}]:
                        reply = call("POST", "/_admin/export", {**extra, **framing, "Expect": "100-continue"})
                        assert reply[0] == status, reply
                        results.append(reply)
                (root / "out/link").symlink_to(root / "file")
                assert call("POST", "/_admin/export", token, '{"path":"out"}')[0] == 500
                assert (root / "out/link").is_symlink() and (root / "out/keep").read_text() == "mine"
                (root / "out/link").unlink()
                (root / "out").chmod(0o777)
                assert call("POST", "/_admin/export", token, json.dumps({"path": "out/sub"}))[0] == 500
                results.append(call("POST", "/_admin/export", token, json.dumps({"path": "out"}))[0])
                (root / "out").chmod(0o700)
                assert (root / "file").read_text() == "preserved" and (root / "link").is_symlink()
            if mode == "replace":
                replacement = root / "replacement"
                replacement.write_text('{"pid":1}')
                replacement.replace(locator)
            return results
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
            if mode == "live":
                assert json.loads(locator.read_text()) == {"pid": os.getpid()}
            elif mode == "replace":
                assert locator.read_text() == '{"pid":1}'
            else:
                assert not locator.exists(), "locator survived shutdown"


def shared_export_parent(binary):
    for swap in (False, True):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            config = root / "settings.json"
            config.write_text('{"schemaVersion":1}')
            flags = ["--export-on-exit", "out/snapshot", "--hub-port", "auto"]
            snapshot = root / "out/snapshot"
            with running(binary, False, config, flags, None, exit_codes=(1,) if swap else (0,)):
                info = json.loads((root / "ready.json").read_text())
                for path in ("out/other", "out/snapshot"):
                    conn = http.client.HTTPConnection(info["environment"][KEY], timeout=5)
                    try:
                        conn.request("POST", "/_admin/export", json.dumps({"path": path}),
                                     {"Authorization": "Bearer " + info["controlToken"]})
                        assert conn.getresponse().status == 200
                    finally:
                        conn.close()
                published = snapshot.stat()
                if swap:
                    snapshot.parent.rename(root / "original")
                    snapshot.parent.mkdir()
            if swap:
                assert not list(snapshot.parent.iterdir())
                assert (root / "original/snapshot").stat().st_ino == published.st_ino
            else:
                assert snapshot.stat().st_ino != published.st_ino
                assert (root / "out/other").is_dir()


def auth_exit_export(binary):
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        config = root / "settings.json"
        config.write_text('{"schemaVersion":1}')
        flags = ["--export-on-exit", "snapshot", "--hub-port", "auto"]
        for swap in (False, False, True):
            with running(binary, False, config, flags, None, exit_codes=(1,) if swap else (0,)):
                info = json.loads((root / "ready.json").read_text())
                conn = http.client.HTTPConnection(info["environment"][KEY], timeout=5)
                try:
                    conn.request("POST", "/_admin/export", '{"path":"snapshot"}',
                                 {"Authorization": "Bearer " + info["controlToken"]})
                    assert conn.getresponse().status == 200
                finally:
                    conn.close()
                snapshot = root / "snapshot"
                published = snapshot.stat()
                if swap:
                    snapshot.rename(root / "original")
                    snapshot.mkdir()
            if swap:
                assert not list(snapshot.iterdir())
                snapshot.rmdir()
                (root / "original").rename(snapshot)
            else:
                assert published.st_ino != snapshot.stat().st_ino
        flags[-1] = "0"
        with running(binary, False, config, flags, None):
            pass
        user_file = root / "snapshot/storage_export"
        user_file.write_text("preserved")
        with running(binary, False, config, flags, None):
            pass
        assert user_file.read_text() == "preserved"


def invalid_ttl_config(binaries):
    import ttl_cases

    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        (root / "firebase.json").write_text('{"firestore":{"indexes":"indexes.json"}}')
        rows = list(ttl_cases.cases("startup"))
        known = 0
        for fault, document in rows:
            strict = fault.startswith("strict")
            settings = {"schemaVersion": 1, "profile": "strict" if strict else "emulator", "productionExact": strict}
            if strict:
                settings["firebaseJson"] = "firebase.json"
            else:
                settings["firestore"] = {"indexFile": "indexes.json"}
            (root / "settings.json").write_text(json.dumps(settings))
            (root / "indexes.json").write_text(document)
            results = [subprocess.run([binary, "up", "--project", PROJECT, "--config", "settings.json", "--only", "firestore",
                                       "--owner-stdin", "--firestore-port", "0", "--hub-port", "0"], cwd=root,
                                      input=b"", capture_output=True, timeout=10) for binary in binaries]
            native, reference = results
            ttl_cases.check(native.returncode == reference.returncode == 1, (fault, native, reference))
            known += ttl_cases.compare(fault, native.stderr, reference.stderr, "startup")
        print(f"TTL startup: {len(rows)} cases, {known} known differences, 0 unexpected")


def main():
    binaries = [Path(arg).resolve() for arg in sys.argv[1:]]
    config_cases(binaries)
    auth_exit_export(binaries[0])
    shared_export_parent(binaries[0])
    exercise(binaries[0], False, "strict-bucket", "0", "absent", 0)
    invalid_ttl_config(binaries)
    with TABLE.open() as table:
        cases = list(csv.reader(table, delimiter="\t"))[1:]
    for mode, ui, origin in cases + [(name, "0", "absent") for name in ("daemon", "functions", "export", "suite", "stale", "replace", "corrupt", "empty", "live")]:
        with socket.socket() as sock:
            if mode in ("busy", "conflict"):
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    sock.bind(("127.0.0.1", 4400))
                    sock.listen()
                except OSError as exc:
                    if exc.errno != errno.EADDRINUSE:
                        raise
            else:
                bind_fixed(sock)
            if mode == "busy":
                with tempfile.TemporaryDirectory() as d:
                    result = subprocess.run([binaries[0], "exec", "--only", "auth", "--auth-port", "0", "--", "true"],
                                            cwd=d, env=dict(os.environ, FIREBASE_EMULATOR_HUB="old.invalid:4400"),
                                            timeout=15, capture_output=True, text=True)
                    assert result.returncode == 0 and "FIREBASE_EMULATOR_HUB=old.invalid:4400 is inherited" in result.stderr, result
            port = sock.getsockname()[1]
            if mode not in ("busy", "conflict"):
                sock.close()
            left, right = [exercise(binary, bool(index), mode, "0" if ui == "disabled" else ui, origin, port)
                           for index, binary in enumerate(binaries)]
            assert left == right, (mode, ui, origin, left, right)
    print("Hub differential passed")


if __name__ == "__main__":
    main()
