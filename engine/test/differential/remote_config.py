"""Compare Remote Config HTTP and UI transactions with fireemu 0.79.3."""

import csv
import gzip
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from ui_service_selection import wait_ready

ROOT = Path(__file__).resolve().parents[2]
BASE = "/v1/projects/demo-remote/"
ADMIN = "remoteConfig"
FETCH = "namespaces/firebase:fetch"
TEMPLATE = {"conditions": [{"name": "vip", "expression": "app.customSignal['tier'].exactlyMatches(['gold']) && percent <= 100"}],
            "parameters": {"offer": {"defaultValue": {"value": "<basic&"}, "conditionalValues": {"vip": {"value": "premium"}}}}}


def exercise(state, port):
    results = []

    def call(path=ADMIN, method="GET", data=None, match=None, ui=False, encoding="gzip"):
        url = (f"http://127.0.0.1:{port}/ui/api/remoteconfig" if ui else state["controlUrl"].split("/v1", 1)[0].rstrip("/")) + BASE + path
        headers = {"Authorization": "Bearer " + state["controlToken"], "Content-Type": "application/json",
                   "Accept-Encoding": encoding}
        if match:
            headers["If-None-Match" if path == FETCH else "If-Match"] = match
        try:
            res = urlopen(Request(url, None if data is None else json.dumps(data).encode(), headers, method=method), timeout=5)
        except HTTPError as error:
            res = error
        with res:
            tag = res.headers.get("etag")
            body = res.read()
            if res.headers.get("content-encoding") == "gzip":
                body = gzip.decompress(body)
            if "downloadDefaults" not in path or res.status >= 400:
                body = json.loads(body)
            wire = () if ui else tuple(res.headers.get(k) for k in ("content-encoding", "access-control-expose-headers", "content-type"))
            results.append((path, res.status, wire, re.sub(r"etag-fireemu-[a-f0-9]{32}-", "store-", tag or ""), body))
            return tag

    def snapshot(action, data):
        url = state["controlUrl"].split("/v1", 1)[0].rstrip("/") + "/v1/sessions/default/snapshots" + action
        headers = {"Authorization": "Bearer " + state["controlToken"], "Content-Type": "application/json"}
        with urlopen(Request(url, json.dumps(data).encode(), headers), timeout=5) as res:
            assert res.status == 200

    call()
    call(ADMIN + ":downloadDefaults?format=JSON")
    server = "namespaces/firebase-server/"
    call(server + "serverRemoteConfig")
    server_first = call(server + ADMIN, "PUT", TEMPLATE, "*")
    call(server + "serverRemoteConfig")
    call(FETCH, "POST", {})
    call(ADMIN + "?validateOnly=true", "PUT", TEMPLATE, "*")
    first = call(ADMIN, "PUT", TEMPLATE, "*")
    call(encoding="identity")
    call(encoding="*, gzip;q=0")
    call(ADMIN + ":downloadDefaults?format=JSON", encoding="identity")
    for suffix in ("", "?validateOnly=true"):
        for match in (None, "stale", first):
            call(ADMIN + suffix, "PUT", {"parameters": {"flag": {"conditionalValues": []}}}, match)
    snapshot("", {"name": "saved"})
    numeric = dict(TEMPLATE, conditions=[{"name": "vip", "expression": "app.customSignal['age'] >= 5"}])
    call(ADMIN, "PUT", numeric, "*")
    call(server + ADMIN, "PUT", {}, "*")
    for age in (" 5 ", "5", 5):
        call(FETCH, "POST", {"customSignals": {"age": age}})
    snapshot("/saved:restore", {})
    for path, saved_tag in ((ADMIN, first), (server + ADMIN, server_first)):
        restored_tag = call(path)
        assert saved_tag and restored_tag == saved_tag
        call(path + ":listVersions")
    call(ui=True)
    fetch = {"customSignals": {"tier": "gold"}, "appInstanceId": "id"}
    tag = call(FETCH, "POST", fetch)
    call(FETCH, "POST", fetch, tag)
    call(FETCH, "POST", {})
    for fmt in ("XML", "PLIST", "JSON"):
        call(ADMIN + ":downloadDefaults?format=" + fmt)
    call(ADMIN, "PUT", {}, first, True)
    call(FETCH, "POST", {"app_id": "1:123:web:demo"})
    call(ADMIN + ":rollback", "POST", {"versionNumber": "1"})
    call(ADMIN + ":listVersions?startTime=2026-02-01T08:00:00Z&endTime=2026-02-01T08:01:00Z&endVersionNumber=2")
    call(ADMIN + ":listVersions?pageSize=1")
    call(ADMIN + ":listVersions?pageToken=2", ui=True)
    call(ADMIN + "?versionNumber=1")
    call(ADMIN, "PUT", {"parameters": {"1bad": {}}}, "*")
    with (ROOT / "verification/pict/remote-config.tsv").open() as table:
        for row in csv.DictReader(table, delimiter="\t"):
            path = "namespaces/" + row["Namespace"] + "/" + ADMIN
            current = call(path)
            match = {"wildcard": "*", "exact": current, "stale": "stale", "missing": None}[row["Match"]]
            call(path + "?validateOnly=" + row["Validate"], "PUT", TEMPLATE, match)
    return results


def framing(state, _port):
    from http.client import HTTPResponse
    from itertools import product
    from socket import create_connection
    from urllib.parse import urlsplit

    url = urlsplit(state["controlUrl"])
    body = b"{}".ljust(4 * 1024 * 1024)
    namespaces = ("", "namespaces/firebase/", "namespaces/firebase-server/")
    for absolute, namespace, over, validate in product((False, True), namespaces, (0, 1), (False, True)):
        target = BASE + namespace + ADMIN
        if absolute:
            target = f"http://{url.netloc}" + target
        if validate:
            target += "?validateOnly=true"
        leading = "\r\n\r\n" if validate else ""
        head = (f"{leading}PUT {target} HTTP/1.1\r\nHost: {url.netloc}\r\n"
                f"Authorization: Bearer {state['controlToken']}\r\nIf-Match: *\r\n"
                f"Content-Length: {len(body) + over}\r\nConnection: close\r\n\r\n")
        with create_connection((url.hostname, url.port), timeout=10) as sock:
            sock.sendall(head.encode("ascii"))
            # An over-limit Content-Length must be refused before the body arrives.
            if not over:
                sock.sendall(body)
            with HTTPResponse(sock) as response:
                response.begin()
                assert response.status == (413 if over else 200), (target, over, response.status, response.read(512))
    print("24 Remote Config HTTP/1.1 framing cases passed")


INVALID = {
    "zone": "true || dateTime < dateTime('2026-01-01T00:00:00Z', 'Invalid/Zone')",
    "boundary": "true || device.countryin ['JP']",
    "suffix": "!(app.version.>(['1.2.3-beta']))",
    "range": "!(percent('s') between 50 and 10)",
}
BUILD = dict(TEMPLATE, conditions=[{"name": "vip", "expression": "app.build.notContains([123, 456])"}])


def strict_build(state, port):
    base = state["controlUrl"].split("/v1", 1)[0].rstrip("/") + BASE
    headers = {"Authorization": "Bearer " + state["controlToken"], "Content-Type": "application/json", "If-Match": "*"}
    for version in ("1", "2"):
        if version == "2":
            with urlopen(Request(base + ADMIN, json.dumps(BUILD).encode(), headers, method="PUT"), timeout=5) as response:
                assert json.load(response)["version"]["versionNumber"] == version
        for build, expected in ((999, "premium"), (123, "<basic&")):
            with urlopen(Request(base + FETCH, json.dumps({"appBuild": build}).encode(), headers), timeout=5) as response:
                result = json.load(response)
                assert result["entries"] == {"offer": expected} and result["templateVersion"] == version, result


def seeded(state, port, events=None):
    origin = state["controlUrl"].split("/v1", 1)[0].rstrip("/")
    headers = {"Authorization": "Bearer " + state["controlToken"], "Content-Type": "application/json", "If-Match": "*"}

    def call(path, method="GET", body=None):
        data = json.dumps(body).encode() if body is not None else None
        with urlopen(Request(origin + path, data, headers, method=method), timeout=5) as response:
            return json.loads(response.read() or b"{}")

    def deliveries(expected):
        if events is None:
            return
        assert call("/v1/sessions/default:awaitIdle", "POST", {"compact": True, "timeoutSeconds": 4})["idle"]
        assert (len(events.read_text().splitlines()) if events.exists() else 0) == expected

    fields = dict(countryCode="jp", languageCode="ja-JP", appId="demo", appVersion="1.10", appBuild=18446744073709551615, customSignals={"n": 42})
    assert call(BASE + ADMIN)["version"]["versionNumber"] == "1"
    for _ in range(2):
        result = call(BASE + FETCH, "POST", fields)
        assert result["entries"] == {"offer": "premium"} and result["templateVersion"] == "1", result
    assert call(BASE + FETCH, "POST", {})["entries"] == {"offer": "<basic&"}
    deliveries(0)
    assert call(BASE + ADMIN, "PUT", {})["version"]["versionNumber"] == "2"
    deliveries(2)
    call("/v1/sessions/default/reset", "POST", {})
    deliveries(2)
    assert call(BASE + FETCH, "POST", fields)["entries"] == {"offer": "premium"}


def sample(binary, reference, run=exercise, template_path="template.json", functions=False):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        ready, log, config = root / "ready", root / "log", root / "config.json"
        config.write_text(json.dumps({
            "schemaVersion": 1, "appCheck": {"enabled": False},
            "daemon": {"clock": "frozen", "clockStart": "2026-02-01T08:00:00Z"},
            "remoteConfig": {"updateUser": {"email": "test@example.org", "name": "Fixture"}}
        }))
        args = [binary, "up", "--project", "demo-remote", "--config", config, "--owner-stdin",
                "--ready-file", ready, "--ui-port", "auto", "--http-port", "0", "--firestore-port", "0", "--storage-port", "0"]
        if run is strict_build:
            custom = root / "custom-rc.json"
            custom.write_text(json.dumps({"remoteconfig": {"template": "template.json"}}))
            (root / "template.json").write_text(json.dumps(BUILD))
            args[args.index(config)] = custom
            args += ["--profile", "strict", "--only", "auth", "--auth-port", "0"]
        if run is seeded:
            project = root / "project"
            project.mkdir()
            firebase = project / "firebase.json"
            firebase.write_text(json.dumps({"remoteconfig": {"template": template_path}}))
            expression = ("true && !false && device.country in ['US', 'JP'] && device.language == 'ja' && "
                          "app.id == 'demo' && app.version.>(['1.9']) && app.build.==(['18446744073709551615']) && app.customSignal['n'] == 42 && "
                          "dateTime >= dateTime('2026-02-01T08:00:00Z')")
            conditions = [{"name": "audience", "expression": "app.audiences.in(['beta'])"},
                          {"name": "property", "expression": "app.userProperty['role'] == 'test'"},
                          {"name": "invalid", "expression": "!(app.version == '1..2')"},
                          {"name": "control\x1b\n", "expression": "unsupported\r\n\x1b\x00\x7f" + "x" * 512},
                          {"name": "vip", "expression": expression}]
            conditions.extend({"name": name, "expression": expr} for name, expr in INVALID.items())
            template = dict(TEMPLATE, conditions=conditions)
            offer = template["parameters"]["offer"]
            offer = dict(offer, conditionalValues={**offer["conditionalValues"], **{name: {"value": name} for name in INVALID}})
            (project / "template.json").write_text(json.dumps(dict(template, parameters={"offer": offer})))
            sibling = root / "project-copy.json"
            sibling.write_text("{}")
            (project / "escape.json").symlink_to(sibling)
            outside = root / "outside"
            outside.mkdir()
            (outside / "other.json").write_text("{}")
            (project / "other.json").symlink_to(outside / "other.json")
            (project / "directory").mkdir()
            (project / "broken.json").write_text("[")
            (project / "wrong.json").write_text('{"conditions":1}')
            (project / "strict.json").write_text(json.dumps({"conditions": [{"name": "badVersion", "expression": "app.version >= '1'"}]}))
            (project / "linked").symlink_to(project, target_is_directory=True)
            if template_path == "missing.json":
                # A nonstandard filename forces --config discovery by section alone.
                firebase.rename(config)
            else:
                args += ["--firebase-json", firebase]
            if not functions:
                args += ["--only", "auth", "--auth-port", "0"]
            if template_path == "strict.json":
                args += ["--profile", "strict"]
            else:
                args += ["--profile", "emulator"]
            if template_path != "template.json":
                failed = subprocess.run(args, cwd=root, input=b"", capture_output=True, timeout=15)
                assert failed.returncode and b"remoteconfig.template" in failed.stderr, failed
                if template_path in ("missing.json", "escape.json", "other.json", "directory", "broken.json", "wrong.json", "strict.json", "linked/template.json"):
                    assert template_path.encode() in failed.stderr, failed.stderr
                if template_path == "broken.json":
                    assert b"Invalid JSON template" in failed.stderr
                if template_path in ("escape.json", "other.json"):
                    assert b"symlink" in failed.stderr
                if template_path == "strict.json":
                    assert b"badVersion" in failed.stderr and b"Was expecting" in failed.stderr, failed.stderr
                return
        if functions:
            from functions_remote_publish import fixture
            source = root / "functions"
            source.mkdir()
            (source / "package.json").write_text('{"name":"seed-check","main":"index.cjs"}')
            script = fixture("both").replace("projects/demo-app", "projects/demo-remote")
            (source / "index.cjs").write_text(f"const state = {json.dumps(tmp)};\n" + script)
            config.write_text(json.dumps(dict(json.loads(config.read_text()), functions={"source": "functions"})))
            args += ["--runner-script", ROOT / "tools/runner-node/femu_runner.mjs", "--functions-port", "0", "--tasks-port", "0"]
        if reference:
            args += ["--auth-port", "0", "--eventarc-port", "0", "--hub-port", "auto", "--logging-port", "0"]
        with log.open("wb") as output:
            child = subprocess.Popen(args, cwd=root, stdin=subprocess.PIPE, stdout=output, stderr=subprocess.STDOUT)
            try:
                state, port = wait_ready(child, ready, log)
                result = run(state, port, root / "events") if functions else run(state, port)
                if run is seeded:
                    assert "remoteconfig in firebase.json is not read" not in log.read_text()
                    notes = [line for line in log.read_bytes().splitlines() if b"unsupported condition" in line]
                    assert len(notes) == 4 + len(INVALID) and all(b"\x1b" not in line and len(line) < 480 for line in notes), notes
                    assert b"unsupported?????xxx" in log.read_bytes(), notes
                    for name in ("audience", "property", "invalid", *INVALID):
                        assert log.read_text().count(f"unsupported condition '{name}'") == 1, log.read_text()
                return result
            except Exception:
                print(log.read_text(), file=sys.stderr)
                raise
            finally:
                child.stdin.close()
                try:
                    child.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()


if __name__ == "__main__":
    if sys.argv[1:2] == ["--seed-functions"]:
        sample(Path(sys.argv[2]).resolve(), False, seeded, functions=True)
        print("Remote Config Functions deliveries at startup, PUT and reset passed (0, 2, 0)")
        sys.exit(0)
    if sys.argv[1:2] == ["--framing"]:
        sample(Path(sys.argv[2]).resolve(), False, framing)
        for path in ("template.json", "missing.json", "../config.json", "/config.json", "escape.json", "other.json", "directory", "broken.json", "wrong.json", "strict.json", "linked/template.json"):
            sample(Path(sys.argv[2]).resolve(), False, seeded, path)
        sample(Path(sys.argv[2]).resolve(), False, strict_build)
        print("12 Remote Config template startup cases passed")
        sys.exit(0)
    reference = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("FIREEMU_REFERENCE")
    if not reference:
        sys.exit("Pass the reference executable as the second argument, or set FIREEMU_REFERENCE")
    expected = sample(Path(reference).resolve(), True)
    actual = sample(Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "build/femu_cli", False)
    assert len(expected) == len(actual), (len(expected), len(actual))
    for a, b in zip(expected, actual):
        assert a == b, (a, b)
    print(len(actual), "Remote Config comparisons passed")
