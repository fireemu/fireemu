"""Exercise local configuration files, startup rules and incomplete benchmark fixtures."""

import csv
import http.client
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


def cases(name):
    table = Path(__file__).resolve().parents[1] / "verification" / "pict" / f"cli-{name}-boundaries.tsv"
    with table.open(newline="") as stream:
        yield from csv.DictReader(stream, delimiter="\t")


def check(cli, root, expected, *args):
    result = subprocess.run([cli, *args], cwd=root, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
    assert result.returncode == expected, (args, result.returncode, result.stdout, result.stderr)
    return result


def fixtures(cli, root):
    directory = root / "build"
    directory.mkdir()
    fixture = directory / "bench_fixtures.bin"
    record = struct.pack("=I", 3) + b"abc"
    for data in (b"", record[:3], record[:5], record, record + record[:3], record + record[:6]):
        fixture.write_bytes(data)
        assert not check(cli, root, 1, "bench", "1").stdout


def discovery(cli, root):
    work = root / "discovery"
    work.mkdir()
    config = work / "fireemu.json"
    config.write_text('{"schemaVersion":1,"auth":{"enabled":true}}')
    toml = work / "fireemu.toml"
    toml.write_text("schemaVersion = 1\n")
    conflict = check(cli, work, 1, "config", "show", "--json")
    assert b"both fireemu.toml and fireemu.json exist" in conflict.stderr
    toml.unlink()
    config.chmod(0o666)
    skipped = check(cli, work, 0, "config", "show", "--json")
    assert b"config discovery skipped" in skipped.stderr and b"written by any user" in skipped.stderr
    config.chmod(0o600)
    result = check(cli, work, 0, "config", "show", "--explicit", "--json")
    assert any(row["key"] == "auth.enabled" and row["value"] is True for row in json.loads(result.stdout))
    allow = work / "allow"
    entries = {"exact": b"auth.enabled", "wildcard": b"auth.*", "unknown": b"auth.invalid", "nul": b"auth.enabled\0tail", "invalid": b"auth.\xff"}
    bom = b"\xef\xbb\xbf"
    comment = b"# comment\r\n\t"
    prefixes = {"none": b"", "bom": bom, "comment": comment, "bomComment": bom + comment}
    endings = {"crlf": b"\r\n", "lf": b"\n", "eof": b""}
    for row in cases("allow-file"):
        entry = row["Entry"]
        suffix = b"  # local" if row["Comment"] == "inline" else b""
        allow.write_bytes(prefixes[row["Prefix"]] + entries[entry] + suffix + endings[row["Ending"]])
        accepted = entry in ("exact", "wildcard")
        result = check(cli, work, 0 if accepted else 2, "config", "lint", "--allow-file", "allow", "--deny-ineffective")
        if entry == "invalid":
            assert b"not valid UTF-8" in result.stderr, row
        elif not accepted:
            assert b"names no configuration key" in result.stderr, row


def inspection(cli, root):
    work = root / "inspection"
    work.mkdir()
    config = work / "settings.json"
    for text, message in (
        ("{", b"does not parse"),
        ('{"auth":{"enabled":true}}', b"auth.enabled requires a fireemu canonical configuration"),
        ('{"schemaVersion":1,"firestore":{"pipeline":{"":true}}}', b"unknown config key firestore.pipeline."),
    ):
        config.write_text(text)
        refused = check(cli, work, 1, "config", "lint", "--config", config.name)
        assert message in refused.stderr and not refused.stdout
    runner = ["python", "two words", ""]
    digest = "ab" * 32
    app = {"appId": "1:123:web:abc", "projectId": "demo-metadata", "projectNumber": "123", "debugTokenSha256": [digest]}
    config.write_text(json.dumps({"schemaVersion": 1, "profile": "strict", "firebaseJson": "firebase.json",
                                  "daemon": {"clockStart": "2026-02-01T08:00:00+01:00"},
                                  "functions": {"source": "codebase", "runner": runner}, "appCheck": {"apps": [app]}}))
    (work / "firebase.json").write_text('{"functions":{"source":"worker"}}')
    result = check(cli, work, 0, "config", "show", "--config", config.name, "--json")
    assert digest.encode() not in result.stdout + result.stderr
    rows = {row["key"]: row for row in json.loads(result.stdout)}
    assert rows["appCheck.apps"]["value"][0]["debugTokenSha256"] == ["[redacted]"]
    assert rows["daemon.clockStart"]["value"] == "2026-02-01T07:00:00Z"
    assert rows["functions.runner"]["value"] == runner
    source = rows["functions.source"]
    assert Path(source["value"]).name == "worker" and source["originKey"] == "functions"
    assert source["shadowed"][0]["value"] == "codebase"


def startup(cli, root):
    project = root / "startup"
    project.mkdir()
    manifest = json.loads(check(cli, project, 0, "capabilities").stdout)
    assert manifest["profile"] == "strict" and manifest["productionExact"] is False
    assert {"key": "auth.allowUnsignedCustomTokens", "source": "default", "value": "true"} in manifest["developmentDefaults"]

    args = ["up", "--owner-stdin", "--project", "demo-startup", "--http-port", "0", "--ui-port", "0",
            "--firestore-port", "0", "--hub-port", "0", "--logging-port", "0"]
    debug = check(cli, project, 0, *args, "--only", "auth", "--log-verbosity", "debug")
    assert b'seed: "[redacted]", auth_project: "[redacted]"' in debug.stdout
    assert b"Selection { firestore: false, auth: true, storage: false" in debug.stdout

    found = project / "fireemu.toml"
    found.write_text("schemaVersion = [\n")
    malformed = check(cli, project, 1, *args, "--only", "firestore")
    assert b"error: fireemu.toml:1:18:" in malformed.stderr
    assert b"this file was found by searching from the working directory" in malformed.stderr
    found.unlink()

    firestore = {"edition": "enterprise", "textIndexDefinitionFile": "text.json"}
    (project / "settings.json").write_text(json.dumps({"schemaVersion": 1, "firestore": firestore}))
    (project / "text.json").write_text("{}")
    invalid = check(cli, project, 1, *args, "--only", "firestore", "--config", "settings.json")
    assert b"text.json: schemaVersion 1 is required" in invalid.stderr


def database(cli, root):
    project = root / "rules"
    project.mkdir()
    project_name = "demo-initial-rules"
    args = ["up", "--owner-stdin", "--project", project_name, "--only", "database",
            "--firebase-json", "firebase.json", "--http-port", "0", "--firestore-port", "0",
            "--database-port", "0", "--hub-port", "0", "--logging-port", "0", "--ui-port", "0"]
    valid = b'{"rules":{".read":false,".write":false}}'
    sources = {"valid": valid, "missing": None, "malformed": b"{}", "syntax": b'{"rules":{".read":1+}}',
               "nul": b'{"rules":{}}\0', "large": b"x" * (1024 * 1024 + 1)}
    rules = project / "rules.json"
    aliases = project / ".firebaserc"
    for row in cases("rtdb-rule"):
        layout = row["Layout"]
        count = int(row["Count"])
        target = rules
        if layout == "single":
            aliases.unlink(missing_ok=True)
            config = {"rules": rules.name}
        else:
            # Realtime Database targets can expand beyond the Firestore database limit.
            instances = [f"demo-data-{i}" for i in range(count)]
            aliases.write_text(json.dumps({"targets": {project_name: {"database": {"fleet": instances}}}}))
            config = [{"target": "fleet", "rules": rules.name}]
            if layout == "tail":
                rules.write_bytes(valid)
                target = project / "last.json"
                config.append({"instance": "demo-last", "rules": target.name})
        (project / "firebase.json").write_text(json.dumps({"database": config}))
        source = sources[row["Rules"]]
        if source is None:
            target.unlink(missing_ok=True)
        else:
            target.write_bytes(source)
        status = 2 if count > 256 else 0 if row["Rules"] == "valid" else 1
        result = check(cli, project, status, *args)
        if status == 2:
            assert b"too many database rules bindings" in result.stderr, row
        elif status == 1:
            assert b"Failed to load initial Realtime Database rules" in result.stderr, row
            assert target.name.encode() in result.stderr, row


def firebase_config(cli, root):
    project = root / "firebase-config"
    project.mkdir()
    (project / "functions").mkdir()
    (project / "functions" / "index.js").write_text("")
    (project / "firestore.rules").write_text("rules_version = '2';\nservice cloud.firestore { match /databases/{d}/documents { match /{p=**} { allow read, write: if false; } } }\n")
    (project / "firestore.indexes.json").write_text('{"indexes":[],"fieldOverrides":[]}\n')
    path = project / "firebase.json"
    comments = {"line": "// line\n", "block": "/* block\ncomment */", "none": ""}
    for row in cases("firebase"):
        base = {"codebase": "api", "kit": {}, "instances": [], "sourcePackage": {}, "port": 5001}
        config = {"functions": [base] if row["Shape"] == "array" else base,
                  "firestore": {"location": "nam5", "database": "(default)", "rules": "firestore.rules",
                                "indexes": "firestore.indexes.json", "edition": "enterprise",
                                "dataAccessMode": "native", "target": "main", "predeploy": ['"https://host/*path*/"']}}
        prefix = "\ufeff" if row["BOM"] == "yes" else ""
        path.write_text(prefix + comments[row["Comment"]] + json.dumps(config))
        plan = check(cli, project, 0, "up", "--plan")
        assert b"source: functions (default)" in plan.stdout and b"unknown key" not in plan.stderr
        label = b"functions[0]" if row["Shape"] == "array" else b"functions"
        for key in (b"kit", b"instances", b"sourcePackage"):
            assert plan.stderr.count(b"warning: firebase.json: " + label + b"." + key + b" is ignored: ") == 1, plan.stderr
        assert b'firestore.edition = "enterprise"' in check(cli, project, 0, "config", "show").stdout
        check(cli, project, 0, "config", "lint")
    for edition, override in (("enterprise", "standard"), ("standard", "enterprise")):
        path.write_text(json.dumps({"firestore": {"edition": edition}, "emulators": {"firestore": {"edition": override}}}))
        assert f'firestore.edition = "{override}"'.encode() in check(cli, project, 0, "config", "show").stdout
    path.write_text('{"emulators":{"firestore":{"porrt":3}}}')
    assert b"unknown key emulators.firestore.porrt" in check(cli, project, 0, "up", "--plan").stderr
    check(cli, project, 1, "config", "lint")
    path.write_text('{"firestore":{"typo":3}}')
    assert b"warning: firebase.json: unknown key firestore.typo" in check(cli, project, 0, "up", "--plan").stderr
    assert b"unknown key" in check(cli, project, 1, "config", "lint").stderr
    path.write_text('/* a\nb */{\n"firestore":{"edition":"other"},\n"functions":false}')
    for args in (("doctor",), ("init",), ("up", "--plan")):
        result = check(cli, project, 1, *args)
        for token in (b"firestore.edition", b"functions", b"line 3", b"line 4"):
            assert token in result.stderr, result.stderr
        assert b"firebase.json: firebase.json:" not in result.stderr
        assert b"next: fireemu up" not in result.stdout and b"ok configuration" not in result.stdout
    assert not (project / "fireemu.toml").exists()
    path.write_text('{} /* unclosed')
    assert b"unterminated" in check(cli, project, 1, "up", "--plan").stderr
    path.write_text('\ufeff// valid\n{}')
    for cmd in ("init", "doctor"):
        assert b"ok configuration" in check(cli, project, 0, cmd).stdout


def issue_query(rejected=False):
    conn = http.client.HTTPConnection(os.environ["FIRESTORE_EMULATOR_HOST"], timeout=5)
    try:
        request = {"structuredQuery": {"from": [{"collectionId": "items", "allDescendants": True}],
                                       "orderBy": [{"field": {"fieldPath": "score"}, "direction": "ASCENDING"}]}}
        conn.request("POST", "/v1/projects/demo-app/databases/(default)/documents:runQuery", json.dumps(request),
                     {"Content-Type": "application/json", "Authorization": "Bearer owner"})
        response = conn.getresponse()
        body = response.read()
        if rejected:
            assert response.status == 400 and b"FAILED_PRECONDITION" in body, body
        else:
            assert response.status == 200, body
    finally:
        conn.close()


def field_overrides(cli, root):
    settings = root / "indexes.json"
    retained = {"queryScope": "COLLECTION", "order": "ASCENDING"}
    original = [{"collectionGroup": "other", "fieldPath": "score", "indexes": []},
                {"collectionGroup": "items", "fieldPath": "other", "indexes": []},
                {"collectionGroup": "items", "fieldPath": "score", "indexes": [retained], "note": "keep"}]
    settings.write_text(json.dumps({"fieldOverrides": original, "other": 42}))
    args = ["exec", "--only", "firestore", "--firestore-port", "0", "--hub-port", "0", "--logging-port", "0",
            "--write-missing-indexes=indexes.json", "--log-verbosity", "quiet", "--", sys.executable, Path(__file__).resolve(), "query"]
    check(cli, root, 0, *args)
    strict = [arg for arg in args[:-1] if not str(arg).startswith("--write-missing-indexes")]
    rejected = check(cli, root, 0, *strict, "reject")
    assert b"2 queries rejected for missing indexes" in rejected.stderr, rejected.stderr
    assert b"FAILED_PRECONDITION" in rejected.stderr and b"--write-missing-indexes" in rejected.stderr
    published = settings.read_bytes()
    doc = json.loads(published)
    entries = doc["fieldOverrides"]
    assert doc["other"] == 42 and len(entries) == 3 and entries[:2] == original[:2]
    assert entries[2]["note"] == "keep" and entries[2]["indexes"].count(retained) == 1
    assert {"queryScope": "COLLECTION_GROUP", "order": "ASCENDING"} in entries[2]["indexes"]
    check(cli, root, 0, *args)
    assert settings.read_bytes() == published


if __name__ == "__main__":
    if sys.argv[1:] == ["reject"]:
        issue_query(True)
        issue_query(True)
        sys.exit(0)
    if sys.argv[1:] == ["query"]:
        issue_query()
        sys.exit(0)
    binary = Path(sys.argv[1] if len(sys.argv) > 1 else "build/femu_cli").resolve()
    with tempfile.TemporaryDirectory() as folder:
        for group in (fixtures, discovery, inspection, startup, database, field_overrides, firebase_config):
            group(binary, Path(folder))
    print("CLI configuration boundary checks passed")
