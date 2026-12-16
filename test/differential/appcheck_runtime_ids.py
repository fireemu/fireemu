"""Compare configured App Check identities in the live UI and the configuration view."""
from contextlib import closing
import csv
from http.client import HTTPConnection
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile
from urllib.parse import quote

from appcheck_config_metadata import show
from ui_service_selection import wait_ready


TABLE = Path(__file__).resolve().parents[2] / "verification/pict/appcheck-runtime-ids.tsv"


def registrations(index, row):
    field = row["Field"]
    char = {"plain": "a", "newline": "\n", "c0": "\x01", "del": "\x7f", "c1low": "\x80",
            "c1high": "\x9f", "c1next": "\xa0", "quote": '"\\', "unicode": "炎"}[row["Text"]]
    limit = 63 if field == "projectId" else 256
    size = limit if row["Size"] == "exact" else 12
    text = f"id{index:03}".ljust(size - len(char.encode()), "x")
    offset = {"first": 0, "middle": len(text) // 2, "last": len(text)}[row["Position"]]
    name = text[:offset] + char + text[offset:]
    assert len(name.encode()) == size
    app = dict(projectId=f"pid-{index}", appId=f"aid-{index}", projectNumber=str(2 * index + 1))
    app[field] = name
    sibling = dict(app, enabled=False)
    sibling[field] = name[:-1] + "y"
    if field == "projectId":
        sibling.update(projectNumber=str(2 * index + 2), appId=f"other-{index}")
    return [sibling, app]


def inspect(binary, reference, path, apps, should_start):
    root = path.parent
    ready, log = root / "ready.json", root / "daemon.log"
    ready.unlink(missing_ok=True)
    args = [binary, "up", "--only", "appcheck", "--config", path, "--project", "demo-appcheck-ui",
            "--owner-stdin", "--ready-file", ready, "--ui-port", "auto", "--http-port", "0",
            "--firestore-port", "0", "--storage-port", "0"]
    if reference:
        args += ["--auth-port", "0", "--eventarc-port", "0", "--hub-port", "auto", "--logging-port", "0"]
    with log.open("wb") as output:
        child = subprocess.Popen(args, cwd=root, stdin=subprocess.PIPE, stdout=output, stderr=subprocess.STDOUT)
        try:
            if not should_start:
                if child.wait(timeout=10) <= 0 or ready.exists():
                    raise AssertionError("Expected startup rejection without a ready file")
                assert b"appCheck" in log.read_bytes()
                return
            state, port = wait_ready(child, ready, log)
            headers = {"Authorization": "Bearer " + state["controlToken"]}
            expected = [dict(enabled=True, staticDigestCount=0, dynamicTokenCount=0) | app for app in apps]
            expected.sort(key=lambda app: (app["projectId"], app["appId"]))
            for project in [None, "absent", *sorted({app["projectId"] for app in apps})]:
                suffix = "" if project is None else "?project=" + quote(project, safe="")
                with closing(HTTPConnection("127.0.0.1", port, timeout=5)) as client:
                    client.request("GET", "/ui/api/appcheck/config" + suffix, headers=headers)
                    response = client.getresponse()
                    assert response.status == 200, response.status
                    body = json.load(response)
                filtered = [app for app in expected if project is None or app["projectId"] == project]
                assert body["enabled"] and body["apps"] == filtered, (project, body["apps"], filtered)
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=8)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                raise


def compare(native, reference, path, profile, apps, *, valid=True, embedded_zero=False):
    path.write_text(json.dumps({"schemaVersion": 1, "profile": profile, "appCheck": {"enabled": True, "apps": apps}}))
    expected = show(reference, path)
    assert (expected is not None) == valid
    if valid:
        assert expected["value"] == [dict(enabled=True, debugTokenSha256=[]) | app for app in apps]
    assert show(native, path, native=True) == expected
    inspect(reference, True, path, apps, valid)
    inspect(native, False, path, apps, valid and not embedded_zero)


def toml_registrations(row, apps):
    header = {
        "bare": "[[appCheck.apps]]",
        "quoted": """[['appCheck'."apps"]]""",
        "spaced": "[[ appCheck . apps ]] # next registration",
        "escaped": r'[["app\u0043heck"."app\u0073"]]',
    }[row["Header"]]
    parent = row["Parent"]
    lines = ["schemaVersion = 1", f'profile = "{row["Profile"]}"']
    if parent == "explicit":
        lines.extend(["[appCheck]", "enabled = true"])
    if parent == "dotted":
        lines.append("appCheck.enabled = true")
    for index, app in enumerate(apps):
        if index == 1 and row["Grouping"] == "interleaved":
            lines.extend(["[projects]", "requireDemoPrefix = true"])
        lines.append(header)
        for key, value in app.items():
            lines.append(f"{key} = {json.dumps(value, ensure_ascii=False)}")
    if parent == "late":
        lines.extend(["[appCheck]", "enabled = true"])
    return "\n".join(lines) + "\n"


def toml_cases():
    table = TABLE.with_name("appcheck-runtime-registrations.tsv")
    with table.open(newline="") as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            text = {"plain": "id", "unicode": "火", "quote": '"\\+'}[row["Text"]]
            first = dict(projectId="z" + text, projectNumber="101", appId="z" + text)
            if row["Enabled"] != "default":
                first["enabled"] = row["Enabled"] == "on"
            apps = [first]
            if row["Grouping"] != "one":
                second = dict(first, appId="a" + text, enabled=not first.get("enabled", True))
                if row["Grouping"] != "pair":
                    second.update(projectId="a" + text, projectNumber="202")
                apps.append(second)
            live = (row["Header"], row["Parent"], row["Grouping"]) in {
                ("bare", "explicit", "pair"), ("escaped", "late", "interleaved")}
            yield toml_registrations(row, apps), apps, live


def compare_toml(native, reference, path):
    cases = list(toml_cases())
    base = dict(Header="bare", Parent="explicit", Profile="strict", Grouping="pair")
    apps = [dict(projectId="p", projectNumber="11", appId=f"app-{i}") for i in range(1025)]
    random.Random(793).shuffle(apps)
    for count in (0, 1024):
        cases.append((toml_registrations(base, apps[:count]), apps[:count], False))
    for text, expected_apps, live in cases:
        path.write_text(text)
        expected = show(reference, path)
        assert expected and expected["value"] == [dict(enabled=True, debugTokenSha256=[]) | app for app in expected_apps]
        assert show(native, path) == expected, text[:500]
        if live:
            inspect(reference, True, path, expected_apps, True)
            inspect(native, False, path, expected_apps, True)

    for rejected in (apps, [apps[0], apps[0]], [apps[0], {"appId": "incomplete"}]):
        path.write_text(toml_registrations(base, rejected))
        reference_errors, native_errors = [], []
        assert show(reference, path, errors=reference_errors) is None
        assert show(native, path, errors=native_errors) is None
        assert native_errors == reference_errors

    valid = toml_registrations(base, apps[:1])
    header = "[[appCheck.apps]]"
    for text in (
        valid.replace(header, "[[appCheck.apps]"),
        valid.replace(header, "[[appCheck.apps] ]"),
        valid.replace(header, "apps = []\n" + header),
        valid.replace(header, "[appCheck.apps]\n" + header),
        valid + "[appCheck.apps]\n",
        valid + 'appId = "duplicate"\n',
        valid.replace(header, "[[appCheck.apps.extra]]"),
        valid.replace(header, "[[other.apps]]"),
    ):
        path.write_text(text)
        assert show(reference, path) is None and show(native, path) is None, text
    return len(cases)


def main():
    native, reference = (Path(arg).resolve() for arg in sys.argv[1:])
    with TABLE.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    with tempfile.TemporaryDirectory(prefix="appcheck-runtime-ids-") as scratch:
        toml_count = compare_toml(native, reference, Path(scratch) / "config.toml")
        path = Path(scratch) / "config.json"
        for profile in ("emulator", "strict"):
            apps = [app for i, row in enumerate(rows) if row["Profile"] == profile for app in registrations(i, row)]
            compare(native, reference, path, profile, apps)
        base = dict(projectId="p", projectNumber="1", appId="a")
        for field, limit in (("appId", 256), ("projectId", 63)):
            for name in ("", "x" * (limit + 1)):
                compare(native, reference, path, "emulator", [base | {field: name}], valid=False)
            # The native runtime still has C-string consumers. Reject NUL rather than aliasing a prefix.
            compare(native, reference, path, "strict", [base | {field: "x\0y"}], embedded_zero=True)
        compare(native, reference, path, "strict", [base, base], valid=False)
    print(f"{toml_count} TOML and {len(rows)} JSON App Check ID cases match. Native keeps embedded NUL display-only.")


if __name__ == "__main__":
    main()
