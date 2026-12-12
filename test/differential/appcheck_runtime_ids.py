"""Compare configured App Check identities in the live UI and the configuration view."""
from contextlib import closing
import csv
from http.client import HTTPConnection
import json
from pathlib import Path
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
                assert child.wait(timeout=10) > 0 and not ready.exists()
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


def main():
    native, reference = (Path(arg).resolve() for arg in sys.argv[1:])
    with TABLE.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    with tempfile.TemporaryDirectory(prefix="appcheck-runtime-ids-") as scratch:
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
    print(f"{len(rows)} App Check ID cases and five refusals match, two embedded NUL cases remain display-only in native")


if __name__ == "__main__":
    main()
