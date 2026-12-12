"""Compare the exec child's service routing with each daemon's own ready file."""
from concurrent.futures import ThreadPoolExecutor
import csv
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
TABLE = ROOT / "verification/pict/exec-selected-hosts.tsv"
ADAPTER = ROOT / "tools/conformance/femu-exec"
PROJECT = "demo-selected-exec"
HOSTS = {
    "auth": ("FIREBASE_AUTH_EMULATOR_HOST",),
    "firestore": ("FIRESTORE_EMULATOR_HOST", "FIREBASE_FIRESTORE_EMULATOR_ADDRESS"),
    "storage": ("FIREBASE_STORAGE_EMULATOR_HOST", "STORAGE_EMULATOR_HOST"),
    "appcheck": ("FIREEMU_APP_CHECK_EMULATOR_HOST", "FIREEMU_APP_CHECK_JWKS_URL"),
}
EXTRA = ("FIREBASE_DATABASE_EMULATOR_HOST", "PUBSUB_EMULATOR_HOST", "FIREEMU_FUNCTIONS_HOST",
         "CLOUD_TASKS_EMULATOR_HOST", "FIREEMU_HOSTING_HOST", "CLOUD_EVENTARC_EMULATOR_HOST",
         "FIREBASE_EMULATOR_HUB", "FIREBASE_LOGGING_EMULATOR_HOST")
NAMES = tuple(key for keys in HOSTS.values() for key in keys) + EXTRA
MARKER = "inherited.invalid:1"
RULES = "service cloud.firestore { match /databases/{d}/documents { match /{x=**} { allow read: if false; } } }"


def observe_child(ready, result, check_rules):
    # Inspect synthetic markers without trying to resolve or contact inherited endpoints.
    state = json.loads(ready.read_text())
    active = state["environment"]
    control = state["controlUrl"].rstrip("/")
    assert os.environ["FIREEMU_CONTROL_URL"] == control + "/v1/"
    project = state["projectId"]
    assert os.environ["GCLOUD_PROJECT"] == os.environ["GOOGLE_CLOUD_PROJECT"] == project
    assert os.environ["FIREEMU_CONTROL_TOKEN"] == state["controlToken"]
    current = set()
    for product, keys in HOSTS.items():
        if keys[0] not in active:
            assert all(key not in active for key in keys)
            continue
        current.add(product)
        host = active[keys[0]]
        url = urlsplit("http://" + host)
        assert url.hostname == "127.0.0.1" and url.port
        if product in ("auth", "appcheck"):
            assert control == "http://" + host
        if product == "firestore":
            assert active[keys[1]] == host
            if check_rules:
                connection = HTTPConnection(host, timeout=5)
                try:
                    connection.request("GET", f"/v1/projects/{project}/databases/(default)/documents/items/absent")
                    response = connection.getresponse()
                    response.read()
                    assert response.status == 403
                finally:
                    connection.close()
        elif product == "storage":
            assert active[keys[1]] == "http://" + host
        elif product == "appcheck":
            assert active[keys[1]] == control + "/v1/jwks"
    # Only classifications leave the child. Ports are ephemeral and the ready file is private.
    observed = {}
    for key in NAMES:
        value = os.environ.get(key)
        if key in active and value == active[key]:
            observed[key] = "current"
        elif value is not None:
            observed[key] = "inherited" if value == MARKER else "unexpected"
    result.write_text(json.dumps([sorted(current), observed, project]))


def selected(row):
    products = set(HOSTS) if row["Only"] == "default" else set(row["Only"].split("_"))
    if row["AppCheck"] == "off" or (row["AppCheck"] == "implicit" and row["Profile"] == "emulator"):
        products.discard("appcheck")
    elif row["AppCheck"] == "firestore" and "firestore" in products:
        products.add("appcheck")
    return products


def run(native, rust, row, missing_rules=False, requested=PROJECT, expected_project=PROJECT, source=None):
    expected = selected(row)
    with tempfile.TemporaryDirectory(prefix="femu-exec-hosts-") as directory:
        root = Path(directory)
        config, ready, result = root / "config.json", root / "ready.json", root / "result.json"
        settings = {"schemaVersion": 1, "profile": row["Profile"]}
        if row["AppCheck"] != "implicit":
            settings["appCheck"] = {"enabled": row["AppCheck"] != "off"}
            if row["AppCheck"] == "firestore":
                settings["appCheck"]["services"] = {"firestore": "unenforced"}
        check_rules = row["Rules"] == "present" and not rust and "firestore" in expected
        if row["Rules"] == "present":
            settings["firestore"] = {"rules": "test.rules"}
            # An excluded Firestore must never try to read or upload a rules file.
            if "firestore" in expected and not missing_rules:
                (root / "test.rules").write_text(RULES)
        flags = [] if requested is None else ["--project", requested]
        if source == "canonical":
            settings["daemon"] = {"authProject": expected_project}
        elif source:
            folder = root if source == "cwd" else root / "firebase project"
            folder.mkdir(exist_ok=True)
            (folder / ".firebaserc").write_text(json.dumps({"projects": {"staging": "demo-staging", "default": "demo-default"}}))
            if source != "cwd":
                firebase = folder / "firebase.json"
                firebase.write_text("{}")
                if source == "flag":
                    flags += ["--firebase-json", firebase]
                else:
                    settings["firebaseJson"] = str(firebase.relative_to(root))
        config.write_text(json.dumps(settings))
        args = [rust or ADAPTER, "exec", "--config", config, *flags,
                "--ready-file", ready, "--storage-port", "0", "--firestore-port", "0",
                "--" + row["Port"] + "-port", "0", "--ui-port", "0", "--hub-port", "0", "--logging-port", "0"]
        if row["Only"] != "default":
            args.extend(["--only", row["Only"].replace("_", ",")])
        args.extend(["--", sys.executable, "-B", Path(__file__).resolve(), "--child", ready, result,
                     "rules" if check_rules else "none"])
        env = {"PATH": os.environ["PATH"], "PYTHONDONTWRITEBYTECODE": "1", "FEMU_CLI": str(native)}
        if row["Parent"] == "inherited":
            env.update(dict.fromkeys(NAMES, MARKER))
            env.update(GCLOUD_PROJECT="demo-parent", GOOGLE_CLOUD_PROJECT="demo-parent")
        with (root / "log").open("wb") as log:
            child = subprocess.Popen(args, env=env, cwd=root, stdin=subprocess.DEVNULL,
                                     stdout=log, stderr=subprocess.STDOUT)
            try:
                code = child.wait(timeout=30)
            except subprocess.TimeoutExpired:
                child.terminate()
                child.wait(timeout=12)
                raise
        assert not ready.exists()
        if missing_rules:
            assert code > 0 and not result.exists() and b"test.rules" in (root / "log").read_bytes()
            return
        if code != 0 or not result.is_file():
            return f"exec exit {code}"
        services, recorded, project = json.loads(result.read_text())
        if project != expected_project:
            return "project " + project
        if set(services) != expected:
            return "ready products " + ",".join(services)
        # Rust keeps unused parent routes. The conformance adapter isolates suites from those routes.
        wanted = dict.fromkeys(NAMES, "inherited") if rust and row["Parent"] == "inherited" else {}
        for service in services:
            wanted.update(dict.fromkeys(HOSTS[service], "current"))
        if recorded != wanted:
            return {k: recorded.get(k) for k in NAMES if recorded.get(k) != wanted.get(k)}
        return services


def main(native, rust):
    with TABLE.open() as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))

    def compare(row):
        reference = run(native, rust, row)
        assert reference == sorted(selected(row)), (row, reference)
        return row, run(native, None, row), reference

    # Each row has private directories and OS-assigned ports. Preserve the table order in diagnostics.
    with ThreadPoolExecutor(max_workers=min(4, os.cpu_count() or 1)) as pool:
        errors = [case for case in pool.map(compare, rows) if case[1] != case[2]]
    assert not errors, (len(errors), errors[:5])
    only_firestore = next(row for row in rows if row["Only"] == "firestore" and row["Rules"] == "present")
    run(native, None, only_firestore, missing_rules=True)
    cases = [(None, None, "demo-app"), ("canonical", None, "demo-config"),
             ("cwd", "staging", "demo-staging"), ("flag", "staging", "demo-staging"),
             ("linked", "staging", "demo-staging"), ("flag", None, "demo-default"),
             ("flag", "demo-literal", "demo-literal")]
    project_row = {**only_firestore, "Parent": "inherited"}
    for source, requested, project in cases:
        kwargs = dict(source=source, requested=requested, expected_project=project)
        reference = run(native, rust, project_row, **kwargs)
        assert reference == sorted(selected(project_row)), (kwargs, reference)
        actual = run(native, None, project_row, **kwargs)
        if actual != reference:
            errors.append((kwargs, actual, reference))
    assert not errors, errors
    print(f"{len(rows)} exec listener selections and {len(cases)} project cases matched, including adapter isolation and a rules refusal")


if __name__ == "__main__":
    if sys.argv[1] == "--child":
        observe_child(Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4] == "rules")
    else:
        main(*(Path(arg).resolve() for arg in sys.argv[1:]))
