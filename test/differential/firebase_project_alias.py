"""Compare project selection with and without an explicit Firebase settings file."""
import csv
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import time

from storage_declared_bucket import ALLOW, DENY, anonymous_upload, bucket

TABLE = Path(__file__).resolve().parents[2] / "verification/pict/firebase-project-alias.tsv"
DISCOVERY = TABLE.with_name("firebase-project-discovery.tsv")
FLAGS = {"named": "staging", "literal": "demo-literal", "default": "default"}
PROJECTS = {"default": "demo-default", "staging": "demo-staging"}


def set_discovery_file(root, path, row):
    parent = row["Parent"]
    if parent == "ancestor":
        root.parent.chmod(0o777)
    path.parent.chmod({"group": 0o770, "world": 0o777}.get(parent, 0o700))
    kind = row["Kind"]
    if kind == "absent":
        return
    if kind == "directory":
        path.mkdir()
        return
    if kind == "fifo":
        os.mkfifo(path)
        return
    if kind in ("link", "broken"):
        target = root.parent / "target"
        path.symlink_to(target)
        if kind == "broken":
            return
        path = target
    if kind == "invalid":
        path.write_bytes(b"\xff")
    else:
        path.write_text(json.dumps({"projects": PROJECTS}))
    path.chmod({"owner": 0o600, "group": 0o660, "world": 0o666, "unreadable": 0}[row["Mode"]])


def settings(root, row, custom=None):
    folder = root / "project with spaces"
    folder.mkdir()
    project = folder / "firebase.json"
    cfg_dir = root / "config"
    cfg_dir.mkdir()
    cfg = cfg_dir / "fireemu.json"
    # With no Firebase file, .firebaserc belongs to the working directory.
    # The parent and the directory containing the canonical settings must not participate.
    local = row["Source"] in ("configOnly", "bare", "off")
    for wrong in [root.parent, cfg_dir] + ([] if local else [root]):
        (wrong / ".firebaserc").write_text('{"projects":{"default":"demo-wrong","staging":"demo-wrong"}}')
    (cfg_dir / "shadow.json").write_text("{}")
    canonical = {"schemaVersion": 1, "appCheck": {"enabled": False}}
    if row["Canonical"] != "absent":
        value = {"set": "demo-conf", "nonString": 4}.get(row["Canonical"], row["Canonical"])
        canonical["daemon"] = {"authProject": value}
    if row["Source"] == "linked":
        canonical["firebaseJson"] = "../project with spaces/firebase.json"
    elif row["Source"] == "override":
        canonical["firebaseJson"] = "shadow.json"
    cfg.write_text(json.dumps(canonical))
    args = [] if row["Source"] in ("solo", "bare", "off") else ["--config", cfg]
    if row["Source"] == "off":
        args.append("--no-config-discovery")
    if not local and row["Source"] != "linked":
        supplied = project
        if "RcPathBytes" in row:
            # Keep the on-disk fixture short while sending a long path to both CLIs.
            project = folder / "x"
            suffix = folder.name + "/"
            separators = row["RcPathBytes"] - len("." + suffix + ".firebaserc")
            supplied = "." + "/" * separators + suffix + project.name
        args.extend(["--firebase-json", supplied])
    requested = FLAGS.get(row["Project"])
    if requested is not None:
        args.extend(["--project", requested])
    alias = requested or "default"
    mapping = row["Mapping"]
    projects = {
        "absent": {}, "empty": {}, "directory": {}, "valid": PROJECTS, "self": {alias: alias},
        "invalidProjects": [], "invalidSelected": {alias: 1},
        "invalidUnused": {**PROJECTS, "unused": []}, "malformed": {},
    }[mapping]
    rc = {"projects": projects}
    data = {}
    if custom:
        rc, data = custom
    rc_file = (root if local else folder) / ".firebaserc"
    if "Kind" in row:
        set_discovery_file(root, rc_file, row)
    elif mapping != "absent":
        if mapping == "directory":
            rc_file.mkdir()
        elif isinstance(rc, bytes):
            rc_file.write_bytes(rc)
        else:
            text = "{" if mapping == "malformed" else rc if isinstance(rc, str) else json.dumps(rc)
            rc_file.write_text(text)
    project.write_text(json.dumps(data))
    (folder / "allow.rules").write_text(ALLOW)
    (folder / "deny.rules").write_text(DENY)
    return args


def observe(binary, reference, row, custom=None):
    with tempfile.TemporaryDirectory(prefix="femu-project-") as tmp:
        root = Path(tmp) / "work"
        root.mkdir()
        ready = root / "ready.json"
        only = "auth,storage" if row["Service"] == "authStorage" else row["Service"]
        args = [binary, "up", "--only", only, "--owner-stdin", "--ready-file", ready, "--http-port", "0",
                "--firestore-port", "0", "--storage-port", "0", "--ui-port", "auto", *settings(root, row, custom)]
        if only == "pubsub":
            args.extend(["--pubsub-port", "0"])
        if reference:
            args += ["--hub-port", "auto", "--logging-port", "0", "--eventarc-port", "0"]
        log = root / "daemon.log"
        with log.open("wb") as output:
            child = subprocess.Popen(args, cwd=root, stdin=subprocess.PIPE, stdout=output, stderr=output)
            try:
                deadline = time.monotonic() + 15
                while not ready.exists():
                    if child.poll() is not None:
                        error = log.read_text(errors="replace")
                        if child.returncode <= 0 or 'Sanitizer' in error or ready.exists():
                            raise AssertionError((binary, row))
                        if "cannot read ./.firebaserc:" in error:
                            return ("rejected", error.strip(), child.returncode)
                        if any(reason in error for reason in ("project id:", "invalid project id", "failed to initialize server")):
                            return ("rejected", "invalid project")
                        for key in (".firebaserc is larger", "daemon.authProject must be a string", "projects must be an object",
                                    "must be a string", "does not parse",
                                    "no .firebaserc", "storage is required"):
                            if key in error:
                                if key == "does not parse" and row["Source"] in ("bare", "configOnly"):
                                    return ("rejected", error.partition(" does not parse")[0])
                                return ("rejected", key)
                        return ("rejected", "other")
                    if row.get("Kind") == "fifo" and time.monotonic() + 12 > deadline:
                        child.terminate()
                        return ("blocked", "fifo")
                    if time.monotonic() >= deadline:
                        raise AssertionError((binary, row))
                    time.sleep(.005)
                info = json.loads(ready.read_text())
                for key in ("GCLOUD_PROJECT", "GOOGLE_CLOUD_PROJECT"):
                    assert info["environment"].get(key) == info["projectId"], (binary, row, key, info["projectId"])
                if only == "storage" and custom and "storage" in custom[1]:
                    host = info["environment"]["FIREBASE_STORAGE_EMULATOR_HOST"]
                    rules = custom[1]["storage"]
                    if isinstance(rules, list):
                        assert bucket(host, "primary.bucket")[0] == 200
                        assert anonymous_upload(host, "primary.bucket") == 200
                    else:
                        assert anonymous_upload(host, "primary.bucket") == 403
                if "Kind" in row:
                    warnings = [line.replace(str(root.resolve()), "<cwd>") for line in log.read_text().splitlines()
                                if line.startswith("warning: config discovery skipped ")]
                    return ("started", info["projectId"], warnings)
                return ("started", info["projectId"])
            finally:
                child.stdin.close()
                try:
                    child.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
                    raise
                if child.returncode == 0:
                    if ready.exists():
                        raise AssertionError("Unexpected ready file")


def main(native, reference):
    with TABLE.open() as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    errors = []
    count = 0

    def compare(row, custom=None, expected=None):
        nonlocal count
        rust = observe(reference, True, row, custom)
        if expected is not None:
            assert rust == expected, (row, rust, expected)
        actual = observe(native, False, row, custom)
        if rust != actual:
            errors.append((row, rust, actual))
        count += 1

    for row in rows:
        expected = None
        if row["Canonical"] == "nonString":
            expected = ("rejected", "daemon.authProject must be a string")
        elif row["Mapping"] == "absent" and row["Project"] == "omitted":
            expected = ("started", "demo-conf" if row["Canonical"] == "set" else "demo-app")
        elif row["Mapping"] == "valid":
            expected = ("started", PROJECTS.get(FLAGS.get(row["Project"], "default"), "demo-literal"))
        compare(row, expected=expected)
    alias = {"Mapping": "valid", "Source": "flag", "Project": "named", "Service": "auth", "Canonical": "set"}
    # A short Firebase file name leaves less space for its sibling than the sibling name needs.
    for length in (1023, 1024, 1033):
        compare({**alias, "RcPathBytes": length})
    for source in ("bare", "configOnly"):
        compare({**alias, "Source": source, "Mapping": "malformed"}, expected=("rejected", "error: ./.firebaserc"))
    for bad in ["", "p" * 64, "demo-x\x00extra", "demo-x\n", "-head", "tail-", "Capital"]:
        compare(alias, ({"projects": {"staging": bad}}, {}), ("rejected", "invalid project"))
    compare(alias, ('{"a":1}\x00', {}), ("rejected", "does not parse"))
    for invalid in ["", "bad-", "demo-x\x00extra", "x" * 64]:
        compare({**alias, "Canonical": invalid}, expected=("started", "demo-staging"))
        compare({**alias, "Canonical": invalid, "Mapping": "empty", "Project": "omitted"},
                expected=("rejected", "invalid project"))
    for mode, expected in [("omitted", "demo-default"), ("named", "demo-staging"), ("literal", "demo-literal")]:
        compare({**alias, "Canonical": "absent", "Source": "solo", "Project": mode}, expected=("started", expected))
    compare({**alias, "Source": "configOnly", "Mapping": "absent", "Project": "omitted"}, expected=("started", "demo-conf"))
    compare({**alias, "Source": "configOnly", "Mapping": "absent", "Project": "named"}, expected=("started", "staging"))
    for text in ["null", "true", "3", "[]", "{}", b"\xff"]:
        compare(alias, (text, {}), ("started", "staging"))
    compare(alias, ("", {}), ("rejected", "does not parse"))
    for depth in (127, 128):
        nested = "[" * depth + "0" + "]" * depth
        compare(alias, (nested, {}), ("started", "staging") if depth == 127 else ("rejected", "does not parse"))
    largest = json.dumps({"projects": PROJECTS}).rjust(1024 * 1024)
    compare(alias, (largest, {}), ("started", "demo-staging"))
    # The native project file cap is independent of Rust's unbounded file reader.
    assert observe(native, False, alias, (" " + largest, {})) == ("rejected", ".firebaserc is larger")
    compare({**alias, "Mapping": "directory"}, expected=("started", "staging"))
    rng = random.Random(793)
    for length in (1, 7, 31, 63):
        project_id = "".join(rng.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=length))
        compare(alias, ({"projects": {"staging": project_id}}, {}), ("started", project_id))
    compare(alias, ('{"projects":{"staging":"demo-old","staging":"demo-new"}}', {}), ("started", "demo-new"))
    compare(alias, ({"projects": PROJECTS}, {"storage": {"rules": "allow.rules"}}), ("started", "demo-staging"))
    compare({**alias, "Service": "storage"}, ({"projects": PROJECTS}, {"storage": {"rules": "deny.rules"}}),
            ("started", "demo-staging"))
    targeted = {"storage": [{"target": "assets", "rules": "allow.rules"}]}
    compare({**alias, "Mapping": "absent"}, ({}, targeted), ("rejected", "no .firebaserc"))
    compare(alias, ({"projects": {"staging": 1}}, targeted), ("rejected", "must be a string"))
    for service in ("auth", "storage"):
        for project, source in [("demo-staging", "named"), ("demo-conf", "omitted")]:
            row = {**alias, "Service": service, "Project": source}
            rc = {"projects": {"staging": "demo-staging"},
                  "targets": {project: {"storage": {"assets": ["primary.bucket"]}}}}
            compare(row, (rc, targeted), ("started", project))
            compare(row, ({"projects": rc["projects"], "targets": {}}, targeted))
    with DISCOVERY.open() as stream:
        files = list(csv.DictReader(stream, delimiter="\t"))
    auto = {**alias, "Source": "bare", "Canonical": "absent", "Service": "pubsub"}
    for item in files:
        compare({**auto, **item})
    # A FIFO with no writer must be ignored during discovery. The explicit Rust reader may wait for a writer.
    compare({**auto, "Kind": "fifo", "Mode": "owner", "Parent": "owner"}, expected=("started", "staging", []))
    for invalid in (b"   \xe2", b"abc\xe1\x80!", b"\xf0\x90\x80!"):
        compare(auto, (invalid, {}))
    largest_auto = largest.rjust(16 * 1024 * 1024)
    compare(auto, (largest_auto, {}), ("started", "demo-staging"))
    compare(auto, (" " + largest_auto, {}))
    assert not errors, (len(errors), errors[:5])
    print(f"{count} Firebase project resolutions match, including {len(rows) + len(files)} PICT rows")


if __name__ == "__main__":
    main(*(Path(arg).resolve() for arg in sys.argv[1:]))
