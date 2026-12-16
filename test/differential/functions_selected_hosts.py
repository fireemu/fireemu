"""Compare selected listener addresses in the ready file and a real Functions worker."""

import csv
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

from functions_outbox_records import ROOT, wait_for
from functions_storage_endpoint import LOOPBACK_HTTP, local_port


PROJECT = "demo-functions-hosts"
AUTH = "FIREBASE_AUTH_EMULATOR_HOST"
FIRESTORE = "FIRESTORE_EMULATOR_HOST"
ALIAS = "FIREBASE_FIRESTORE_EMULATOR_ADDRESS"
STORAGE = "STORAGE_EMULATOR_HOST"
HOSTS = (AUTH, FIRESTORE, ALIAS, STORAGE)
FIXTURE = {FIRESTORE: "127.0.0.1:1", STORAGE: "http://127.0.0.1:2"}


def observe(binary, reference, modules, root, row):
    source = root / "functions"
    source.mkdir()
    (root / "home").mkdir()
    (source / "node_modules").symlink_to(modules, target_is_directory=True)
    (source / "package.json").write_text('{"name":"selected-hosts-fixture","main":"index.cjs"}')
    (source / "index.cjs").write_text("const hosts = " + json.dumps(HOSTS) + ";\n" + """
const {onRequest} = require("firebase-functions/v2/https");
exports.selectedHosts = onRequest((req, res) => {
  const addresses = Object.fromEntries(hosts.map(key => [key, process.env[key] ?? null]));
  res.json({addresses, marker: process.env.HOST_FIXTURE === "present"});
});
""")
    dotenv = row["Dotenv"] == "fixture"
    if dotenv:
        (source / ".env.local").write_text("HOST_FIXTURE=present\n" + "".join(
            f"{key}={value}\n" for key, value in FIXTURE.items()))
    products = ["functions"] + [key.lower() for key in ("Auth", "Firestore", "Storage") if row[key] == "on"]
    maximum = len(products) == 4 and row["Profile"] == "strict"
    if maximum:
        products.append("appcheck")
    config = root / "config.json"
    config.write_text(json.dumps({
        "schemaVersion": 1, "profile": row["Profile"], "appCheck": {"enabled": maximum},
        "functions": {"source": "functions", "clock": {"date": "virtual"}},
    }))
    ready = root / "ready.json"
    args = [binary, "up", "--only", ",".join(products), "--project", PROJECT, "--config", config,
            "--http-port", "0", "--firestore-port", "0", "--storage-port", "0", "--functions-port", "0",
            "--tasks-port", "0", "--ui-port", "auto", "--owner-stdin", "--ready-file", ready]
    if reference:
        args += ["--eventarc-port", "0", "--hub-port", "auto", "--logging-port", "0"]
    else:
        args += ["--runner-script", ROOT / "tools/runner-node/femu_runner.mjs"]
    environment = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(root / "home"), "LANG": "C"}
    # A reference built outside a release package finds its Node runner only through this variable.
    environment.update({key: os.environ[key] for key in ("FIREEMU_RUNNER_NODE",) if key in os.environ})
    if not reference:
        # Preserve the compiler wrapper's trace and replay controls for the native child.
        environment.update({key: os.environ[key] for key in ("TMT_C_TRACE_DIR", "TMT_C_MUTANT") if key in os.environ})
    with (root / "daemon.log").open("wb") as output:
        child = subprocess.Popen(args, cwd=root, env=environment, stdin=subprocess.PIPE, stdout=output, stderr=output)
        try:
            wait_for(lambda: ready.is_file() or child.poll() is not None, (binary.name, row))
            if not ready.is_file():
                raise AssertionError((binary.name, row, child.returncode))
            info = json.loads(ready.read_text())
            env = info["environment"]
            control = urlsplit(info["controlUrl"]).netloc
            assert env.get(AUTH) == (control if "auth" in products else None), row
            assert (FIRESTORE in env) == ("firestore" in products), row
            assert env.get(ALIAS) == env.get(FIRESTORE), row
            assert (STORAGE in env) == ("storage" in products), row
            assert env.get(FIRESTORE) != control
            for key in HOSTS:
                if key in env:
                    assert local_port(env[key], "http://" if key == STORAGE else "") > 0
            port = local_port(env["FIREEMU_FUNCTIONS_HOST"])
            endpoint = f"http://127.0.0.1:{port}/{PROJECT}/us-central1/selectedHosts"
            with LOOPBACK_HTTP.open(endpoint, timeout=10) as response:
                assert response.status == 200
                worker = json.load(response)
            assert worker["marker"] == dotenv
            expected = {key: env.get(key, FIXTURE.get(key) if dotenv else None) for key in HOSTS}
            assert worker["addresses"] == expected, (binary.name, row, worker["addresses"], expected)
            return {key: "bound" if key in env else worker["addresses"][key] for key in HOSTS}
        finally:
            child.stdin.close()
            try:
                child.wait(8)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(5)
                raise


def main(native, reference, modules):
    with (ROOT / "verification/pict/functions-selected-hosts.tsv").open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    assert rows
    expected = []
    for binary, rust in ((reference, True), (native, False)):
        for index, row in enumerate(rows):
            with tempfile.TemporaryDirectory(prefix="femu-selected-hosts-") as tmp:
                actual = observe(binary, rust, modules, Path(tmp), row)
            if rust:
                expected.append(actual)
            else:
                assert actual == expected[index], (row, actual, expected[index])
        print(binary.name, len(rows), "worker host selections match ready and dotenv", flush=True)


if __name__ == "__main__":
    main(*(Path(arg).resolve() for arg in sys.argv[1:]))
