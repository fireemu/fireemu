"""Exercise selected Functions sources through the public daemon."""
import csv
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from functions_outbox_records import PROJECT, ROOT, SESSION, wait_for
from functions_remote_publish import payload
from resources_session_scope import call


def handler(name, version):
    return f"""
exports.{name} = (req, res) => res.end(JSON.stringify(["{name}", {version}, process.pid]));
exports.{name}.__endpoint = {{platform:"gcfv2", httpsTrigger:{{}}}};
exports.{name}Call = req => [process.env.SOURCE, req.data, process.pid];
exports.{name}Call.__endpoint = {{platform:"gcfv2", callableTrigger:{{}}}};
exports.{name}Event = () => require("node:fs").writeFileSync("../{name}.event", process.env.SOURCE);
exports.{name}Event.__endpoint = {{platform:"gcfv2", eventTrigger:{{
  eventType:"google.firebase.remoteconfig.remoteConfig.v1.updated", eventFilters:{{}}
}}}};
"""


def compare_plans(binary, reference):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        entries = []
        for i in range(33):
            name = f"base-{i}"
            (root / name).mkdir()
            (root / name / "index.js").touch()
            entries.append(dict(source=name, codebase=name, runtime="nodejs22"))
        for size, only in [(1, "functions"), (2, "functions"), (2, "functions:missing"),
                           (32, "functions"), (33, "functions"), (33, "functions:base-32")]:
            (root / "firebase.json").write_text(json.dumps({"functions": entries[:size]}))
            results = []
            for executable in (reference, binary):
                run = subprocess.run([executable, "up", "--project", PROJECT, "--plan", "--json", "--only", only],
                                     cwd=root, capture_output=True, timeout=30)
                plans = json.loads(run.stdout or "{}").get("functions", [])
                results.append((run.returncode, [(row["codebase"], row["source"], row["declaredRuntime"])
                                                 for row in plans]))
            assert results[0] == results[1], (size, only, results)
    print("Functions plans match at selection and process boundaries")


def sample(binary, root, selection, isolation, edit, custom=False):
    names = ["api", "jobs"]
    selected = names if selection == "all" else [selection]
    entries = []
    for name in names:
        (root / name).mkdir()
        (root / name / ".env").write_text("SOURCE=" + name + "\n")
        (root / name / "index.js").write_text(handler("api" if edit == "duplicate" else name, 1))
        entries.append(dict(source=name, codebase=name, runtime="nodejs20", ignore=["*.tmp"]))
    if edit == "regional":
        (root / "api/.env").write_text("SOURCE=api\nFIREBASE_DATABASE_EMULATOR_HOST=127.0.0.1:9000\n")
        for name, region in zip(names, ("us-central1", "europe-west1")):
            (root / name / "index.js").write_text(f"""
exports.dup = (req, res) => res.end(JSON.stringify([process.env.SOURCE, process.env.FIREBASE_DATABASE_EMULATOR_HOST, JSON.parse(process.env.FIREBASE_CONFIG).databaseURL]));
exports.dup.__endpoint = {{platform:"gcfv2", region:["{region}"], httpsTrigger:{{}}}};
""")
    if edit == "mixed":
        for name in names:
            (root / name / "node_modules").symlink_to(Path(os.environ["FIREEMU_TEST_NODE_MODULES"]).resolve())
        (root / "api/index.js").write_text("""
exports.echo = require("firebase-functions/v2/https").onCall(req => [
  req.data, JSON.parse(process.env.FIREBASE_CONFIG).databaseURL, process.env.FIREBASE_DATABASE_EMULATOR_HOST
]);
exports.watch = require("firebase-functions/v2/database").onValueWritten("/watch", () => {});
""")
        (root / "jobs/package.json").write_text('{"type":"module","main":"index.js"}')
        (root / "jobs/index.js").write_text("""
import { onDocumentWritten } from "firebase-functions/v2/firestore";
export const changed = onDocumentWritten("things/{id}", () => {});
""")
    (root / "firebase.json").write_text(json.dumps({"functions": entries}))
    runner = ROOT / "tools/runner-node/femu_runner.mjs"
    config = {"runner": ["node", str(runner)]} if custom else {"isolation": isolation}
    settings = {"schemaVersion": 1, "functions": config}
    if edit == "mixed":
        settings["profile"] = "strict"
    else:
        settings["appCheck"] = {"enabled": False}
    (root / "settings.json").write_text(json.dumps(settings))
    only = "functions" if selection == "all" else "functions:" + selection
    ready, log = root / "ready.json", root / "daemon.log"
    args = [binary, "up", "--only", only, "--project", PROJECT, "--config", "settings.json",
            "--firebase-json", "firebase.json", "--owner-stdin", "--ready-file", ready,
            "--http-port", "0", "--firestore-port", "0", "--functions-port", "0", "--tasks-port", "0"]
    if binary.name == "fireemu":
        args += ["--eventarc-port", "0", "--hub-port", "auto", "--logging-port", "0"]
    elif not custom:
        args += ["--runner-script", runner]
    env = {"PATH": os.environ["PATH"], "HOME": str(root), "TMPDIR": str(root)}
    if custom:
        env["FIREEMU_RUNNER_NODE"] = str(runner)
    with log.open("w") as output:
        child = subprocess.Popen(args, cwd=root, env=env, stdin=subprocess.PIPE, stdout=output, stderr=output)
        try:
            wait_for(lambda: ready.exists() or child.poll() is not None, "startup")
            if edit == "duplicate" or selection == "unknown":
                if ready.exists() or child.wait(5) == 0:
                    raise AssertionError(log.read_text())
                return
            if not ready.exists():
                raise AssertionError(log.read_text())
            info = json.loads(ready.read_text())
            host = info["environment"]["FIREEMU_FUNCTIONS_HOST"]
            if edit == "regional":
                for region, expected in (("us-central1", "api"), ("europe-west1", "jobs")):
                    with urlopen(f"http://{host}/{PROJECT}/{region}/dup", timeout=5) as response:
                        database = "127.0.0.1:9000" if expected == "api" else "127.0.0.1:1"
                        assert json.load(response) == [expected, database, f"http://{database}/?ns={PROJECT}-default-rtdb"]
                return
            if edit == "mixed":
                assert "database emulator is not running" in log.read_text(), log.read_text()
                req = Request(f"http://{host}/{PROJECT}/us-central1/echo", b'{"data":7}', {"Content-Type": "application/json"})
                with urlopen(req, timeout=5) as response:
                    assert json.load(response)["result"] == [7, f"http://127.0.0.1:1/?ns={PROJECT}-default-rtdb", "127.0.0.1:1"]
                return
            control = info["controlUrl"].split("/v1", 1)[0].rstrip("/")

            def status():
                code, _, result = call(control, SESSION + "/functions", info["controlToken"])
                assert code == 200
                return {item["codebase"]: item["generation"] for item in result["codebases"]}

            assert status() == dict.fromkeys(selected, 0)

            def invoke(name):
                with urlopen(f"http://{host}/{PROJECT}/us-central1/{name}", timeout=5) as response:
                    return json.load(response)

            before = {name: invoke(name) for name in selected}
            assert len({row[2] for row in before.values()}) == len(selected)
            for name in names:
                if name in before:
                    assert before[name][:2] == [name, 1]
                    req = Request(f"http://{host}/{PROJECT}/us-central1/{name}Call", b'{"data":7}',
                                  {"Content-Type": "application/json"})
                    with urlopen(req, timeout=5) as response:
                        value = json.load(response)["result"]
                        assert value[:2] == [name, 7]
                        assert (value[2] == before[name][2]) == (isolation == "codebase")
                else:
                    try:
                        invoke(name)
                        raise AssertionError("unselected export served")
                    except HTTPError as error:
                        assert error.code == 404
                        error.close()
            code, _, result = call(control, SESSION + "/functions/remoteConfig:publish", info["controlToken"],
                                   method="POST", payload=payload(1, {"Data": "minimal", "Context": "second"}))
            assert code == 200 and result["deliveries"] == len(selected), result
            for name in selected:
                marker = root / (name + ".event")
                wait_for(marker.exists, name)
                assert marker.read_text() == name
            target = selected[-1]
            path = root / target / "index.js"
            if edit == "ignored":
                (path.parent / "generated.tmp").write_text("ignored")
            elif edit == "incompatible":
                path.write_text(handler("renamed", 2))
            else:
                path.write_text(handler(target, 2))
                wait_for(lambda: invoke(target)[1] == 2, log.read_text())
                assert invoke(target)[2] != before.pop(target)[2]
            if edit != "compatible":
                time.sleep(1)
            assert status() == {name: int(name == target and edit == "compatible") for name in selected}
            for name, row in before.items():
                assert invoke(name) == row
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.terminate()
                child.wait(timeout=5)
                raise


if __name__ == "__main__":
    if len(sys.argv) == 3:
        compare_plans(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
        sys.exit(0)
    with (ROOT / "verification/pict/functions-codebases.tsv").open() as table:
        rows = list(csv.reader(table, delimiter="\t"))[1:]
    rows.extend([("all", "codebase", "duplicate"), ("unknown", "codebase", "compatible")])
    if Path(sys.argv[1]).name != "fireemu":
        rows.append(("all", "codebase", "compatible", True))
        for isolation in ("codebase", "function"):
            rows.append(("all", isolation, "regional"))
            if os.environ.get("FIREEMU_TEST_NODE_MODULES"):
                rows.append(("all", isolation, "mixed"))
    for row in rows:
        with tempfile.TemporaryDirectory() as directory:
            sample(Path(sys.argv[1]).resolve(), Path(directory), *row)
    print(f"Passed {len(rows)} Functions codebase cases")
