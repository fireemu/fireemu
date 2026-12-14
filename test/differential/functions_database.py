"""Compare snapshots reconstructed by both Firebase SDK generations."""
import csv
import http.client
import json
from pathlib import Path
import os
import subprocess
import sys
import tempfile

from functions_retry_idle import PROJECT, ROOT, SESSION, call, sample

FIXTURE = r"""
const v1 = require("firebase-functions/v1").database;
const v2 = require("firebase-functions/v2/database");
const {appendFileSync} = require("node:fs");
for (const {Generation:g, Operation:op, Instance:i} of rows) {
  const name = "db" + g + op + i;
  const instance = i === "match" ? process.env.GCLOUD_PROJECT + "-default-rtdb" : "wrong";
  const ref = "/items/{id}";
  function record(data, ctx) {
    const old = op === "create" ? null : (data.before ?? data).val();
    const next = op === "delete" ? null : (data.after ?? data).val();
    appendFileSync(state + "/events", JSON.stringify([name,ctx.params.id,old,next,ctx.authType])+"\n");
  }
  const suffix = {create:"Create",update:"Update",delete:"Delete",write:"Write"}[op];
  exports[name] = g === "1" ? v1.instance(instance).ref(ref)["on"+suffix](record)
    : v2["onValue"+(op === "write" ? "Written" : suffix+"d")]({ref,instance}, e => record(e.data,e));
}
"""


def observe(info, root, rows):
    host = info["environment"]["FIREBASE_DATABASE_EMULATOR_HOST"]
    control = info["controlUrl"].split("/v1", 1)[0].rstrip("/")

    def write(method, path, data):
        conn = http.client.HTTPConnection(host, timeout=5)
        conn.request(method, "/items" + path + ".json?ns=" + PROJECT + "-default-rtdb",
                     json.dumps(data), {"Authorization": "Bearer owner"})
        response = conn.getresponse()
        body = response.read()
        conn.close()
        assert response.status == 200, body
        _, _, idle = call(control, SESSION + ":awaitIdle", info["controlToken"], method="POST",
                          payload={"compact": True, "timeoutSeconds": 6})
        assert idle["idle"], idle

    before = {"n": 1, "keep": True, "gone": 3}
    after = {"n": 2, "keep": True}
    write("PUT", "/a", before)
    write("PUT", "/a", before)
    write("PATCH", "", {"a/n": 2, "a/gone": None, "b": 4})
    write("DELETE", "/a", None)
    return check_events(root, before, after)


def check_events(root, before, after):
    expected = []
    for op, key, old, new in [("create", "a", None, before), ("update", "a", before, after),
                              ("create", "b", None, 4), ("delete", "a", after, None)]:
        for g, auth in [("1", "ADMIN"), ("2", "admin")]:
            for kind in (op, "write"):
                expected.append(["db" + g + kind + "match", key, old, new, auth])
    actual = [json.loads(line) for line in (root / "events").read_text().splitlines()]
    assert sorted(actual, key=str) == sorted(expected, key=str), (actual, expected)
    return sorted(actual, key=str)


def offline(binary, sdk, root, fixture, script):
    """Run the real Node runner against the C outbox without opening sockets."""
    (root / "node_modules").symlink_to(sdk, target_is_directory=True)
    (root / "package.json").write_text('{"main":"index.cjs"}')
    (root / "index.cjs").write_text("const state = " + json.dumps(str(root)) + ";\n" + fixture.replace(
        'process.env.GCLOUD_PROJECT + "-default-rtdb"', 'process.env.GCLOUD_PROJECT'))
    suites = root / "suites"
    suites.write_text("test_functions_database\n")
    env = dict(os.environ, GCLOUD_PROJECT="demo-test", FIREBASE_CONFIG='{"projectId":"demo-test"}')
    runner = subprocess.Popen(["node", script, "--source", root],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env)

    def read(kind):
        while True:
            frame = json.loads(runner.stdout.read(int(runner.stdout.readline())))
            if frame["type"] == kind:
                return frame
            print(frame, file=sys.stderr)

    try:
        manifest = read("hello")["manifest"]
        assert len(manifest["functions"]) == 16, manifest
        output = subprocess.check_output([binary], cwd=ROOT, text=True, env=dict(
            env, FEMU_TEST_DATABASE_MANIFEST=json.dumps(manifest), FEMU_TEST_SUITE_FILE=str(suites)))
        for i, line in enumerate(output.splitlines()):
            if not line.startswith("EVENT "):
                continue
            _, name, event = line.split(" ", 2)
            frame = json.dumps(dict(type="invoke", invocationId=str(i), function=name, entryPoint=name,
                                    trigger="database", attempt=1, event=json.loads(event))).encode()
            runner.stdin.write(str(len(frame)).encode() + b"\n" + frame)
            runner.stdin.flush()
            result = read("result")
            assert result["ok"], result
        check_events(root, {"n": 1, "keep": True, "gone": 3}, {"n": 2, "keep": True})
    finally:
        runner.stdin.close()
        try:
            runner.wait(5)
        except subprocess.TimeoutExpired:
            runner.kill()
            runner.wait()


if __name__ == "__main__":
    native, reference, sdk = (Path(path).resolve() for path in sys.argv[1:4])
    with (ROOT / "verification/pict/fn_database.tsv").open() as table:
        rows = list(csv.DictReader(table, delimiter="\t"))
    fixture = "const rows = " + json.dumps(rows) + ";\n" + FIXTURE
    with tempfile.TemporaryDirectory() as folder:
        if sys.argv[2] == "--offline":
            script = Path(sys.argv[4]).resolve() if len(sys.argv) > 4 else ROOT / "tools/runner-node/femu_runner.mjs"
            offline(native, sdk, Path(folder), fixture, script)
            sys.exit(0)
        results = [sample(binary, rust, sdk, Path(folder) / name, "emulator", rows, fixture, observe,
                          products="functions,database")
                   for binary, rust, name in [(reference, True, "rust"), (native, False, "native")]]
        assert results[0] == results[1]
