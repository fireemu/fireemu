"""Run with the native CLI and conformance/node_modules as arguments."""

from concurrent.futures import ThreadPoolExecutor
import csv
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from functions_blocking_token import ROOT, http_json, wait_ready

PROJECT = "demo-worker"
SOURCE = r"""
const {initializeApp} = require("firebase-admin/app");
const {getFirestore} = require("firebase-admin/firestore");
initializeApp();
const db = getFirestore();
const limit = Number(process.env.APP_LIMIT);
const counter = db.doc("counts/shared");
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
let release;
const allStarted = new Promise(resolve => { release = resolve; });
let peak = 0, active = 0, denied = false;
exports.create = async ({data}) => {
  const name = data.email.split("@")[0];
  if (name.startsWith("tx")) {
    await db.runTransaction(async tx => {
      const doc = await tx.get(counter);
      await sleep(150);
      tx.set(counter, {n: (doc.data()?.n || 0) + 1});
    });
  } else if (name.startsWith("loop")) {
    const step = Number(name.slice(4));
    if (step > limit) throw Error("unbounded recursion");
    const response = await fetch("http://" + process.env.FIREBASE_AUTH_EMULATOR_HOST +
      "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=fake", {
      method: "POST", headers: {"Content-Type":"application/json"},
      body: JSON.stringify({email:"loop"+(step+1)+"@example.com",password:"secret123"})
    });
    if (!response.ok) {
      if (step !== limit - 1 || response.status !== 503 || (await response.json()).error.message !== "Error code: 47") throw Error("unexpected refusal");
      denied = true;
    }
  } else {
    peak = Math.max(peak, ++active);
    if (name.startsWith("slow")) await sleep(750);
    else {
      if (active === limit) release();
      await allStarted;
    }
    --active;
  }
  return {};
};
exports.create.__endpoint = {platform:"gcfv2", timeoutSeconds:2,
  blockingTrigger:{eventType:"providers/cloud.auth/eventTypes/user.beforeCreate"}};
exports.probe = async (req,res) => {
  const env = process.env;
  res.end(JSON.stringify({pid:process.pid, peak, denied,
    n:req.url.includes("count") ? (await counter.get()).data().n : 0,
    peer:req.headers["x-forwarded-for"], parent:env.APP_MARKER, value:env.APP_VALUE,
    isolated:env.GOOGLE_APPLICATION_CREDENTIALS?.endsWith("/no-credentials.json") &&
      env.CLOUDSDK_CONFIG?.endsWith("/gcloud") && !env.CLOUDSDK_CORE_PROJECT &&
      !env.OTHER_EMULATOR_HOST && !env.FIREEMU_FAKE && env.FUNCTIONS_EMULATOR==="true"}));
};
exports.probe.__endpoint = {platform:"gcfv2", httpsTrigger:{},
  secretEnvironmentVariables:["GOOGLE_APPLICATION_CREDENTIALS","CLOUDSDK_CONFIG","CLOUDSDK_CORE_PROJECT"]
    .map(key => ({key}))};
"""


def check(binary, modules, root, row, node_dir, default_limit=False):
    strict = row["Profile"] == "strict"
    limit = 9 if default_limit else 10 if row["File"] == "env.local" else 8
    src = root / "functions"
    src.mkdir()
    (src / "node_modules").symlink_to(modules)
    (src / "package.json").write_text('{"main":"index.cjs"}')
    (src / "index.cjs").write_text(SOURCE)
    (src / ("." + row["File"])).write_text(
        "GOOGLE_APPLICATION_CREDENTIALS=/fake/key.json\nCLOUDSDK_CONFIG=/fake\n"
        "CLOUDSDK_CORE_PROJECT=/fake\nFUNCTIONS_EMULATOR=false\n")
    with (src / ".env").open("a") as out:
        out.write(f"APP_VALUE=file\nAPP_LIMIT={limit}\n")
    cfg = {"schemaVersion": 1, "profile": row["Profile"], "functions": {"source": "functions"}}
    if not default_limit:
        cfg["functions"]["maxGlobalConcurrency"] = limit
    if strict:
        cfg["firebaseJson"] = "firebase.json"
        (root / "firebase.json").write_text('{"emulators":{"functions":{"host":"[::1]"}}}')
    (root / "config.json").write_text(json.dumps(cfg))
    env = {"HOME": str(root), "TMPDIR": str(root), "PATH": node_dir + os.pathsep + os.environ["PATH"]}
    if row["Parent"] == "yes":
        env.update(APP_MARKER="parent", APP_VALUE="parent", CLOUDSDK_CORE_PROJECT="fake",
                   OTHER_EMULATOR_HOST="fake", FIREEMU_FAKE="fake", GOOGLE_APPLICATION_CREDENTIALS="/fake/parent.json",
                   CLOUDSDK_CONFIG="/fake/parent", FIREBASE_CONFIG="invalid")
    args = [binary, "up", "--project", PROJECT, "--config", "config.json", "--only", "auth,functions,firestore",
            "--runner-script", ROOT / "tools/runner-node/femu_runner.mjs", "--owner-stdin", "--ready-file",
            "ready.json", "--http-port", "0", "--firestore-port", "0", "--functions-port", "0", "--tasks-port", "0", "--ui-port", "auto"]
    with (root / "stderr.log").open("w") as log, subprocess.Popen(
            args, cwd=root, env=env, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=log) as child:
        try:
            hosts = wait_ready(root / "ready.json", child, "worker")["environment"]
            auth = int(hosts["FIREBASE_AUTH_EMULATOR_HOST"].split(":")[-1])
            port = int(hosts["FIREEMU_FUNCTIONS_HOST"].split(":")[-1])

            def probe(query=""):
                conn = http.client.HTTPConnection("::1" if strict else "127.0.0.1", port, timeout=10)
                try:
                    conn.request("GET", f"/{PROJECT}/us-central1/probe{query}", headers={"X-Forwarded-For": "192.0.2.1"})
                    return json.load(conn.getresponse())
                finally:
                    conn.close()

            def signup(name):
                status, body = http_json(auth, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=fake",
                                         {"email": name + "@example.com", "password": "secret123"})
                assert status == 200, (name, status, body.get("error"))

            initial = probe()
            assert initial["isolated"] and initial["value"] == "file", (row, initial)
            assert initial.get("parent") == (None if strict else env.get("APP_MARKER"))
            if strict:
                assert initial["peer"] == "::1", initial
            if not strict and row["File"] in ("env", "env.local"):
                with ThreadPoolExecutor(limit) as pool:
                    if limit == 8:
                        list(pool.map(signup, ["tx0", "tx1"]))
                        assert probe("?count")["n"] == 2
                    list(pool.map(signup, [f"user{i}" for i in range(limit)]))
                    assert probe()["peak"] == limit
                    if default_limit:
                        return
                    signup("loop0")
                    assert probe()["denied"]
                    output = (root / "stderr.log").read_text()
                    assert output.count(f"hint: function concurrency limit reached (functions.maxGlobalConcurrency = {limit})") == 1, output
                if limit == 8:
                    # Each reply takes 750 ms. The innermost call returns after the outer two-second deadline.
                    with ThreadPoolExecutor(4) as pool:
                        futures = []
                        for i in range(4):
                            futures.append(pool.submit(signup, f"slow{i}"))
                            time.sleep(0.55)
                        for future in futures:
                            future.result()
                assert probe()["pid"] == initial["pid"]
        except Exception:
            print((root / "stderr.log").read_text(), file=sys.stderr)
            raise
        finally:
            child.stdin.close()
            try:
                child.wait(10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(5)
                raise


if __name__ == "__main__":
    # Resolve Node before replacing HOME. A version manager shim may need the caller's configuration.
    node = subprocess.check_output(["node", "-p", "process.execPath"], text=True, timeout=10).strip()
    with (ROOT / "verification/pict/functions-worker.tsv").open() as table:
        for case in csv.DictReader(table, delimiter="\t"):
            with tempfile.TemporaryDirectory() as directory:
                check(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(directory), case, os.path.dirname(node))
                print("PASS", case)
    with tempfile.TemporaryDirectory() as directory:
        check(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(directory),
              {"Profile": "emulator", "File": "env", "Parent": "yes"}, os.path.dirname(node), default_limit=True)
        print("PASS nine concurrent signups with the default limit")
