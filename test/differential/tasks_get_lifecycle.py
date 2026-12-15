import argparse, base64, http.client, json, re, subprocess, tempfile, time
from pathlib import Path

parser = argparse.ArgumentParser(description="Compare strict Cloud Tasks GET over the public ports.")
parser.add_argument("reference_build", type=Path)
parser.add_argument("--native", type=Path, default=Path("build/femu_cli"))
parser.add_argument("--reference", type=Path, default=None, help="reference fireemu binary (default: <reference_build>/target/debug/fireemu)")
args = parser.parse_args()
rust = args.reference_build.resolve()
reference = args.reference.resolve() if args.reference else rust / "target/debug/fireemu"
native = args.native.resolve()
runner_fixture = (rust / "tools/runner-node/generation-runner.test.mjs").read_text()
express = runner_fixture.split("const expressDouble = `",1)[1].split("`;",1)[0].replace("options.verify(req,res,raw);", "options.verify?.(req,res,raw);req.rawBody??=raw;").replace("res.end('parser error')", "res.end(String(error.stack ?? error))").replace("if (i < middleware.length) middleware[i++](req,res,next);", "while (i < middleware.length && middleware[i].length === 4) i++; if (i < middleware.length) middleware[i++](req,res,next);")
project, region = "demo-queue-compare", "us-central1"
resource = f"/projects/{project}/locations/{region}/queues/work"

def request(port, method, target, body=None, headers=None):
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        client.request(method, target, body, {**({"Content-Type":"application/json"} if body else {}), **(headers or {})})
        response=client.getresponse()
        return response.status, response.read().decode()
    finally:
        client.close()

def exercise(binary, fixture, output, is_rust):
    args=[str(binary),"up","--only","functions","--functions",str(fixture),"--project",project,
          "--http-port","0","--firestore-port","0","--functions-port","0","--tasks-port","0",
          "--ready-file",str(output),"--owner-stdin"]
    if is_rust:
        args += ["--eventarc-port","0","--ui-port","0", "--log-verbosity","quiet"]
    else: args += ["--runner-script", str(native.parent.parent / "tools/runner-node/femu_runner.mjs")]
    cfg = fixture.parent / "config.json"
    config={"schemaVersion":1,"appCheck":{"enabled":False},"profile":"strict","functions":{"clock":{"tasks":"virtual"}},
            "daemon":{"clockStart":"2026-02-01T08:00:00Z"}}
    config["functions"]["taskNameReuse"]="immediate"
    config["functions"]["maxGlobalConcurrency"] = 3
    cfg.write_text(json.dumps(config))
    args += ["--config",str(cfg)]
    with (fixture.parent/"diagnostic.log").open("wb+") as diagnostic:
        child=subprocess.Popen(args,cwd=fixture,stdin=subprocess.PIPE,stdout=diagnostic,stderr=subprocess.STDOUT)
        try:
            deadline=time.monotonic()+25
            while not output.is_file():
                if child.poll() is not None or time.monotonic() > deadline:
                    diagnostic.seek(0)
                    raise AssertionError(diagnostic.read().decode())
                time.sleep(.02)
            ready=json.loads(output.read_text())
            tp=int(ready["environment"]["CLOUD_TASKS_EMULATOR_HOST"].rsplit(":",1)[1])
            cp=int(ready["controlUrl"].rsplit(":",1)[1].split("/")[0])
            auth={"Authorization":"Bearer "+ready["controlToken"]}
            def enqueue(id, size=7, future=None):
                envelope={"data":{"text":"x"*size}}
                command={"task":{"name":resource[1:]+"/tasks/"+id,
                         "httpRequest":{"body":base64.b64encode(json.dumps(envelope).encode()).decode()}}}
                if future: command["task"]["scheduleTime"]=future
                return request(tp,"POST",resource+"/tasks",json.dumps(command))
            def check_resources(running, in_flight, history):
                status, text = request(cp, "GET", "/v1/sessions/default/resources", headers=auth)
                assert status == 200, text
                service = next(s for s in json.loads(text)["services"] if s["service"] == "functions")
                for gauge_id, current, limit in (("invocations.running", running, 3),
                                                 ("tasks.in_flight", in_flight, None),
                                                 ("history.records", history, 1000),
                                                 ("dead_letters.records", 0, 500)):
                    matches = [g for g in service["gauges"] if g["id"] == gauge_id]
                    assert matches == [{"id": gauge_id, "measure": "logical", "unit": "count",
                                        "current": current, "limit": limit, "reclaimable": 0}], (gauge_id, matches)
            def idle():
                return request(cp,"POST","/v1/sessions/default:awaitIdle",'{}',auth)
            def advance(seconds):
                return request(cp,"POST","/v1/sessions/default/clock:advance",json.dumps({"seconds":seconds}),auth)
            check_resources(0, 0, 0)
            assert enqueue("one",future="2026-02-01T08:00:01Z")[0]==200
            check_resources(0, 1, 0)
            assert enqueue("two", future="2026-02-01T10:00:00Z")[0] == 200
            check_resources(0, 2, 0)
            target=resource+"/tasks/one"
            assert advance(1)[0]==200
            def wait_marker(name):
                end=time.monotonic()+3
                while not (fixture/name).exists() and time.monotonic()<end: time.sleep(.01)
                assert (fixture/name).exists(),name
            def get(view="BASIC"):
                code,text=request(tp,"GET",target+"?responseView="+view)
                try: body=json.loads(text)
                except ValueError:return code,text
                if "httpRequest" in body:
                    body["httpRequest"]["url"]=re.sub(r"127\.0\.0\.1:[0-9]+","127.0.0.1:PORT",body["httpRequest"]["url"])
                return code,body
            wait_marker("attempt-0")
            check_resources(1, 2, 0)
            assert request(tp, "DELETE", resource + "/tasks/two")[0] == 200
            check_resources(1, 1, 0)
            running=[get(), get("FULL")]
            (fixture/"release-0").touch()
            end=time.monotonic()+1
            while time.monotonic()<end:
                waiting=get()
                if isinstance(waiting[1],dict) and waiting[1].get("responseCount")==1: break
                time.sleep(.02)
            check_resources(0, 1, 1)
            assert advance(1)[0]==200
            wait_marker("attempt-1")
            check_resources(1, 1, 1)
            second=[get(), get("FULL")]
            status, text = request(cp, "POST", "/v1/sessions",
                                   json.dumps({"name":"clock-peer", "project":"demo-clock-peer"}), auth)
            assert status == 200, text
            # Hold an ordinary awaitIdle request open while observing the shared clock from another session.
            waiter = http.client.HTTPConnection("127.0.0.1", cp, timeout=10)
            try:
                waiter.request("POST", "/v1/sessions/default:awaitIdle", '{"timeoutSeconds":8}',
                               {"Content-Type":"application/json", **auth})
                status, text = request(cp, "POST", "/v1/sessions/clock-peer/clock:advance",
                                       '{"millis":0}', auth)
                assert status == 200 and json.loads(text) == {
                    "clock":"2026-02-01T08:00:02Z", "running":False, "backwardsSets":0,
                }, text
                (fixture/"release-1").touch()
                settled = waiter.getresponse()
                assert settled.status == 200 and json.loads(settled.read())["idle"] is True
            finally:
                waiter.close()
            assert idle()[0]==200
            check_resources(0, 0, 2)
            finished=get()
            assert "existed recently" in finished[1]["error"]["message"]
            assert enqueue("one", future="2026-02-01T10:00:00Z")[0]==200
            check_resources(0, 1, 2)
            recreated=get()
            assert recreated[0]==200 and "dispatchCount" not in recreated[1]
            assert advance(1)[0]==200
            assert request(tp,"DELETE",target)[0]==200
            check_resources(0, 0, 2)
            assert advance(3599)[0]==200
            latest=get()
            assert "existed recently" in latest[1]["error"]["message"]
            assert advance(1)[0]==200
            expired=get()
            assert expired[1]["error"]["message"]=="Requested entity was not found."
            for marker in fixture.glob("attempt-*"):
                marker.unlink()
            for marker in fixture.glob("release-*"):
                marker.unlink()
            return [running,waiting,second,finished,recreated,latest,expired]

        finally:
            child.stdin.close()
            try:
                child.wait(timeout=8)
            except subprocess.TimeoutExpired:
                child.terminate()
                try: child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=3)

with tempfile.TemporaryDirectory(prefix="femu-tasks-live-reference-") as tmp:
    fixture=Path(tmp)/"functions"
    fixture.mkdir()
    (fixture/"package.json").write_text('{"main":"index.cjs","private":true}')
    (fixture/"index.cjs").write_text("""
const {existsSync,writeFileSync}=require('node:fs');
const {join}=require('node:path');
const gate=new Int32Array(new SharedArrayBuffer(4));
const task=async(req,res)=>{
  const attempt=req.headers['x-cloudtasks-taskretrycount'];
  writeFileSync(join(__dirname,'attempt-'+attempt),'1');
  while(!existsSync(join(__dirname,'release-'+attempt))) await Atomics.waitAsync(gate,0,0,10).value;
  res.status(attempt==='0'?503:204).end();
};
exports.work=task.bind(null);
exports.work.__endpoint={platform:'gcfv2',taskQueueTrigger:{rateLimits:{maxConcurrentDispatches:2,maxDispatchesPerSecond:500},retryConfig:{maxAttempts:2,minBackoffSeconds:1,maxBackoffSeconds:1}}};

""")
    for dep, data in {
            "express/package.json":'{"name":"express","version":"5.0.0","main":"index.cjs"}',
            "express/index.cjs":express,
    }.items():
        p=fixture/"node_modules"/dep
        p.parent.mkdir(parents=True,exist_ok=True)
        p.write_text(data)
    expected=exercise(reference,fixture,fixture.parent/"rust-ready.json",True)
    actual=exercise(native,fixture,fixture.parent/"c-ready.json",False)
    for phase, expected_value, actual_value in zip(
        ("first", "retry", "second", "finished", "recreated", "latest", "expired"),
        expected,
        actual,
    ):
        assert actual_value == expected_value, (phase, actual_value, expected_value)
        print(phase, "matches")
