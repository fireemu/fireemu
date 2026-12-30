"""Native background concurrency regression. Run with build/femu_cli as the only argument."""

import base64
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sys
import tempfile
from urllib.request import urlopen

from cli_toml_number import outcome
from functions_retry_idle import PROJECT, SESSION, call, sample, wait_for

FIXTURE = r"""
const {appendFileSync, existsSync} = require("node:fs");
const wake = new Int32Array(new SharedArrayBuffer(4));
const mark = (phase, id) => appendFileSync(state + "/events", JSON.stringify([phase,id,process.pid]) + "\n");
const failed = new Set();
for (const [name, concurrency] of Object.entries({alpha:6,beta:1,gamma:6,implicit:undefined,
                                                ordered:6,retry:6,late:6,secret:6,secretLate:6})) {
    const fn = exports[name] = async event => {
        const {id, barrier} = event.data.message.attributes;
        mark("start", id);
        if (id === "retry0" && !failed.has(id)) {
            failed.add(id);
            mark("fail", id);
            throw new Error("retry once");
        }
        while (barrier && !existsSync(state + "/" + barrier) && !existsSync(state + "/release"))
            await Atomics.waitAsync(wake, 0, 0, 10).value;
        mark("end", id);
    };
    fn.__endpoint = {platform:"gcfv2", concurrency, timeoutSeconds:["late", "secretLate"].includes(name) ? 1 : 60,
        secretEnvironmentVariables:name.startsWith("secret") ? [{key:"PRIVATE_VALUE"}] : [],
        eventTrigger:{eventType:"google.cloud.pubsub.topic.v1.messagePublished",
                      retry:name === "retry", eventFilters:{topic:name}}};
}
exports.ping = async (req,res) => {
    mark("http","ping");
    while (existsSync(state + "/hold") && !existsSync(state + "/release"))
        await Atomics.waitAsync(wake, 0, 0, 10).value;
    res.json({ok:true});
};
exports.ping.__endpoint = {platform:"gcfv2",httpsTrigger:{}};
exports.privatePing = (req,res) => exports.ping(req,res);
exports.privatePing.__endpoint = {...exports.ping.__endpoint,secretEnvironmentVariables:[{key:"PRIVATE_VALUE"}]};
exports.queue = async (req,res) => {
    mark("task","queue");
    while (existsSync(state + "/holdTask") && !existsSync(state + "/release"))
        await Atomics.waitAsync(wake, 0, 0, 10).value;
    mark("done","queue");
    res.status(204).end();
};
exports.queue.__endpoint = {platform:"gcfv2",taskQueueTrigger:{retryConfig:{maxAttempts:1}}};
exports.privateQueue = (req,res) => exports.queue(req,res);
exports.privateQueue.__endpoint = {...exports.queue.__endpoint,secretEnvironmentVariables:[{key:"PRIVATE_VALUE"}]};
exports.lateQueue = (req,res) => {
    mark("task","late");
    // Keep the runner from sending its own deadline response before the native watchdog fires.
    while (!existsSync(state + "/release")) Atomics.wait(wake, 0, 0, 10);
    mark("done","late");
    res.status(204).end();
};
exports.lateQueue.__endpoint = {...exports.privateQueue.__endpoint,timeoutSeconds:1};
"""


def observe(info, root, scenario):
    control = info["controlUrl"].split("/v1", 1)[0].rstrip("/")
    events = root / "events"
    events.touch()

    def rows():
        return [json.loads(line) for line in events.read_text().splitlines()]

    def seen(phase):
        return [key for step, key, _ in rows() if step == phase]

    def command(path, data):
        code, _, result = call(control, SESSION + path, info["controlToken"], method="POST", payload=data)
        assert code == 200, (path, result, rows())
        return result

    def publish(name, count, barrier="", keys=()):
        messages = []
        for i in range(count):
            message = {"attributes": {"id": name + str(i), "barrier": barrier if not keys or i == 0 else ""}}
            if i < len(keys):
                message["orderingKey"] = keys[i]
            messages.append(message)
        return command("/pubsub/topics/" + name + ":publish", {"messages": messages})

    def wait(phase, key):
        wait_for(lambda: key in seen(phase), (scenario, phase, key))

    def idle():
        assert command(":awaitIdle", {"compact": True, "timeoutSeconds": 8})["idle"]

    def enqueue(name="queue", future=False):
        tasks = "http://" + info["environment"]["CLOUD_TASKS_EMULATOR_HOST"]
        queue = f"/projects/{PROJECT}/locations/us-central1/queues/{name}/tasks"
        body = base64.b64encode(b'{"data":{}}').decode()
        task = {"httpRequest": {"body": body}}
        if future:
            task["scheduleTime"] = "2026-02-01T08:01:00Z"
        code, _, response = call(tasks, queue, None, method="POST", payload={"task": task})
        assert code == 200, response

    def ping():
        host = info["environment"]["FIREEMU_FUNCTIONS_HOST"]
        name = "privatePing" if scenario == "httpSecret" else "ping"
        with urlopen(f"http://{host}/{PROJECT}/us-central1/{name}", timeout=15) as reply:
            assert reply.status == 200

    def late_only(pending=0):
        code, _, result = call(control, SESSION + "/resources", info["controlToken"])
        assert code == 200, result
        service = next(item for item in result["services"] if item["service"] == "functions")
        gauges = {item["id"]: item["current"] for item in service["gauges"]}
        return gauges["outbox.records"] == pending and gauges["invocations.running"] == 1

    if scenario in ("codebase", "function"):
        for name in ("alpha", "beta", "gamma"):
            publish(name, 14, name)
        wait_for(lambda: len(seen("start")) >= 13, scenario)
        assert Counter(x.rstrip("0123456789") for x in seen("start")) == dict(alpha=6, beta=1, gamma=6)
        assert len({pid for _, _, pid in rows()}) == (1 if scenario == "codebase" else 3)
        (root / "beta").touch()
        wait("end", "beta13")
        assert len(seen("end")) == 14
        (root / "release").touch()
        idle()
        expected = sorted(name + str(i) for name in ("alpha", "beta", "gamma") for i in range(14))
        assert sorted(seen("start")) == sorted(seen("end")) == expected
        live, peak, total = Counter(), Counter(), 0
        for phase, key, _ in rows():
            owner = key.rstrip("0123456789")
            live[owner] += 1 if phase == "start" else -1
            peak[owner] = max(peak[owner], live[owner])
            total = max(total, sum(live.values()))
        assert total == 13 and peak == dict(alpha=6, beta=1, gamma=6)
        assert len({pid for _, _, pid in rows()}) == (1 if scenario == "codebase" else 3)
    elif scenario == "fair":
        # A full cap leaves beta behind the backlog of alpha. Releasing one alpha
        # must give beta a turn even though the next alpha is still eligible.
        messages = [{"attributes": {"id": f"alpha{i}", "barrier": "first" if i == 0 else "release"}}
                    for i in range(6)]
        command("/pubsub/topics/alpha:publish", {"messages": messages})
        wait("start", "alpha2")
        publish("beta", 1)
        (root / "first").touch()
        wait("end", "beta0")
        assert seen("start").index("beta0") < 4
    elif scenario.startswith("reserve"):
        cap = int(scenario[-1]) - 1 if scenario[-1].isdigit() else 3
        command("/clock:advance", {"seconds": 1})
        publish("alpha", 6, "release")
        wait("start", f"alpha{cap - 1}")
        ping()
        enqueue()
        wait("task", "queue")
        assert len(seen("start")) == cap
    elif scenario == "taskFair":
        command("/clock:advance", {"seconds": 1})
        (root / "hold").touch()
        with ThreadPoolExecutor(1) as pool:
            http = pool.submit(ping)
            try:
                wait("http", "ping")
                messages = [{"attributes": {"id": f"alpha{i}", "barrier": "first" if i == 0 else "release"}}
                            for i in range(6)]
                command("/pubsub/topics/alpha:publish", {"messages": messages})
                wait("start", "alpha2")
                enqueue()
                (root / "first").touch()
                wait("task", "queue")
                assert [step for step, _, _ in rows()].index("task") < 6
            finally:
                (root / "release").touch()
            http.result()
    elif scenario == "duplicate":
        rule = {"match": {"operation": "functions.deliver", "nth": 1}, "action": {"type": "duplicate", "count": 1}}
        code, _, result = call(control, SESSION + "/faultPlan", info["controlToken"], method="PUT", payload={"rules": [rule]})
        assert code == 200, result
        publish("ordered", 2, "first", ["same", "same"])
        wait("start", "ordered0")
        (root / "first").touch()
        idle()
        assert seen("start") == ["ordered0", "ordered0", "ordered1"]
        assert [phase for phase, _, _ in rows()] == ["start", "end"] * 3
    elif scenario in ("serialLate", "secretLate"):
        command("/clock:advance", {"seconds": 1})
        name = "late" if scenario == "serialLate" else "secretLate"
        publish(name, 1, "first")
        wait("start", name + "0")
        wait_for(late_only, scenario)
        publish("alpha", 1)
        if scenario == "secretLate":
            enqueue()
        (root / "first").touch()
        idle()
        assert [step for step, _, _ in rows()][:2] == ["start", "end"]
    elif scenario == "eventWriter":
        command("/clock:advance", {"seconds": 1})
        (root / "holdTask").touch()
        enqueue()
        wait("task", "queue")
        publish("secret", 1)
        for _ in range(5):
            enqueue()
        (root / "release").touch()
        idle()
        assert [step for step, _, _ in rows()][:4] == ["task", "done", "start", "end"], rows()
        assert len(seen("done")) == 6
    elif scenario == "taskWriter":
        command("/clock:advance", {"seconds": 1})
        publish("alpha", 1, "first")
        wait("start", "alpha0")
        enqueue("privateQueue")
        publish("gamma", 12)
        (root / "first").touch()
        idle()
        assert [step for step, _, _ in rows()][:4] == ["start", "end", "task", "done"], rows()
        assert len(seen("end")) == 13
    elif scenario in ("futureWriter", "limitedWriter"):
        if scenario == "futureWriter":
            command("/clock:advance", {"seconds": 1})
        publish("alpha", 1, "first")
        wait("start", "alpha0")
        enqueue("privateQueue", future=scenario == "futureWriter")
        publish("gamma", 1)
        wait("end", "gamma0")
        assert not seen("task")
        (root / "first").touch()
        command("/clock:advance", {"seconds": 60})
        wait("done", "queue")
        idle()
    elif scenario == "lateTask":
        command("/clock:advance", {"seconds": 1})
        enqueue("lateQueue")
        wait("task", "late")
        wait_for(late_only, scenario)
        publish("alpha", 1)
        assert late_only(pending=1), rows()
        (root / "release").touch()
        idle()
        assert [step for step, _, _ in rows()] == ["task", "done", "start", "end"], rows()
    elif scenario in ("httpBusy", "httpSecret"):
        (root / "hold").touch()
        with ThreadPoolExecutor(1) as pool:
            http = pool.submit(ping)
            try:
                wait("http", "ping")
                publish("secret" if scenario == "httpBusy" else "alpha", 1)
                command("/clock:advance", {"seconds": 1})
                assert not seen("start")
                if scenario == "httpBusy":
                    publish("gamma", 1)
                    wait("end", "gamma0")
                    assert seen("start") == ["gamma0"]
            finally:
                (root / "release").touch()
            http.result()
        idle()
        assert seen("end") == (["gamma0", "secret0"] if scenario == "httpBusy" else ["alpha0"])
    elif scenario in ("privateTask", "taskBlocksSecret"):
        command("/clock:advance", {"seconds": 1})
        (root / "holdTask").touch()
        enqueue("privateQueue" if scenario == "privateTask" else "queue")
        wait("task", "queue")
        publish("alpha" if scenario == "privateTask" else "secret", 1)
        (root / "release").touch()
        idle()
        assert [step for step, _, _ in rows()] == ["task", "done", "start", "end"]
    elif scenario == "secretTaskWaits":
        command("/clock:advance", {"seconds": 1})
        publish("alpha", 1, "first")
        wait("start", "alpha0")
        enqueue("privateQueue")
        (root / "first").touch()
        idle()
        assert [step for step, _, _ in rows()] == ["start", "end", "task", "done"]
    elif scenario in ("configured", "production", "serial"):
        publish("implicit", 4, "release")
        wait("start", "implicit0")
        publish("beta", 1)
        if scenario != "serial":
            wait("end", "beta0")
        if scenario == "production":
            wait("start", "implicit3")
        (root / "release").touch()
        idle()
        sequence = [(step, key) for step, key, _ in rows()]
        if scenario != "production":
            assert sequence.index(("end", "implicit0")) < sequence.index(("start", "implicit1"))
        if scenario == "serial":
            assert seen("start") == [f"implicit{i}" for i in range(4)] + ["beta0"]
    elif scenario == "declaredOnly":
        publish("secret", 2, "hold")
        wait("start", "secret1")
        publish("gamma", 1)
        wait("end", "gamma0")
        assert seen("end") == ["gamma0"]
        (root / "release").touch()
        idle()
    elif scenario == "secret":
        publish("alpha", 1, "first")
        wait("start", "alpha0")
        publish("secret", 14, "second")
        publish("gamma", 1)
        (root / "first").touch()
        wait("start", "secret0")
        (root / "second").touch()
        idle()
        assert seen("start") == ["alpha0"] + ["secret" + str(i) for i in range(14)] + ["gamma0"]
        assert [step for step, _, _ in rows()] == ["start", "end"] * 16
    else:
        publish(scenario, 6, "first", ["k\x00a", "k\x00a", "k\x00b", "", None])
        wait("end", scenario + "5")
        wait("end", scenario + "2")
        if scenario == "retry":
            wait("fail", "retry0")
            def waiting():
                code, _, result = call(control, SESSION + ":awaitIdle", info["controlToken"], method="POST",
                                       payload={"scope": "all", "timeoutSeconds": 0})
                if code != 504:
                    return False
                status = result["diagnostics"] if "diagnostics" in result else result["error"]["status"]
                return status["retryWaiting"] == 1
            wait_for(waiting, "retry waiting")
            assert "retry1" not in seen("start")
            command("/clock:advance", {"seconds": 60})
            wait_for(lambda: seen("start").count("retry0") == 2, "retry")
        if scenario == "late":
            def expired():
                code, _, result = call(control, SESSION + "/resources", info["controlToken"])
                assert code == 200, result
                service = next(item for item in result["services"] if item["service"] == "functions")
                gauges = {item["id"]: item["current"] for item in service["gauges"]}
                return gauges["outbox.records"] == 1 and gauges["invocations.running"] == 1
            wait_for(expired, "late")
        assert scenario + "1" not in seen("start")
        (root / "first").touch()
        wait("end", scenario + "1")
        sequence = [(step, key) for step, key, _ in rows()]
        assert sequence.index(("end", scenario + "0")) < sequence.index(("start", scenario + "1"))
    (root / "release").touch(exist_ok=True)
    idle()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "settings.json"
        for exact in (False, True):
            for value in (None, "configured", "production", "serial", "invalid"):
                key = "functions.eventConcurrency"
                functions = {"eventConcurrency": value} if value else {}
                path.write_text(json.dumps({"schemaVersion": 1, "profile": "strict", "productionExact": exact,
                                            "functions": functions}))
                code, rows, error = outcome(Path(sys.argv[1]).resolve(), path, key)
                if value == "invalid":
                    assert code != 0
                else:
                    assert code == 0, error
                    assert json.loads(rows)[0]["value"] == (value or ("production" if exact else "configured")), rows
    for scenario in sys.argv[2:] or ("codebase", "function", "configured", "production", "serial", "reserve", "fair",
                                      "ordered", "retry", "late", "secret", "declaredOnly", "reserve2", "reserve3", "taskFair",
                                      "duplicate", "serialLate", "secretLate", "privateTask", "taskBlocksSecret", "secretTaskWaits",
                                      "eventWriter", "taskWriter", "httpBusy", "httpSecret", "lateTask",
                                      "limitedWriter", "futureWriter"):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            sdk = root / "empty"
            sdk.mkdir()
            options = {"maxGlobalConcurrency": 4 if scenario in ("reserve", "fair", "taskFair") else 80}
            if scenario in ("configured", "production", "serial"):
                options["eventConcurrency"] = scenario
            if scenario in ("reserve2", "reserve3"):
                options["maxGlobalConcurrency"] = int(scenario[-1])
            if scenario == "serialLate":
                options["eventConcurrency"] = "serial"
            try:
                sample(Path(sys.argv[1]).resolve(), False, sdk, root, "emulator", scenario, FIXTURE, observe,
                       isolation="function" if scenario == "function" else "codebase", event_options=options,
                       local_secrets="PRIVATE_VALUE=fixture\n" if scenario in (
                           "secret", "secretLate", "privateTask", "taskBlocksSecret", "secretTaskWaits",
                           "eventWriter", "taskWriter", "httpBusy", "httpSecret", "lateTask", "limitedWriter", "futureWriter") else None)
            except Exception:
                for name in ("events", "daemon.log"):
                    if (root / name).exists():
                        print((root / name).read_text()[-2000:], file=sys.stderr)
                raise
            print(scenario, "ok", flush=True)
