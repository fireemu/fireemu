"""Native background concurrency regression. Run with build/femu_cli as the only argument."""

import base64
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sys
import tempfile
import time
from urllib.request import urlopen

from cli_toml_number import outcome
from functions_retry_idle import PROJECT, SESSION, call, sample, wait_for

# mode, declared concurrency, maxInstances, CPU, expected simultaneous entries
CAPACITY = {
    "prodDefault": ("production", 1, None, 1, 1),
    "prodOne": ("production", 1, 1, 1, 1),
    "prodThree": ("production", 1, 3, 1, 1),
    "scaledThree": ("scaled", 1, 3, 1, 3),
    "scaledSix": ("scaled", 6, 3, 1, 18),
    "scaledSmall": ("scaled", None, 5, .5, 5),
    "scaledFirst": ("scaled", None, 2, None, 2),
    "scaledDefault": ("scaled", 1, None, 1, 20),
    "scaledZero": ("scaled", 1, 0, 1, 20),
    "scaledReserve": ("scaled", 1, 100, 1, 60),
    "scaledHundred": ("scaled", 1, 100, 1, 100),
    "watchShrink": ("scaled", 1, 3, 1, 3),
    "reloadShrink": ("scaled", 1, 3, 1, 3),
}

for exact in (False, True):
    for mode in (None, "configured", "production", "serial", "scaled"):
        effective = mode or ("production" if exact else "configured")
        limit = {"configured": 1, "production": 80, "serial": 1, "scaled": 3}[effective]
        CAPACITY[f"profile{int(exact)}-{mode}"] = (mode, 1 if mode == "scaled" else None, 3, 1, limit)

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
exports.asyncQueue = (req,res) => exports.queue(req,res);
exports.asyncQueue.__endpoint = {...exports.privateQueue.__endpoint,timeoutSeconds:1};
exports.singleQueue = (req,res) => exports.queue(req,res);
exports.singleQueue.__endpoint = {platform:"gcfv2",concurrency:1,timeoutSeconds:1,
    taskQueueTrigger:{rateLimits:{maxConcurrentDispatches:1},retryConfig:{maxAttempts:1}}};
exports.parallelQueue = (req,res) => exports.queue(req,res);
exports.parallelQueue.__endpoint = {platform:"gcfv2",concurrency:1,timeoutSeconds:5,
    taskQueueTrigger:{rateLimits:{maxConcurrentDispatches:6},retryConfig:{maxAttempts:1}}};
exports.retryQueue = async (req,res) => {
    if (!failed.has("queue")) {
        failed.add("queue");
        mark("fail","queue");
        res.status(500).end();
        return;
    }
    await exports.queue(req,res);
};
exports.retryQueue.__endpoint = {...exports.privateQueue.__endpoint,
    taskQueueTrigger:{retryConfig:{maxAttempts:2,minBackoffSeconds:1,maxBackoffSeconds:1}}};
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

    if scenario in CAPACITY:
        expected = CAPACITY[scenario][-1]
        total = max(6, expected + 1)
        if scenario == "watchShrink":
            # Warm the isolated worker before changing the source on disk.
            publish("burst", 1)
            idle()
            assert seen("end") == ["burst0"]
            events.write_text("")
            source = root / "functions/index.cjs"
            text = source.read_text()
            assert '"maxInstances": 3' in text
            source.write_text(text.replace('"maxInstances": 3', '"maxInstances": 1'))
            wait_for(lambda: "trigger manifest changed" in (root / "daemon.log").read_text(), scenario)
            assert "previous generation continues serving" in (root / "daemon.log").read_text()
        publish("burst", total, "hold")
        wait_for(lambda: len(seen("start")) >= expected, scenario)
        time.sleep(.2)
        assert len(seen("start")) == expected, rows()
        if scenario == "reloadShrink":
            (root / "reload").touch()
            wait_for(lambda: (root / "sent").exists(), scenario)
            for i in range(2):
                (root / f"burst{i}").touch()
                wait("end", f"burst{i}")
                time.sleep(.2)
                assert len(seen("start")) == 3, rows()
            (root / "burst2").touch()
            wait("start", "burst3")
            time.sleep(.2)
            assert len(seen("start")) == 4, rows()
        (root / "release").touch()
        idle()
        assert len(seen("end")) == total
    elif scenario in ("implicitLate", "scaledLate"):
        limit = 1 if scenario == "implicitLate" else 3
        publish("burst", 1, "first")
        wait("start", "burst0")
        wait_for(late_only, scenario)
        publish("burst", 4, "second")
        expected = 2 if limit == 1 else 3
        wait_for(lambda: len(seen("start")) >= expected, scenario)
        time.sleep(.15)
        assert len(seen("start")) == expected, rows()
        (root / "release").touch()
    elif scenario in ("codebase", "function"):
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
    elif scenario.startswith(("serial:", "configured:")):
        mode, second, third = scenario.split(":")
        publish("alpha", 1, "first")
        wait("start", "alpha0")
        publish(second, 1)
        publish(third, 1)
        (root / "first").touch()
        idle()
        if mode == "serial" or second == "secret":
            assert seen("start") == ["alpha0", second + "0", third + "0"], rows()
        else:
            assert sorted(seen("end")) == ["alpha0", "beta0", "gamma0"]
    elif scenario == "secretFair":
        command("/clock:advance", {"seconds": 1})
        publish("secret", 8, "first")
        wait("start", "secret0")
        enqueue()
        (root / "first").touch()
        idle()
        assert [step for step, _, _ in rows()][:4] == ["start", "end", "task", "done"], rows()
        assert len(seen("end")) == 8
    elif scenario == "retryEpoch":
        command("/clock:set", {"instant": "1970-01-01T00:00:00Z", "allowBackwards": True})
        enqueue("retryQueue")
        wait("fail", "queue")
        publish("alpha", 1, "first")
        wait("start", "alpha0")
        time.sleep(1.4)
        publish("gamma", 1)
        (root / "first").touch()
        wait("done", "queue")
        idle()
        assert [step for step, _, _ in rows()][:5] == ["fail", "start", "end", "task", "done"], rows()
    elif scenario == "parallelQueue":
        command("/clock:advance", {"seconds": 1})
        (root / "holdTask").touch()
        started = time.monotonic()
        for _ in range(6):
            enqueue("parallelQueue")
        wait_for(lambda: len(seen("task")) == 6, scenario)
        assert not seen("done")
        (root / "release").touch()
        idle()
        assert len(seen("done")) == 6 and time.monotonic() - started < 5, rows()
    elif scenario == "serialTasks":
        command("/clock:advance", {"seconds": 1})
        (root / "holdTask").touch()
        enqueue("privateQueue")
        wait("task", "queue")
        for _ in range(3):
            enqueue("privateQueue")
        publish("alpha", 2)
        (root / "release").touch()
        idle()
        assert [step for step, _, _ in rows() if step in ("task", "start")] == [
            "task", "start", "task", "start", "task", "task"], rows()
    elif scenario == "asyncSlot":
        command("/clock:advance", {"seconds": 1})
        (root / "holdTask").touch()
        enqueue("singleQueue")
        wait("task", "queue")
        time.sleep(1.4)
        command("/clock:advance", {"seconds": 1})
        enqueue("singleQueue")
        time.sleep(0.2)
        assert seen("task") == ["queue"], rows()
        (root / "release").touch()
        wait_for(lambda: len(seen("done")) == 2, scenario)
        assert [step for step, _, _ in rows()] == ["task", "done"] * 2, rows()
    elif scenario == "asyncTimeout":
        command("/clock:advance", {"seconds": 1})
        (root / "holdTask").touch()
        enqueue("asyncQueue")
        wait("task", "queue")
        time.sleep(1.4)
        publish("alpha", 1)
        time.sleep(0.2)
        assert not seen("start"), rows()
        (root / "release").touch()
        wait("done", "queue")
        wait("end", "alpha0")
    elif scenario in ("reloadRunning", "reloadLate"):
        name = "secret" if scenario == "reloadRunning" else "secretLate"
        publish(name, 1, "first")
        wait("start", name + "0")
        (root / "reload").touch()
        wait_for(lambda: (root / "sent").exists(), scenario)
        if scenario == "reloadLate":
            wait_for(late_only, scenario)
        publish("alpha", 1)
        time.sleep(0.2)
        assert not seen("start")[1:], rows()
        (root / "first").touch()
        wait("end", "alpha0")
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
    elif scenario in ("httpBusy", "httpSecret", "serialHttp"):
        (root / "hold").touch()
        with ThreadPoolExecutor(1) as pool:
            http = pool.submit(ping)
            try:
                wait("http", "ping")
                publish("alpha" if scenario == "httpSecret" else "secret", 1)
                command("/clock:advance", {"seconds": 1})
                assert not seen("start")
                if scenario == "serialHttp":
                    publish("gamma", 1)
                    command("/clock:advance", {"seconds": 1})
                    assert not seen("start"), rows()
                elif scenario == "httpBusy":
                    publish("gamma", 1)
                    wait("end", "gamma0")
                    assert seen("start") == ["gamma0"]
            finally:
                (root / "release").touch()
            http.result()
        idle()
        assert seen("end") == {"httpBusy": ["gamma0", "secret0"], "httpSecret": ["alpha0"],
                               "serialHttp": ["secret0", "gamma0"]}[scenario], rows()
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
            for value in (None, "configured", "production", "serial", "scaled", "invalid", "Scaled", 4, True):
                key = "functions.eventConcurrency"
                functions = {"eventConcurrency": value} if value else {}
                path.write_text(json.dumps({"schemaVersion": 1, "profile": "strict", "productionExact": exact,
                                            "functions": functions}))
                code, rows, error = outcome(Path(sys.argv[1]).resolve(), path, key)
                if value in ("invalid", "Scaled", 4, True):
                    assert code != 0
                else:
                    assert code == 0, error
                    assert json.loads(rows)[0]["value"] == (value or ("production" if exact else "configured")), rows
    matrix = ("serial:beta:secretLate", "configured:beta:gamma", "configured:secret:secretLate", "serial:secret:gamma")
    for case in sys.argv[2:] or (*CAPACITY, "implicitLate", "scaledLate", "scaled-ordered", "scaled-secret",
                                      "scaled-parallelQueue", "index-scaledThree", *matrix, "index-configured",
                                      "index-production", "index-serial", "parallelQueue", "serialTasks", "serialHttp",
                                      "asyncSlot", "secretFair", "asyncTimeout", "retryEpoch", "reloadRunning",
                                      "reloadLate", "codebase", "function", "configured", "production", "serial", "reserve", "fair",
                                      "ordered", "retry", "late", "secret", "declaredOnly", "reserve2", "reserve3", "taskFair",
                                      "duplicate", "serialLate", "secretLate", "privateTask", "taskBlocksSecret", "secretTaskWaits",
                                      "eventWriter", "taskWriter", "httpBusy", "httpSecret", "lateTask",
                                      "limitedWriter", "futureWriter"):
        scenario = case.removeprefix("index-").removeprefix("scaled-")
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            sdk = root / "empty"
            sdk.mkdir()
            options = {"maxGlobalConcurrency": 4 if scenario in ("reserve", "fair", "taskFair") else 80}
            if scenario in ("configured", "production", "serial"):
                options["eventConcurrency"] = scenario
            if scenario in ("reserve2", "reserve3"):
                options["maxGlobalConcurrency"] = int(scenario[-1])
            if scenario in ("serialLate", "serialTasks", "serialHttp"):
                options["eventConcurrency"] = "serial"
            if ":" in scenario:
                options["eventConcurrency"] = scenario.split(":")[0]
            runner = Path(__file__).resolve().parents[3] / "tools/runner-node/index.mjs" if case.startswith("index-") else None
            fixture = FIXTURE
            if case.startswith("scaled-"):
                options["eventConcurrency"] = "scaled"
            if scenario in CAPACITY or scenario in ("implicitLate", "scaledLate"):
                mode, declared, instances, cpu, _ = CAPACITY.get(scenario,
                    ("configured", None, None, 1, 1) if scenario == "implicitLate" else ("scaled", 1, 3, 1, 3))
                if mode is not None:
                    options["eventConcurrency"] = mode
                if scenario == "scaledHundred" or scenario.startswith("profile"):
                    options["maxGlobalConcurrency"] = 134
                descriptor = {"platform":"gcfv2", "concurrency":declared, "cpu":cpu, "maxInstances":instances,
                              "timeoutSeconds":1 if scenario.endswith("Late") else 60,
                              "eventTrigger":{"eventType":"google.cloud.pubsub.topic.v1.messagePublished",
                                              "eventFilters":{"topic":"burst"}}}
                key = "__endpoint"
                if scenario == "scaledFirst":
                    key = "__femuTrigger"
                    descriptor = {"generation":1, "maxInstances":2, "trigger":{"type":"pubsub","topic":"burst"}}
                fixture += """
exports.burst = async event => {
    const {id,barrier} = (event.data?.message ?? event).attributes;
    mark("start",id);
    while (!existsSync(state+"/"+id) && !existsSync(state+"/"+barrier) && !existsSync(state+"/release"))
        await Atomics.waitAsync(wake, 0, 0, 10).value;
    mark("end",id);
};
""" + "exports.burst." + key + "=" + json.dumps({k:v for k,v in descriptor.items() if v is not None}) + ";"
            if scenario.startswith("reload"):
                # Send a second manifest on the same IPC channel while the original handler remains live.
                runner = root / "reload.mjs"
                original = Path(__file__).resolve().parents[2] / "tools/runner-node/femu_runner.mjs"
                runner.write_text(r'''import {existsSync, writeFileSync} from "node:fs";
const send = process.stdout.write.bind(process.stdout);
process.stdout.write = frame => {
    const msg = JSON.parse(frame.slice(frame.indexOf("\n") + 1));
    if (msg.type === "hello") {
        const timer = setInterval(() => {
            if (!existsSync(new URL("reload", import.meta.url))) return;
            clearInterval(timer);
            for (const fn of msg.manifest.functions) delete fn.secrets;
            const burst = msg.manifest.functions.find(fn=>fn.name==="burst");
            if (burst) {
                burst.platformOptions.maxInstances = 1;
                msg.manifest.functions.reverse();
            }
            const json = JSON.stringify(msg);
            send(Buffer.byteLength(json) + "\n" + json);
            writeFileSync(new URL("sent", import.meta.url), "");
        }, 10);
    }
    return send(frame);
};
''' + f"await import({json.dumps(original.as_uri())});")
            try:
                sample(Path(sys.argv[1]).resolve(), False, sdk, root,
                       "strict" if scenario.startswith("profile") else "emulator", scenario, fixture, observe,
                       exact=scenario.startswith("profile1"),
                       isolation="function" if scenario in ("function", "watchShrink") else "codebase", event_options=options,
                       runner=runner, clock={"tasks": "real"} if scenario == "retryEpoch" else None,
                       local_secrets="UNRELATED=fixture\n" if scenario.startswith("reload") or scenario in matrix or scenario == "retryEpoch" else
                       "PRIVATE_VALUE=fixture\n" if scenario in ("asyncTimeout", "secretFair", "serialTasks", "serialHttp",
                           "secret", "secretLate", "privateTask", "taskBlocksSecret", "secretTaskWaits",
                           "eventWriter", "taskWriter", "httpBusy", "httpSecret", "lateTask", "limitedWriter", "futureWriter") else None)
                log = (root / "daemon.log").read_text()
                assert log.count("is waiting for an event slot") == int(case == "scaledReserve"), log
                assert log.count("is waiting for exclusive secret access") == int(case == "scaled-secret"), log
            except Exception:
                for name in ("events", "daemon.log"):
                    if (root / name).exists():
                        print((root / name).read_text()[-2000:], file=sys.stderr)
                raise
            print(case, "ok", flush=True)
