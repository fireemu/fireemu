#!/usr/bin/env python3
"""Differential tests for Eventarc Emulator (emulator + strict profiles) vs Rust fireemu v0.79.3."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

ROOT = Path(__file__).resolve().parents[2]
HTTP = build_opener(ProxyHandler({}))
PROJECT = "demo-eventarc"


def req(url, method="GET", body=None, headers=None):
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = body.encode("utf-8") if isinstance(body, str) else body
        hdrs.setdefault("Content-Type", "application/json")
    r = Request(url, data=data, headers=hdrs, method=method)
    try:
        with HTTP.open(r, timeout=10) as resp:
            return resp.status, resp.headers.get("content-type"), resp.headers.get("www-authenticate"), resp.headers.get("access-control-allow-origin"), resp.read().decode("utf-8")
    except HTTPError as e:
        return e.code, e.headers.get("content-type"), e.headers.get("www-authenticate"), e.headers.get("access-control-allow-origin"), e.read().decode("utf-8")


def start_daemon(binary, is_ref, root, config_obj, extra_args=None):
    cfg_path = root / "fireemu.json"
    cfg_path.write_text(json.dumps(config_obj))
    ready = root / "ready.json"
    args = [
        str(binary), "up",
        "--no-config-discovery",
        "--project", PROJECT,
        "--http-port", "0",
        "--firestore-port", "0",
        "--storage-port", "0",
        "--functions-port", "0",
        "--tasks-port", "0",
        "--eventarc-port", "0",
        "--ui-port", "0",
        "--hub-port", "0",
        "--logging-port", "0",
        "--log-verbosity", "quiet",
        "--owner-stdin",
        "--ready-file", str(ready),
        "--config", str(cfg_path),
    ]
    if not is_ref:
        args += ["--runner-script", str(ROOT / "tools/runner-node/femu_runner.mjs")]
    if extra_args:
        args += extra_args
    log = root / "daemon.log"
    with log.open("w") as s:
        p = subprocess.Popen(args, cwd=root, stdin=subprocess.PIPE, stdout=s, stderr=subprocess.STDOUT)
    deadline = time.monotonic() + 20.0
    while not ready.exists():
        if p.poll() is not None or time.monotonic() > deadline:
            p.kill()
            raise RuntimeError(f"{binary.name} failed to start (rc={p.poll()}): {log.read_text()}")
        time.sleep(0.02)
    return p, json.loads(ready.read_text())


def stop_daemon(p):
    try:
        p.stdin.close()
    except Exception:
        pass
    try:
        p.wait(timeout=8)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait(timeout=5)


def make_functions_fixture(root, sdk):
    src = root / "functions"
    src.mkdir(parents=True)
    (src / "node_modules").symlink_to(sdk, target_is_directory=True)
    (src / "package.json").write_text('{"name":"ea-fixture","main":"index.cjs"}')
    (src / "index.cjs").write_text("""
const {onCustomEventPublished} = require("firebase-functions/v2/eventarc");
const {onRequest} = require("firebase-functions/v2/https");
const seen = [];
exports.onThing = onCustomEventPublished({
  eventType: "com.example.thing.done",
  channel: "locations/us-central1/channels/my-chan",
  region: "us-central1",
  filters: { region: "emea" },
}, (event) => {
  seen.push({
    id: event.id,
    type: event.type,
    source: event.source,
    specversion: event.specversion,
    subject: event.subject || null,
    datacontenttype: event.datacontenttype || null,
    region: event.region || null,
    data: event.data,
  });
});
exports.inspect = onRequest((req, res) => {
  res.json({
    env: Boolean(process.env.CLOUD_EVENTARC_EMULATOR_HOST && process.env.CLOUD_EVENTARC_EMULATOR_HOST.startsWith("http://")),
    seen,
  });
});
""")
    return src


def normalize_dynamic(body_str):
    try:
        obj = json.loads(body_str)
    except Exception:
        return body_str
    def scrub(v):
        if isinstance(v, dict):
            out = {}
            for k, val in v.items():
                if k in ("uid", "createTime", "updateTime", "endTime", "requestId", "nextPageToken"):
                    out[k] = "<DYNAMIC>"
                elif k == "name" and isinstance(val, str) and "/operations/operation-" in val:
                    out[k] = val.split("/operations/")[0] + "/operations/<OP>"
                elif k == "pubsubTopic" and isinstance(val, str) and val.startswith("projects/"):
                    out[k] = val.rsplit("-", 1)[0] + "-<SFX>"
                elif k == "message" and isinstance(val, str) and val.startswith("An internal error has occurred ("):
                    out[k] = "An internal error has occurred (<UUID>)"
                else:
                    out[k] = scrub(val)
            return out
        if isinstance(v, list):
            return [scrub(x) for x in v]
        return v
    return scrub(obj)


def run_emulator_mode(binary, is_ref, sdk):
    with tempfile.TemporaryDirectory(prefix="ea-emu-") as td:
        root = Path(td)
        make_functions_fixture(root, sdk)
        cfg = {
            "schemaVersion": 1,
            "profile": "emulator",
            "functions": {"source": "functions"},
        }
        p, info = start_daemon(binary, is_ref, root, cfg)
        try:
            env = info["environment"]
            ea_url = env["CLOUD_EVENTARC_EMULATOR_HOST"]
            assert ea_url.startswith("http://127.0.0.1:"), ea_url
            fn_url = "http://" + env["FIREEMU_FUNCTIONS_HOST"]
            obs = {}

            # 1. GET /google/getTriggers with Origin CORS
            st, ct, _, cors, body = req(ea_url + "/google/getTriggers", headers={"Origin": "http://127.0.0.1:4000"})
            obs["get_triggers_initial"] = (st, cors, sorted(json.loads(body).keys()))

            # 2. Register + Remove trigger
            reg_body = json.dumps({"eventTrigger": {"eventType": "com.example.custom", "channel": "projects/${PROJECT_ID}/locations/us-central1/channels/extra"}})
            st, _, _, _, body = req(ea_url + f"/emulator/v1/projects/{PROJECT}/triggers/us-central1-extra-0", "POST", reg_body)
            obs["register_ok"] = (st, json.loads(body))
            st, _, _, _, body = req(ea_url + f"/emulator/v1/remove/projects/{PROJECT}/triggers/us-central1-extra-0", "POST", reg_body)
            obs["remove_ok"] = (st, json.loads(body))
            st, _, _, _, body = req(ea_url + f"/emulator/v1/remove/projects/{PROJECT}/triggers/us-central1-extra-0", "POST", reg_body)
            obs["remove_missing"] = (st, json.loads(body))

            # 3. Publish valid custom event -> delivered to onThing
            ev_body = json.dumps({
                "events": [{
                    "@type": "type.googleapis.com/io.cloudevents.v1.CloudEvent",
                    "id": "ev-1",
                    "type": "com.example.thing.done",
                    "specVersion": "1.0",
                    "source": "https://example.com/src",
                    "attributes": {
                        "time": {"ceTimestamp": "2026-01-01T00:00:00.000Z"},
                        "datacontenttype": {"ceString": "application/json"},
                        "subject": {"ceString": "things/1"},
                        "region": {"ceString": "emea"},
                    },
                    "textData": '{"ok":true}',
                }]
            })
            st, _, _, _, body = req(ea_url + f"/projects/{PROJECT}/locations/us-central1/channels/my-chan:publishEvents", "POST", ev_body)
            obs["publish_ok"] = (st, body)

            # 4. Publish missing type -> 400
            st, _, _, _, body = req(ea_url + f"/projects/{PROJECT}/locations/us-central1/channels/my-chan:publishEvents", "POST", json.dumps({"events": [{"id": "no-type"}]}))
            obs["publish_missing_type"] = (st, body)

            # 5. Publish to /google/publishEvents with CORS
            st, _, _, cors, body = req(ea_url + "/google/publishEvents", "POST",
                                       json.dumps({"events": [{"type": "com.example.alert", "id": "a1"}]}),
                                       headers={"Origin": "http://127.0.0.1:4000"})
            obs["publish_google"] = (st, cors, body)

            # 6. Wait for Functions delivery
            deadline = time.monotonic() + 10.0
            insp = None
            while time.monotonic() < deadline:
                st, _, _, _, body = req(fn_url + f"/{PROJECT}/us-central1/inspect")
                assert st == 200
                insp = json.loads(body)
                if insp["seen"]:
                    break
                time.sleep(0.05)
            obs["worker_inspect"] = insp
            return obs
        finally:
            stop_daemon(p)


def run_strict_mode(binary, is_ref, sdk):
    good_tok = "ya29.good-cloud-platform-token"
    bad_scope_tok = "ya29.wrong-scope-token"
    good_dig = hashlib.sha256(good_tok.encode()).hexdigest()
    bad_scope_dig = hashlib.sha256(bad_scope_tok.encode()).hexdigest()

    with tempfile.TemporaryDirectory(prefix="ea-strict-") as td:
        root = Path(td)
        make_functions_fixture(root, sdk)
        cfg = {
            "schemaVersion": 1,
            "profile": "strict",
            "eventarc": {
                "authentication": "production",
                "oauthCredentials": {
                    good_dig: {"scopes": ["https://www.googleapis.com/auth/cloud-platform"]},
                    bad_scope_dig: {"scopes": ["https://www.googleapis.com/auth/userinfo.email"]},
                },
            },
            "functions": {"source": "functions"},
        }
        p, info = start_daemon(binary, is_ref, root, cfg)
        try:
            env = info["environment"]
            ea_url = env["CLOUD_EVENTARC_EMULATOR_HOST"]
            fn_url = "http://" + env["FIREEMU_FUNCTIONS_HOST"]
            auth_good = {"Authorization": f"Bearer {good_tok}"}
            obs = {}

            # 1. Auth matrix
            base_list = ea_url + f"/v1/projects/{PROJECT}/locations/us-central1/channels"
            for label, hdrs in [
                ("auth_missing", {}),
                ("auth_malformed", {"Authorization": "Bearer not-a-token"}),
                ("auth_jwt", {"Authorization": "Bearer aaa.bbb.ccc"}),
                ("auth_unknown_ya29", {"Authorization": "Bearer ya29.unknown"}),
                ("auth_bad_scope", {"Authorization": f"Bearer {bad_scope_tok}"}),
            ]:
                st, ct, www, _, body = req(base_list, headers=hdrs)
                obs[label] = (st, ct, www, normalize_dynamic(body))

            # 2. Consumer invalid & bad location
            st, _, _, _, body = req(ea_url + "/v1/projects/other-proj/locations/us-central1/channels", headers=auth_good)
            obs["consumer_invalid"] = (st, normalize_dynamic(body))
            st, _, _, _, body = req(ea_url + f"/v1/projects/{PROJECT}/locations/us-east99/channels", headers=auth_good)
            obs["bad_location_list"] = (st, normalize_dynamic(body))
            st, _, _, _, body = req(ea_url + f"/v1/projects/{PROJECT}/locations/us-east99/channels?channelId=ch-one", "POST", json.dumps({"name": "x"}), headers=auth_good)
            obs["bad_location_create"] = (st, normalize_dynamic(body))

            # 3. Create channel validation + lifecycle
            st, _, _, _, body = req(base_list + "?channelId=ch-one", "POST", json.dumps({}), headers=auth_good)
            obs["create_empty_name"] = (st, normalize_dynamic(body))
            st, _, _, _, body = req(base_list + "?channelId=Bad_Id", "POST", json.dumps({"name": "x"}), headers=auth_good)
            obs["create_bad_id"] = (st, normalize_dynamic(body))
            st, _, _, _, body = req(base_list + "?channelId=ch-one", "POST", json.dumps({"name": "x"}), headers=auth_good)
            obs["create_ok"] = (st, normalize_dynamic(body))
            op_name = json.loads(body)["name"]
            st, _, _, _, body = req(base_list + "?channelId=ch-one", "POST", json.dumps({"name": "x"}), headers=auth_good)
            obs["create_dup"] = (st, normalize_dynamic(body))
            st, _, _, _, body = req(ea_url + "/v1/" + op_name, headers=auth_good)
            obs["get_op"] = (st, normalize_dynamic(body))
            st, _, _, _, body = req(ea_url + f"/v1/projects/{PROJECT}/locations/us-central1/operations/operation-0-0-0-0", headers=auth_good)
            obs["get_op_missing"] = (st, normalize_dynamic(body))
            st, _, _, _, body = req(base_list + "/ch-one", headers=auth_good)
            obs["get_creating"] = (st, normalize_dynamic(body))

            # 4. List + pageSize
            st, _, _, _, body = req(base_list + "?pageSize=-1", headers=auth_good)
            obs["list_neg_pagesize"] = (st, normalize_dynamic(body))
            st, _, _, _, body = req(base_list + "?pageSize=1", headers=auth_good)
            obs["list_page1"] = (st, normalize_dynamic(body))

            # 5. Strict publish validation + delivery to declared function channel
            pub_decl = ea_url + f"/v1/projects/{PROJECT}/locations/us-central1/channels/my-chan:publishEvents"
            st, _, _, _, body = req(pub_decl, "POST", json.dumps({"events": []}), headers=auth_good)
            obs["pub_empty"] = (st, normalize_dynamic(body))
            # Validate fields in wire order. Echo a wrong-typed value as an ordinary JSON tree.
            for case, raw in [
                ("pub_echo", '{"events":[{"@type":"type.googleapis.com/io.cloudevents.v1.CloudEvent","id":{"z":1,"a":2,"z":3}}]}'),
                ("pub_order", '{"z":1,"a":2,"z":3}'),
                ("pub_repeat", '{"events":[{}],"events":[]}'),
            ]:
                st, _, _, _, body = req(pub_decl, "POST", raw, headers=auth_good)
                obs[case] = (st, normalize_dynamic(body))
            st, _, _, _, body = req(pub_decl, "POST", json.dumps({"events": [{"id": "1"}]}), headers=auth_good)
            obs["pub_missing_type_url"] = (st, normalize_dynamic(body))
            st, _, _, _, body = req(ea_url + f"/v1/projects/{PROJECT}/locations/us-central1/channels/ch-one:publishEvents", "POST", json.dumps({
                "events": [{
                    "@type": "type.googleapis.com/io.cloudevents.v1.CloudEvent",
                    "id": "e1", "source": "s", "specVersion": "1.0", "type": "t",
                    "attributes": {"datacontenttype": {"ceString": "application/json"}},
                    "textData": "{}",
                }]
            }), headers=auth_good)
            obs["pub_creating_404"] = (st, normalize_dynamic(body))

            st, _, _, _, body = req(pub_decl, "POST", json.dumps({
                "events": [{
                    "@type": "type.googleapis.com/io.cloudevents.v1.CloudEvent",
                    "id": "strict-1",
                    "type": "com.example.thing.done",
                    "specVersion": "1.0",
                    "source": "https://example.com/strict",
                    "attributes": {
                        "time": {"ceTimestamp": "2026-01-01T00:00:00.000Z"},
                        "datacontenttype": {"ceString": "application/json"},
                        "region": {"ceString": "emea"},
                    },
                    "textData": '{"strict":1}',
                }]
            }), headers=auth_good)
            obs["pub_strict_ok"] = (st, body)

            # Delete declared channel -> 501; delete created channel -> 200; second delete -> 404
            st, _, _, _, body = req(base_list + "/my-chan", "DELETE", headers=auth_good)
            obs["del_declared"] = (st, normalize_dynamic(body))
            st, _, _, _, body = req(base_list + "/ch-one", "DELETE", headers=auth_good)
            obs["del_created"] = (st, normalize_dynamic(body))
            st, _, _, _, body = req(base_list + "/ch-one", "DELETE", headers=auth_good)
            obs["del_twice"] = (st, normalize_dynamic(body))

            # Wait for delivery
            deadline = time.monotonic() + 10.0
            insp = None
            while time.monotonic() < deadline:
                st, _, _, _, body = req(fn_url + f"/{PROJECT}/us-central1/inspect")
                assert st == 200
                insp = json.loads(body)
                if insp["seen"]:
                    break
                time.sleep(0.05)
            obs["worker_strict_inspect"] = insp
            return obs
        finally:
            stop_daemon(p)


def main():
    native = Path(sys.argv[1]).resolve()
    reference = Path(sys.argv[2]).resolve()
    sdk = Path(sys.argv[3]).resolve()
    assert (sdk / "firebase-functions/package.json").is_file(), f"missing SDK at {sdk}"

    for mode, fn in [("emulator", run_emulator_mode), ("strict", run_strict_mode)]:
        expected = fn(reference, True, sdk)
        actual = fn(native, False, sdk)
        diffs = {k: (expected[k], actual[k]) for k in expected if expected[k] != actual[k]}
        assert not diffs, f"{mode} diffs:\n" + json.dumps(diffs, indent=2)
        print(f"Eventarc {mode}: {len(expected)} comparisons passed with 0 diffs")


if __name__ == "__main__":
    main()
