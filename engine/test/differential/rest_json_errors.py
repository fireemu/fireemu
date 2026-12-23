"""Compare non-Firestore REST JSON responses including formatting and error offsets."""
import argparse
import csv
import http.client
import itertools
import json
import os
import random
import re
import subprocess
import tempfile
import time
from collections import Counter
from contextlib import ExitStack, closing, contextmanager, nullcontext
from pathlib import Path
from urllib.parse import urlsplit

from functions_retry_idle import PROJECT as FN_PROJECT, sample
from ui_service_selection import HOSTS, wait_ready

TABLE = Path(__file__).resolve().parents[2] / "verification/pict/rest-json-errors.tsv"
PROJECT = "demo-json"


@contextmanager
def daemon(binary, profile, reference, *, auth_only=False):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        ready, log, config = root / "ready", root / "log", root / "config.json"
        settings = {"schemaVersion": 1, "profile": profile,
                    "auth": {"tenants": [{"tenantId": "tenant-a", "displayName": "Acme"}]},
                    "appCheck": {"enabled": True, "apps": [
                        {"projectId": PROJECT, "projectNumber": "123", "appId": "1:123:web:abc", "enabled": True}]},
                    "daemon": {"clock": "frozen", "clockStart": "2026-02-01T08:00:00Z"}}
        if auth_only:
            settings["appCheck"] = {"enabled": False}
        config.write_text(json.dumps(settings))
        args = [binary.resolve(), "up", "--project", PROJECT, "--config", config, "--owner-stdin",
                "--ready-file", ready, "--ui-port", "auto", "--http-port", "0", "--storage-port", "0",
                "--database-port", "0", "--pubsub-port", "0", "--only", "auth" if auth_only else "auth,storage,database,pubsub,appcheck", "--hub-port", "auto"]
        if reference:
            args += ["--auth-port", "0", "--logging-port", "0"]
        with log.open("wb") as output, subprocess.Popen(
                args, cwd=root, stdin=subprocess.PIPE, stdout=output, stderr=subprocess.STDOUT) as child:
            try:
                # App Check generates a signing key before publishing readiness.
                deadline = time.monotonic() + 60
                while not ready.is_file() and child.poll() is None and time.monotonic() < deadline:
                    time.sleep(.025)
                if not ready.is_file():
                    raise RuntimeError(f"Daemon did not start: {log.read_text()[-800:]}")
                state, port = wait_ready(child, ready, log)
                hosts = {k: state["environment"][v] for k, v in HOSTS.items() if v in state["environment"]}
                hosts["UI"] = f"127.0.0.1:{port}"
                hosts["Control"] = urlsplit(state["controlUrl"]).netloc
                hosts["AppCheck"] = hosts["Control"]
                hosts["Remote"] = hosts["Control"]
                hosts["Hub"] = state["environment"]["FIREBASE_EMULATOR_HUB"]
                yield hosts, state
            finally:
                child.stdin.close()
                try:
                    child.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
                    raise


CASES = {
    "Empty": b"", "Blank": b" \r\n ", "Broken": b'{\n"x":}', "Array": b"[]",
    "Type": b'{"email":[],"seconds":false,"messages":true,"metadata":0}',
    "Unknown": b'{"extra":true}', "Duplicate": b'{"x":1,"x":2}',
    "Deep": b"[" * 128 + b"]" * 128, "Huge": b'{"x":1e999}',
    "Utf8": b'{"x":"\xff"}', "Nul": br'{"x":"\u0000"}', "RawNul": b'{"x":"\0"}',
    "Trailing": b"[1,]", "Truncated": b"{", "Scalar": b"false",
}
ROUTES = {}


def add(product, method, prefix, actions, **headers):
    for action in actions.split():
        ROUTES[product + "_" + action] = product, method, prefix + action, headers


AUTH = "/identitytoolkit.googleapis.com/"
ADMIN = f"v1/projects/{PROJECT}/"
add("Auth", "POST", AUTH + "v1/accounts:", "signUp signInWithPassword signInWithCustomToken lookup update delete sendOobCode resetPassword signInWithEmailLink sendVerificationCode signInWithPhoneNumber signInWithIdp createAuthUri")
add("Auth", "POST", AUTH + "v2/accounts/", "mfaEnrollment:start mfaEnrollment:finalize mfaEnrollment:withdraw mfaSignIn:start mfaSignIn:finalize")
add("Auth", "POST", AUTH + ADMIN, "accounts:lookup accounts:update accounts:delete accounts:batchCreate accounts:batchDelete accounts:query accounts:sendOobCode accounts")
add("Auth", "POST", "/www.googleapis.com/identitytoolkit/v3/relyingparty/", "signupNewUser verifyPassword getAccountInfo verifyCustomToken")
add("Auth", "POST", "/securetoken.googleapis.com/v1/", "token")
add("Auth", "PATCH", "/emulator/" + ADMIN, "config")
for scope, suffix in (("Project", ""), ("Tenant", "/tenants/tenant-a")):
    project = AUTH + ADMIN.rstrip("/") + suffix
    ROUTES[f"Auth_{scope}Cookie"] = "Auth", "POST", project + ":createSessionCookie", {}
    if suffix:
        for action in ("", ":lookup", ":update", ":delete", ":batchCreate", ":batchDelete", ":query", ":sendOobCode"):
            ROUTES["Auth_TenantAccounts" + action] = "Auth", "POST", project + "/accounts" + action, {}
    else:
        ROUTES["Auth_queryAccounts"] = "Auth", "POST", project + ":queryAccounts", {}
V2 = AUTH + f"v2/projects/{PROJECT}"
for scope, path in (("Admin", AUTH + f"admin/v2/projects/{PROJECT}"), ("V2", V2), ("Tenant", V2 + "/tenants/tenant-a")):
    if scope != "Tenant":
        ROUTES[f"Auth_{scope}Config"] = "Auth", "PATCH", path + "/config", {}
    for collection, resource in (("oauthIdpConfigs", "oidc.example"), ("inboundSamlConfigs", "saml.example"),
                                 ("defaultSupportedIdpConfigs", "google.com")):
        for method, suffix in (("POST", ""), ("PATCH", "/" + resource)):
            ROUTES[f"Auth_{scope}{method}{collection}"] = "Auth", method, path + "/" + collection + suffix, {}
ROUTES["Auth_createTenant"] = "Auth", "POST", V2 + "/tenants", {}
ROUTES["Auth_patchTenant"] = "Auth", "PATCH", V2 + "/tenants/tenant-a", {}
for version in ("v1", "v1beta"):
    ROUTES["AppCheck_exchange" + version] = "AppCheck", "POST", f"/{version}/projects/{PROJECT}/apps/1:123:web:abc:exchangeDebugToken", {}
ROUTES["AppCheck_register"] = "AppCheck", "POST", "/emulator/" + ADMIN + "apps/1:123:web:abc/debugTokens", {}
BUCKET = f"/b/{PROJECT}.appspot.com"
GCS = "/storage/v1" + BUCKET
FB = "/v0" + BUCKET
ROUTES.update({
    "Storage_multipart": ("Storage", "POST", "/upload" + GCS + "/o?uploadType=multipart&name=z", {"Content-Type": "multipart/related; boundary=meta"}),
    "Storage_firebaseMultipart": ("Storage", "POST", FB + "/o?name=z", {"Content-Type": "multipart/related; boundary=meta", "X-Goog-Upload-Protocol": "multipart"}),
    "Storage_patch": ("Storage", "PATCH", GCS + "/o/x", {}),
    "Storage_put": ("Storage", "PUT", GCS + "/o/x", {}),
    "Storage_bucket": ("Storage", "PATCH", GCS, {}),
    "Storage_create": ("Storage", "POST", "/storage/v1/b?project=" + PROJECT, {}),
    "Storage_start": ("Storage", "POST", "/upload" + GCS + "/o?uploadType=resumable&name=x", {}),
    "Storage_firebase": ("Storage", "PATCH", FB + "/o/x", {}),
    "Storage_firebaseStart": ("Storage", "POST", FB + "/o?name=x", {"X-Goog-Upload-Protocol": "resumable", "X-Goog-Upload-Command": "start"}),
    "Storage_rules": ("Storage", "PUT", "/internal/setRules", {}),
    "Hub_export": ("Hub", "POST", "/_admin/export", {}),
    "UI_mint": ("UI", "POST", "/ui/api/auth/emulator/" + ADMIN + "accounts:mintIdToken", {}),
    "UI_clock": ("UI", "POST", "/ui/api/control/v1/sessions/default/clock:advance", {}),
})
for action in ("copyTo", "rewriteTo"):
    ROUTES["Storage_" + action] = "Storage", "POST", GCS + "/o/x/" + action + BUCKET + "/o/y", {}
ROUTES["Storage_acl"] = "Storage", "POST", GCS + "/o/x/acl", {}
ROUTES["UI_AuthLookup"] = "UI", "POST", "/ui/api/auth" + AUTH + ADMIN + "accounts:lookup", {}
ROUTES["UI_Storage"] = "UI", "PATCH", "/ui/api/storage" + GCS + "/o/x", {}
ROUTES["UI_PubSub"] = "UI", "POST", "/ui/api/pubsub/" + ADMIN + "topics/example:publish", {}
add("UI", "POST", "/ui/api/functions/", "alerts")
ROUTES["UI_f:invoke"] = "UI", "POST", "/ui/api/functions/plain:invoke", {}
ROUTES["UI_f:enqueue"] = "UI", "POST", "/ui/api/functions/queue:enqueue", {}
for action in ("data", "request", "rules"):
    ROUTES["UI_Database" + action] = "UI", "PUT", f"/ui/api/database/{action}?session=default&project={PROJECT}&namespace={PROJECT}-default-rtdb", {}
for method in ("PUT", "PATCH", "POST"):
    ROUTES["Database_" + method] = "Database", method, "/x.json?ns=" + PROJECT, {}
add("Database", "PUT", "/", ".settings/rules.json?ns=" + PROJECT)
PS = "/" + ADMIN
for resource in ("topics", "subscriptions", "snapshots"):
    for method in ("PUT", "PATCH"):
        ROUTES["PubSub_" + method + resource] = "PubSub", method, PS + resource + "/example", {}
    add("PubSub", "POST", PS, resource + "/example:setIamPolicy")
add("PubSub", "POST", PS + "topics/example:", "publish")
add("PubSub", "POST", PS + "subscriptions/example:", "pull acknowledge modifyAckDeadline seek modifyPushConfig")
add("Control", "POST", "/v1/sessions/default/", "clock:advance clock:advanceTo clock:set clock:preview clock:freeze clock:resume clock:runDue reset snapshots snapshots/missing:restore resources:assertQuiescent pubsub/topics/t:publish functions/f:run functions/remoteConfig:publish")
add("Control", "POST", "/v1/", "sessions sessions/default:awaitIdle")
add("Control", "PUT", "/v1/", "sessions/default/faultPlan storage/rules rules")
for product, prefix in (("Remote", PS), ("UI", "/ui/api/remoteconfig" + PS)):
    for namespace in ("", "namespaces/firebase/", "namespaces/firebase-server/"):
        base = prefix + namespace + "remoteConfig"
        ROUTES[product + "_" + namespace + "validate"] = product, "PUT", base + "?validateOnly=true", {"If-Match": "*"}
        ROUTES[product + "_" + namespace + "rollback"] = product, "POST", base + ":rollback", {}
    add(product, "POST", prefix, "namespaces/firebase:fetch")


FIXTURE = """
const {onCall,onRequest}=require('firebase-functions/v2/https');
exports.call=onCall(()=>true);
exports.plain=onRequest((req,res)=>res.send('ok'));
exports.queue=require('firebase-functions/v2/tasks').onTaskDispatched(()=>{});
"""
add("Functions", "POST", f"/{FN_PROJECT}/us-central1/", "call plain")
FN_BASE = f"/projects/{FN_PROJECT}/locations/us-central1/"
add("Tasks", "POST", FN_BASE, "queues/queue/tasks")
add("Eventarc", "POST", "", "/google/publishEvents " + FN_BASE + "channels/my-chan:publishEvents /v1" + FN_BASE + "channels/my-chan:publishEvents")
FN_HOSTS = {"Functions": "FIREEMU_FUNCTIONS_HOST", "Tasks": "CLOUD_TASKS_EMULATOR_HOST",
            "Eventarc": "CLOUD_EVENTARC_EMULATOR_HOST"}


@contextmanager
def connections(hosts):
    with ExitStack() as stack:
        yield {product: stack.enter_context(closing(http.client.HTTPConnection(host, timeout=10)))
               for product, host in hosts.items()}


def request(hosts, state, route, body, pool=None):
    product, method, path, extra = ROUTES[route]
    headers = {"Content-Type": "application/json", **extra}
    if headers["Content-Type"].startswith("multipart/"):
        body = b"--meta\r\nContent-Type: application/json\r\n\r\n" + body + b"\r\n--meta\r\nContent-Type: text/plain\r\n\r\nx\r\n--meta--\r\n"
    if product in ("UI", "Control", "Remote", "Hub", "AppCheck"):
        headers["Authorization"] = "Bearer " + state["controlToken"]
    elif product in ("Storage", "Database") or product == "Auth" and "/projects/" in path:
        headers["Authorization"] = "Bearer owner"
    connection = nullcontext(pool[product]) if pool else closing(http.client.HTTPConnection(hosts[product], timeout=10))
    with connection as conn:
        conn.request(method, path, body, headers)
        try:
            response = conn.getresponse()
        except http.client.RemoteDisconnected:
            return [0, None, ""]
        except (OSError, http.client.HTTPException) as error:
            raise RuntimeError((route, body[:50])) from error
        payload = response.read()
        # All JSON error bodies are UTF-8. Never replace bytes or parse and reorder the response.
        return [response.status, response.getheader("Content-Type"), payload.decode("utf8")]


def seed_object(hosts):
    with closing(http.client.HTTPConnection(hosts["Storage"], timeout=10)) as conn:
        conn.request("POST", "/upload" + GCS + "/o?uploadType=media&name=x", b"fixture",
                     {"Content-Type": "text/plain", "Authorization": "Bearer owner"})
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError(response.read())


UI_ACTIONS = {"UI_alerts", "UI_f:invoke", "UI_f:enqueue"}
OBJECT_ROUTES = {"Storage_copyTo", "Storage_rewriteTo", "Storage_acl"}


def observe(binary, reference, profile, rows, sdk):
    results = {}
    with daemon(binary, profile, reference) as (hosts, state), connections(hosts) as pool:
        seeded = False
        for route, kind, body in rows:
            if route in OBJECT_ROUTES and not seeded:
                seed_object(hosts)
                seeded = True
            if reference and route in ("Auth_accounts:sendOobCode", "Auth_TenantAccounts:sendOobCode") and kind in ("Scalar", "Array"):
                # An aborted admin request poisons the reference Auth store.
                with daemon(binary, profile, reference, auth_only=True) as (isolated, fresh):
                    results[route, kind] = request(isolated, fresh, route, body)
            elif ROUTES[route][0] not in FN_HOSTS and route not in UI_ACTIONS:
                results[route, kind] = request(hosts, state, route, body, pool)

    def exercise(info, root, rows):
        hosts = {key: info["environment"][env].removeprefix("http://") for key, env in FN_HOSTS.items()}
        url = info.get("uiUrl") or re.search(r"http://127[.]0[.]0[.]1:[0-9]+/ui/", (root / "daemon.log").read_text())[0]
        hosts["UI"] = urlsplit(url).netloc
        with connections(hosts) as pool:
            for route, kind, body in rows:
                if ROUTES[route][0] in FN_HOSTS or route in UI_ACTIONS:
                    results[route, kind] = request(hosts, info, route, body, pool)

    with tempfile.TemporaryDirectory() as tmp:
        sample(binary.resolve(), reference, sdk, Path(tmp), profile, rows, fixture=FIXTURE, observe=exercise)
    return results


def known_differences():
    expected = {}
    for group in json.loads(Path(__file__).with_name("rest_json_errors_known_differences.json").read_text()):
        if not group["reason"].strip() or not group["issue"]:
            raise ValueError("Every known difference requires a reason and an issue")
        for key in itertools.product(group["profiles"], group["routes"], group["inputs"]):
            if key in expected:
                raise ValueError(f"Duplicate known difference: {key}")
            expected[key] = (group["native"], group["reference"])
    return expected


def follows_front_end(profile, route, native, reference):
    """Whether strict Pub/Sub answers as production's front end where the reference does not: a method without an RPC is a
    404 page, and production's JSON parser reads the body, with its own words for a syntax error and a looser grammar."""
    if profile != "strict" or (ROUTES[route][0] != "PubSub" and route != "UI_PubSub"):
        return False
    if reference[0] == 405:
        return native[0] == 404 and native[1].startswith("text/html") and "<title>Error 404" in native[2]
    return "request body is not JSON: " in reference[2] and native[0] in (400, 404) and "request body is not JSON: " not in native[2]


def main():
    start = time.monotonic()
    parser = argparse.ArgumentParser()
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    parser.add_argument("--sdk", type=Path, default=Path(os.environ.get("FEMU_FUNCTIONS_SDK", Path.home() / "work/fireemu-fstar/docs.local/handoff/codex-takeover/ref-0793/reference/conformance/node_modules")))
    parser.add_argument("--count", type=int, default=100)
    parser.add_argument("--seed", type=int, default=793)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    rng = random.Random(args.seed)
    report = []
    known = known_differences()
    failures = []
    with TABLE.open() as stream:
        table = list(csv.DictReader(stream, delimiter="\t"))
    profiles = ("emulator", "strict")
    cells = {(row["Profile"], row["Endpoint"], row["Input"]) for row in table}
    if len(cells) != len(table) or cells != set(itertools.product(profiles, ROUTES, CASES)):
        raise ValueError("The PICT table must cover each profile, endpoint and input exactly once")
    for profile in profiles:
        rows = [(row["Endpoint"], row["Input"], CASES[row["Input"]]) for row in table if row["Profile"] == profile]
        for i in range(args.count):
            body = b'{"x":' + bytes(rng.choices(b' \n[{"1,xt', k=rng.randrange(32))) + b"!"
            rows.append((rng.choice(list(ROUTES)), f"Random{i}", body))
        # Probe quiescence before requests that allocate users or uploads.
        rows.sort(key=lambda row: (row[0] != "Control_resources:assertQuiescent", row[0] in OBJECT_ROUTES))
        expected = observe(args.reference, True, profile, rows, args.sdk.resolve())
        actual = observe(args.native, False, profile, rows, args.sdk.resolve())
        for route, kind, body in rows:
            a, b = actual[route, kind], expected[route, kind]
            key = (profile, route, kind)
            # Successful outputs may include minted credentials, generated IDs and live times.
            # Compare acceptance by status and every error by its complete wire representation.
            different = (a[0] != b[0] or (b[0] >= 400 and a != b)) and not follows_front_end(profile, route, a, b)
            baseline = known.pop(key, None)
            if (different and baseline != (a, b)) or (not different and baseline is not None) or (not a[0] and not b[0]):
                failures.append(key)
            product, method, path, _ = ROUTES[route]
            report.append(dict(profile=profile, product=product, route=route, method=method, path=path, kind=kind,
                               body=body.hex(), native=a if a[0] >= 400 else a[:2],
                               reference=b if b[0] >= 400 else b[:2], different=different))
    failures.extend(known)
    if args.report:
        args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    differences = Counter(row["route"] for row in report if row["different"])
    for name, count in sorted(Counter(row["route"] for row in report).items()):
        print(name, count, differences[name])
    print(f"{len(report)} cases, {sum(differences.values())} differences, {len(failures)} unexpected or stale, {time.monotonic() - start:.2f}s")
    if failures:
        raise SystemExit(f"Unexpected or stale responses: {failures[:10]}")


if __name__ == "__main__":
    main()
