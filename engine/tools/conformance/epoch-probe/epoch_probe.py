"""Differential probe: what a token issued before a reset or a restore answers afterwards.

Runs inside `<emulator> exec ... -- python3 -I epoch_probe.py <out.jsonl> <scenario>...` (see run.sh), where each
scenario is `scope:op:account` with scope in default|default_tenant|session|session_tenant, op in reset|restore and
account in recreate|gone, or `tenant:<same|deleted|never>:-`. Prints one JSON object per scenario to <out.jsonl>.
Tokens are never written out: only statuses, the `kid`, and whether a session epoch claim is present.
"""
import base64
import json
import os
import sys
import urllib.error
import urllib.request

AUTH = os.environ["FIREBASE_AUTH_EMULATOR_HOST"]
FS = os.environ.get("FIRESTORE_EMULATOR_HOST")
ST = os.environ.get("FIREBASE_STORAGE_EMULATOR_HOST")
CTL = os.environ["FIREEMU_CONTROL_URL"]  # ends with /v1/
CTL_TOKEN = os.environ.get("FIREEMU_CONTROL_TOKEN", "")
DEFAULT = "demo-probe"
SECOND = "demo-second"
OWNER = "Bearer owner"


def req(method, url, body=None, auth=None, raw=None, ctype="application/json"):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    r = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        r.add_header("Content-Type", ctype)
    if auth:
        r.add_header("Authorization", auth)
    try:
        with urllib.request.urlopen(r, timeout=30) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as e:  # noqa: BLE001
        return -1, str(e)


def key_of(project):
    return "fake-api-key" if project == DEFAULT else "second-key"


def ctl(method, path, body=None):
    return req(method, CTL + path, body if body is not None else {}, "Bearer " + CTL_TOKEN if CTL_TOKEN else None)


def idtk(path):
    return f"http://{AUTH}/identitytoolkit.googleapis.com/{path}"


def pad(x):
    return x + "=" * (-len(x) % 4)


def token_facts(tok):
    if not tok or tok.count(".") != 2:
        return {"kid": None, "epoch_claim": None, "alg": None}
    h, p, _ = tok.split(".")
    header = json.loads(base64.urlsafe_b64decode(pad(h)))
    claims = json.loads(base64.urlsafe_b64decode(pad(p)))
    fb = claims.get("firebase", {}) if isinstance(claims.get("firebase"), dict) else {}
    return {"kid": header.get("kid"), "alg": header.get("alg"), "epoch_claim": "fireemu_session_epoch" in fb}


def allow_tenants(project):
    return req("PATCH", idtk(f"admin/v2/projects/{project}/config?updateMask=multiTenant.allowTenants"),
               {"multiTenant": {"allowTenants": True}}, OWNER)[0]


def make_tenant(project):
    s, b = req("POST", idtk(f"v2/projects/{project}/tenants"), {"displayName": "probe", "allowPasswordSignup": True}, OWNER)
    if s != 200:
        return None, s
    return json.loads(b)["name"].rsplit("/", 1)[-1], s


def accounts_path(project, tenant):
    return f"v1/projects/{project}/tenants/{tenant}/accounts" if tenant else f"v1/projects/{project}/accounts"


def create_account(project, tenant):
    return req("POST", idtk(accounts_path(project, tenant)),
               {"localId": "u1", "email": "u1@example.com", "password": "password123"}, OWNER)[0]


def sign_in(project, tenant):
    body = {"email": "u1@example.com", "password": "password123", "returnSecureToken": True}
    if tenant:
        body["tenantId"] = tenant
    # The API key names the default project; another project is reached through its own path.
    url = idtk(f"v1/accounts:signInWithPassword?key={key_of(project)}")
    s, b = req("POST", url, body)
    if s != 200:
        return None, s
    return json.loads(b).get("idToken"), s


def seed(project):
    fs = req("PATCH", f"http://{FS}/v1/projects/{project}/databases/(default)/documents/c/d", {"fields": {}}, OWNER)[0]
    st = req("POST", f"http://{ST}/v0/b/{project}.appspot.com/o?name=f.txt", raw=b"x", auth=OWNER, ctype="text/plain")[0]
    return fs, st


def surfaces(project, tenant, tok):
    body = {"idToken": tok}
    if tenant:
        body["tenantId"] = tenant
    url = idtk(f"v1/accounts:lookup?key={key_of(project)}")
    ls, lb = req("POST", url, body)
    lookup = ls
    if ls != 200:
        try:
            lookup = f"{ls} {json.loads(lb)['error']['message']}"
        except Exception:  # noqa: BLE001
            lookup = f"{ls}"
    fs = req("GET", f"http://{FS}/v1/projects/{project}/databases/(default)/documents/c/d", auth="Bearer " + tok)[0]
    st = req("GET", f"http://{ST}/v0/b/{project}.appspot.com/o/f.txt?alt=media", auth="Firebase " + tok)[0]
    return {"lookup": lookup, "firestore": fs, "storage": st}


def session_path(project):
    return "sessions/default" if project == DEFAULT else f"sessions/{project}"


def reencode(tok, tenant):
    """The token's claims with `firebase.tenant` replaced, unsigned (`alg: none`)."""
    h, p, _ = tok.split(".")
    claims = json.loads(base64.urlsafe_b64decode(pad(p)))
    claims.setdefault("firebase", {})["tenant"] = tenant
    enc = lambda o: base64.urlsafe_b64encode(json.dumps(o, separators=(",", ":")).encode()).decode().rstrip("=")
    return enc({"alg": "none", "typ": "JWT"}) + "." + enc(claims) + "."


def run_tenant_kind(kind):
    """`tenant:<kind>:-`: a tenant's token after its tenant was deleted (`deleted`), or re-encoded unsigned to name
    a tenant never made (`never`), or re-encoded unsigned unchanged (`same`, the control)."""
    out = {"scenario": f"tenant:{kind}:-"}
    out["reset0"] = ctl("POST", "sessions/default/reset")[0]
    out["allow_tenants"] = allow_tenants(DEFAULT)
    tenant, out["tenant_status"] = make_tenant(DEFAULT)
    out["create"] = create_account(DEFAULT, tenant)
    out["seed"] = seed(DEFAULT)
    tok, s = sign_in(DEFAULT, tenant)
    if tok is None:
        out["error"] = f"sign-in {s}"
        return out
    out["before"] = surfaces(DEFAULT, tenant, tok)
    named = tenant
    if kind == "deleted":
        out["delete"] = req("DELETE", idtk(f"v2/projects/{DEFAULT}/tenants/{tenant}"), None, OWNER)[0]
    elif kind == "never":
        named = "ghost-tenant-1"
        tok = reencode(tok, named)
    elif kind == "same":
        tok = reencode(tok, tenant)
    out["after"] = surfaces(DEFAULT, named, tok)
    out["after_untenanted"] = surfaces(DEFAULT, None, tok)
    return out


def run(scenario, n):
    scope, op, account = scenario.split(":")
    if scope == "tenant":
        return run_tenant_kind(op)
    project = SECOND if scope.startswith("session") else DEFAULT
    out = {"scenario": scenario}
    if project == SECOND:
        out["create_session"] = ctl("POST", "sessions", {"project": SECOND, "apiKeys": ["second-key"]})[0]
    out["reset0"] = ctl("POST", session_path(project) + "/reset")[0]
    tenant = None
    if scope.endswith("tenant"):
        out["allow_tenants"] = allow_tenants(project)
        tenant, out["tenant_status"] = make_tenant(project)
        if tenant is None:
            out["error"] = "no tenant"
            return out
    out["create"] = create_account(project, tenant)
    out["seed"] = seed(project)
    tok, s = sign_in(project, tenant)
    if tok is None:
        out["error"] = f"sign-in {s}"
        return out
    out["token_before"] = token_facts(tok)
    out["before"] = surfaces(project, tenant, tok)
    snap = f"snap{n}"
    if op == "restore":
        out["snapshot"] = ctl("POST", session_path(project) + "/snapshots", {"name": snap})[0]
        out["restore"] = ctl("POST", session_path(project) + f"/snapshots/{snap}:restore")[0]
        if account == "gone":
            # The restored account is deleted afterwards.
            out["delete"] = req("POST", idtk(accounts_path(project, tenant).rsplit("/accounts", 1)[0] + "/accounts:delete"),
                                {"localId": "u1"}, OWNER)[0]
    else:
        out["reset"] = ctl("POST", session_path(project) + "/reset")[0]
        out["reseed"] = seed(project)
        if account == "recreate":
            if tenant:
                allow_tenants(project)
                # The tenant is gone after a reset; the account is made again in the project instead.
                out["recreate"] = create_account(project, None)
            else:
                out["recreate"] = create_account(project, None)
    out["after"] = surfaces(project, tenant, tok)
    if op == "restore" or not tenant:
        tok2, s2 = sign_in(project, tenant)
        if tok2 is None and account == "gone":
            create_account(project, tenant)
            tok2, s2 = sign_in(project, tenant)
        out["token_after"] = token_facts(tok2) if tok2 else {"status": s2}
        out["kid_same"] = tok2 is not None and token_facts(tok2)["kid"] == out["token_before"]["kid"]
        if tok2:
            out["fresh"] = surfaces(project, tenant, tok2)
    return out


def main():
    path = sys.argv[1]
    with open(path, "a", encoding="utf-8") as f:
        for n, scenario in enumerate(sys.argv[2:]):
            try:
                result = run(scenario, n)
            except Exception as e:  # noqa: BLE001
                result = {"scenario": scenario, "exception": repr(e)}
            f.write(json.dumps(result, sort_keys=True) + "\n")


main()
