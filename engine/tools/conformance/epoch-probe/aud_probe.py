"""Unsigned mock tokens for this project and for another one, sent to Cloud Storage and Firestore.

Run inside `exec` (see aud-run.sh). Writes one JSON line per case: the token's audience, tenant and subject,
and each surface's status and body. The tokens themselves are not written.
"""
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.request

FS = os.environ["FIRESTORE_EMULATOR_HOST"]
ST = os.environ["FIREBASE_STORAGE_EMULATOR_HOST"]
PROJECT = "demo-probe"
OWNER = "Bearer owner"


def req(method, url, auth=None, raw=None, body=None, ctype="application/json"):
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


def b64(obj):
    return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode().rstrip("=")


def mock_token(aud, sub, tenant):
    now = int(time.time())
    firebase = {"sign_in_provider": "custom", "identities": {}}
    if tenant is not None:
        firebase["tenant"] = tenant
    claims = {"iss": f"https://securetoken.google.com/{aud}", "aud": aud, "iat": now, "exp": now + 3600,
              "auth_time": now, "firebase": firebase}
    if sub is not None:
        claims["sub"] = sub
        claims["user_id"] = sub
    return b64({"alg": "none", "typ": "JWT"}) + "." + b64(claims) + "."


def main():
    out = sys.argv[1]
    req("PATCH", f"http://{FS}/v1/projects/{PROJECT}/databases/(default)/documents/c/d", OWNER, body={"fields": {}})
    req("POST", f"http://{ST}/v0/b/{PROJECT}.appspot.com/o?name=f.txt", OWNER, raw=b"x", ctype="text/plain")
    cases = [("own", PROJECT, "u1", None), ("foreign", "demo-other", "u1", None), ("foreign-no-sub", "demo-other", None, None),
             ("foreign-tenant", "demo-other", "u1", "t1"), ("own-other-user", PROJECT, "u2", None), ("empty-aud", "", "u1", None)]
    with open(out, "w") as f:
        for name, aud, sub, tenant in cases:
            tok = mock_token(aud, sub, tenant)
            st = req("GET", f"http://{ST}/v0/b/{PROJECT}.appspot.com/o/f.txt?alt=media", "Firebase " + tok)
            st_json = req("GET", f"http://{ST}/v0/b/{PROJECT}.appspot.com/o/f.txt", "Bearer " + tok)
            fs = req("GET", f"http://{FS}/v1/projects/{PROJECT}/databases/(default)/documents/c/d", "Bearer " + tok)
            f.write(json.dumps({"case": name, "storage": answer(st), "storage_meta": answer(st_json), "firestore": fs[0]}) + "\n")


def answer(resp):
    """The status, and an error's message (an object's own bytes or metadata are not written)."""
    status, body = resp
    try:
        message = json.loads(body).get("error", {}).get("message")
    except (ValueError, AttributeError):
        message = None
    return [status, message]


if __name__ == "__main__":
    main()
