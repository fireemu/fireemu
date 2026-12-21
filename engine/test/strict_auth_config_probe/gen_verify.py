#!/usr/bin/env python3
"""Requests that check the hand-written expectations of test_strict_auth_config.inc against the reference."""
import json
import sys

R = []
CFG = "/identitytoolkit.googleapis.com/admin/v2/projects/{p}/config"
EP = "/identitytoolkit.googleapis.com/v1/accounts:"
K = "key=fake-api-key"


def add(id_, m, p, q="", b=None, h=None, admin=True):
    R.append({"id": id_, "m": m, "p": p, "q": q, "b": b, "h": h or {}, "admin": admin})


def patch(id_, mask, body):
    add(id_, "PATCH", CFG, "updateMask=" + mask, body if isinstance(body, str) else json.dumps(body))


def client(id_, method, body):
    add(id_, "POST", EP + method, K, body if isinstance(body, str) else json.dumps(body), admin=False)


def owner_post(id_, path, body):
    add(id_, "POST", path, "", body if isinstance(body, str) else json.dumps(body))


# guard
for m in ("GET", "PATCH", "POST"):
    add("other-cred-" + m, m, CFG, "updateMask=signIn.allowDuplicateEmails", "{\"signIn\":{\"allowDuplicateEmails\":true}}",
        h={"Authorization": "Bearer someone-else"}, admin=False)
    add("key-only-" + m, m, CFG, "key=fake-api-key", "{\"signIn\":{\"allowDuplicateEmails\":true}}", admin=False)
add("delete-config", "DELETE", CFG)
add("emu-malformed", "PATCH", "/emulator/v1/projects/{p}/config", "", "{", admin=False)
add("emu-other-patch", "PATCH", "/emulator/v1/projects/p2/config", "", "{\"signIn\":{\"allowDuplicateEmails\":true}}", admin=False)
# hostile
patch("del7f", "authorizedDomains", "{\"authorizedDomains\":[\"a\\u007fb.example\"]}")
patch("phone-nul", "signIn.phoneNumber.testPhoneNumbers",
      "{\"signIn\":{\"phoneNumber\":{\"testPhoneNumbers\":{\"+16505550199\":\"1\\u00002345\"}}}}")
# effects
patch("base", "signIn.email.enabled,signIn.email.passwordRequired,signIn.anonymous.enabled,signIn.phoneNumber.enabled,signIn.phoneNumber.testPhoneNumbers",
      {"signIn": {"email": {"enabled": True, "passwordRequired": True}, "anonymous": {"enabled": True},
                  "phoneNumber": {"enabled": True, "testPhoneNumbers": {"+16505550101": "123456", "+16505550102": "123456"}}}})
client("su-a", "signUp", {"email": "a@example.com", "password": "password123", "returnSecureToken": True})
patch("anon-off", "signIn.anonymous.enabled", {"signIn": {"anonymous": {}}})
client("anon-null-token", "signUp", "{\"returnSecureToken\":true,\"idToken\":null}")
patch("email-off", "signIn.email.enabled", {"signIn": {"email": {}}})
client("reset-off", "resetPassword", {"oobCode": "x", "newPassword": "password456"})
client("pw-only-signup", "signUp", {"password": "password123"})
client("tenant-pw", "signInWithPassword", {"email": "a@example.com", "password": "password123", "tenantId": "t-1"})
patch("email-on", "signIn.email.enabled", {"signIn": {"email": {"enabled": True}}})
patch("links-on", "signIn.email.passwordRequired", {"signIn": {"email": {"passwordRequired": False}}})
client("link-bad-code", "signInWithEmailLink", {"email": "a@example.com", "oobCode": "x"})
# continue URLs (strict checks)
for i, url in enumerate(["http://localhost/x", "https://LOCALHOST:8080/x?y#z", "https://p1.firebaseapp.com/",
                         "https://user@p1.web.app:443/", "custom+app.v1://p1.web.app", "https://evil.example/x",
                         "https://p1.web.app.evil.example/", "https://p1.web.app@evil.example/", "https://[::1]/x",
                         "https://evil.example\\@localhost/", "localhost/x", "1http://localhost/", "http:localhost",
                         "http://:80/", "https://[::1/x", ""]):
    for t in ("EMAIL_SIGNIN", "PASSWORD_RESET"):
        client(f"url-{i}-{t}", "sendOobCode", {"requestType": t, "email": "a@example.com", "continueUrl": url})
patch("domains", "authorizedDomains", {"authorizedDomains": ["Example.COM"]})
client("url-localhost-after", "sendOobCode", {"requestType": "PASSWORD_RESET", "email": "a@example.com", "continueUrl": "https://localhost/"})
client("url-example-after", "sendOobCode", {"requestType": "PASSWORD_RESET", "email": "a@example.com", "continueUrl": "https://example.com/"})
client("url-number", "sendOobCode", {"requestType": "PASSWORD_RESET", "email": "a@example.com", "continueUrl": 7})
patch("links-off", "signIn.email.passwordRequired", {"signIn": {"email": {"passwordRequired": True}}})
owner_post("admin-link-off", "/identitytoolkit.googleapis.com/v1/projects/{p}/accounts:sendOobCode",
           {"requestType": "EMAIL_SIGNIN", "email": "a@example.com", "returnOobLink": True, "continueUrl": "https://example.com/"})
patch("email-mask-two", "signIn.email.passwordRequired,signIn.email.enabled", {"signIn": {"email": {"passwordRequired": False}}})
owner_post("admin-link-email-off", "/identitytoolkit.googleapis.com/v1/projects/{p}/accounts:sendOobCode",
           {"requestType": "EMAIL_SIGNIN", "email": "a@example.com", "returnOobLink": True, "continueUrl": "https://example.com/"})
# permissions
patch("reset2", "signIn,authorizedDomains", {"signIn": {"email": {"enabled": True, "passwordRequired": True}, "anonymous": {"enabled": True},
                                             "phoneNumber": {"enabled": True, "testPhoneNumbers": {"+16505550101": "123456", "+16505550102": "123456"}}}})
owner_post("mk-phone-old", "/identitytoolkit.googleapis.com/v1/projects/{p}/accounts", {"localId": "phone-old", "phoneNumber": "+16505550101"})
owner_post("mk-custom-old", "/identitytoolkit.googleapis.com/v1/projects/{p}/accounts", {"localId": "custom-old"})
client("svc-new", "sendVerificationCode", {"phoneNumber": "+16505550102"})
client("su-old", "signUp", {"email": "old@example.com", "password": "password123", "returnSecureToken": True})
patch("signup-off", "client.permissions.disabledUserSignup", {"client": {"permissions": {"disabledUserSignup": True}}})
client("p-signup", "signUp", {"email": "new@example.com", "password": "password123"})
client("p-anon", "signUp", {})
client("p-custom-new", "signInWithCustomToken", {"token": "{\"uid\":\"custom-new\"}"})
client("p-custom-old", "signInWithCustomToken", {"token": "{\"uid\":\"custom-old\"}"})
client("p-phone-new", "signInWithPhoneNumber", "{\"sessionInfo\":\"{ref:svc-new:sessionInfo}\",\"code\":\"123456\"}")
client("p-link-new", "signInWithEmailLink", {"email": "new@example.com", "oobCode": "x"})
client("p-link-old", "signInWithEmailLink", {"email": "old@example.com", "oobCode": "x"})
client("p-pw-old", "signInWithPassword", {"email": "old@example.com", "password": "password123"})
client("p-link-token", "signUp", "{\"idToken\":\"{ref:su-old:idToken}\",\"email\":\"old2@example.com\",\"password\":\"password123\"}")
client("p-svc-new", "sendVerificationCode", {"phoneNumber": "+16505550103"})
client("p-svc-old", "sendVerificationCode", {"phoneNumber": "+16505550101"})
owner_post("p-admin-link-new", "/identitytoolkit.googleapis.com/v1/projects/{p}/accounts:sendOobCode",
           {"requestType": "EMAIL_SIGNIN", "email": "new@example.com", "returnOobLink": True, "continueUrl": "http://localhost/x"})
owner_post("p-admin-create", "/identitytoolkit.googleapis.com/v1/projects/{p}/accounts", {"localId": "by-admin"})
patch("del-off", "client.permissions", {"client": {"permissions": {"disabledUserDeletion": True}}})
client("d-anon", "signUp", {})
client("d-self", "delete", "{\"idToken\":\"{ref:su-old:idToken}\"}")
client("d-bad", "delete", {"idToken": "not-a-token"})
owner_post("d-admin", "/identitytoolkit.googleapis.com/v1/projects/{p}/accounts:delete", {"localId": "by-admin"})
patch("perm-clear", "client.permissions", {})
client("d-self-ok", "delete", "{\"idToken\":\"{ref:su-old:idToken}\"}")
json.dump(R, open(sys.argv[1], "w"), indent=1)
