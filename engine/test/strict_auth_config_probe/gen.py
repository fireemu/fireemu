#!/usr/bin/env python3
"""Write requests.json for probe.py: the project configuration, its refusals, the public reads and the effects."""
import json
import sys

R = []
CFG = "/identitytoolkit.googleapis.com/admin/v2/projects/{p}/config"
CFG2 = "/v2/projects/{p}/config"


def add(id_, m, p, q="", b=None, h=None, admin=True):
    R.append({"id": id_, "m": m, "p": p, "q": q, "b": b, "h": h or {}, "admin": admin})


def patch(id_, mask, body, admin=True, path=CFG):
    q = "" if mask is None else "updateMask=" + mask
    add(id_, "PATCH", path, q, body if isinstance(body, str) else json.dumps(body), admin=admin)


def get(id_):
    add(id_, "GET", CFG)


# --- guard ---
get("default")
add("get-no-admin", "GET", CFG, admin=False)
patch("patch-no-admin", "signIn.allowDuplicateEmails", {"signIn": {"allowDuplicateEmails": True}}, admin=False)
add("get-other", "GET", "/identitytoolkit.googleapis.com/admin/v2/projects/other-proj/config")
patch("patch-other", "signIn.allowDuplicateEmails", {"signIn": {"allowDuplicateEmails": True}},
      path="/identitytoolkit.googleapis.com/admin/v2/projects/other-proj/config")
add("get-bad-origin", "GET", CFG, h={"Origin": "https://evil.example"})
add("post-config", "POST", CFG, b="{}")
get("after-guard")

# --- the harness baseline ---
phones = {f"+1650555010{i}": "123456" for i in range(1, 7)}
patch("baseline", "signIn.email.enabled,signIn.email.passwordRequired,signIn.anonymous.enabled,signIn.phoneNumber.enabled,signIn.phoneNumber.testPhoneNumbers",
      {"signIn": {"email": {"enabled": True, "passwordRequired": True}, "anonymous": {"enabled": True},
                  "phoneNumber": {"enabled": True, "testPhoneNumbers": phones}}})
get("after-baseline")
patch("tenants-on", "multiTenant.allowTenants", {"multiTenant": {"allowTenants": True}})
patch("tenants-off", "multiTenant.allowTenants", {"multiTenant": {"allowTenants": False}})
patch("defaults-switches", "signIn.allowDuplicateEmails,emailPrivacyConfig.enableImprovedEmailPrivacy,client.permissions.disabledUserSignup,client.permissions.disabledUserDeletion,passwordPolicyConfig",
      {"emailPrivacyConfig": {"enableImprovedEmailPrivacy": True}})
get("after-defaults")

# --- masks ---
patch("mask-unknown", "x", {})
patch("mask-empty", "", {})
patch("mask-double-dot", "mfa..state", {})
patch("mask-repeated", "signIn.allowDuplicateEmails,signIn.allowDuplicateEmails", {"signIn": {"allowDuplicateEmails": True}})
patch("mask-whole-signin", "signIn", {"signIn": {"email": {"enabled": True}}})
get("after-whole-signin")
patch("nomask-derived", None, {"signIn": {"allowDuplicateEmails": False, "anonymous": {"enabled": True}}})
patch("nomask-empty", None, {})
patch("mask-quota", "quota", {"quota": {}})
patch("mask-leaf-absent", "signIn.anonymous.enabled", {})
get("after-masks")

# --- proto body ---
patch("proto-root-array", "signIn", "[]")
patch("proto-root-string", "signIn", "\"x\"")
patch("proto-bad-json", "signIn", "{")
patch("proto-bool-string", "signIn.email.enabled", {"signIn": {"email": {"enabled": "yes"}}})
patch("proto-bool-string-true", "signIn.email.enabled", {"signIn": {"email": {"enabled": "true"}}})
patch("proto-bool-int", "signIn.email.enabled", {"signIn": {"email": {"enabled": 1}}})
patch("proto-unknown-name", None, {"signIn": {"bogus": 1}})
patch("proto-unknown-top", None, {"unknownMember": 1})
patch("proto-scalar-as-message", "signIn", {"signIn": 3})
patch("proto-repeated-not-array", "authorizedDomains", {"authorizedDomains": "a.com"})
patch("proto-array-as-message", "signIn", {"signIn": []})
patch("proto-null-member", "signIn.email.enabled", {"signIn": {"email": {"enabled": None}}})
patch("proto-int-string", "passwordPolicyConfig", {"passwordPolicyConfig": {"passwordPolicyVersions": [{"customStrengthOptions": {"minPasswordLength": "8"}}]}})
patch("proto-int-float", "passwordPolicyConfig", {"passwordPolicyConfig": {"passwordPolicyVersions": [{"customStrengthOptions": {"minPasswordLength": 8.5}}]}})
patch("proto-enum-bad", "passwordPolicyConfig", {"passwordPolicyConfig": {"passwordPolicyEnforcementState": "SOMETIMES"}})
patch("proto-enum-int", "passwordPolicyConfig", {"passwordPolicyConfig": {"passwordPolicyEnforcementState": 2, "passwordPolicyVersions": [{"customStrengthOptions": {"minPasswordLength": 6}}]}})
patch("proto-oneof", "smsRegionConfig", {"smsRegionConfig": {"allowByDefault": {}, "allowlistOnly": {}}})
patch("proto-double-nan", "recaptchaConfig", {"recaptchaConfig": {"recaptchaKeys": [], "managedRules": [{"endScore": "NaN", "action": "BLOCK"}]}})
patch("proto-nul", "authorizedDomains", "{\"authorizedDomains\":[\"a\\u0000b.com\"]}")
patch("proto-control", "authorizedDomains", "{\"authorizedDomains\":[\"a\\u0001b.com\"]}")
patch("proto-long", "authorizedDomains", {"authorizedDomains": ["a" * 5000 + ".com"]})
get("after-proto")

# --- values ---
patch("domains-ok", "authorizedDomains", {"authorizedDomains": ["localhost", "example.com", "sub.example.org"]})
patch("domains-bad-scheme", "authorizedDomains", {"authorizedDomains": ["https://example.com"]})
patch("domains-bad-empty", "authorizedDomains", {"authorizedDomains": [""]})
patch("domains-ip", "authorizedDomains", {"authorizedDomains": ["127.0.0.1"]})
patch("domains-wild", "authorizedDomains", {"authorizedDomains": ["*.example.com"]})
get("after-domains")
patch("phones-bad-number", "signIn.phoneNumber.testPhoneNumbers", {"signIn": {"phoneNumber": {"testPhoneNumbers": {"12345": "123456"}}}})
patch("phones-bad-code", "signIn.phoneNumber.testPhoneNumbers", {"signIn": {"phoneNumber": {"testPhoneNumbers": {"+16505550199": "12"}}}})
patch("phones-code-letters", "signIn.phoneNumber.testPhoneNumbers", {"signIn": {"phoneNumber": {"testPhoneNumbers": {"+16505550199": "abcdef"}}}})
patch("policy-short", "passwordPolicyConfig", {"passwordPolicyConfig": {"passwordPolicyEnforcementState": "ENFORCE", "passwordPolicyVersions": [{"customStrengthOptions": {"minPasswordLength": 5}}]}})
patch("policy-long", "passwordPolicyConfig", {"passwordPolicyConfig": {"passwordPolicyEnforcementState": "ENFORCE", "passwordPolicyVersions": [{"customStrengthOptions": {"minPasswordLength": 8, "maxPasswordLength": 5000}}]}})
patch("policy-max-lt-min", "passwordPolicyConfig", {"passwordPolicyConfig": {"passwordPolicyEnforcementState": "ENFORCE", "passwordPolicyVersions": [{"customStrengthOptions": {"minPasswordLength": 10, "maxPasswordLength": 8}}]}})
patch("policy-two-versions", "passwordPolicyConfig", {"passwordPolicyConfig": {"passwordPolicyEnforcementState": "ENFORCE", "passwordPolicyVersions": [{"customStrengthOptions": {"minPasswordLength": 8}}, {"customStrengthOptions": {"minPasswordLength": 9}}]}})
patch("policy-ok", "passwordPolicyConfig", {"passwordPolicyConfig": {"passwordPolicyEnforcementState": "ENFORCE", "forceUpgradeOnSignin": True, "passwordPolicyVersions": [{"customStrengthOptions": {"minPasswordLength": 8, "containsLowercaseCharacter": True, "containsNumericCharacter": True}}]}})
patch("policy-state-only", "passwordPolicyConfig.passwordPolicyEnforcementState", {"passwordPolicyConfig": {"passwordPolicyEnforcementState": "OFF"}})
get("after-policy")
patch("quota-ok", "quota.signUpQuotaConfig", {"quota": {"signUpQuotaConfig": {"quota": "10", "startTime": "2030-01-01T00:00:00Z", "quotaDuration": "3600s"}}})
patch("quota-bad-duration", "quota.signUpQuotaConfig", {"quota": {"signUpQuotaConfig": {"quota": "10", "quotaDuration": ".5s"}}})
patch("quota-sim", "quota.quotaSimulation.mode", {"quota": {"quotaSimulation": {"mode": "ENFORCE"}}})
get("after-quota")
patch("sms-region-allowlist", "smsRegionConfig", {"smsRegionConfig": {"allowlistOnly": {"allowedRegions": ["US", "JP"]}}})
patch("sms-region-bad", "smsRegionConfig", {"smsRegionConfig": {"allowlistOnly": {"allowedRegions": ["XX"]}}})
patch("recaptcha-ok", "recaptchaConfig", {"recaptchaConfig": {"emailPasswordEnforcementState": "AUDIT", "phoneEnforcementState": "OFF"}})
patch("recaptcha-score-bad", "recaptchaConfig", {"recaptchaConfig": {"emailPasswordEnforcementState": "ENFORCE", "managedRules": [{"endScore": 0.35, "action": "BLOCK"}]}})
patch("recaptcha-score-ok", "recaptchaConfig", {"recaptchaConfig": {"emailPasswordEnforcementState": "ENFORCE", "managedRules": [{"endScore": 0.3, "action": "BLOCK"}]}})
get("after-recaptcha")
patch("notification-sender", "notification.sendEmail.callbackUri", {"notification": {"sendEmail": {"callbackUri": "https://example.com/cb"}}})
patch("notification-template", "notification.sendEmail.resetPasswordTemplate.body", {"notification": {"sendEmail": {"resetPasswordTemplate": {"body": "x"}}}})
patch("blocking", "blockingFunctions", {"blockingFunctions": {"triggers": {"beforeCreate": {"functionUri": "https://example.com/f"}}}})
patch("mfa-strict-shape", "mfa", {"mfa": {"state": "ENABLED", "providerConfigs": [{"state": "ENABLED", "totpProviderConfig": {"adjacentIntervals": 5}}]}})
patch("mfa-state-bad", "mfa.state", {"mfa": {"state": "ON"}})
patch("mfa-state-missing", "mfa.state", {"mfa": {}})
patch("mfa-state-numeric", "mfa.state", {"mfa": {"state": 2}})
patch("mfa-off", "mfa", {"mfa": {"state": "DISABLED"}})
patch("autodelete", "autodeleteAnonymousUsers", {"autodeleteAnonymousUsers": True})
patch("monitoring", "monitoring.requestLogging.enabled", {"monitoring": {"requestLogging": {"enabled": True}}})
patch("emailpriv", "emailPrivacyConfig.enableImprovedEmailPrivacy", {"emailPrivacyConfig": {"enableImprovedEmailPrivacy": False}})
patch("hash", "signIn.hashConfig", {"signIn": {"hashConfig": {"algorithm": "MD5"}}})
get("after-values")

# --- public reads ---
add("public-projects", "GET", "/identitytoolkit.googleapis.com/v1/projects", q="key=fake-api-key", admin=False)
add("public-policy", "GET", "/identitytoolkit.googleapis.com/v2/passwordPolicy", q="key=fake-api-key", admin=False)
add("public-recaptcha-missing", "GET", "/identitytoolkit.googleapis.com/v2/recaptchaConfig", q="key=fake-api-key", admin=False)
add("public-recaptcha-noversion", "GET", "/identitytoolkit.googleapis.com/v2/recaptchaConfig", q="key=fake-api-key&clientType=CLIENT_TYPE_WEB", admin=False)
add("public-recaptcha", "GET", "/identitytoolkit.googleapis.com/v2/recaptchaConfig", q="key=fake-api-key&clientType=CLIENT_TYPE_WEB&version=RECAPTCHA_ENTERPRISE", admin=False)
add("public-recaptcha-badtype", "GET", "/identitytoolkit.googleapis.com/v2/recaptchaConfig", q="key=fake-api-key&clientType=X&version=RECAPTCHA_ENTERPRISE", admin=False)
add("public-params", "GET", "/identitytoolkit.googleapis.com/v1/recaptchaParams", q="key=fake-api-key", admin=False)

# --- effects ---
patch("effects-reset", "signIn,client.permissions,passwordPolicyConfig,recaptchaConfig", {"signIn": {"email": {"enabled": True, "passwordRequired": True}, "anonymous": {"enabled": True}, "phoneNumber": {"enabled": True, "testPhoneNumbers": phones}}})
add("anon-ok", "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp", q="key=fake-api-key", b="{\"returnSecureToken\":true}", admin=False)
add("pw-signup-ok", "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp", q="key=fake-api-key", b="{\"email\":\"a@example.com\",\"password\":\"password123\"}", admin=False)
add("svc-test-phone", "POST", "/identitytoolkit.googleapis.com/v1/accounts:sendVerificationCode", q="key=fake-api-key", b="{\"phoneNumber\":\"+16505550101\",\"recaptchaToken\":\"x\"}", admin=False)
patch("anon-off", "signIn.anonymous.enabled", {"signIn": {"anonymous": {"enabled": False}}})
add("anon-denied", "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp", q="key=fake-api-key", b="{\"returnSecureToken\":true}", admin=False)
patch("email-off", "signIn.email.enabled", {"signIn": {"email": {"enabled": False}}})
add("pw-signin-denied", "POST", "/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword", q="key=fake-api-key", b="{\"email\":\"a@example.com\",\"password\":\"password123\"}", admin=False)
add("pw-signup-denied", "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp", q="key=fake-api-key", b="{\"email\":\"b@example.com\",\"password\":\"password123\"}", admin=False)
add("reset-allowed", "POST", "/identitytoolkit.googleapis.com/v1/accounts:sendOobCode", q="key=fake-api-key", b="{\"requestType\":\"PASSWORD_RESET\",\"email\":\"a@example.com\"}", admin=False)
patch("phone-off", "signIn.phoneNumber.enabled", {"signIn": {"phoneNumber": {"enabled": False}}})
add("svc-denied", "POST", "/identitytoolkit.googleapis.com/v1/accounts:sendVerificationCode", q="key=fake-api-key", b="{\"phoneNumber\":\"+16505550101\",\"recaptchaToken\":\"x\"}", admin=False)
patch("signup-perm", "signIn.email.enabled,signIn.anonymous.enabled,client.permissions.disabledUserSignup", {"signIn": {"email": {"enabled": True}, "anonymous": {"enabled": True}}, "client": {"permissions": {"disabledUserSignup": True}}})
add("signup-perm-denied", "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp", q="key=fake-api-key", b="{\"email\":\"c@example.com\",\"password\":\"password123\"}", admin=False)
add("signin-perm-ok", "POST", "/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword", q="key=fake-api-key", b="{\"email\":\"a@example.com\",\"password\":\"password123\"}", admin=False)
K = "key=fake-api-key"
EP = "/identitytoolkit.googleapis.com/v1/accounts:"
add("phone-new-svc", "POST", EP + "sendVerificationCode", q=K, b="{\"phoneNumber\":\"+16505550102\",\"recaptchaToken\":\"x\"}", admin=False)
add("admin-link-new", "POST", "/identitytoolkit.googleapis.com/v1/projects/{p}/accounts:sendOobCode", b="{\"requestType\":\"EMAIL_SIGNIN\",\"email\":\"new@example.com\",\"returnOobLink\":true}")
add("admin-link-old", "POST", "/identitytoolkit.googleapis.com/v1/projects/{p}/accounts:sendOobCode", b="{\"requestType\":\"EMAIL_SIGNIN\",\"email\":\"a@example.com\",\"returnOobLink\":true}")
add("custom-new", "POST", EP + "signInWithCustomToken", q=K, b="{\"token\":\"{\\\"uid\\\":\\\"brand-new\\\"}\",\"returnSecureToken\":true}", admin=False)
add("signin-perm-ok2", "POST", EP + "signInWithPassword", q=K, b="{\"email\":\"a@example.com\",\"password\":\"password123\",\"returnSecureToken\":true}", admin=False)
patch("perm-off", "client.permissions.disabledUserSignup,client.permissions.disabledUserDeletion", {"client": {"permissions": {"disabledUserDeletion": True}}})
add("custom-new-ok", "POST", EP + "signInWithCustomToken", q=K, b="{\"token\":\"{\\\"uid\\\":\\\"brand-new\\\"}\",\"returnSecureToken\":true}", admin=False)
add("delete-denied", "POST", EP + "delete", q=K, b="{\"idToken\":\"{ref:signin-perm-ok2:idToken}\"}", admin=False)
add("delete-admin-ok", "POST", "/identitytoolkit.googleapis.com/v1/projects/{p}/accounts:delete", b="{\"localId\":\"brand-new\"}")
patch("phone-on", "signIn.phoneNumber.enabled,client.permissions.disabledUserDeletion", {"signIn": {"phoneNumber": {"enabled": True}}})
add("phone-svc2", "POST", EP + "sendVerificationCode", q=K, b="{\"phoneNumber\":\"+16505550103\",\"recaptchaToken\":\"x\"}", admin=False)
add("phone-signin", "POST", EP + "signInWithPhoneNumber", q=K, b="{\"sessionInfo\":\"{ref:phone-svc2:sessionInfo}\",\"code\":\"123456\"}", admin=False)
patch("link-mode", "signIn.email.passwordRequired", {"signIn": {"email": {"passwordRequired": False}}})
add("link-send", "POST", EP + "sendOobCode", q=K, b="{\"requestType\":\"EMAIL_SIGNIN\",\"email\":\"l@example.com\",\"continueUrl\":\"http://localhost/x\"}", admin=False)
patch("link-off", "signIn.email.passwordRequired", {"signIn": {"email": {"passwordRequired": True}}})
add("link-send-denied", "POST", EP + "sendOobCode", q=K, b="{\"requestType\":\"EMAIL_SIGNIN\",\"email\":\"l@example.com\",\"continueUrl\":\"http://localhost/x\"}", admin=False)
add("link-signin-denied", "POST", EP + "signInWithEmailLink", q=K, b="{\"email\":\"l@example.com\",\"oobCode\":\"x\"}", admin=False)
get("after-effects")

# --- emulator config route ---
add("emu-get", "GET", "/emulator/v1/projects/{p}/config", admin=False)
add("emu-patch", "PATCH", "/emulator/v1/projects/{p}/config", b="{\"signIn\":{\"allowDuplicateEmails\":true}}", admin=False)
add("emu-get-other", "GET", "/emulator/v1/projects/other-proj/config", admin=False)
add("wipe", "DELETE", "/emulator/v1/projects/{p}/accounts", admin=False)
get("after-wipe")

json.dump(R, open(sys.argv[1], "w"), indent=1)
