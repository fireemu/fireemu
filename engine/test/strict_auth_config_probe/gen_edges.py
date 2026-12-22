#!/usr/bin/env python3
"""Write a request sequence checking config value boundaries (numeric strings, durations, booleans,
domains, password policy, MFA, region codes, phone numbers) and continueUrl allow-domain matching.
Used to kill surviving mutants with answers from the reference implementation.

Usage: gen_edges.py <requests.json>
"""
import json
import sys

CFG = "/identitytoolkit.googleapis.com/admin/v2/projects/{p}/config"
OOB = "/identitytoolkit.googleapis.com/v1/accounts:sendOobCode"
R = []


def patch(id_, mask, body):
    R.append({"id": "edge-" + id_, "m": "PATCH", "p": CFG, "q": "updateMask=" + mask, "b": body})


def get(id_):
    R.append({"id": "edge-" + id_ + "-read", "m": "GET", "p": CFG})


# signUpQuotaConfig.quota: int64 as a JSON number or string; quotaDuration and startTime.
for n, v in enumerate(['"5"', "5", "5.0", "5.5", '"5.0"', '" 5"', '"+5"', '"-5"', '"0"', '"-0"', '"1e2"', "1e2", '"0x10"',
                       '"9223372036854775807"', '"9223372036854775808"', '"-9223372036854775808"',
                       '"-9223372036854775809"', "9223372036854775807", "1e19", "-1e19", '""', "true", "null",
                       '"10000"', '"10001"', "10000", "10001", "1.0e1"]):
    patch("quota-%d" % n, "quota.signUpQuotaConfig", '{"quota":{"signUpQuotaConfig":{"quota":%s,"quotaDuration":"3600s"}}}' % v)
get("quota")
for n, d in enumerate(["3600s", "1s", "0s", "-1s", "1.5s", "1.000000001s", "1.0000000001s", "3600", "s", "", ".5s", "5.s",
                       "1e3s", "+5s", "315576000000s", "315576000001s", "604800s", "604801s", "2592000s", "2592001s",
                       "86400.000000000s", "1 s", "01s", "-0s", "7200.5s"]):
    patch("duration-%d" % n, "quota.signUpQuotaConfig",
          '{"quota":{"signUpQuotaConfig":{"quota":"5","quotaDuration":"%s"}}}' % d)
for n, t in enumerate(["2030-01-01T00:00:00Z", "2030-01-01T00:00:00.5Z", "2030-01-01T00:00:00+01:00", "2030-13-01T00:00:00Z",
                       "2030-01-01", "1969-12-31T23:59:59Z", "", "x"]):
    patch("start-%d" % n, "quota.signUpQuotaConfig",
          '{"quota":{"signUpQuotaConfig":{"quota":"5","quotaDuration":"3600s","startTime":"%s"}}}' % t)
get("duration")

# Booleans: JSON true/false, strings, numbers.
for n, v in enumerate(["true", "false", '"true"', '"false"', '"TRUE"', '"True"', '"1"', '"0"', "1", "0", "2", "-1", "1.0", "0.5",
                       '"yes"', '"t"', '""', "null", "[]", "{}"]):
    patch("bool-%d" % n, "signIn.allowDuplicateEmails", '{"signIn":{"allowDuplicateEmails":%s}}' % v)
    get("bool-%d" % n)

# Authorized domains.
L63 = "a" * 63
L64 = "a" * 64
for n, d in enumerate(["example.com", "EXAMPLE.com", "localhost", "a", "a.b", "-a.com", "a-.com", "a--b.com", "a..b", ".a.com",
                       "a.com.", "a_b.com", "xn--bcher-kva.example", "1.2.3.4", "[::1]", "a.com:80", "*.a.com", "a/b.com",
                       "a b.com", L63 + ".com", L64 + ".com", ".".join([L63] * 3) + "." + "a" * 61,
                       ".".join([L63] * 3) + "." + "a" * 62, "é.com", "0", "a.0", "a.1a", "com"]):
    patch("domain-%d" % n, "authorizedDomains", json.dumps({"authorizedDomains": [d]}))
get("domain")
patch("domains-many", "authorizedDomains", json.dumps({"authorizedDomains": ["d%d.example" % i for i in range(40)]}))
patch("domains-dup", "authorizedDomains", json.dumps({"authorizedDomains": ["a.example", "A.example", "a.example"]}))
patch("domains-empty-list", "authorizedDomains", '{"authorizedDomains":[]}')
patch("domains-non-string", "authorizedDomains", '{"authorizedDomains":[1]}')
get("domains")

# Password policy bounds.
for n, (lo, hi) in enumerate([(5, None), (6, None), (30, None), (31, None), (6, 4096), (6, 4097), (6, 5), (8, 8), (8, 7),
                              (None, 30), (None, 4096), (0, None), (-1, None), ("6", None), (6.5, None)]):
    opts = {}
    if lo is not None:
        opts["minPasswordLength"] = lo
    if hi is not None:
        opts["maxPasswordLength"] = hi
    patch("policy-%d" % n, "passwordPolicyConfig",
          json.dumps({"passwordPolicyConfig": {"passwordPolicyEnforcementState": "ENFORCE",
                                               "passwordPolicyVersions": [{"customStrengthOptions": opts}]}}))
    get("policy-%d" % n)
for n, st in enumerate(["ENFORCE", "OFF", "PASSWORD_POLICY_ENFORCEMENT_STATE_UNSPECIFIED", "enforce", "1", 1, 2, 3, None]):
    patch("policy-state-%d" % n, "passwordPolicyConfig.passwordPolicyEnforcementState",
          json.dumps({"passwordPolicyConfig": {"passwordPolicyEnforcementState": st}}))
patch("policy-two-versions", "passwordPolicyConfig",
      '{"passwordPolicyConfig":{"passwordPolicyEnforcementState":"ENFORCE","passwordPolicyVersions":[{},{}]}}')
patch("policy-options", "passwordPolicyConfig",
      '{"passwordPolicyConfig":{"passwordPolicyEnforcementState":"ENFORCE","forceUpgradeOnSignin":true,'
      '"passwordPolicyVersions":[{"customStrengthOptions":{"containsLowercaseCharacter":true,'
      '"containsUppercaseCharacter":false,"containsNumericCharacter":true,"containsNonAlphanumericCharacter":true}}]}}')
get("policy-options")
R.append({"id": "edge-policy-public", "m": "GET", "p": "/identitytoolkit.googleapis.com/v2/passwordPolicy", "q": "key=fake-api-key",
          "admin": False})

# MFA: adjacent intervals and states.
for n, a in enumerate([0, 1, 5, 10, 11, -1, '"3"', "3.5", "null"]):
    patch("mfa-adjacent-%d" % n, "mfa",
          '{"mfa":{"state":"ENABLED","providerConfigs":[{"state":"ENABLED","totpProviderConfig":{"adjacentIntervals":%s}}]}}' % a)
    get("mfa-adjacent-%d" % n)
for n, s in enumerate(['"ENABLED"', '"DISABLED"', '"MANDATORY"', '"STATE_UNSPECIFIED"', "0", "1", "2", "3", "4", '"x"']):
    patch("mfa-state-%d" % n, "mfa.state", '{"mfa":{"state":%s}}' % s)
get("mfa-state")

# reCAPTCHA scores and regions.
for n, sc in enumerate(["0", "1", "0.5", "-0.1", "1.1", "0.05", "0.1", '"0.5"', "1e-1", "null"]):
    patch("score-%d" % n, "recaptchaConfig",
          '{"recaptchaConfig":{"emailPasswordEnforcementState":"ENFORCE","managedRules":[{"endScore":%s,"action":"BLOCK"}]}}' % sc)
get("score")
for n, r in enumerate(["US", "us", "USA", "U1", "", "ZZ", "GB", "XK"]):
    patch("region-%d" % n, "smsRegionConfig", json.dumps({"smsRegionConfig": {"allowlistOnly": {"allowedRegions": [r]}}}))
get("region")

# Test phone numbers: keypad letters, lengths, codes.
for n, (num, code) in enumerate([("+16505550101", "123456"), ("+1650555ABCD", "123456"), ("+1 650-555-0102", "123456"),
                                 ("+1", "123456"), ("+123456789012345", "123456"), ("+1234567890123456", "123456"),
                                 ("16505550103", "123456"), ("+16505550104", "12345"), ("+16505550105", "1234567"),
                                 ("+16505550106", "abcdef"), ("+16505550107", ""), ("+1650555wxyz", "123456"),
                                 ("+1650555PQRS", "123456"), ("+(650)5550108", "123456")]):
    patch("phone-%d" % n, "signIn.phoneNumber.testPhoneNumbers",
          json.dumps({"signIn": {"phoneNumber": {"enabled": True, "testPhoneNumbers": {num: code}}}}))
    get("phone-%d" % n)

# Update masks.
for n, m in enumerate(["signIn", "signIn.email", "signIn.email.enabled,", ",signIn.email.enabled", "signIn..email",
                       "signIn.email.enabled,signIn.email", "SIGNIN", "signIn.email.enabled%2CsignIn.anonymous.enabled",
                       "name", "subtype", "client.apiKey", "client.permissions", "notification", "mobileLinksConfig.domain",
                       "monitoring.requestLogging.enabled", "autodeleteAnonymousUsers", "defaultHostingSite"]):
    patch("mask-%d" % n, m, '{"signIn":{"email":{"enabled":true},"anonymous":{"enabled":false}},"notification":{},'
                            '"monitoring":{"requestLogging":{"enabled":true}},"autodeleteAnonymousUsers":true}')
get("mask")

# Notification locale and the reCAPTCHA phone side.
for n, loc in enumerate(["en", "ja", "pt_BR", "pt-BR", "", "zz", "EN"]):
    patch("locale-%d" % n, "notification.defaultLocale", json.dumps({"notification": {"defaultLocale": loc}}))
    get("locale-%d" % n)
for n, body in enumerate([{"phoneEnforcementState": "ENFORCE"}, {"phoneEnforcementState": "AUDIT", "tollFraudManagedRules": [{"startScore": 0.5, "action": "BLOCK"}]},
                          {"useSmsBotScore": True}, {"useSmsTollFraudProtection": True}, {"useAccountDefender": True},
                          {"tollFraudManagedRules": [{"startScore": 2, "action": "BLOCK"}]}]):
    patch("rc-phone-%d" % n, "recaptchaConfig", json.dumps({"recaptchaConfig": body}))
    get("rc-phone-%d" % n)

# continueUrl against authorized domains (strict), and the emulator's absolute-URI check.
patch("oob-domains", "authorizedDomains,signIn.email.passwordRequired",
      '{"authorizedDomains":["example.com","Mixed.Example","localhost"],"signIn":{"email":{"enabled":true,"passwordRequired":false}}}')
R.append({"id": "edge-oob-user", "m": "POST", "p": "/identitytoolkit.googleapis.com/v1/projects/{p}/accounts:batchCreate",
          "b": '{"users":[{"localId":"edge-user","email":"a@example.com"}]}'})
for n, u in enumerate(["https://example.com/x", "https://EXAMPLE.COM/x", "https://mixed.example/", "https://sub.example.com/",
                       "https://example.com.evil/", "https://evilexample.com/", "HTTPS://example.com/", "a+b-c.d://example.com/",
                       "1a://example.com/", "+a://example.com/", "a://example.com/", ":example.com", "https:/example.com/",
                       "https://example.com:8443/x", "https://u:p@example.com/", "https://example.com?x", "https://example.com#y",
                       "https://localhost./", "https://[::1]/", "mailto:a@example.com", "https://ex%61mple.com/",
                       "https://example.com\\@evil/", "//example.com/x", "https://exa mple.com/"]):
    R.append({"id": "edge-oob-%d" % n, "m": "POST", "p": OOB, "q": "key=fake-api-key", "admin": False,
              "b": json.dumps({"requestType": "PASSWORD_RESET", "email": "a@example.com", "continueUrl": u})})

# Character-class boundaries: the bytes just outside 0-9, A-Z and a-z ('/', ':', '@', '[', '`', '{') and the ends.
EDGE = ["/", ":", "@", "[", "`", "{", "0", "9", "A", "Z", "a", "z", "-", ".", "+", "_"]
for n, ch in enumerate(EDGE):
    R.append({"id": "edge-oob-scheme-%d" % n, "m": "POST", "p": OOB, "q": "key=fake-api-key", "admin": False,
              "b": json.dumps({"requestType": "PASSWORD_RESET", "email": "a@example.com",
                               "continueUrl": "x%s://example.com/" % ch})})
    R.append({"id": "edge-oob-scheme-lead-%d" % n, "m": "POST", "p": OOB, "q": "key=fake-api-key", "admin": False,
              "b": json.dumps({"requestType": "PASSWORD_RESET", "email": "a@example.com",
                               "continueUrl": "%sx://example.com/" % ch})})
    R.append({"id": "edge-oob-host-%d" % n, "m": "POST", "p": OOB, "q": "key=fake-api-key", "admin": False,
              "b": json.dumps({"requestType": "PASSWORD_RESET", "email": "a@example.com",
                               "continueUrl": "https://%sxample.com/" % ch})})
    patch("domain-char-%d" % n, "authorizedDomains", json.dumps({"authorizedDomains": ["e%sample.com" % ch]}))
    patch("mask-char-%d" % n, "signIn.email.enable%s" % ch, '{"signIn":{"email":{"enabled":true}}}')
    patch("int-char-%d" % n, "quota.signUpQuotaConfig",
          '{"quota":{"signUpQuotaConfig":{"quota":"1%s","quotaDuration":"3600s"}}}' % ch)
    patch("float-char-%d" % n, "recaptchaConfig",
          '{"recaptchaConfig":{"emailPasswordEnforcementState":"ENFORCE","managedRules":[{"endScore":"0.%s","action":"BLOCK"}]}}' % ch)
    patch("duration-char-%d" % n, "quota.signUpQuotaConfig",
          '{"quota":{"signUpQuotaConfig":{"quota":"5","quotaDuration":"1%ss"}}}' % ch)
    patch("region-char-%d" % n, "smsRegionConfig", json.dumps({"smsRegionConfig": {"allowlistOnly": {"allowedRegions": ["U" + ch]}}}))
    patch("phone-char-%d" % n, "signIn.phoneNumber.testPhoneNumbers",
          json.dumps({"signIn": {"phoneNumber": {"enabled": True, "testPhoneNumbers": {"+165055501%s0" % ch: "123456"}}}}))
    patch("code-char-%d" % n, "signIn.phoneNumber.testPhoneNumbers",
          json.dumps({"signIn": {"phoneNumber": {"enabled": True, "testPhoneNumbers": {"+16505550190": "12345%s" % ch}}}}))
    patch("bool-char-%d" % n, "signIn.allowDuplicateEmails", '{"signIn":{"allowDuplicateEmails":"tru%s"}}' % ch)
for n, f in enumerate(['"1e5"', '"1E5"', '"1.5e-1"', '"-0.5"', '"+0.5"', '".5"', '"5."', '"0.5e"', '"e1"', '"0..5"', '"0.5.1"',
                       '"Infinity"', '"NaN"', '"-Infinity"', '"1e400"']):
    patch("float-%d" % n, "recaptchaConfig",
          '{"recaptchaConfig":{"emailPasswordEnforcementState":"ENFORCE","managedRules":[{"endScore":%s,"action":"BLOCK"}]}}' % f)
get("chars")

json.dump(R, open(sys.argv[1], "w"), indent=1)
