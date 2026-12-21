#!/usr/bin/env python3
"""Convert a PICT combination table (Profile x Mask x Member x Value) into config PATCH and GET requests.

Usage: gen_pict.py <model.tsv> <requests.json>
The Profile column in the table is ignored; every row is run against all 3 profiles (selected via run.sh).
Each row sends a GET after PATCH to also record that rejections leave state unchanged.
"""
import csv
import json
import sys

CFG = "/identitytoolkit.googleapis.com/admin/v2/projects/{p}/config"

# member -> (whole mask, {value: (leaf mask, body)})
MEMBERS = {
    "signIn": ("signIn", {
        "valid": ("signIn.email.enabled", {"signIn": {"email": {"enabled": True}}}),
        "wrongType": ("signIn.email.enabled", {"signIn": {"email": {"enabled": "maybe"}}}),
        "outOfRange": ("signIn.phoneNumber.testPhoneNumbers", {"signIn": {"phoneNumber": {"testPhoneNumbers": {"123": "123456"}}}}),
        "nullOrAbsent": ("signIn.anonymous.enabled", {"signIn": None}),
    }),
    "emailPrivacy": ("emailPrivacyConfig", {
        "valid": ("emailPrivacyConfig.enableImprovedEmailPrivacy", {"emailPrivacyConfig": {"enableImprovedEmailPrivacy": True}}),
        "wrongType": ("emailPrivacyConfig.enableImprovedEmailPrivacy", {"emailPrivacyConfig": {"enableImprovedEmailPrivacy": "x"}}),
        "outOfRange": ("emailPrivacyConfig.enableImprovedEmailPrivacy", {"emailPrivacyConfig": {"enableImprovedEmailPrivacy": 2}}),
        "nullOrAbsent": ("emailPrivacyConfig.enableImprovedEmailPrivacy", {}),
    }),
    "permissions": ("client.permissions", {
        "valid": ("client.permissions.disabledUserSignup", {"client": {"permissions": {"disabledUserSignup": True}}}),
        "wrongType": ("client.permissions.disabledUserSignup", {"client": {"permissions": {"disabledUserSignup": []}}}),
        "outOfRange": ("client.permissions.disabledUserDeletion", {"client": {"permissions": {"disabledUserDeletion": True, "bogus": 1}}}),
        "nullOrAbsent": ("client.permissions.disabledUserSignup", {"client": None}),
    }),
    "domains": ("authorizedDomains", {
        "valid": ("authorizedDomains", {"authorizedDomains": ["example.com", "localhost"]}),
        "wrongType": ("authorizedDomains", {"authorizedDomains": "example.com"}),
        "outOfRange": ("authorizedDomains", {"authorizedDomains": ["https://example.com"]}),
        "nullOrAbsent": ("authorizedDomains", {"authorizedDomains": None}),
    }),
    "policy": ("passwordPolicyConfig", {
        "valid": ("passwordPolicyConfig.passwordPolicyEnforcementState",
                  {"passwordPolicyConfig": {"passwordPolicyEnforcementState": "ENFORCE",
                                            "passwordPolicyVersions": [{"customStrengthOptions": {"minPasswordLength": 8}}]}}),
        "wrongType": ("passwordPolicyConfig.passwordPolicyEnforcementState",
                      {"passwordPolicyConfig": {"passwordPolicyEnforcementState": 1.5}}),
        "outOfRange": ("passwordPolicyConfig.passwordPolicyVersions",
                       {"passwordPolicyConfig": {"passwordPolicyEnforcementState": "ENFORCE",
                                                 "passwordPolicyVersions": [{"customStrengthOptions": {"minPasswordLength": 3}}]}}),
        "nullOrAbsent": ("passwordPolicyConfig.forceUpgradeOnSignin", {"passwordPolicyConfig": None}),
    }),
    "quota": ("quota", {
        "valid": ("quota.signUpQuotaConfig", {"quota": {"signUpQuotaConfig": {"quota": "5", "quotaDuration": "7200s"}}}),
        "wrongType": ("quota.signUpQuotaConfig", {"quota": {"signUpQuotaConfig": {"quota": "abc"}}}),
        "outOfRange": ("quota.signUpQuotaConfig", {"quota": {"signUpQuotaConfig": {"quota": "5", "quotaDuration": "-1s"}}}),
        "nullOrAbsent": ("quota.signUpQuotaConfig", {"quota": None}),
    }),
    "mfa": ("mfa", {
        "valid": ("mfa.state", {"mfa": {"state": "ENABLED", "enabledProviders": ["PHONE_SMS"]}}),
        "wrongType": ("mfa.state", {"mfa": {"state": True}}),
        "outOfRange": ("mfa", {"mfa": {"providerConfigs": [{"state": "ENABLED", "totpProviderConfig": {"adjacentIntervals": 99}}]}}),
        "nullOrAbsent": ("mfa", {"mfa": None}),
    }),
    "stored": ("smsRegionConfig", {
        "valid": ("smsRegionConfig.allowByDefault", {"smsRegionConfig": {"allowByDefault": {"disallowedRegions": ["US"]}}}),
        "wrongType": ("smsRegionConfig.allowByDefault", {"smsRegionConfig": {"allowByDefault": "x"}}),
        "outOfRange": ("smsRegionConfig.allowByDefault", {"smsRegionConfig": {"allowByDefault": {"disallowedRegions": ["ZZ"]}}}),
        "nullOrAbsent": ("smsRegionConfig.allowlistOnly", {"smsRegionConfig": None}),
    }),
    "blocking": ("blockingFunctions", {
        "valid": ("blockingFunctions.triggers", {"blockingFunctions": {"triggers": {}}}),
        "wrongType": ("blockingFunctions.triggers", {"blockingFunctions": {"triggers": 5}}),
        "outOfRange": ("blockingFunctions.forwardInboundCredentials",
                       {"blockingFunctions": {"forwardInboundCredentials": {"idToken": "x"}}}),
        "nullOrAbsent": ("blockingFunctions", {"blockingFunctions": None}),
    }),
}

rows = list(csv.DictReader(open(sys.argv[1]), delimiter="\t"))
R = []
for n, row in enumerate(rows):
    whole, values = MEMBERS[row["Member"]]
    leaf, body = values[row["Value"]]
    mask = {"none": None, "whole": whole, "leaf": leaf, "unknown": "bogus.field", "empty": ""}[row["Mask"]]
    rid = f"pict-{n}-{row['Profile']}-{row['Mask']}-{row['Member']}-{row['Value']}"
    R.append({"id": rid, "m": "PATCH", "p": CFG, "q": "" if mask is None else "updateMask=" + mask, "b": json.dumps(body)})
    R.append({"id": rid + "-read", "m": "GET", "p": CFG})
json.dump(R, open(sys.argv[2], "w"), indent=1)
