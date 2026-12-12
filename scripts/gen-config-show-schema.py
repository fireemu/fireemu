"""Generate ordered report metadata from the reference checkout, without running its CLI."""

import argparse
import json
from pathlib import Path

# Only reviewed leaves may read the input document directly. Other leaves require a dedicated renderer.
REPORT_KEYS = """
eventarc.authentication
eventarc.oauthCredentials
network.allowNonLoopbackHosts
network.allowedHosts
limits.warningThresholds
limits.perLimitWarningThresholds
limits.warningsAsErrors
limits.quotaAccounting
limits.firestorePlan.billingEnabled
limits.firestorePlan.compositeIndexLimitOverride
limits.firestorePlan.singleFieldConfigLimitOverride
limits.firestorePlan.enterpriseIndexLimitOverride
firestore.apiMode
firestore.location
firestore.indexFile
firestore.textIndexDefinitionFile
firestore.enforceLimits
firestore.listenStreamLifetime
firestore.ttlSweepIntervalSeconds
firestore.history.maxVersionsPerPath
firestore.history.maxBytes
firestore.pipeline.unknownStagePolicy
firestore.pipeline.writeStagePolicy
rules.executionMode
rules.source
rules.denialLog
auth.requireClientApiKey
auth.customTokenSigners
auth.providers.oidc
auth.providers.saml
auth.idpAssertions
auth.idpSigners
auth.authorizedDomains
auth.totp.periodSeconds
auth.totp.digits
auth.totp.windowSteps
auth.totp.enrollmentSessionTtlSeconds
auth.totp.revealCodes
auth.multiTenant.allowTenants
auth.tenants
auth.tenantIdFormat
auth.forwardInboundCredentials
auth.signIn.allowDuplicateEmails
auth.signIn.email.enabled
auth.signIn.email.passwordRequired
auth.signIn.anonymous.enabled
auth.signIn.phoneNumber.enabled
auth.signIn.phoneNumber.testPhoneNumbers
auth.client.permissions
auth.configOverrides
auth.blockingFunctions
auth.quota
auth.quotaSimulation
auth.logActionCodes
auth.passwordPolicy
auth.passwordPolicyOverrides
daemon.hostingPort
daemon.eventarcPort
daemon.loggingPort
daemon.hubPort
daemon.uiPort
daemon.callerTimes
daemon.authProject
daemon.authProjectNumbers
storage.rules
storage.mode
storage.objectNameNormalization
storage.cors
storage.signedUrlKeys
storage.publicBuckets
events.delivery
events.maxAttempts
remoteConfig.updateUser.email
remoteConfig.updateUser.name
remoteConfig.updateUser.imageUrl
hosting.cacheControl
hosting.clientCountry
pubsub.projectNumbers
pubsub.restNegativeCache
scheduler.clock
scheduler.defaultTimeZone
scheduler.catchUp
scheduler.maxCatchUpRuns
scheduler.overlap
functions.authBlockingToken
functions.taskRetryDefaults
functions.taskRetryBackoff
functions.clock.timers
functions.unservedTriggers
functions.isolation
""".split()

# Runtime defaults that are absent from the schema or differ from the schema annotation.
DEFAULTS = {
    "limits.warningThresholds": [], "limits.perLimitWarningThresholds": {},
    "limits.warningsAsErrors": [], "limits.quotaAccounting": "off",
    "limits.firestorePlan.billingEnabled": False, "firestore.apiMode": "native",
    "firestore.enforceLimits": False, "firestore.pipeline.unknownStagePolicy": "reject",
    "firestore.pipeline.writeStagePolicy": "reject-unimplemented", "rules.executionMode": "native",
    "auth.tenants": [], "auth.forwardInboundCredentials": False,
    "auth.client.permissions": {"disabledUserDeletion": False, "disabledUserSignup": False},
    "auth.configOverrides": [], "auth.logActionCodes": True, "auth.passwordPolicyOverrides": [],
    "auth.quotaSimulation": {"algorithm": "fixed-window-v1", "defaultQuotaPerHour": 100,
                             "maxTrackedBuckets": 4096, "mode": "off"},
    "daemon.hostingPort": 5000, "daemon.eventarcPort": 9299, "daemon.loggingPort": 4500,
    "daemon.hubPort": 4400, "daemon.uiPort": 4000, "daemon.authProject": "demo-app",
    "daemon.authProjectNumbers": {}, "storage.mode": "native", "storage.objectNameNormalization": "preserve",
    "storage.cors": {}, "storage.signedUrlKeys": [], "storage.publicBuckets": [],
    "events.delivery": "exactly-once-test", "events.maxAttempts": 4, "pubsub.projectNumbers": {},
    "scheduler.clock": "virtual", "scheduler.catchUp": "all", "scheduler.maxCatchUpRuns": 1000,
    "functions.unservedTriggers": "refuse",
}
STRICT = {"firestore.enforceLimits": True, "auth.multiTenant.allowTenants": True}
EXACT = {
    "eventarc.authentication": "production", "firestore.listenStreamLifetime": "oneHour",
    "auth.idpAssertions": "signed", "auth.totp.revealCodes": False, "auth.multiTenant.allowTenants": None,
    "auth.tenantIdFormat": "generated", "daemon.callerTimes": "clock", "hosting.cacheControl": "production",
    "hosting.clientCountry": "ignored", "functions.authBlockingToken": "production",
    "functions.taskRetryDefaults": "production", "functions.taskRetryBackoff": "production",
    "functions.isolation": "function",
}


def leaves(node, prefix=""):
    for name, field in node["properties"].items():
        key = prefix + name
        if "properties" in field:
            yield from leaves(field, key + ".")
        else:
            yield key, field


def literal(value):
    return json.dumps(json.dumps(value, separators=(",", ":"), ensure_ascii=False), ensure_ascii=False)


def generate(schema):
    yield "/* Generated by scripts/gen-config-show-schema.py. */"
    fields = dict(leaves(schema))
    if set(REPORT_KEYS) - fields.keys() or (DEFAULTS.keys() | STRICT.keys() | EXACT.keys()) - set(REPORT_KEYS):
        raise ValueError("report keys disagree with the configuration schema")
    for key, field in fields.items():
        if key not in REPORT_KEYS:
            yield f'{{"{key}", NULL, NULL, NULL, NULL}},'
            continue
        description = json.dumps(field.get("description", ""), ensure_ascii=False)
        base = literal(DEFAULTS.get(key, field.get("default")))
        strict = literal(STRICT[key]) if key in STRICT else "NULL"
        exact = literal(EXACT[key]) if key in EXACT else "NULL"
        yield f'{{"{key}", {description}, {base}, {strict}, {exact}}},'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    schema = json.loads((args.reference / "spec/config/fireemu.schema.json").read_text())
    output = Path(__file__).resolve().parents[1] / "tools/femu_config_schema.inc"
    generated = "\n".join(generate(schema)) + "\n"
    if args.check:
        if generated != output.read_text():
            raise SystemExit("regenerate tools/femu_config_schema.inc")
    else:
        output.write_text(generated)


if __name__ == "__main__":
    main()
