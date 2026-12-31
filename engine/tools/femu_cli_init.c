#define _XOPEN_SOURCE 700
#define _POSIX_C_SOURCE 200809L
#include "femu_version.h"
#include "femu_cli_init.h"
#include "femu_cli_gcp_import.h"
#include "femu_cli_exec.h"
#include "femu_firebase_json.h"
#include "femu_firebase_json_decide.h"
#include "femu_cli_init_rules.h"
#include "femu_cli_ops_rules.h"
#include "femu_cli_boundary_rules.h"
#include "femu_gson_scan.h"
#include "femu_json.h"
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#define FEMU_INIT_SCHEMA_URL "https://raw.githubusercontent.com/fireemu/fireemu/" FEMU_SCHEMA_REF "/spec/config/fireemu.schema.json"

/* Documentation templates emitted by fireemu 0.79.3 init --reference. */
static const char reference_toml[] =
  "#:schema " FEMU_INIT_SCHEMA_URL "\n"
  "# This reference file is not loaded by fireemu. Edit fireemu.toml to configure it.\n"
  "# Copying a key into fireemu.toml makes it explicit and stops productionExact from switching that key. Commented examples are not active defaults.\n"
  "\n"
  "# schemaVersion:\n"
  "# No description in the schema. Default: no default.\n"
  "# schemaVersion = 1\n"
  "\n"
  "# profile:\n"
  "# Compatibility profile (spec/compatibility/contract.json). strict is recommended, including when migrating from the official emulator; emulator is only for checking alignment with the pinned official emulator and is not needed for a migration. strict behaves like production Firebase where the official emulators do not (composite index validation with production's rules, Standard query limits, ID-token verification); emulator reproduces the pinned official emulators, including their documented limitations. The profile decides the index validation and the ID-token semantics of the Security Rules surfaces and sets the default of firestore.enforceLimits; an explicit enforceLimits wins over it. Default: \"strict\".\n"
  "profile = \"strict\"\n"
  "\n"
  "# $schema:\n"
  "# No description in the schema. Default: no default.\n"
  "# \"$schema\" = \"" FEMU_INIT_SCHEMA_URL "\"\n"
  "\n"
  "# eventarc:\n"
  "# No description in the schema. Default: no default.\n"
  "\n"
  "# eventarc.authentication:\n"
  "# Whether the strict Eventarc listener checks the request's credential. permissive (the development default, in both profiles) admits any credential or none, as the official emulator does, so the Admin SDK publishes with a fake credential in CI; every other strict check keeps production's order and answers. production refuses a missing, malformed or JWT-shaped bearer with production's 401 and applies oauthCredentials. Defaults to production under productionExact, and under the strict profile when oauthCredentials is configured; an explicit value wins, except that permissive with oauthCredentials under strict is an error. production requires the strict profile. Default: \"permissive\". Governed by productionExact; leave omitted to follow it.\n"
  "# eventarc.authentication = \"permissive\"\n"
  "\n"
  "# eventarc.oauthCredentials:\n"
  "# Optional local OAuth credential authority for strict Eventarc, applied when eventarc.authentication is production (which it selects when authentication is absent). Keys are SHA-256 digests of synthetic bearer bytes; absence preserves legacy shape-only admission. An empty catalog admits no OAuth-shaped credential. This does not verify Google credentials or IAM permissions. Default: no default. Presence selects behavior; leave commented unless intended.\n"
  "# eventarc.oauthCredentials = ... (no default; see the schema); type: object\n"
  "\n"
  "# firebaseJson:\n"
  "# Firebase project configuration loaded relative to this canonical file. Default: no default.\n"
  "# firebaseJson = ... (no default; see the schema); type: string\n"
  "\n"
  "# productionExact:\n"
  "# fireemu is run mostly by tests in CI and on a developer's machine, so where production needs setup a test should not have to do (signed tokens, signing keys, Admin API calls), the default is the development behaviour, in both profiles. true restores production's behaviour for every such default; an explicit key still decides over it. Requires the strict profile. docs/compatibility-contract.md (\"Development defaults\") lists the keys it moves. Default: false.\n"
  "productionExact = false\n"
  "\n"
  "# bind:\n"
  "# Currently has no effect. The daemon binds the loopback address; emulators.<name>.host in firebase.json sets a host per service. Default: \"127.0.0.1\". Accepted for forward compatibility; currently has no effect.\n"
  "# bind = \"127.0.0.1\"\n"
  "\n"
  "# network:\n"
  "# No description in the schema. Default: no default.\n"
  "\n"
  "# network.allowNonLoopbackHosts:\n"
  "# Let emulators.<name>.host in firebase.json name a non-loopback IP address such as 0.0.0.0 or :: for the product emulators (firestore, auth, storage, functions, eventarc, tasks, pubsub), for example to publish them from a container. They serve without a credential, so every such listener is warned about at start. The Hub, the UI and the Logging emulator stay on loopback, and Auth, whose port serves the control API, binds loopback or every interface only. The control API (/v1/, /health/), App Check debug-token management and the routes that load Security Rules or clear Firestore data answer loopback peers only, and every control API request but /health/ then needs Authorization: Bearer <control token> (FIREEMU_CONTROL_TOKEN in a fireemu exec command). The rule-loading and data-clear routes keep their unauthenticated access for a loopback peer, so a forwarder inside the network namespace (kubectl port-forward, a sidecar proxy) still reaches them. With this set, the product emulators also answer a single-label Host such as a Compose service name (see allowedHosts). Default: false.\n"
  "network.allowNonLoopbackHosts = false\n"
  "\n"
  "# network.allowedHosts:\n"
  "# Host names the product emulators (Firestore, Auth, Storage, Functions, Eventarc, Cloud Tasks, Pub/Sub, Realtime Database, Hosting) answer in addition to the defaults, as a defence against DNS rebinding: a web page cannot re-point a name it controls at the emulator, because a request naming a Host outside the list is answered 403. Always answered: localhost and names under .localhost, every IP address (so 10.0.2.2 from the Android emulator and LAN addresses work), names under .internal (host.docker.internal, host.containers.internal, host.lima.internal, host.orb.internal), names under .firebaseio.com and .firebasedatabase.app, names under .cloudworkstations.dev (Firebase Studio) and .app.github.dev (GitHub Codespaces), and names under the special-use suffixes .test, .local and .home.arpa; with allowNonLoopbackHosts, single-label names too. \"*\" and an entry for a whole top-level domain (\".com\") are warned about at start; each refused name is logged once. An entry is a name matched exactly (no scheme or port, any case, a trailing dot ignored), a name with a leading dot (\".corp.example\") for that domain and its subdomains, or \"*\" to answer every Host. HTTP/2 (gRPC) requests are not checked. The Hub, the UI and the Logging emulator answer loopback Hosts only. Default: [].\n"
  "network.allowedHosts = []\n"
  "\n"
  "# projects:\n"
  "# No description in the schema. Default: no default.\n"
  "\n"
  "# projects.requireDemoPrefix:\n"
  "# No description in the schema. Default: true.\n"
  "projects.requireDemoPrefix = true\n"
  "\n"
  "# projects.unknownProjects:\n"
  "# Under the strict profile, refuse a request naming a project other than the daemon's with production's 403 PERMISSION_DENIED (CONSUMER_INVALID) instead of serving it in its own session (scope decision C11 of FS-CONFIG-LIFECYCLE). Default: \"serve\".\n"
  "projects.unknownProjects = \"serve\"\n"
  "\n"
  "# limits:\n"
  "# No description in the schema. Default: no default.\n"
  "\n"
  "# limits.catalog:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# limits.catalog = ... (no default; see the schema); type: string\n"
  "\n"
  "# limits.queryCatalog:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# limits.queryCatalog = ... (no default; see the schema)\n"
  "\n"
  "# limits.rulesCatalog:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# limits.rulesCatalog = ... (no default; see the schema); type: string\n"
  "\n"
  "# limits.enforcement:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# limits.enforcement = ... (no default; see the schema)\n"
  "\n"
  "# limits.warningThresholds:\n"
  "# No description in the schema. Default: no default.\n"
  "# limits.warningThresholds = ... (no default; see the schema)\n"
  "\n"
  "# limits.perLimitWarningThresholds:\n"
  "# No description in the schema. Default: no default.\n"
  "# limits.perLimitWarningThresholds = ... (no default; see the schema); type: object\n"
  "\n"
  "# limits.warningsAsErrors:\n"
  "# No description in the schema. Default: no default.\n"
  "# limits.warningsAsErrors = ... (no default; see the schema); type: array\n"
  "\n"
  "# limits.quotaAccounting:\n"
  "# No description in the schema. Default: no default.\n"
  "# limits.quotaAccounting = ... (no default; see the schema)\n"
  "\n"
  "# limits.firestorePlan:\n"
  "# No description in the schema. Default: no default.\n"
  "\n"
  "# limits.firestorePlan.billingEnabled:\n"
  "# No description in the schema. Default: no default.\n"
  "# limits.firestorePlan.billingEnabled = ... (no default; see the schema); type: boolean\n"
  "\n"
  "# limits.firestorePlan.compositeIndexLimitOverride:\n"
  "# No description in the schema. Default: no default.\n"
  "# limits.firestorePlan.compositeIndexLimitOverride = ... (no default; see the schema)\n"
  "\n"
  "# limits.firestorePlan.singleFieldConfigLimitOverride:\n"
  "# No description in the schema. Default: no default.\n"
  "# limits.firestorePlan.singleFieldConfigLimitOverride = ... (no default; see the schema)\n"
  "\n"
  "# limits.firestorePlan.enterpriseIndexLimitOverride:\n"
  "# No description in the schema. Default: no default.\n"
  "# limits.firestorePlan.enterpriseIndexLimitOverride = ... (no default; see the schema)\n"
  "\n"
  "# firestore:\n"
  "# No description in the schema. Default: no default.\n"
  "\n"
  "# firestore.edition:\n"
  "# No description in the schema. Default: no default.\n"
  "# firestore.edition = ... (no default; see the schema)\n"
  "\n"
  "# firestore.apiMode:\n"
  "# No description in the schema. Default: no default.\n"
  "# firestore.apiMode = ... (no default; see the schema)\n"
  "\n"
  "# firestore.rules:\n"
  "# Deprecated, and never read: the Firestore rules file is rules.source in this file or firestore.rules in firebase.json. Kept so that configuration files written with this key keep loading; the daemon says at start-up that it has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# firestore.rules = ... (no default; see the schema); type: string\n"
  "\n"
  "# firestore.location:\n"
  "# Database location used in strict second-generation Firestore event attributes. Defaults to nam5; the emulator profile always emits nam5 regardless of this setting. Locations are opaque identifiers: unknown non-empty strings are accepted verbatim, but whitespace and control characters are rejected anywhere. This setting does not control routing or perform a location lookup. Default: \"nam5\".\n"
  "firestore.location = \"nam5\"\n"
  "\n"
  "# firestore.indexFile:\n"
  "# No description in the schema. Default: no default.\n"
  "# firestore.indexFile = ... (no default; see the schema); type: string\n"
  "\n"
  "# firestore.textIndexDefinitionFile:\n"
  "# No description in the schema. Default: no default.\n"
  "# firestore.textIndexDefinitionFile = ... (no default; see the schema); type: string\n"
  "\n"
  "# firestore.enforceLimits:\n"
  "# No description in the schema. Default: no default.\n"
  "# firestore.enforceLimits = ... (no default; see the schema); type: boolean\n"
  "\n"
  "# firestore.assertionPort:\n"
  "# Enable read-only test queries without missing-index checks on a separate loopback port. Default: false for the CLI.\n"
  "# firestore.assertionPort = true\n"
  "\n"
  "# firestore.missingIndexes:\n"
  "# What the strict profile does with a query whose composite index is not defined. refuse (the default under the strict profile, as in production): production's FAILED_PRECONDITION with its console link to the index. report (an explicit opt-out for a project that wants the query to run): run the query as if the index existed, but only where production would refuse it (a query production serves by merging indexes is not reported), and print once per database and index production's refusal text, with the console link, and the firestore.indexes.json entry (an index an Admin create is still building, or one that was deleted, also runs, and is reported in production's wording for that state); the query's answer carries the FS_MISSING_INDEX_REPORTED warning. productionExact does not move this key. The emulator profile always runs the query, as the official emulator checks no composite index, and refuse requires the strict profile. Default: \"refuse\".\n"
  "firestore.missingIndexes = \"refuse\"\n"
  "\n"
  "# firestore.listenStreamLifetime:\n"
  "# Whether an end user's native gRPC Listen stream ends with INTERNAL an hour after it opened, as production ends it. unlimited (the default, and \"oneHour\" under productionExact) keeps a long local session open; oneHour, which requires the strict profile, closes it as production does. POST /v1/firestore/listen:expire on the control API ends every held end-user stream at once in either case. Default: \"unlimited\". Governed by productionExact; leave omitted to follow it.\n"
  "# firestore.listenStreamLifetime = \"unlimited\"\n"
  "\n"
  "# firestore.databaseCreateTime:\n"
  "# When the daemon's databases were created: the createTime they report and the instant before which a read_time is refused with INVALID_ARGUMENT. Defaults to the daemon's start; a run compared with a production database names that database's createTime. It must not be after the clock start. Default: no default.\n"
  "# firestore.databaseCreateTime = ... (no default; see the schema); type: string\n"
  "\n"
  "# firestore.deletedDatabaseIdCooldownSeconds:\n"
  "# How long the id of a deleted database stays unavailable to databases.create. Production's is 300 seconds; a comparison run may shorten it, because how long a transitional state lasts is not compared (FS-CONFIG-LIFECYCLE scope decision C10). Default: 300.\n"
  "firestore.deletedDatabaseIdCooldownSeconds = 300\n"
  "\n"
  "# firestore.ttlSweepIntervalSeconds:\n"
  "# How long a document whose time-to-live field has expired stays readable before the expiry sweep deletes it. Production deletes an expired document typically within 24 hours and within 72 hours at worst, so the default is 86400 and the maximum is the documented outer bound of 259200. Default: 86400.\n"
  "firestore.ttlSweepIntervalSeconds = 86400\n"
  "\n"
  "# firestore.history:\n"
  "# Local bounds on retained MVCC history, which production does not have. Unset, a database retains at most 1 GiB of logical history bytes and 1,000,000 versions; a document keeps every version of the last hour on the wall clock, and on a pinned clock (daemon.clockStart) at most 1,024, a cap that works like maxVersionsPerPath. A commit that would cross a limit is refused whole with RESOURCE_EXHAUSTED. Unset keys keep the defaults. Default: no default.\n"
  "\n"
  "# firestore.history.maxVersionsPerPath:\n"
  "# How many versions of one document a database retains, on either clock, in place of the defaults. The effect reaches the whole database: once any document has more versions than the cap, no snapshot older than that document's oldest kept version is retained for any document. A read_time read or a new read-only transaction older than that is refused with FAILED_PRECONDITION, a transaction already open on an older snapshot is ABORTED (The referenced transaction has expired or is no longer valid.), and a Listen resume from there is reset. SDKs retry ABORTED, so one busy document under a very small cap can keep aborting unrelated transactions. Default: no default.\n"
  "# firestore.history.maxVersionsPerPath = ... (no default; see the schema); type: integer\n"
  "\n"
  "# firestore.history.maxBytes:\n"
  "# The logical history bytes one database retains (Firestore's storage size model plus fixed metadata charges, not process memory). Default: 1073741824.\n"
  "firestore.history.maxBytes = 1073741824\n"
  "\n"
  "# firestore.explain:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# firestore.explain = ... (no default; see the schema); type: boolean\n"
  "\n"
  "# firestore.pipeline:\n"
  "# No description in the schema. Default: no default.\n"
  "\n"
  "# firestore.pipeline.enabled:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# firestore.pipeline.enabled = ... (no default; see the schema); type: boolean\n"
  "\n"
  "# firestore.pipeline.executionMode:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# firestore.pipeline.executionMode = ... (no default; see the schema)\n"
  "\n"
  "# firestore.pipeline.unknownStagePolicy:\n"
  "# No description in the schema. Default: no default.\n"
  "# firestore.pipeline.unknownStagePolicy = ... (no default; see the schema)\n"
  "\n"
  "# firestore.pipeline.writeStagePolicy:\n"
  "# No description in the schema. Default: no default.\n"
  "# firestore.pipeline.writeStagePolicy = ... (no default; see the schema)\n"
  "\n"
  "# firestore.textSearch:\n"
  "# No description in the schema. Default: no default.\n"
  "\n"
  "# firestore.textSearch.fidelity:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# firestore.textSearch.fidelity = ... (no default; see the schema)\n"
  "\n"
  "# firestore.textSearch.analyzer:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# firestore.textSearch.analyzer = ... (no default; see the schema); type: string\n"
  "\n"
  "# firestore.textSearch.scorePrecision:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# firestore.textSearch.scorePrecision = ... (no default; see the schema)\n"
  "\n"
  "# firestore.textSearch.multipleIndexPolicy:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# firestore.textSearch.multipleIndexPolicy = ... (no default; see the schema)\n"
  "\n"
  "# firestore.textSearch.indexBuildPolicy:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# firestore.textSearch.indexBuildPolicy = ... (no default; see the schema)\n"
  "\n"
  "# firestore.textSearch.visibilityPolicy:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# firestore.textSearch.visibilityPolicy = ... (no default; see the schema)\n"
  "\n"
  "# firestore.textSearch.visibilityLag:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# firestore.textSearch.visibilityLag = ... (no default; see the schema)\n"
  "\n"
  "# firestore.textSearch.queryLanguagePolicy:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# firestore.textSearch.queryLanguagePolicy = ... (no default; see the schema)\n"
  "\n"
  "# firestore.textSearch.backendDefaultLanguageOverride:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# firestore.textSearch.backendDefaultLanguageOverride = ... (no default; see the schema)\n"
  "\n"
  "# firestore.textSearch.snapshotPolicy:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# firestore.textSearch.snapshotPolicy = ... (no default; see the schema)\n"
  "\n"
  "# firestore.textSearch.warnings:\n"
  "# No description in the schema. Default: no default.\n"
  "\n"
  "# firestore.textSearch.warnings.broadCandidateCount:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# firestore.textSearch.warnings.broadCandidateCount = ... (no default; see the schema); type: integer\n"
  "\n"
  "# firestore.textSearch.warnings.scoreCandidateCount:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# firestore.textSearch.warnings.scoreCandidateCount = ... (no default; see the schema); type: integer\n"
  "\n"
  "# firestore.textSearch.warnings.warningsAsErrors:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# firestore.textSearch.warnings.warningsAsErrors = ... (no default; see the schema); type: array\n"
  "\n"
  "# rules:\n"
  "# No description in the schema. Default: no default.\n"
  "\n"
  "# rules.executionMode:\n"
  "# No description in the schema. Default: no default.\n"
  "# rules.executionMode = ... (no default; see the schema)\n"
  "\n"
  "# rules.source:\n"
  "# No description in the schema. Default: no default.\n"
  "# rules.source = ... (no default; see the schema); type: string\n"
  "\n"
  "# rules.denialLog:\n"
  "# Whether each Security Rules denial of an end-user Firestore or Storage request is printed on standard error with every allow condition it evaluated and what it evaluated to (summary), or not (off). The client is answered with production's denial either way. Default: \"summary\".\n"
  "rules.denialLog = \"summary\"\n"
  "\n"
  "# rules.staticLimitChecks:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# rules.staticLimitChecks = ... (no default; see the schema); type: boolean\n"
  "\n"
  "# rules.runtimeBudgets:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# rules.runtimeBudgets = ... (no default; see the schema); type: boolean\n"
  "\n"
  "# rules.compiledSize:\n"
  "# No description in the schema. Default: no default.\n"
  "\n"
  "# rules.compiledSize.mode:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# rules.compiledSize.mode = ... (no default; see the schema)\n"
  "\n"
  "# rules.compiledSize.oracle:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# rules.compiledSize.oracle = ... (no default; see the schema)\n"
  "\n"
  "# rules.diagnostics:\n"
  "# No description in the schema. Default: no default.\n"
  "\n"
  "# rules.diagnostics.format:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# rules.diagnostics.format = ... (no default; see the schema)\n"
  "\n"
  "# rules.diagnostics.largestContributors:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# rules.diagnostics.largestContributors = ... (no default; see the schema); type: integer\n"
  "\n"
  "# auth:\n"
  "# No description in the schema. Default: no default.\n"
  "\n"
  "# auth.enabled:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# auth.enabled = ... (no default; see the schema); type: boolean\n"
  "\n"
  "# auth.projectIssuer:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# auth.projectIssuer = ... (no default; see the schema); type: string\n"
  "\n"
  "# auth.idTokenSigning:\n"
  "# No description in the schema. Default: no default.\n"
  "# auth.idTokenSigning = ... (no default; see the schema)\n"
  "\n"
  "# auth.requireClientApiKey:\n"
  "# In the emulator profile, refuse client requests without an API key or Authorization header with the official emulator 403. Strict profile behavior is unchanged. Default: false. Presence selects behavior; leave commented unless intended.\n"
  "# auth.requireClientApiKey = false\n"
  "\n"
  "# auth.apiKeys:\n"
  "# The default project's Web API keys. When present, a client request with any other key is refused with production's 400 API_KEY_INVALID before the service reads it; when absent, any key is accepted, as by the official emulator. Default: no default.\n"
  "# auth.apiKeys = ... (no default; see the schema); type: array\n"
  "\n"
  "# auth.allowUnsignedCustomTokens:\n"
  "# Accept well-formed unsigned custom JWTs from the Admin SDK in emulator mode, in both strict and emulator profiles, even when customTokenSigners is configured. Defaults to true, and to false under productionExact. Set false to require signed custom tokens verified by customTokenSigners. Strict claim validation still applies. In the emulator profile, false also disables JSON fake custom tokens. This setting does not affect ID tokens or other credentials; see allowUnsignedIdTokens. Default: true. Governed by productionExact; leave omitted to follow it.\n"
  "# auth.allowUnsignedCustomTokens = true\n"
  "\n"
  "# auth.allowUnsignedIdTokens:\n"
  "# Allow unsigned mock ID token fallback after normal verification fails on Firestore, Storage and Realtime Database Security Rules surfaces. Defaults to true in both profiles, and to false under productionExact; an explicit value wins. Under strict the fallback accepts only the createMockUserToken shape: exactly three JWT segments, header bytes {\"alg\":\"none\",\"type\":\"JWT\"}, an empty signature, a subject and the routed project as audience; exp is not checked by the fallback. Under emulator the fallback accepts any unsigned token with the required claims. false disables only this fallback: fireemu-issued unsigned ID tokens (header typ, not type) that pass normal verification remain accepted. Changing only an issued token's header to the SDK shape can still pass normal verification. For a refusal test, use the SDK helper's default iat 0 / exp 3600, or that exact shape and those times, with a clock after expiry including Firestore's 30-second allowance. Set auth.idTokenSigning to session-rsa to refuse all unsigned ID tokens. Callable Functions, Identity Toolkit and App Check are not affected. Default: true. Governed by productionExact; leave omitted to follow it.\n"
  "# auth.allowUnsignedIdTokens = true\n"
  "\n"
  "# auth.allowCrossProjectIdTokens:\n"
  "# Allow ID tokens whose aud names another project on Firestore, Storage and Realtime Database Security Rules surfaces, verifying signature, issuer-audience match, expiry and revocation against the token's own aud project instead of rejecting solely for audience mismatch. Defaults to false (production-exact). Can also be enabled via FIREEMU_AUTH_ALLOW_CROSS_PROJECT_ID_TOKENS=true. Default: false. Presence selects behavior; leave commented unless intended.\n"
  "# auth.allowCrossProjectIdTokens = false\n"
  "\n"
  "# auth.customTokenSigners:\n"
  "# Service accounts whose signed custom tokens are accepted, each mapped to its public JWK set (the document Google publishes at https://www.googleapis.com/service_accounts/v1/jwk/<service account>). Signed custom tokens are accepted only when these keys verify an RS256 signature; a verifying token of another project's service account is refused with CREDENTIAL_MISMATCH, as production does. Unsigned emulator custom tokens are accepted by default in both profiles independently of these keys; set allowUnsignedCustomTokens to false to refuse them. Without configured keys, signed custom tokens are refused. Default: no default.\n"
  "# auth.customTokenSigners = ... (no default; see the schema); type: object\n"
  "\n"
  "# auth.providers:\n"
  "# Initial project custom provider resources, validated through the selected profile's existing Admin create operation. Each name is a provider ID (oidc.<id> or saml.<id>), never a full resource name. Missing/null collections are undeclared; [] declares an empty replacement. Admin changes affect live resources until reset restores only declared kinds. Later projects inherit the declaration, while tenant and built-in providers remain separate. Account clearing preserves live resources; snapshots and Auth export/import do not transfer declarations or provider credentials. Strict OIDC still requires matching auth.idpSigners and all current signature/trust checks; emulator-profile fixture sign-in continues without provider resources, while the strict profile refuses an oidc.* or saml.* provider that has none (or is disabled) even with fixture assertions. Default: no default. Presence selects behavior; leave commented unless intended.\n"
  "\n"
  "# auth.providers.oidc:\n"
  "# No description in the schema. Default: no default.\n"
  "# auth.providers.oidc = ... (no default; see the schema)\n"
  "\n"
  "# auth.providers.saml:\n"
  "# No description in the schema. Default: no default.\n"
  "# auth.providers.saml = ... (no default; see the schema)\n"
  "\n"
  "# auth.idpAssertions:\n"
  "# How signInWithIdp assertions are checked. fixture (the default in both profiles) accepts the official emulator's fixture assertions without verifying them: a JSON or unsigned ID token, a JSON SAML response and what the sign-in widget (/emulator/auth/handler) posts, for built-in, oidc.* and saml.* providers; the strict profile's answer shapes and other checks are unchanged. signed (strict profile only) verifies them as production does: an oidc.* ID token only with an idpSigners key, a saml.* response only with the provider's certificates, and the fixture and the built-in providers are refused. Under the strict profile the default is signed with productionExact or when idpSigners is set, and fixture beside idpSigners is refused. Default: \"fixture\". Governed by productionExact; leave omitted to follow it.\n"
  "# auth.idpAssertions = \"fixture\"\n"
  "\n"
  "# auth.idpSigners:\n"
  "# OIDC issuers whose signed ID tokens the strict profile verifies with idpAssertions signed, each mapped to its public JWK set; under the strict profile, setting it makes signed the default of idpAssertions. No key is fetched from an issuer. With signed assertions, signInWithIdp accepts only an ID token of an enabled oidc.* provider whose issuer is listed here and whose key (selected by the token's kid) verifies it; the unsigned fixture IdP and other providers are refused. The emulator profile ignores this setting. Default: no default. Presence selects behavior; leave commented unless intended.\n"
  "# auth.idpSigners = ... (no default; see the schema); type: object\n"
  "\n"
  "# auth.authorizedDomains:\n"
  "# The project's initial authorized domains, replacing the whole default list (include localhost if needed). Empty means no authorized host under strict; absent or null declares no seed and keeps localhost plus the project's Firebase Hosting domains. Validated with the selected profile's Admin PATCH rules: empty strings are refused in both profiles, strict also checks hostname syntax, numeric and boolean entries become strings, and null entries are omitted. Prefer string entries. Admin updates change the live list without changing this declaration; session reset restores only declared domains. Later projects inherit the declaration rather than the default project's live list. Account clearing does not restore it; Auth export/import carries neither the live list nor the declaration. The emulator profile still does not enforce the continue-URL allowlist. Tenant-scoped strict action links currently check the tenant's default domains rather than this project declaration; support for the parent project's live list is pending. Default: no default.\n"
  "# auth.authorizedDomains = [\"localhost\", \"app.test\"]\n"
  "\n"
  "# auth.totp:\n"
  "# Configures fireemu's TOTP extension. Under strict, auth.totp alone does not enable enrollment: the project MFA configuration must have state ENABLED or MANDATORY and a providerConfigs entry with state ENABLED or MANDATORY and totpProviderConfig. Under the strict profile that is the development default (see auth.mfa), so auth.totp only tunes TOTP there; under productionExact, or with a declared auth.mfa that leaves TOTP off, the configuration must be seeded through auth.mfa or set through the Admin API. auth.totp is not required when that MFA configuration enables TOTP. Under emulator, declaring auth.totp enables the extension; an enabling project MFA configuration also enables TOTP without it. Tenants under strict require their own enabling mfaConfig. See README.md#enable-multi-factor-authentication-at-start for a minimal strict configuration. Default: no default. Presence selects behavior; leave commented unless intended.\n"
  "\n"
  "# auth.totp.periodSeconds:\n"
  "# No description in the schema. Default: no default.\n"
  "# auth.totp.periodSeconds = ... (no default; see the schema); type: integer\n"
  "\n"
  "# auth.totp.digits:\n"
  "# No description in the schema. Default: no default.\n"
  "# auth.totp.digits = ... (no default; see the schema); type: integer\n"
  "\n"
  "# auth.totp.windowSteps:\n"
  "# No description in the schema. Default: no default.\n"
  "# auth.totp.windowSteps = ... (no default; see the schema); type: integer\n"
  "\n"
  "# auth.totp.enrollmentSessionTtlSeconds:\n"
  "# No description in the schema. Default: no default.\n"
  "# auth.totp.enrollmentSessionTtlSeconds = ... (no default; see the schema); type: integer\n"
  "\n"
  "# auth.totp.revealCodes:\n"
  "# Reveal current TOTP codes so local development needs no authenticator app: the daemon prints one line with the project, tenant, uid, factor and current code (never the secret) when a TOTP enrollment starts and when a sign-in answers with the TOTP challenge, and GET /emulator/v1/projects/{project}[/tenants/{tenant}]/totpCodes lists the current code of every enrolled factor and open enrollment session. Verification is unchanged. A development default: true under the emulator and strict profiles, false under productionExact (the route then answers 404); an explicit true keeps it on under productionExact. A revealed code already used in its time step is still refused by replay protection. auth.logActionCodes = false also silences the console lines. Declaring only this key does not enable the TOTP extension. Default: true. Governed by productionExact; leave omitted to follow it.\n"
  "# auth.totp.revealCodes = true\n"
  "\n"
  "# auth.mfa:\n"
  "# The project's initial multi-factor configuration, in the Identity Platform Config.mfa shape: it is the project's configuration when the daemon starts and for every project it creates later, and a control-plane reset (POST /v1/sessions/{s}/reset) returns to it. It is validated as the Admin API validates an update of the mfa member. Under the strict profile TOTP is enabled only by the project's multi-factor configuration (auth.totp alone enables nothing, as in production); an Admin API update replaces the live configuration (the seed is kept, and a reset returns to it), and disabling refuses TOTP as production does. Absent or null, a development default applies (owner ledger 1413): under the strict profile a project starts with multi-factor on, SMS and TOTP enabled (state ENABLED, PHONE_SMS and an enabled totpProviderConfig; the accepted TOTP window stays auth.totp's), so a test needs no console toggle or updateConfig call, and a reset returns to it. productionExact restores production's state, a new project with multi-factor off until it is enabled (a reset then leaves an Admin-set configuration alone). A declared block always decides, so {\"state\": \"DISABLED\"} turns multi-factor off whatever productionExact says. The emulator profile is unchanged. Tenants keep their own mfaConfig. Default: no default. Presence selects behavior; leave commented unless intended.\n"
  "\n"
  "# auth.mfa.state:\n"
  "# The project's multi-factor state. Under the strict profile it is ENABLED when auth.mfa is absent (a development default), and unset under productionExact; a declared auth.mfa decides. Default: no default. Governed by productionExact; leave omitted to follow it.\n"
  "# auth.mfa.state = ... (no default; see the schema)\n"
  "\n"
  "# auth.mfa.enabledProviders:\n"
  "# No description in the schema. Default: no default.\n"
  "# auth.mfa.enabledProviders = ... (no default; see the schema)\n"
  "\n"
  "# auth.mfa.providerConfigs:\n"
  "# No description in the schema. Default: no default.\n"
  "# auth.mfa.providerConfigs = ... (no default; see the schema)\n"
  "\n"
  "# auth.multiTenant:\n"
  "# The default project's multi-tenancy switch, as the Admin API's multiTenant.allowTenants: it is set when the daemon starts, for every session project created later, and after a control-plane reset (POST /v1/sessions/{s}/reset). Under the strict profile tenants are created only in a project that allows them, as in production. Absent or null, a development default applies (owner ledger 1413): under the strict profile the switch is on in a project nobody has written it in, so Admin tenant creation and declaring auth.tenants need no updateConfig call or allowTenants: true. productionExact restores production's new project, the switch unset until it is enabled, and declaring auth.tenants then requires allowTenants: true. A declared value, or one written through the Admin API (false included), always decides. A reset leaves an Admin-written value alone, in every session; without a declared value the default only sets the initial state of a project. The emulator profile is unchanged. Default: no default.\n"
  "\n"
  "# auth.multiTenant.allowTenants:\n"
  "# Whether the project allows tenants. Under the strict profile it is true when the key is absent (a development default), and unset under productionExact; a declared value decides. Default: no default. Governed by productionExact; leave omitted to follow it.\n"
  "# auth.multiTenant.allowTenants = ... (no default; see the schema); type: boolean\n"
  "\n"
  "# auth.tenants:\n"
  "# The default project's tenants, each an Admin v2 Tenant document with its tenantId: under auth.tenantIdFormat \"readable\" (the default) any id that starts with a letter and holds letters, digits and hyphens (at most 63 characters, such as tenant-a), under \"generated\" (productionExact) a display name, a hyphen and five characters of [a-z0-9], as production generates it. A document is read by the code the Admin tenant create route reads one with, so a value production refuses stops the daemon at startup. The tenants are created empty in the default project when the daemon starts, in every session project created later, and again after a control-plane reset of a session (the default session's included); an --import is authoritative for a tenant of the same id. A namespace the emulator profile creates for an unknown project id is seeded when it is created (by a request that writes a tenant there, or by an Admin user, provider or project-setting write). Absent or null, no tenant is created. Default: no default.\n"
  "# auth.tenants = ... (no default; see the schema)\n"
  "\n"
  "# auth.tenantIdFormat:\n"
  "# Which tenantId a tenant of auth.tenants may have. readable (the default, a development default, and \"generated\" under productionExact): any id that starts with a letter and holds letters, digits and hyphens, at most 63 characters, such as tenant-a. generated: the id production would generate, the display name, a hyphen and five characters of [a-z0-9]. Default: \"readable\". Governed by productionExact; leave omitted to follow it.\n"
  "# auth.tenantIdFormat = \"readable\"\n"
  "\n"
  "# auth.secretMaterialization:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# auth.secretMaterialization = ... (no default; see the schema)\n"
  "\n"
  "# auth.forwardInboundCredentials:\n"
  "# Allow blocking Auth Functions to receive caller-supplied IdP access, ID and refresh tokens. Defaults to false. Default: no default.\n"
  "# auth.forwardInboundCredentials = ... (no default; see the schema); type: boolean\n"
  "\n"
  "# auth.improvedEmailPrivacy:\n"
  "# Email enumeration protection, as production enables it for every new project: wrong-password and unknown-address sign-ins answer INVALID_LOGIN_CREDENTIALS and a password reset for an unknown address is acknowledged. Defaults to true under the strict profile and to false, the official Auth emulator's default, under the emulator profile; false gives the official Auth emulator's EMAIL_NOT_FOUND and INVALID_PASSWORD answers. Default: no default.\n"
  "# auth.improvedEmailPrivacy = ... (no default; see the schema); type: boolean\n"
  "\n"
  "# auth.signIn:\n"
  "# The project's sign-in providers. Every provider starts enabled in both profiles (a new production project enables none), so a production project's providers and test phone numbers can be carried over here. Default: no default.\n"
  "\n"
  "# auth.signIn.allowDuplicateEmails:\n"
  "# No description in the schema. Default: false. Presence selects behavior; leave commented unless intended.\n"
  "# auth.signIn.allowDuplicateEmails = false\n"
  "\n"
  "# auth.signIn.email:\n"
  "# No description in the schema. Default: no default.\n"
  "\n"
  "# auth.signIn.email.enabled:\n"
  "# No description in the schema. Default: true. Presence selects behavior; leave commented unless intended.\n"
  "# auth.signIn.email.enabled = true\n"
  "\n"
  "# auth.signIn.email.passwordRequired:\n"
  "# No description in the schema. Default: false. Presence selects behavior; leave commented unless intended.\n"
  "# auth.signIn.email.passwordRequired = false\n"
  "\n"
  "# auth.signIn.anonymous:\n"
  "# No description in the schema. Default: no default.\n"
  "\n"
  "# auth.signIn.anonymous.enabled:\n"
  "# No description in the schema. Default: true. Presence selects behavior; leave commented unless intended.\n"
  "# auth.signIn.anonymous.enabled = true\n"
  "\n"
  "# auth.signIn.phoneNumber:\n"
  "# No description in the schema. Default: no default.\n"
  "\n"
  "# auth.signIn.phoneNumber.enabled:\n"
  "# No description in the schema. Default: true. Presence selects behavior; leave commented unless intended.\n"
  "# auth.signIn.phoneNumber.enabled = true\n"
  "\n"
  "# auth.signIn.phoneNumber.testPhoneNumbers:\n"
  "# No description in the schema. Default: no default.\n"
  "# auth.signIn.phoneNumber.testPhoneNumbers = ... (no default; see the schema); type: object\n"
  "\n"
  "# auth.client:\n"
  "# No description in the schema. Default: no default.\n"
  "\n"
  "# auth.client.permissions:\n"
  "# No description in the schema. Default: no default. Presence selects behavior; leave commented unless intended.\n"
  "# auth.client.permissions = ... (no default; see the schema)\n"
  "\n"
  "# auth.configOverrides:\n"
  "# Explicit project/tenant overrides for client.permissions and improvedEmailPrivacy. Password policies use passwordPolicyOverrides. Default: no default.\n"
  "# auth.configOverrides = ... (no default; see the schema); type: array\n"
  "\n"
  "# auth.blockingFunctions:\n"
  "# No description in the schema. Default: no default. Presence selects behavior; leave commented unless intended.\n"
  "# auth.blockingFunctions = ... (no default; see the schema)\n"
  "\n"
  "# auth.quota:\n"
  "# No description in the schema. Default: no default. Presence selects behavior; leave commented unless intended.\n"
  "# auth.quota = ... (no default; see the schema)\n"
  "\n"
  "# auth.quotaSimulation:\n"
  "# No description in the schema. Default: no default. Presence selects behavior; leave commented unless intended.\n"
  "# auth.quotaSimulation = ... (no default; see the schema)\n"
  "\n"
  "# auth.logActionCodes:\n"
  "# Print every email action link and SMS verification code to the daemon's standard output (and the Logging emulator) as the official Auth emulator does. Defaults to true. These lines carry credentials: set false where the console is shared or captured, and read the codes from /emulator/v1/projects/{project}/oobCodes and verificationCodes instead. --log-verbosity quiet also silences them. Default: no default.\n"
  "# auth.logActionCodes = ... (no default; see the schema); type: boolean\n"
  "\n"
  "# auth.passwordPolicy:\n"
  "# No description in the schema. Default: no default.\n"
  "# auth.passwordPolicy = ... (no default; see the schema)\n"
  "\n"
  "# auth.passwordPolicyOverrides:\n"
  "# No description in the schema. Default: no default.\n"
  "# auth.passwordPolicyOverrides = ... (no default; see the schema); type: array\n"
  "\n"
  "# appCheck:\n"
  "# Firebase App Check (docs/specifications/firebase-app-check.md section 8). appCheck.enabled defaults to false: no product baseline applies, so an existing configuration keeps its behaviour; the exchange and the callable trust boundary are served anyway under the strict profile unless an appCheck block, productionExact or debugTokens \"registered\" says otherwise. Cross-field rules (a non-off service mode needs enabled, one project ID per project number and back, one app ID per project, an embedded project number that matches) are enforced by tools/config-schema-check and by the Rust loader. Default: no default.\n"
  "\n"
  "# appCheck.enabled:\n"
  "# true serves App Check with the registered apps and turns on the appCheck.services modes; false written in an appCheck block turns App Check off. Unset, the strict profile's development default still serves the exchange and callable enforcement (see debugTokens), so this key alone does not say what is served: fireemu config show prints the state in effect per surface next to it. Default: false.\n"
  "appCheck.enabled = false\n"
  "\n"
  "# appCheck.debugTokens:\n"
  "# Which debug tokens the exchange accepts. The strict profile's development default is \"any\" when there is no appCheck block: any well-formed UUIDv4 debug token exchanges for any app with a standard app ID, which is registered on first use, so an enforceAppCheck callable works without registering apps or computing digests (a missing or malformed token is still refused). \"registered\" is production's rule, where only apps from apps[] with a registered digest exchange; it is the default under productionExact, under the emulator profile, and in any appCheck block that does not set this key. Default: \"any\". Governed by productionExact; leave omitted to follow it.\n"
  "# appCheck.debugTokens = \"any\"\n"
  "\n"
  "# appCheck.storageServerRequests:\n"
  "# How server-side Cloud Storage JSON API traffic (the Admin SDK, gcloud) passes appCheck.services.storage \"enforced\". \"loopback\" admits a /storage/v1, /upload/storage/v1 or /download/storage/v1 request from a loopback peer that addresses a loopback Host (a DNS-rebound name is refused) and carries no browser evidence (no Origin, Sec-Fetch-Site, Sec-Fetch-Dest, Referer or Cookie header) and no \"Authorization: Firebase <token>\" client credential, a resumable upload continuation included; fireemu exec then exports the plain STORAGE_EMULATOR_HOST=http://host:port. Production does not apply App Check to the Admin SDK, which authenticates with a service account over OAuth, so this is production's behaviour, and productionExact does not change it. \"capability\" admits only the per-run capability fireemu exec carries as userinfo in STORAGE_EMULATOR_HOST (http://fireemu:<capability>@host:port), which @google-cloud/storage 8.1 and later (firebase-admin 14.4 and later) refuse, and which a resumable continuation URL does not carry. The Firebase Storage API (/v0, the client SDKs) always needs an App Check token under enforcement. Default: \"loopback\".\n"
  "appCheck.storageServerRequests = \"loopback\"\n"
  "\n"
  "# appCheck.tokenSigning:\n"
  "# No description in the schema. Default: \"instance-rsa\".\n"
  "appCheck.tokenSigning = \"instance-rsa\"\n"
  "\n"
  "# appCheck.tokenTtlSeconds:\n"
  "# No description in the schema. Default: 3600.\n"
  "appCheck.tokenTtlSeconds = 3600\n"
  "\n"
  "# appCheck.apps:\n"
  "# No description in the schema. Default: no default.\n"
  "# appCheck.apps = ... (no default; see the schema); type: array\n"
  "\n"
  "# appCheck.services:\n"
  "# No description in the schema. Default: no default.\n"
  "\n"
  "# appCheck.services.auth:\n"
  "# No description in the schema. Default: no default.\n"
  "# appCheck.services.auth = ... (no default; see the schema)\n"
  "\n"
  "# appCheck.services.firestore:\n"
  "# No description in the schema. Default: no default.\n"
  "# appCheck.services.firestore = ... (no default; see the schema)\n"
  "\n"
  "# appCheck.services.storage:\n"
  "# No description in the schema. Default: no default.\n"
  "# appCheck.services.storage = ... (no default; see the schema)\n"
  "\n"
  "# daemon:\n"
  "# No description in the schema. Default: no default.\n"
  "\n"
  "# daemon.firestorePort:\n"
  "# No description in the schema. Default: no default.\n"
  "# daemon.firestorePort = ... (no default; see the schema); type: integer\n"
  "\n"
  "# daemon.httpPort:\n"
  "# No description in the schema. Default: no default.\n"
  "# daemon.httpPort = ... (no default; see the schema); type: integer\n"
  "\n"
  "# daemon.storagePort:\n"
  "# No description in the schema. Default: no default.\n"
  "# daemon.storagePort = ... (no default; see the schema); type: integer\n"
  "\n"
  "# daemon.functionsPort:\n"
  "# No description in the schema. Default: no default.\n"
  "# daemon.functionsPort = ... (no default; see the schema); type: integer\n"
  "\n"
  "# daemon.hostingPort:\n"
  "# No description in the schema. Default: no default.\n"
  "# daemon.hostingPort = ... (no default; see the schema); type: integer\n"
  "\n"
  "# daemon.eventarcPort:\n"
  "# No description in the schema. Default: no default.\n"
  "# daemon.eventarcPort = ... (no default; see the schema); type: integer\n"
  "\n"
  "# daemon.tasksPort:\n"
  "# No description in the schema. Default: no default.\n"
  "# daemon.tasksPort = ... (no default; see the schema); type: integer\n"
  "\n"
  "# daemon.pubsubPort:\n"
  "# No description in the schema. Default: no default.\n"
  "# daemon.pubsubPort = ... (no default; see the schema); type: integer\n"
  "\n"
  "# daemon.databasePort:\n"
  "# Port of the Realtime Database emulator, the same setting as emulators.database.port in firebase.json and --database-port. Setting it starts the emulator; the official default port is 9000. Default: no default.\n"
  "# daemon.databasePort = ... (no default; see the schema); type: integer\n"
  "\n"
  "# daemon.loggingPort:\n"
  "# No description in the schema. Default: no default.\n"
  "# daemon.loggingPort = ... (no default; see the schema); type: integer\n"
  "\n"
  "# daemon.hubPort:\n"
  "# Port of the Emulator Hub, the same setting as emulators.hub.port in firebase.json and --hub-port. The default is the official 4400, best effort: a busy default disables discovery, a busy explicit port is an error. 0 turns the hub off. Default: no default.\n"
  "# daemon.hubPort = ... (no default; see the schema); type: integer\n"
  "\n"
  "# daemon.uiPort:\n"
  "# Port of the web UI, the same setting as emulators.ui.port in firebase.json and --ui-port. The default is the official 4000, best effort: a busy default disables the UI, a busy explicit port is an error. 0 turns the UI off. Default: no default.\n"
  "# daemon.uiPort = ... (no default; see the schema); type: integer\n"
  "\n"
  "# daemon.clockStart:\n"
  "# No description in the schema. Default: no default.\n"
  "# daemon.clockStart = ... (no default; see the schema); type: string\n"
  "\n"
  "# daemon.clock:\n"
  "# How the virtual clock moves. realtime runs it with real time from its start; clock:advance, clock:advanceTo and clock:set add an offset on top. frozen keeps it still until it is moved. Unset, the clock follows real time from the start time of the daemon, and a pinned daemon.clockStart (a reproducible run, which a virtual functions.clock also needs) keeps it still. This is the mode the daemon starts in: clock:freeze and clock:resume switch it while the daemon runs. Default: no default.\n"
  "# daemon.clock = ... (no default; see the schema)\n"
  "\n"
  "# daemon.callerTimes:\n"
  "# How a time that a caller minted on its own clock is judged: the iat and exp of a custom token (the Admin SDK stamps them with the host's Date.now()), the date and expiry of a Storage signed URL, and the scheduleTime of a task enqueued with functions.clock.tasks = virtual. clockOrWall accepts a time that holds against the emulator clock or against host wall time, so a pinned or moved clock (daemon.clockStart, clock:advance, every fireemu/testing world) does not refuse what the Admin SDK minted; a refusal names both times. clock judges against the emulator clock alone, as production judges against its one clock. A development default: clockOrWall under the emulator and strict profiles, clock under productionExact; an explicit value wins. Default: \"clockOrWall\". Governed by productionExact; leave omitted to follow it.\n"
  "# daemon.callerTimes = \"clockOrWall\"\n"
  "\n"
  "# daemon.seed:\n"
  "# No description in the schema. Default: no default.\n"
  "# daemon.seed = ... (no default; see the schema); type: integer\n"
  "\n"
  "# daemon.authProject:\n"
  "# No description in the schema. Default: no default.\n"
  "# daemon.authProject = ... (no default; see the schema); type: string\n"
  "\n"
  "# daemon.authProjectNumbers:\n"
  "# No description in the schema. Default: no default.\n"
  "# daemon.authProjectNumbers = ... (no default; see the schema); type: object\n"
  "\n"
  "# storage:\n"
  "# No description in the schema. Default: no default.\n"
  "\n"
  "# storage.rules:\n"
  "# Path of the Storage Security Rules file (service firebase.storage). Default: no default.\n"
  "# storage.rules = ... (no default; see the schema); type: string\n"
  "\n"
  "# storage.mode:\n"
  "# No description in the schema. Default: no default.\n"
  "# storage.mode = ... (no default; see the schema)\n"
  "\n"
  "# storage.objectNameNormalization:\n"
  "# No description in the schema. Default: no default.\n"
  "# storage.objectNameNormalization = ... (no default; see the schema)\n"
  "\n"
  "# storage.maxObjectBytes:\n"
  "# Maximum bytes in one Storage object. Defaults to 268435456; the request body limit is this value plus 4194304 bytes. Default: no default.\n"
  "# storage.maxObjectBytes = ... (no default; see the schema); type: integer\n"
  "\n"
  "# storage.bufferedBodyBudgetBytes:\n"
  "# Process-wide budget for concurrently buffered Storage request bodies, in bytes. Defaults to 1073741824. Default: no default.\n"
  "# storage.bufferedBodyBudgetBytes = ... (no default; see the schema); type: integer\n"
  "\n"
  "# storage.maxStoredBytes:\n"
  "# The object data the Storage emulator retains, in bytes, a local bound production does not have. Unset, nothing is bounded. A write that would grow the total past it (upload, resumable finalize, copy) is refused with 402 and the message storage.maxStoredBytes limit exceeded, and changes nothing; a resumable session stays open. Each object counts its bytes once (a copy counts again). Import and snapshot restore are not checked against it; an import above it starts with a warning. Default: no default.\n"
  "# storage.maxStoredBytes = ... (no default; see the schema); type: integer\n"
  "\n"
  "# storage.spillObjectBytes:\n"
  "# Committed Storage objects of at least this many bytes keep their bytes in temporary files under the daemon's temp root instead of memory. Unset, every object stays in memory, as production has no such setting. Reads, digests, generations and limits are unchanged; a failed spill write answers 503 with Retry-After: 1. A resumable upload session keeps its received bytes in a temporary file once they reach that size. Default: no default.\n"
  "# storage.spillObjectBytes = ... (no default; see the schema); type: integer\n"
  "\n"
  "# storage.buckets:\n"
  "# Cloud Storage buckets the project owns besides its two default ones (<project>.appspot.com and <project>.firebasestorage.app). Under strict, storage.undeclaredBuckets controls an undeclared bucket: warn (the default) creates it on first write and reports it once on standard error, create does so silently, and refuse (selected by productionExact unless overridden) answers 404 without creating it. Declare a bucket here to avoid the note or refusal. A bucket named by firebase.json storage targets, by a deployed Storage trigger, or holding imported data exists without being listed. A name listed twice counts once. Each name must be one Cloud Storage accepts (3 to 222 lowercase letters, digits, '-', '_' and '.', starting and ending with a letter or digit). The emulator profile creates a bucket on first use without a note and ignores this key. Default: no default.\n"
  "# storage.buckets = ... (no default; see the schema); type: array\n"
  "\n"
  "# storage.defaultBucket:\n"
  "# Which of the project's two default buckets exist under strict. A production project has one: <project>.firebasestorage.app when Storage was set up after 2024-10-30, <project>.appspot.com before. A local run cannot know which, so both exist by default. Name the one your project has: the other name then counts as an undeclared bucket, so the bucket resource answers 404 until it exists; storage.undeclaredBuckets decides whether the first write creates it with a note (warn), silently (create), or is refused (refuse, selected by productionExact unless overridden). Production answers 404 for the name your project does not have. The emulator profile ignores this key. Default: \"both\".\n"
  "storage.defaultBucket = \"both\"\n"
  "\n"
  "# storage.cors:\n"
  "# Per-bucket CORS configuration under strict, as the Cloud Storage cors JSON: an object from bucket name to a list of rules {origin, method, responseHeader, maxAgeSeconds}. A listed bucket answers an OPTIONS preflight and a request that carries an Origin on the XML API (signed URLs and the form upload included) and the Firebase API's media reads (alt=media) with the first matching rule's CORS headers, or with none when no rule matches, as Cloud Storage does; [] is a bucket with no CORS configuration (what a new bucket in production has). A bucket that is not listed keeps the permissive answer unless productionExact is set, in which case it gets no CORS headers; an explicit entry decides. JSON API and upload CORS headers are independent of these bucket rules. A request from a non-local Origin is refused (403) whatever a rule lists. The emulator profile accepts an empty map but rejects a nonempty map. Default: no default.\n"
  "# storage.cors = ... (no default; see the schema); type: object\n"
  "\n"
  "# storage.signedUrlKeys:\n"
  "# Files holding the public keys V4 signed URLs are verified against under strict: a PEM public key, a PEM private key (only its public half is kept), a service-account JSON (private_key, client_email) or an RSA JWK, each at least 2048 bits. A V4 request whose signature does not verify against the canonical request, its signed headers included, answers 403 SignatureDoesNotMatch with the calculated StringToSign and CanonicalRequest. Unset or empty, the signature is not verified. V2 signed URLs are not verified. The files are read when the daemon starts; one that cannot be used stops the start. The emulator profile accepts an empty list but rejects a nonempty list. Default: no default.\n"
  "# storage.signedUrlKeys = ... (no default; see the schema); type: array\n"
  "\n"
  "# storage.undeclaredBuckets:\n"
  "# What an object operation on a bucket nothing declared does. Cloud Storage answers 404 for a bucket nobody created, so a typo in a bucket name passes every local test and fails in production. \"warn\" (the strict profile's default) serves the first write, creates the bucket and prints one note per bucket on standard error. \"create\" does the same silently, as the official emulator does (the emulator profile's only mode and default). productionExact selects \"refuse\" unless the key is explicit. \"refuse\" (strict only) answers 404 \"The specified bucket does not exist.\" to every operation on a bucket that does not exist, writes included, and creates nothing; a bucket exists when it is a default bucket, listed in storage.buckets or storage.publicBuckets, a firebase.json storage target, named by a deployed Storage trigger, or holds imported data. The 404 body of the JSON API is the one production gives for the bucket resource; the XML and Firebase API bodies follow Cloud Storage's documented shapes and have not been observed. Default: \"warn\". Governed by productionExact; leave omitted to follow it.\n"
  "# storage.undeclaredBuckets = \"warn\"\n"
  "\n"
  "# storage.publicBuckets:\n"
  "# Buckets whose objects anyone can read through the public URL (GET /{bucket}/{object}, what file.publicUrl() builds) without a credential. It stands for a bucket whose IAM grants allUsers the object viewer role, which production sets in the console. Under strict that URL otherwise answers 403 AccessDenied for an object that was not made public in application code (file.makePublic(), predefinedAcl=publicRead or an allUsers READER ACL entry). Firebase download-token URLs and requests that carry an Authorization header are not affected. A bucket listed here also counts as declared. A name listed twice counts once. Each name must be one Cloud Storage accepts. The emulator profile serves the public URL to anyone and ignores this key. Default: no default.\n"
  "# storage.publicBuckets = ... (no default; see the schema); type: array\n"
  "\n"
  "# storage.persistence:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# storage.persistence = ... (no default; see the schema)\n"
  "\n"
  "# events:\n"
  "# No description in the schema. Default: no default.\n"
  "\n"
  "# events.delivery:\n"
  "# No description in the schema. Default: no default.\n"
  "# events.delivery = ... (no default; see the schema)\n"
  "\n"
  "# events.maxAttempts:\n"
  "# No description in the schema. Default: no default.\n"
  "# events.maxAttempts = ... (no default; see the schema); type: integer\n"
  "\n"
  "# database:\n"
  "# The Realtime Database emulator (served with --only database, emulators.database or daemon.databasePort). Default: no default.\n"
  "\n"
  "# database.defaultAccess:\n"
  "# What a database instance without a rules file allows; an instance with one follows its rules. \"open\" (development default, as the official emulator): every request. \"locked\" (productionExact; strict profile only): only the emulator's owner credential (Authorization: Bearer owner), as a new production database in locked mode admits only administrators. Default: \"open\". Governed by productionExact; leave omitted to follow it.\n"
  "# database.defaultAccess = \"open\"\n"
  "\n"
  "# remoteConfig:\n"
  "# Remote Config behaviour of the local administration (control listener). Default: no default.\n"
  "\n"
  "# remoteConfig.updateUser:\n"
  "# The identity reported as updateUser, as production reports the calling user: {email} on published and read versions and in v1 events, {email, name: \"\", imageUrl: \"\"} in v2 events, and email, name and imageUrl in version history. Absent (the default): updateUser is omitted everywhere. Default: no default.\n"
  "\n"
  "# remoteConfig.updateUser.email:\n"
  "# The reported email address. Default: no default.\n"
  "# remoteConfig.updateUser.email = ... (no default; see the schema); type: string\n"
  "\n"
  "# remoteConfig.updateUser.name:\n"
  "# The name shown in version history (empty when omitted). Default: no default.\n"
  "# remoteConfig.updateUser.name = ... (no default; see the schema); type: string\n"
  "\n"
  "# remoteConfig.updateUser.imageUrl:\n"
  "# The image URL shown in version history (empty when omitted). Default: no default.\n"
  "# remoteConfig.updateUser.imageUrl = ... (no default; see the schema); type: string\n"
  "\n"
  "# hosting:\n"
  "# Firebase Hosting behaviour that firebase.json has no counterpart for. Both keys are development defaults of the strict profile; the emulator profile always answers as the official emulator. Default: no default.\n"
  "\n"
  "# hosting.cacheControl:\n"
  "# The Cache-Control of a deployed file whose headers rules set none. \"none\" (development default, as the official emulator): no header, so an edited file shows at once. \"production\" (productionExact; strict profile only): max-age=3600, as Hosting production answers. Default: \"none\". Governed by productionExact; leave omitted to follow it.\n"
  "# hosting.cacheControl = \"none\"\n"
  "\n"
  "# hosting.clientCountry:\n"
  "# Whether the X-Country-Code header and the firebase-country-override cookie of a request select localized (i18n) content. \"honoured\" (development default, as the official emulator): they do, which is the only way to test country content locally. \"ignored\" (productionExact; strict profile only): they do not, because Hosting production decides the country at its edge. Default: \"honoured\". Governed by productionExact; leave omitted to follow it.\n"
  "# hosting.clientCountry = \"honoured\"\n"
  "\n"
  "# pubsub:\n"
  "# Pub/Sub emulator behaviour that the service configuration has no counterpart for. Default: no default.\n"
  "\n"
  "# pubsub.pushMinimumRedeliveryIntervalMillis:\n"
  "# Minimum interval kept between two push deliveries of the same message while the subscription has no retry policy. The default 0 follows production, which redelivers as soon as possible without a retry policy; a non-zero interval is an opt-in emulator protection against re-requesting a failing push endpoint with no interval at all. A retry policy always decides its own backoff. Default: 0.\n"
  "pubsub.pushMinimumRedeliveryIntervalMillis = 0\n"
  "\n"
  "# pubsub.projectNumbers:\n"
  "# The real Pub/Sub project number of each source project, as a positive decimal string, used to name the service agent a dead-letter grant is for. Independent of the Auth project numbers. Under the strict profile, naming a number selects deadLetterAuthorization \"iam\" unless that key is set. Default: no default.\n"
  "# pubsub.projectNumbers = ... (no default; see the schema); type: object\n"
  "\n"
  "# pubsub.authentication:\n"
  "# Strict-profile admission of Pub/Sub requests. Default: no default.\n"
  "\n"
  "# pubsub.authentication.localBearerToken:\n"
  "# A local fixture credential: under the strict profile the Pub/Sub endpoint then accepts only one Authorization header exactly equal to \"Bearer <token>\". The emulator profile ignores it. Never reuse a production credential. Default: no default.\n"
  "# pubsub.authentication.localBearerToken = ... (no default; see the schema); type: string\n"
  "\n"
  "# pubsub.restNegativeCache:\n"
  "# Production's REST frontend answers GET, PATCH and DELETE of a subscription with a cached 404 for about 10.35 seconds, on the same connection, after a real 404 of a GET or PATCH of it, even after the subscription exists. Off by default because it makes tests that create a resource right after probing it flaky. The value \"production\" is an explicit opt-in (strict profile only); productionExact does not select it. gRPC, topics, snapshots and requests with a query string are never affected. Two recordings show a GET 200 seven seconds before the 404 exempting it; four and 13 seconds remain unobserved. The model exempts a GET 200 within its window. DELETE 404 arming and never-created names remain unrecorded. The production window edge varies around 10.2 to 10.5 seconds; the deterministic model's edge is a known difference. Default: \"off\".\n"
  "pubsub.restNegativeCache = \"off\"\n"
  "\n"
  "# pubsub.deadLetterAuthorization:\n"
  "# Whether strict dead-letter forwarding needs production's grants: the Pub/Sub service agent (service-<projectNumber>@gcp-sa-pubsub.iam.gserviceaccount.com) as roles/pubsub.subscriber on the source subscription and roles/pubsub.publisher on the dead-letter topic. The development default \"implicit\" forwards as if both were granted, so a test of dead lettering needs no project number and no SetIamPolicy calls. \"iam\" is production's rule (the default under productionExact, strict profile only): nothing is forwarded until both grants exist. Default: \"implicit\". Governed by productionExact; leave omitted to follow it.\n"
  "# pubsub.deadLetterAuthorization = \"implicit\"\n"
  "\n"
  "# scheduler:\n"
  "# No description in the schema. Default: no default.\n"
  "\n"
  "# scheduler.clock:\n"
  "# No description in the schema. Default: no default.\n"
  "# scheduler.clock = ... (no default; see the schema)\n"
  "\n"
  "# scheduler.defaultTimeZone:\n"
  "# IANA time zone of schedules that name none, and of calendar clock moves (clock:advance with duration, clock:set and clock:advanceTo with to) that send no timeZone. Unset, UTC. Default: no default.\n"
  "# scheduler.defaultTimeZone = ... (no default; see the schema); type: string\n"
  "\n"
  "# scheduler.catchUp:\n"
  "# No description in the schema. Default: no default.\n"
  "# scheduler.catchUp = ... (no default; see the schema)\n"
  "\n"
  "# scheduler.maxCatchUpRuns:\n"
  "# No description in the schema. Default: no default.\n"
  "# scheduler.maxCatchUpRuns = ... (no default; see the schema); type: integer\n"
  "\n"
  "# scheduler.overlap:\n"
  "# No description in the schema. Default: no default.\n"
  "# scheduler.overlap = ... (no default; see the schema)\n"
  "\n"
  "# functions:\n"
  "# No description in the schema. Default: no default.\n"
  "\n"
  "# functions.authBlockingToken:\n"
  "# The development default is emulated; productionExact selects production, which requires the strict profile. Production delivers a signed token and the Python runner verifies it using the SDK rules. Node functions receive the same production-shaped token but do not verify it, so they behave as before. Default: \"emulated\". Governed by productionExact; leave omitted to follow it.\n"
  "# functions.authBlockingToken = \"emulated\"\n"
  "\n"
  "# functions.taskNameReuse:\n"
  "# How long a Cloud Tasks queue refuses a new task whose name belongs to a task that finished, was dropped or was deleted. The strict profile's development default is immediate (the name is free at once, so a test can enqueue the same id again); the emulator profile's default is retained. productionExact selects production, which requires the strict profile: the name is refused for up to 3600 seconds with 'existed too recently' (documented as about one hour; the refusal inside the window is recorded, the expiry was not observed). Both retained and production use completed-name history bounded across queues to 65536 names and 8 MiB of queue and task name text; oldest names are evicted when either limit is exceeded. An explicit value wins over productionExact. Default: \"immediate\". Governed by productionExact; leave omitted to follow it.\n"
  "# functions.taskNameReuse = \"immediate\"\n"
  "\n"
  "# functions.taskDispatchDeadlineSeconds:\n"
  "# The dispatch deadline of a task that names none or sets it to 0s, in seconds (strict profile only; the emulator profile keeps the official emulator's deadline and refuses this key). The development default is 60; productionExact selects 600, which Cloud Tasks gave a task that named none in both recordings. An explicit value wins over productionExact. Default: 60. Governed by productionExact; leave omitted to follow it.\n"
  "# functions.taskDispatchDeadlineSeconds = 60\n"
  "\n"
  "# functions.taskRetryDefaults:\n"
  "# The retry settings of a task queue function for each field it does not declare. emulated is the official emulator's (3 attempts); productionExact selects production, which requires the strict profile: 100 attempts, with a 0.1 second minimum backoff, a 3600 second maximum backoff and 16 doublings, which is what Cloud Tasks gave a function that declared no retry options (queue read-back, both recordings of 2026-11-11). A declared value is always kept. An explicit value wins over productionExact. Default: \"emulated\". Governed by productionExact; leave omitted to follow it.\n"
  "# functions.taskRetryDefaults = \"emulated\"\n"
  "\n"
  "# functions.taskRetryBackoff:\n"
  "# The gap between the retries of a task that keeps failing. declared retries at the gaps the queue declares, as the official emulator does; productionExact selects production, which requires the strict profile: from the twelfth gap on the gaps grow past the declared maximum backoff, to 4 seconds (gaps 12 to 14), 8 seconds (15 and 16) and 10 seconds (17 on), as Cloud Tasks did for a queue with a 2 second maximum backoff in both recordings of 2026-11-11. How the growth depends on the declared maximum is not recorded, so production never retries sooner than the declared gap. An explicit value wins over productionExact. Default: \"declared\". Governed by productionExact; leave omitted to follow it.\n"
  "# functions.taskRetryBackoff = \"declared\"\n"
  "\n"
  "# functions.clock:\n"
  "# No description in the schema. Default: no default.\n"
  "\n"
  "# functions.clock.date:\n"
  "# No description in the schema. Default: \"real\".\n"
  "functions.clock.date = \"real\"\n"
  "\n"
  "# functions.clock.timers:\n"
  "# No description in the schema. Default: \"real\".\n"
  "functions.clock.timers = \"real\"\n"
  "\n"
  "# functions.clock.tasks:\n"
  "# No description in the schema. Default: \"real\".\n"
  "functions.clock.tasks = \"real\"\n"
  "\n"
  "# functions.manifest:\n"
  "# Path of a canonical manifest JSON file (read from the working directory) that replaces what discovery reports as the served functions. One codebase only. The codebase is still loaded and must agree with it: Blocking Auth functions must match, and while App Check is active a callable cannot be listed as another trigger type, a callable and an onRequest function cannot be swapped, App Check options must equal the code's, and an HTTP function the code does not export is refused. Default: no default.\n"
  "# functions.manifest = ... (no default; see the schema); type: string\n"
  "\n"
  "# functions.source:\n"
  "# Functions codebase directory loaded by the runner (discovery). Default: no default.\n"
  "# functions.source = ... (no default; see the schema); type: string\n"
  "\n"
  "# functions.runner:\n"
  "# Runner command; default: node tools/runner-node/index.mjs Default: no default.\n"
  "# functions.runner = ... (no default; see the schema); type: array\n"
  "\n"
  "# functions.maxGlobalConcurrency:\n"
  "# Maximum concurrent HTTP, blocking Auth, background event and task invocations shared across functions. Default: 80.\n"
  "# functions.maxGlobalConcurrency = 80\n"
  "\n"
  "# functions.unservedTriggers:\n"
  "# An exported trigger whose product fireemu does not serve: refuse discovery (default) or report each one and carry on. Default: no default.\n"
  "# functions.unservedTriggers = ... (no default; see the schema)\n"
  "\n"
  "# functions.isolation:\n"
  "# Which processes serve a codebase. The development default is codebase; productionExact selects function. codebase: one runner process serves every function of the codebase (low startup cost; the functions share one module graph and one process environment, and FUNCTION_TARGET, FUNCTION_SIGNATURE_TYPE and K_SERVICE name the call that started last). function: one dedicated runner process per function, started with that function's identity and secrets in its environment, as a production instance serves one function. function: a dedicated runner starts on the first call, event or task of its function (Blocking Auth functions, and every function when --inspect-functions is given, start with the codebase). Written explicitly it is refused together with functions.runner or a fixed --inspect-functions port, and above 64 functions; selected only by productionExact it gives way to codebase for the first two. Measured on 10 to 22 functions: starting every runner costs about 120 MiB of resident memory and 0.1 s of start-up per function; a runner that starts on first use costs its cold start (about 1 s) on that first trigger instead. Default: \"codebase\". Governed by productionExact; leave omitted to follow it.\n"
  "# functions.isolation = \"codebase\"\n"
  "\n"
  "# trace:\n"
  "# No description in the schema. Default: no default.\n"
  "\n"
  "# trace.enabled:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# trace.enabled = ... (no default; see the schema); type: boolean\n"
  "\n"
  "# trace.canonical:\n"
  "# Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "# trace.canonical = ... (no default; see the schema); type: boolean\n";

static const char reference_jsonc[] =
  "// This reference file is not loaded by fireemu. Edit fireemu.json to configure it.\n"
  "// Do not create fireemu.toml beside fireemu.json.\n"
  "// Copying a key into fireemu.json makes it explicit and stops productionExact from switching that key. Commented examples are not active defaults.\n"
  "{\n"
  "\n"
  "  // $schema:\n"
  "  // No description in the schema. Default: no default.\n"
  "  // \"$schema\": \"" FEMU_INIT_SCHEMA_URL "\"\n"
  "\n"
  "  // eventarc:\n"
  "  // No description in the schema. Default: no default.\n"
  "  \"eventarc\": {\n"
  "\n"
  "    // eventarc.authentication:\n"
  "    // Whether the strict Eventarc listener checks the request's credential. permissive (the development default, in both profiles) admits any credential or none, as the official emulator does, so the Admin SDK publishes with a fake credential in CI; every other strict check keeps production's order and answers. production refuses a missing, malformed or JWT-shaped bearer with production's 401 and applies oauthCredentials. Defaults to production under productionExact, and under the strict profile when oauthCredentials is configured; an explicit value wins, except that permissive with oauthCredentials under strict is an error. production requires the strict profile. Default: \"permissive\". Governed by productionExact; leave omitted to follow it.\n"
  "    // \"authentication\": \"permissive\"\n"
  "\n"
  "    // eventarc.oauthCredentials:\n"
  "    // Optional local OAuth credential authority for strict Eventarc, applied when eventarc.authentication is production (which it selects when authentication is absent). Keys are SHA-256 digests of synthetic bearer bytes; absence preserves legacy shape-only admission. An empty catalog admits no OAuth-shaped credential. This does not verify Google credentials or IAM permissions. Default: no default. Presence selects behavior; leave commented unless intended.\n"
  "    // \"oauthCredentials\": null\n"
  "   }\n"
  "\n"
  "  // schemaVersion:\n"
  "  // No description in the schema. Default: no default.\n"
  "  // \"schemaVersion\": 1\n"
  "\n"
  "  // firebaseJson:\n"
  "  // Firebase project configuration loaded relative to this canonical file. Default: no default.\n"
  "  // \"firebaseJson\": null\n"
  "  ,\n"
  "\n"
  "  // profile:\n"
  "  // Compatibility profile (spec/compatibility/contract.json). strict is recommended, including when migrating from the official emulator; emulator is only for checking alignment with the pinned official emulator and is not needed for a migration. strict behaves like production Firebase where the official emulators do not (composite index validation with production's rules, Standard query limits, ID-token verification); emulator reproduces the pinned official emulators, including their documented limitations. The profile decides the index validation and the ID-token semantics of the Security Rules surfaces and sets the default of firestore.enforceLimits; an explicit enforceLimits wins over it. Default: \"strict\".\n"
  "  \"profile\": \"strict\"\n"
  "  ,\n"
  "\n"
  "  // productionExact:\n"
  "  // fireemu is run mostly by tests in CI and on a developer's machine, so where production needs setup a test should not have to do (signed tokens, signing keys, Admin API calls), the default is the development behaviour, in both profiles. true restores production's behaviour for every such default; an explicit key still decides over it. Requires the strict profile. docs/compatibility-contract.md (\"Development defaults\") lists the keys it moves. Default: false.\n"
  "  \"productionExact\": false\n"
  "\n"
  "  // bind:\n"
  "  // Currently has no effect. The daemon binds the loopback address; emulators.<name>.host in firebase.json sets a host per service. Default: \"127.0.0.1\". Accepted for forward compatibility; currently has no effect.\n"
  "  // \"bind\": \"127.0.0.1\"\n"
  "  ,\n"
  "\n"
  "  // network:\n"
  "  // No description in the schema. Default: no default.\n"
  "  \"network\": {\n"
  "\n"
  "    // network.allowNonLoopbackHosts:\n"
  "    // Let emulators.<name>.host in firebase.json name a non-loopback IP address such as 0.0.0.0 or :: for the product emulators (firestore, auth, storage, functions, eventarc, tasks, pubsub), for example to publish them from a container. They serve without a credential, so every such listener is warned about at start. The Hub, the UI and the Logging emulator stay on loopback, and Auth, whose port serves the control API, binds loopback or every interface only. The control API (/v1/, /health/), App Check debug-token management and the routes that load Security Rules or clear Firestore data answer loopback peers only, and every control API request but /health/ then needs Authorization: Bearer <control token> (FIREEMU_CONTROL_TOKEN in a fireemu exec command). The rule-loading and data-clear routes keep their unauthenticated access for a loopback peer, so a forwarder inside the network namespace (kubectl port-forward, a sidecar proxy) still reaches them. With this set, the product emulators also answer a single-label Host such as a Compose service name (see allowedHosts). Default: false.\n"
  "    \"allowNonLoopbackHosts\": false\n"
  "    ,\n"
  "\n"
  "    // network.allowedHosts:\n"
  "    // Host names the product emulators (Firestore, Auth, Storage, Functions, Eventarc, Cloud Tasks, Pub/Sub, Realtime Database, Hosting) answer in addition to the defaults, as a defence against DNS rebinding: a web page cannot re-point a name it controls at the emulator, because a request naming a Host outside the list is answered 403. Always answered: localhost and names under .localhost, every IP address (so 10.0.2.2 from the Android emulator and LAN addresses work), names under .internal (host.docker.internal, host.containers.internal, host.lima.internal, host.orb.internal), names under .firebaseio.com and .firebasedatabase.app, names under .cloudworkstations.dev (Firebase Studio) and .app.github.dev (GitHub Codespaces), and names under the special-use suffixes .test, .local and .home.arpa; with allowNonLoopbackHosts, single-label names too. \"*\" and an entry for a whole top-level domain (\".com\") are warned about at start; each refused name is logged once. An entry is a name matched exactly (no scheme or port, any case, a trailing dot ignored), a name with a leading dot (\".corp.example\") for that domain and its subdomains, or \"*\" to answer every Host. HTTP/2 (gRPC) requests are not checked. The Hub, the UI and the Logging emulator answer loopback Hosts only. Default: [].\n"
  "    \"allowedHosts\": []\n"
  "   }\n"
  "  ,\n"
  "\n"
  "  // projects:\n"
  "  // No description in the schema. Default: no default.\n"
  "  \"projects\": {\n"
  "\n"
  "    // projects.requireDemoPrefix:\n"
  "    // No description in the schema. Default: true.\n"
  "    \"requireDemoPrefix\": true\n"
  "    ,\n"
  "\n"
  "    // projects.unknownProjects:\n"
  "    // Under the strict profile, refuse a request naming a project other than the daemon's with production's 403 PERMISSION_DENIED (CONSUMER_INVALID) instead of serving it in its own session (scope decision C11 of FS-CONFIG-LIFECYCLE). Default: \"serve\".\n"
  "    \"unknownProjects\": \"serve\"\n"
  "   }\n"
  "  ,\n"
  "\n"
  "  // limits:\n"
  "  // No description in the schema. Default: no default.\n"
  "  \"limits\": {\n"
  "\n"
  "    // limits.catalog:\n"
  "    // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "    // \"catalog\": null\n"
  "\n"
  "    // limits.queryCatalog:\n"
  "    // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "    // \"queryCatalog\": null\n"
  "\n"
  "    // limits.rulesCatalog:\n"
  "    // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "    // \"rulesCatalog\": null\n"
  "\n"
  "    // limits.enforcement:\n"
  "    // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "    // \"enforcement\": null\n"
  "\n"
  "    // limits.warningThresholds:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"warningThresholds\": null\n"
  "\n"
  "    // limits.perLimitWarningThresholds:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"perLimitWarningThresholds\": null\n"
  "\n"
  "    // limits.warningsAsErrors:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"warningsAsErrors\": null\n"
  "\n"
  "    // limits.quotaAccounting:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"quotaAccounting\": null\n"
  "\n"
  "    // limits.firestorePlan:\n"
  "    // No description in the schema. Default: no default.\n"
  "    \"firestorePlan\": {\n"
  "\n"
  "      // limits.firestorePlan.billingEnabled:\n"
  "      // No description in the schema. Default: no default.\n"
  "      // \"billingEnabled\": null\n"
  "\n"
  "      // limits.firestorePlan.compositeIndexLimitOverride:\n"
  "      // No description in the schema. Default: no default.\n"
  "      // \"compositeIndexLimitOverride\": null\n"
  "\n"
  "      // limits.firestorePlan.singleFieldConfigLimitOverride:\n"
  "      // No description in the schema. Default: no default.\n"
  "      // \"singleFieldConfigLimitOverride\": null\n"
  "\n"
  "      // limits.firestorePlan.enterpriseIndexLimitOverride:\n"
  "      // No description in the schema. Default: no default.\n"
  "      // \"enterpriseIndexLimitOverride\": null\n"
  "     }\n"
  "   }\n"
  "  ,\n"
  "\n"
  "  // firestore:\n"
  "  // No description in the schema. Default: no default.\n"
  "  \"firestore\": {\n"
  "\n"
  "    // firestore.edition:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"edition\": null\n"
  "\n"
  "    // firestore.apiMode:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"apiMode\": null\n"
  "\n"
  "    // firestore.rules:\n"
  "    // Deprecated, and never read: the Firestore rules file is rules.source in this file or firestore.rules in firebase.json. Kept so that configuration files written with this key keep loading; the daemon says at start-up that it has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "    // \"rules\": null\n"
  "\n"
  "    // firestore.location:\n"
  "    // Database location used in strict second-generation Firestore event attributes. Defaults to nam5; the emulator profile always emits nam5 regardless of this setting. Locations are opaque identifiers: unknown non-empty strings are accepted verbatim, but whitespace and control characters are rejected anywhere. This setting does not control routing or perform a location lookup. Default: \"nam5\".\n"
  "    \"location\": \"nam5\"\n"
  "\n"
  "    // firestore.indexFile:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"indexFile\": null\n"
  "\n"
  "    // firestore.textIndexDefinitionFile:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"textIndexDefinitionFile\": null\n"
  "\n"
  "    // firestore.enforceLimits:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"enforceLimits\": null\n"
  "    ,\n"
  "\n"
  "    // firestore.assertionPort:\n"
  "    // Enable read-only test queries without missing-index checks on a separate loopback port. Default: false for the CLI.\n"
  "    // \"assertionPort\": true,\n"
  "\n"
  "    // firestore.missingIndexes:\n"
  "    // What the strict profile does with a query whose composite index is not defined. refuse (the default under the strict profile, as in production): production's FAILED_PRECONDITION with its console link to the index. report (an explicit opt-out for a project that wants the query to run): run the query as if the index existed, but only where production would refuse it (a query production serves by merging indexes is not reported), and print once per database and index production's refusal text, with the console link, and the firestore.indexes.json entry (an index an Admin create is still building, or one that was deleted, also runs, and is reported in production's wording for that state); the query's answer carries the FS_MISSING_INDEX_REPORTED warning. productionExact does not move this key. The emulator profile always runs the query, as the official emulator checks no composite index, and refuse requires the strict profile. Default: \"refuse\".\n"
  "    \"missingIndexes\": \"refuse\"\n"
  "\n"
  "    // firestore.listenStreamLifetime:\n"
  "    // Whether an end user's native gRPC Listen stream ends with INTERNAL an hour after it opened, as production ends it. unlimited (the default, and \"oneHour\" under productionExact) keeps a long local session open; oneHour, which requires the strict profile, closes it as production does. POST /v1/firestore/listen:expire on the control API ends every held end-user stream at once in either case. Default: \"unlimited\". Governed by productionExact; leave omitted to follow it.\n"
  "    // \"listenStreamLifetime\": \"unlimited\"\n"
  "\n"
  "    // firestore.databaseCreateTime:\n"
  "    // When the daemon's databases were created: the createTime they report and the instant before which a read_time is refused with INVALID_ARGUMENT. Defaults to the daemon's start; a run compared with a production database names that database's createTime. It must not be after the clock start. Default: no default.\n"
  "    // \"databaseCreateTime\": null\n"
  "    ,\n"
  "\n"
  "    // firestore.deletedDatabaseIdCooldownSeconds:\n"
  "    // How long the id of a deleted database stays unavailable to databases.create. Production's is 300 seconds; a comparison run may shorten it, because how long a transitional state lasts is not compared (FS-CONFIG-LIFECYCLE scope decision C10). Default: 300.\n"
  "    \"deletedDatabaseIdCooldownSeconds\": 300\n"
  "    ,\n"
  "\n"
  "    // firestore.ttlSweepIntervalSeconds:\n"
  "    // How long a document whose time-to-live field has expired stays readable before the expiry sweep deletes it. Production deletes an expired document typically within 24 hours and within 72 hours at worst, so the default is 86400 and the maximum is the documented outer bound of 259200. Default: 86400.\n"
  "    \"ttlSweepIntervalSeconds\": 86400\n"
  "    ,\n"
  "\n"
  "    // firestore.history:\n"
  "    // Local bounds on retained MVCC history, which production does not have. Unset, a database retains at most 1 GiB of logical history bytes and 1,000,000 versions; a document keeps every version of the last hour on the wall clock, and on a pinned clock (daemon.clockStart) at most 1,024, a cap that works like maxVersionsPerPath. A commit that would cross a limit is refused whole with RESOURCE_EXHAUSTED. Unset keys keep the defaults. Default: no default.\n"
  "    \"history\": {\n"
  "\n"
  "      // firestore.history.maxVersionsPerPath:\n"
  "      // How many versions of one document a database retains, on either clock, in place of the defaults. The effect reaches the whole database: once any document has more versions than the cap, no snapshot older than that document's oldest kept version is retained for any document. A read_time read or a new read-only transaction older than that is refused with FAILED_PRECONDITION, a transaction already open on an older snapshot is ABORTED (The referenced transaction has expired or is no longer valid.), and a Listen resume from there is reset. SDKs retry ABORTED, so one busy document under a very small cap can keep aborting unrelated transactions. Default: no default.\n"
  "      // \"maxVersionsPerPath\": null\n"
  "\n"
  "      // firestore.history.maxBytes:\n"
  "      // The logical history bytes one database retains (Firestore's storage size model plus fixed metadata charges, not process memory). Default: 1073741824.\n"
  "      \"maxBytes\": 1073741824\n"
  "     }\n"
  "\n"
  "    // firestore.explain:\n"
  "    // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "    // \"explain\": null\n"
  "    ,\n"
  "\n"
  "    // firestore.pipeline:\n"
  "    // No description in the schema. Default: no default.\n"
  "    \"pipeline\": {\n"
  "\n"
  "      // firestore.pipeline.enabled:\n"
  "      // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "      // \"enabled\": null\n"
  "\n"
  "      // firestore.pipeline.executionMode:\n"
  "      // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "      // \"executionMode\": null\n"
  "\n"
  "      // firestore.pipeline.unknownStagePolicy:\n"
  "      // No description in the schema. Default: no default.\n"
  "      // \"unknownStagePolicy\": null\n"
  "\n"
  "      // firestore.pipeline.writeStagePolicy:\n"
  "      // No description in the schema. Default: no default.\n"
  "      // \"writeStagePolicy\": null\n"
  "     }\n"
  "    ,\n"
  "\n"
  "    // firestore.textSearch:\n"
  "    // No description in the schema. Default: no default.\n"
  "    \"textSearch\": {\n"
  "\n"
  "      // firestore.textSearch.fidelity:\n"
  "      // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "      // \"fidelity\": null\n"
  "\n"
  "      // firestore.textSearch.analyzer:\n"
  "      // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "      // \"analyzer\": null\n"
  "\n"
  "      // firestore.textSearch.scorePrecision:\n"
  "      // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "      // \"scorePrecision\": null\n"
  "\n"
  "      // firestore.textSearch.multipleIndexPolicy:\n"
  "      // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "      // \"multipleIndexPolicy\": null\n"
  "\n"
  "      // firestore.textSearch.indexBuildPolicy:\n"
  "      // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "      // \"indexBuildPolicy\": null\n"
  "\n"
  "      // firestore.textSearch.visibilityPolicy:\n"
  "      // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "      // \"visibilityPolicy\": null\n"
  "\n"
  "      // firestore.textSearch.visibilityLag:\n"
  "      // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "      // \"visibilityLag\": null\n"
  "\n"
  "      // firestore.textSearch.queryLanguagePolicy:\n"
  "      // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "      // \"queryLanguagePolicy\": null\n"
  "\n"
  "      // firestore.textSearch.backendDefaultLanguageOverride:\n"
  "      // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "      // \"backendDefaultLanguageOverride\": null\n"
  "\n"
  "      // firestore.textSearch.snapshotPolicy:\n"
  "      // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "      // \"snapshotPolicy\": null\n"
  "\n"
  "      // firestore.textSearch.warnings:\n"
  "      // No description in the schema. Default: no default.\n"
  "      \"warnings\": {\n"
  "\n"
  "        // firestore.textSearch.warnings.broadCandidateCount:\n"
  "        // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "        // \"broadCandidateCount\": null\n"
  "\n"
  "        // firestore.textSearch.warnings.scoreCandidateCount:\n"
  "        // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "        // \"scoreCandidateCount\": null\n"
  "\n"
  "        // firestore.textSearch.warnings.warningsAsErrors:\n"
  "        // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "        // \"warningsAsErrors\": null\n"
  "       }\n"
  "     }\n"
  "   }\n"
  "  ,\n"
  "\n"
  "  // rules:\n"
  "  // No description in the schema. Default: no default.\n"
  "  \"rules\": {\n"
  "\n"
  "    // rules.executionMode:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"executionMode\": null\n"
  "\n"
  "    // rules.source:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"source\": null\n"
  "\n"
  "    // rules.denialLog:\n"
  "    // Whether each Security Rules denial of an end-user Firestore or Storage request is printed on standard error with every allow condition it evaluated and what it evaluated to (summary), or not (off). The client is answered with production's denial either way. Default: \"summary\".\n"
  "    \"denialLog\": \"summary\"\n"
  "\n"
  "    // rules.staticLimitChecks:\n"
  "    // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "    // \"staticLimitChecks\": null\n"
  "\n"
  "    // rules.runtimeBudgets:\n"
  "    // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "    // \"runtimeBudgets\": null\n"
  "    ,\n"
  "\n"
  "    // rules.compiledSize:\n"
  "    // No description in the schema. Default: no default.\n"
  "    \"compiledSize\": {\n"
  "\n"
  "      // rules.compiledSize.mode:\n"
  "      // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "      // \"mode\": null\n"
  "\n"
  "      // rules.compiledSize.oracle:\n"
  "      // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "      // \"oracle\": null\n"
  "     }\n"
  "    ,\n"
  "\n"
  "    // rules.diagnostics:\n"
  "    // No description in the schema. Default: no default.\n"
  "    \"diagnostics\": {\n"
  "\n"
  "      // rules.diagnostics.format:\n"
  "      // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "      // \"format\": null\n"
  "\n"
  "      // rules.diagnostics.largestContributors:\n"
  "      // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "      // \"largestContributors\": null\n"
  "     }\n"
  "   }\n"
  "  ,\n"
  "\n"
  "  // auth:\n"
  "  // No description in the schema. Default: no default.\n"
  "  \"auth\": {\n"
  "\n"
  "    // auth.enabled:\n"
  "    // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "    // \"enabled\": null\n"
  "\n"
  "    // auth.projectIssuer:\n"
  "    // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "    // \"projectIssuer\": null\n"
  "\n"
  "    // auth.idTokenSigning:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"idTokenSigning\": null\n"
  "\n"
  "    // auth.requireClientApiKey:\n"
  "    // In the emulator profile, refuse client requests without an API key or Authorization header with the official emulator 403. Strict profile behavior is unchanged. Default: false. Presence selects behavior; leave commented unless intended.\n"
  "    // \"requireClientApiKey\": false\n"
  "\n"
  "    // auth.apiKeys:\n"
  "    // The default project's Web API keys. When present, a client request with any other key is refused with production's 400 API_KEY_INVALID before the service reads it; when absent, any key is accepted, as by the official emulator. Default: no default.\n"
  "    // \"apiKeys\": null\n"
  "\n"
  "    // auth.allowUnsignedCustomTokens:\n"
  "    // Accept well-formed unsigned custom JWTs from the Admin SDK in emulator mode, in both strict and emulator profiles, even when customTokenSigners is configured. Defaults to true, and to false under productionExact. Set false to require signed custom tokens verified by customTokenSigners. Strict claim validation still applies. In the emulator profile, false also disables JSON fake custom tokens. This setting does not affect ID tokens or other credentials; see allowUnsignedIdTokens. Default: true. Governed by productionExact; leave omitted to follow it.\n"
  "    // \"allowUnsignedCustomTokens\": true\n"
  "\n"
  "    // auth.allowUnsignedIdTokens:\n"
  "    // Allow unsigned mock ID token fallback after normal verification fails on Firestore, Storage and Realtime Database Security Rules surfaces. Defaults to true in both profiles, and to false under productionExact; an explicit value wins. Under strict the fallback accepts only the createMockUserToken shape: exactly three JWT segments, header bytes {\"alg\":\"none\",\"type\":\"JWT\"}, an empty signature, a subject and the routed project as audience; exp is not checked by the fallback. Under emulator the fallback accepts any unsigned token with the required claims. false disables only this fallback: fireemu-issued unsigned ID tokens (header typ, not type) that pass normal verification remain accepted. Changing only an issued token's header to the SDK shape can still pass normal verification. For a refusal test, use the SDK helper's default iat 0 / exp 3600, or that exact shape and those times, with a clock after expiry including Firestore's 30-second allowance. Set auth.idTokenSigning to session-rsa to refuse all unsigned ID tokens. Callable Functions, Identity Toolkit and App Check are not affected. Default: true. Governed by productionExact; leave omitted to follow it.\n"
  "    // \"allowUnsignedIdTokens\": true\n"
  "\n"
  "    // auth.allowCrossProjectIdTokens:\n"
  "    // Allow ID tokens whose aud names another project on Firestore, Storage and Realtime Database Security Rules surfaces, verifying signature, issuer-audience match, expiry and revocation against the token's own aud project instead of rejecting solely for audience mismatch. Defaults to false (production-exact). Can also be enabled via FIREEMU_AUTH_ALLOW_CROSS_PROJECT_ID_TOKENS=true. Default: false. Presence selects behavior; leave commented unless intended.\n"
  "    // \"allowCrossProjectIdTokens\": false\n"
  "\n"
  "    // auth.customTokenSigners:\n"
  "    // Service accounts whose signed custom tokens are accepted, each mapped to its public JWK set (the document Google publishes at https://www.googleapis.com/service_accounts/v1/jwk/<service account>). Signed custom tokens are accepted only when these keys verify an RS256 signature; a verifying token of another project's service account is refused with CREDENTIAL_MISMATCH, as production does. Unsigned emulator custom tokens are accepted by default in both profiles independently of these keys; set allowUnsignedCustomTokens to false to refuse them. Without configured keys, signed custom tokens are refused. Default: no default.\n"
  "    // \"customTokenSigners\": null\n"
  "\n"
  "    // auth.providers:\n"
  "    // Initial project custom provider resources, validated through the selected profile's existing Admin create operation. Each name is a provider ID (oidc.<id> or saml.<id>), never a full resource name. Missing/null collections are undeclared; [] declares an empty replacement. Admin changes affect live resources until reset restores only declared kinds. Later projects inherit the declaration, while tenant and built-in providers remain separate. Account clearing preserves live resources; snapshots and Auth export/import do not transfer declarations or provider credentials. Strict OIDC still requires matching auth.idpSigners and all current signature/trust checks; emulator-profile fixture sign-in continues without provider resources, while the strict profile refuses an oidc.* or saml.* provider that has none (or is disabled) even with fixture assertions. Default: no default. Presence selects behavior; leave commented unless intended.\n"
  "    // \"providers\": {\n"
  "\n"
  "      // auth.providers.oidc:\n"
  "      // No description in the schema. Default: no default.\n"
  "      // \"oidc\": null\n"
  "\n"
  "      // auth.providers.saml:\n"
  "      // No description in the schema. Default: no default.\n"
  "      // \"saml\": null\n"
  "    // }\n"
  "\n"
  "    // auth.idpAssertions:\n"
  "    // How signInWithIdp assertions are checked. fixture (the default in both profiles) accepts the official emulator's fixture assertions without verifying them: a JSON or unsigned ID token, a JSON SAML response and what the sign-in widget (/emulator/auth/handler) posts, for built-in, oidc.* and saml.* providers; the strict profile's answer shapes and other checks are unchanged. signed (strict profile only) verifies them as production does: an oidc.* ID token only with an idpSigners key, a saml.* response only with the provider's certificates, and the fixture and the built-in providers are refused. Under the strict profile the default is signed with productionExact or when idpSigners is set, and fixture beside idpSigners is refused. Default: \"fixture\". Governed by productionExact; leave omitted to follow it.\n"
  "    // \"idpAssertions\": \"fixture\"\n"
  "\n"
  "    // auth.idpSigners:\n"
  "    // OIDC issuers whose signed ID tokens the strict profile verifies with idpAssertions signed, each mapped to its public JWK set; under the strict profile, setting it makes signed the default of idpAssertions. No key is fetched from an issuer. With signed assertions, signInWithIdp accepts only an ID token of an enabled oidc.* provider whose issuer is listed here and whose key (selected by the token's kid) verifies it; the unsigned fixture IdP and other providers are refused. The emulator profile ignores this setting. Default: no default. Presence selects behavior; leave commented unless intended.\n"
  "    // \"idpSigners\": null\n"
  "\n"
  "    // auth.authorizedDomains:\n"
  "    // The project's initial authorized domains, replacing the whole default list (include localhost if needed). Empty means no authorized host under strict; absent or null declares no seed and keeps localhost plus the project's Firebase Hosting domains. Validated with the selected profile's Admin PATCH rules: empty strings are refused in both profiles, strict also checks hostname syntax, numeric and boolean entries become strings, and null entries are omitted. Prefer string entries. Admin updates change the live list without changing this declaration; session reset restores only declared domains. Later projects inherit the declaration rather than the default project's live list. Account clearing does not restore it; Auth export/import carries neither the live list nor the declaration. The emulator profile still does not enforce the continue-URL allowlist. Tenant-scoped strict action links currently check the tenant's default domains rather than this project declaration; support for the parent project's live list is pending. Default: no default.\n"
  "    // \"authorizedDomains\": [\"localhost\",\"app.test\"]\n"
  "\n"
  "    // auth.totp:\n"
  "    // Configures fireemu's TOTP extension. Under strict, auth.totp alone does not enable enrollment: the project MFA configuration must have state ENABLED or MANDATORY and a providerConfigs entry with state ENABLED or MANDATORY and totpProviderConfig. Under the strict profile that is the development default (see auth.mfa), so auth.totp only tunes TOTP there; under productionExact, or with a declared auth.mfa that leaves TOTP off, the configuration must be seeded through auth.mfa or set through the Admin API. auth.totp is not required when that MFA configuration enables TOTP. Under emulator, declaring auth.totp enables the extension; an enabling project MFA configuration also enables TOTP without it. Tenants under strict require their own enabling mfaConfig. See README.md#enable-multi-factor-authentication-at-start for a minimal strict configuration. Default: no default. Presence selects behavior; leave commented unless intended.\n"
  "    // \"totp\": {\n"
  "\n"
  "      // auth.totp.periodSeconds:\n"
  "      // No description in the schema. Default: no default.\n"
  "      // \"periodSeconds\": null\n"
  "\n"
  "      // auth.totp.digits:\n"
  "      // No description in the schema. Default: no default.\n"
  "      // \"digits\": null\n"
  "\n"
  "      // auth.totp.windowSteps:\n"
  "      // No description in the schema. Default: no default.\n"
  "      // \"windowSteps\": null\n"
  "\n"
  "      // auth.totp.enrollmentSessionTtlSeconds:\n"
  "      // No description in the schema. Default: no default.\n"
  "      // \"enrollmentSessionTtlSeconds\": null\n"
  "\n"
  "      // auth.totp.revealCodes:\n"
  "      // Reveal current TOTP codes so local development needs no authenticator app: the daemon prints one line with the project, tenant, uid, factor and current code (never the secret) when a TOTP enrollment starts and when a sign-in answers with the TOTP challenge, and GET /emulator/v1/projects/{project}[/tenants/{tenant}]/totpCodes lists the current code of every enrolled factor and open enrollment session. Verification is unchanged. A development default: true under the emulator and strict profiles, false under productionExact (the route then answers 404); an explicit true keeps it on under productionExact. A revealed code already used in its time step is still refused by replay protection. auth.logActionCodes = false also silences the console lines. Declaring only this key does not enable the TOTP extension. Default: true. Governed by productionExact; leave omitted to follow it.\n"
  "      // \"revealCodes\": true\n"
  "    // }\n"
  "\n"
  "    // auth.mfa:\n"
  "    // The project's initial multi-factor configuration, in the Identity Platform Config.mfa shape: it is the project's configuration when the daemon starts and for every project it creates later, and a control-plane reset (POST /v1/sessions/{s}/reset) returns to it. It is validated as the Admin API validates an update of the mfa member. Under the strict profile TOTP is enabled only by the project's multi-factor configuration (auth.totp alone enables nothing, as in production); an Admin API update replaces the live configuration (the seed is kept, and a reset returns to it), and disabling refuses TOTP as production does. Absent or null, a development default applies (owner ledger 1413): under the strict profile a project starts with multi-factor on, SMS and TOTP enabled (state ENABLED, PHONE_SMS and an enabled totpProviderConfig; the accepted TOTP window stays auth.totp's), so a test needs no console toggle or updateConfig call, and a reset returns to it. productionExact restores production's state, a new project with multi-factor off until it is enabled (a reset then leaves an Admin-set configuration alone). A declared block always decides, so {\"state\": \"DISABLED\"} turns multi-factor off whatever productionExact says. The emulator profile is unchanged. Tenants keep their own mfaConfig. Default: no default. Presence selects behavior; leave commented unless intended.\n"
  "    // \"mfa\": {\n"
  "\n"
  "      // auth.mfa.state:\n"
  "      // The project's multi-factor state. Under the strict profile it is ENABLED when auth.mfa is absent (a development default), and unset under productionExact; a declared auth.mfa decides. Default: no default. Governed by productionExact; leave omitted to follow it.\n"
  "      // \"state\": null\n"
  "\n"
  "      // auth.mfa.enabledProviders:\n"
  "      // No description in the schema. Default: no default.\n"
  "      // \"enabledProviders\": null\n"
  "\n"
  "      // auth.mfa.providerConfigs:\n"
  "      // No description in the schema. Default: no default.\n"
  "      // \"providerConfigs\": null\n"
  "    // }\n"
  "\n"
  "    // auth.multiTenant:\n"
  "    // The default project's multi-tenancy switch, as the Admin API's multiTenant.allowTenants: it is set when the daemon starts, for every session project created later, and after a control-plane reset (POST /v1/sessions/{s}/reset). Under the strict profile tenants are created only in a project that allows them, as in production. Absent or null, a development default applies (owner ledger 1413): under the strict profile the switch is on in a project nobody has written it in, so Admin tenant creation and declaring auth.tenants need no updateConfig call or allowTenants: true. productionExact restores production's new project, the switch unset until it is enabled, and declaring auth.tenants then requires allowTenants: true. A declared value, or one written through the Admin API (false included), always decides. A reset leaves an Admin-written value alone, in every session; without a declared value the default only sets the initial state of a project. The emulator profile is unchanged. Default: no default.\n"
  "    \"multiTenant\": {\n"
  "\n"
  "      // auth.multiTenant.allowTenants:\n"
  "      // Whether the project allows tenants. Under the strict profile it is true when the key is absent (a development default), and unset under productionExact; a declared value decides. Default: no default. Governed by productionExact; leave omitted to follow it.\n"
  "      // \"allowTenants\": null\n"
  "     }\n"
  "\n"
  "    // auth.tenants:\n"
  "    // The default project's tenants, each an Admin v2 Tenant document with its tenantId: under auth.tenantIdFormat \"readable\" (the default) any id that starts with a letter and holds letters, digits and hyphens (at most 63 characters, such as tenant-a), under \"generated\" (productionExact) a display name, a hyphen and five characters of [a-z0-9], as production generates it. A document is read by the code the Admin tenant create route reads one with, so a value production refuses stops the daemon at startup. The tenants are created empty in the default project when the daemon starts, in every session project created later, and again after a control-plane reset of a session (the default session's included); an --import is authoritative for a tenant of the same id. A namespace the emulator profile creates for an unknown project id is seeded when it is created (by a request that writes a tenant there, or by an Admin user, provider or project-setting write). Absent or null, no tenant is created. Default: no default.\n"
  "    // \"tenants\": null\n"
  "\n"
  "    // auth.tenantIdFormat:\n"
  "    // Which tenantId a tenant of auth.tenants may have. readable (the default, a development default, and \"generated\" under productionExact): any id that starts with a letter and holds letters, digits and hyphens, at most 63 characters, such as tenant-a. generated: the id production would generate, the display name, a hyphen and five characters of [a-z0-9]. Default: \"readable\". Governed by productionExact; leave omitted to follow it.\n"
  "    // \"tenantIdFormat\": \"readable\"\n"
  "\n"
  "    // auth.secretMaterialization:\n"
  "    // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "    // \"secretMaterialization\": null\n"
  "\n"
  "    // auth.forwardInboundCredentials:\n"
  "    // Allow blocking Auth Functions to receive caller-supplied IdP access, ID and refresh tokens. Defaults to false. Default: no default.\n"
  "    // \"forwardInboundCredentials\": null\n"
  "\n"
  "    // auth.improvedEmailPrivacy:\n"
  "    // Email enumeration protection, as production enables it for every new project: wrong-password and unknown-address sign-ins answer INVALID_LOGIN_CREDENTIALS and a password reset for an unknown address is acknowledged. Defaults to true under the strict profile and to false, the official Auth emulator's default, under the emulator profile; false gives the official Auth emulator's EMAIL_NOT_FOUND and INVALID_PASSWORD answers. Default: no default.\n"
  "    // \"improvedEmailPrivacy\": null\n"
  "    ,\n"
  "\n"
  "    // auth.signIn:\n"
  "    // The project's sign-in providers. Every provider starts enabled in both profiles (a new production project enables none), so a production project's providers and test phone numbers can be carried over here. Default: no default.\n"
  "    \"signIn\": {\n"
  "\n"
  "      // auth.signIn.allowDuplicateEmails:\n"
  "      // No description in the schema. Default: false. Presence selects behavior; leave commented unless intended.\n"
  "      // \"allowDuplicateEmails\": false\n"
  "\n"
  "      // auth.signIn.email:\n"
  "      // No description in the schema. Default: no default.\n"
  "      \"email\": {\n"
  "\n"
  "        // auth.signIn.email.enabled:\n"
  "        // No description in the schema. Default: true. Presence selects behavior; leave commented unless intended.\n"
  "        // \"enabled\": true\n"
  "\n"
  "        // auth.signIn.email.passwordRequired:\n"
  "        // No description in the schema. Default: false. Presence selects behavior; leave commented unless intended.\n"
  "        // \"passwordRequired\": false\n"
  "       }\n"
  "      ,\n"
  "\n"
  "      // auth.signIn.anonymous:\n"
  "      // No description in the schema. Default: no default.\n"
  "      \"anonymous\": {\n"
  "\n"
  "        // auth.signIn.anonymous.enabled:\n"
  "        // No description in the schema. Default: true. Presence selects behavior; leave commented unless intended.\n"
  "        // \"enabled\": true\n"
  "       }\n"
  "      ,\n"
  "\n"
  "      // auth.signIn.phoneNumber:\n"
  "      // No description in the schema. Default: no default.\n"
  "      \"phoneNumber\": {\n"
  "\n"
  "        // auth.signIn.phoneNumber.enabled:\n"
  "        // No description in the schema. Default: true. Presence selects behavior; leave commented unless intended.\n"
  "        // \"enabled\": true\n"
  "\n"
  "        // auth.signIn.phoneNumber.testPhoneNumbers:\n"
  "        // No description in the schema. Default: no default.\n"
  "        // \"testPhoneNumbers\": null\n"
  "       }\n"
  "     }\n"
  "    ,\n"
  "\n"
  "    // auth.client:\n"
  "    // No description in the schema. Default: no default.\n"
  "    \"client\": {\n"
  "\n"
  "      // auth.client.permissions:\n"
  "      // No description in the schema. Default: no default. Presence selects behavior; leave commented unless intended.\n"
  "      // \"permissions\": null\n"
  "     }\n"
  "\n"
  "    // auth.configOverrides:\n"
  "    // Explicit project/tenant overrides for client.permissions and improvedEmailPrivacy. Password policies use passwordPolicyOverrides. Default: no default.\n"
  "    // \"configOverrides\": null\n"
  "\n"
  "    // auth.blockingFunctions:\n"
  "    // No description in the schema. Default: no default. Presence selects behavior; leave commented unless intended.\n"
  "    // \"blockingFunctions\": null\n"
  "\n"
  "    // auth.quota:\n"
  "    // No description in the schema. Default: no default. Presence selects behavior; leave commented unless intended.\n"
  "    // \"quota\": null\n"
  "\n"
  "    // auth.quotaSimulation:\n"
  "    // No description in the schema. Default: no default. Presence selects behavior; leave commented unless intended.\n"
  "    // \"quotaSimulation\": null\n"
  "\n"
  "    // auth.logActionCodes:\n"
  "    // Print every email action link and SMS verification code to the daemon's standard output (and the Logging emulator) as the official Auth emulator does. Defaults to true. These lines carry credentials: set false where the console is shared or captured, and read the codes from /emulator/v1/projects/{project}/oobCodes and verificationCodes instead. --log-verbosity quiet also silences them. Default: no default.\n"
  "    // \"logActionCodes\": null\n"
  "\n"
  "    // auth.passwordPolicy:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"passwordPolicy\": null\n"
  "\n"
  "    // auth.passwordPolicyOverrides:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"passwordPolicyOverrides\": null\n"
  "   }\n"
  "  ,\n"
  "\n"
  "  // appCheck:\n"
  "  // Firebase App Check (docs/specifications/firebase-app-check.md section 8). appCheck.enabled defaults to false: no product baseline applies, so an existing configuration keeps its behaviour; the exchange and the callable trust boundary are served anyway under the strict profile unless an appCheck block, productionExact or debugTokens \"registered\" says otherwise. Cross-field rules (a non-off service mode needs enabled, one project ID per project number and back, one app ID per project, an embedded project number that matches) are enforced by tools/config-schema-check and by the Rust loader. Default: no default.\n"
  "  \"appCheck\": {\n"
  "\n"
  "    // appCheck.enabled:\n"
  "    // true serves App Check with the registered apps and turns on the appCheck.services modes; false written in an appCheck block turns App Check off. Unset, the strict profile's development default still serves the exchange and callable enforcement (see debugTokens), so this key alone does not say what is served: fireemu config show prints the state in effect per surface next to it. Default: false.\n"
  "    \"enabled\": false\n"
  "\n"
  "    // appCheck.debugTokens:\n"
  "    // Which debug tokens the exchange accepts. The strict profile's development default is \"any\" when there is no appCheck block: any well-formed UUIDv4 debug token exchanges for any app with a standard app ID, which is registered on first use, so an enforceAppCheck callable works without registering apps or computing digests (a missing or malformed token is still refused). \"registered\" is production's rule, where only apps from apps[] with a registered digest exchange; it is the default under productionExact, under the emulator profile, and in any appCheck block that does not set this key. Default: \"any\". Governed by productionExact; leave omitted to follow it.\n"
  "    // \"debugTokens\": \"any\"\n"
  "    ,\n"
  "\n"
  "    // appCheck.storageServerRequests:\n"
  "    // How server-side Cloud Storage JSON API traffic (the Admin SDK, gcloud) passes appCheck.services.storage \"enforced\". \"loopback\" admits a /storage/v1, /upload/storage/v1 or /download/storage/v1 request from a loopback peer that addresses a loopback Host (a DNS-rebound name is refused) and carries no browser evidence (no Origin, Sec-Fetch-Site, Sec-Fetch-Dest, Referer or Cookie header) and no \"Authorization: Firebase <token>\" client credential, a resumable upload continuation included; fireemu exec then exports the plain STORAGE_EMULATOR_HOST=http://host:port. Production does not apply App Check to the Admin SDK, which authenticates with a service account over OAuth, so this is production's behaviour, and productionExact does not change it. \"capability\" admits only the per-run capability fireemu exec carries as userinfo in STORAGE_EMULATOR_HOST (http://fireemu:<capability>@host:port), which @google-cloud/storage 8.1 and later (firebase-admin 14.4 and later) refuse, and which a resumable continuation URL does not carry. The Firebase Storage API (/v0, the client SDKs) always needs an App Check token under enforcement. Default: \"loopback\".\n"
  "    \"storageServerRequests\": \"loopback\"\n"
  "    ,\n"
  "\n"
  "    // appCheck.tokenSigning:\n"
  "    // No description in the schema. Default: \"instance-rsa\".\n"
  "    \"tokenSigning\": \"instance-rsa\"\n"
  "    ,\n"
  "\n"
  "    // appCheck.tokenTtlSeconds:\n"
  "    // No description in the schema. Default: 3600.\n"
  "    \"tokenTtlSeconds\": 3600\n"
  "\n"
  "    // appCheck.apps:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"apps\": null\n"
  "    ,\n"
  "\n"
  "    // appCheck.services:\n"
  "    // No description in the schema. Default: no default.\n"
  "    \"services\": {\n"
  "\n"
  "      // appCheck.services.auth:\n"
  "      // No description in the schema. Default: no default.\n"
  "      // \"auth\": null\n"
  "\n"
  "      // appCheck.services.firestore:\n"
  "      // No description in the schema. Default: no default.\n"
  "      // \"firestore\": null\n"
  "\n"
  "      // appCheck.services.storage:\n"
  "      // No description in the schema. Default: no default.\n"
  "      // \"storage\": null\n"
  "     }\n"
  "   }\n"
  "  ,\n"
  "\n"
  "  // daemon:\n"
  "  // No description in the schema. Default: no default.\n"
  "  \"daemon\": {\n"
  "\n"
  "    // daemon.firestorePort:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"firestorePort\": null\n"
  "\n"
  "    // daemon.httpPort:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"httpPort\": null\n"
  "\n"
  "    // daemon.storagePort:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"storagePort\": null\n"
  "\n"
  "    // daemon.functionsPort:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"functionsPort\": null\n"
  "\n"
  "    // daemon.hostingPort:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"hostingPort\": null\n"
  "\n"
  "    // daemon.eventarcPort:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"eventarcPort\": null\n"
  "\n"
  "    // daemon.tasksPort:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"tasksPort\": null\n"
  "\n"
  "    // daemon.pubsubPort:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"pubsubPort\": null\n"
  "\n"
  "    // daemon.databasePort:\n"
  "    // Port of the Realtime Database emulator, the same setting as emulators.database.port in firebase.json and --database-port. Setting it starts the emulator; the official default port is 9000. Default: no default.\n"
  "    // \"databasePort\": null\n"
  "\n"
  "    // daemon.loggingPort:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"loggingPort\": null\n"
  "\n"
  "    // daemon.hubPort:\n"
  "    // Port of the Emulator Hub, the same setting as emulators.hub.port in firebase.json and --hub-port. The default is the official 4400, best effort: a busy default disables discovery, a busy explicit port is an error. 0 turns the hub off. Default: no default.\n"
  "    // \"hubPort\": null\n"
  "\n"
  "    // daemon.uiPort:\n"
  "    // Port of the web UI, the same setting as emulators.ui.port in firebase.json and --ui-port. The default is the official 4000, best effort: a busy default disables the UI, a busy explicit port is an error. 0 turns the UI off. Default: no default.\n"
  "    // \"uiPort\": null\n"
  "\n"
  "    // daemon.clockStart:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"clockStart\": null\n"
  "\n"
  "    // daemon.clock:\n"
  "    // How the virtual clock moves. realtime runs it with real time from its start; clock:advance, clock:advanceTo and clock:set add an offset on top. frozen keeps it still until it is moved. Unset, the clock follows real time from the start time of the daemon, and a pinned daemon.clockStart (a reproducible run, which a virtual functions.clock also needs) keeps it still. This is the mode the daemon starts in: clock:freeze and clock:resume switch it while the daemon runs. Default: no default.\n"
  "    // \"clock\": null\n"
  "\n"
  "    // daemon.callerTimes:\n"
  "    // How a time that a caller minted on its own clock is judged: the iat and exp of a custom token (the Admin SDK stamps them with the host's Date.now()), the date and expiry of a Storage signed URL, and the scheduleTime of a task enqueued with functions.clock.tasks = virtual. clockOrWall accepts a time that holds against the emulator clock or against host wall time, so a pinned or moved clock (daemon.clockStart, clock:advance, every fireemu/testing world) does not refuse what the Admin SDK minted; a refusal names both times. clock judges against the emulator clock alone, as production judges against its one clock. A development default: clockOrWall under the emulator and strict profiles, clock under productionExact; an explicit value wins. Default: \"clockOrWall\". Governed by productionExact; leave omitted to follow it.\n"
  "    // \"callerTimes\": \"clockOrWall\"\n"
  "\n"
  "    // daemon.seed:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"seed\": null\n"
  "\n"
  "    // daemon.authProject:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"authProject\": null\n"
  "\n"
  "    // daemon.authProjectNumbers:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"authProjectNumbers\": null\n"
  "   }\n"
  "  ,\n"
  "\n"
  "  // storage:\n"
  "  // No description in the schema. Default: no default.\n"
  "  \"storage\": {\n"
  "\n"
  "    // storage.rules:\n"
  "    // Path of the Storage Security Rules file (service firebase.storage). Default: no default.\n"
  "    // \"rules\": null\n"
  "\n"
  "    // storage.mode:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"mode\": null\n"
  "\n"
  "    // storage.objectNameNormalization:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"objectNameNormalization\": null\n"
  "\n"
  "    // storage.maxObjectBytes:\n"
  "    // Maximum bytes in one Storage object. Defaults to 268435456; the request body limit is this value plus 4194304 bytes. Default: no default.\n"
  "    // \"maxObjectBytes\": null\n"
  "\n"
  "    // storage.bufferedBodyBudgetBytes:\n"
  "    // Process-wide budget for concurrently buffered Storage request bodies, in bytes. Defaults to 1073741824. Default: no default.\n"
  "    // \"bufferedBodyBudgetBytes\": null\n"
  "\n"
  "    // storage.maxStoredBytes:\n"
  "    // The object data the Storage emulator retains, in bytes, a local bound production does not have. Unset, nothing is bounded. A write that would grow the total past it (upload, resumable finalize, copy) is refused with 402 and the message storage.maxStoredBytes limit exceeded, and changes nothing; a resumable session stays open. Each object counts its bytes once (a copy counts again). Import and snapshot restore are not checked against it; an import above it starts with a warning. Default: no default.\n"
  "    // \"maxStoredBytes\": null\n"
  "\n"
  "    // storage.spillObjectBytes:\n"
  "    // Committed Storage objects of at least this many bytes keep their bytes in temporary files under the daemon's temp root instead of memory. Unset, every object stays in memory, as production has no such setting. Reads, digests, generations and limits are unchanged; a failed spill write answers 503 with Retry-After: 1. A resumable upload session keeps its received bytes in a temporary file once they reach that size. Default: no default.\n"
  "    // \"spillObjectBytes\": null\n"
  "\n"
  "    // storage.buckets:\n"
  "    // Cloud Storage buckets the project owns besides its two default ones (<project>.appspot.com and <project>.firebasestorage.app). Under strict, storage.undeclaredBuckets controls an undeclared bucket: warn (the default) creates it on first write and reports it once on standard error, create does so silently, and refuse (selected by productionExact unless overridden) answers 404 without creating it. Declare a bucket here to avoid the note or refusal. A bucket named by firebase.json storage targets, by a deployed Storage trigger, or holding imported data exists without being listed. A name listed twice counts once. Each name must be one Cloud Storage accepts (3 to 222 lowercase letters, digits, '-', '_' and '.', starting and ending with a letter or digit). The emulator profile creates a bucket on first use without a note and ignores this key. Default: no default.\n"
  "    // \"buckets\": null\n"
  "\n"
  "    // storage.defaultBucket:\n"
  "    // Which of the project's two default buckets exist under strict. A production project has one: <project>.firebasestorage.app when Storage was set up after 2024-10-30, <project>.appspot.com before. A local run cannot know which, so both exist by default. Name the one your project has: the other name then counts as an undeclared bucket, so the bucket resource answers 404 until it exists; storage.undeclaredBuckets decides whether the first write creates it with a note (warn), silently (create), or is refused (refuse, selected by productionExact unless overridden). Production answers 404 for the name your project does not have. The emulator profile ignores this key. Default: \"both\".\n"
  "    \"defaultBucket\": \"both\"\n"
  "\n"
  "    // storage.cors:\n"
  "    // Per-bucket CORS configuration under strict, as the Cloud Storage cors JSON: an object from bucket name to a list of rules {origin, method, responseHeader, maxAgeSeconds}. A listed bucket answers an OPTIONS preflight and a request that carries an Origin on the XML API (signed URLs and the form upload included) and the Firebase API's media reads (alt=media) with the first matching rule's CORS headers, or with none when no rule matches, as Cloud Storage does; [] is a bucket with no CORS configuration (what a new bucket in production has). A bucket that is not listed keeps the permissive answer unless productionExact is set, in which case it gets no CORS headers; an explicit entry decides. JSON API and upload CORS headers are independent of these bucket rules. A request from a non-local Origin is refused (403) whatever a rule lists. The emulator profile accepts an empty map but rejects a nonempty map. Default: no default.\n"
  "    // \"cors\": null\n"
  "\n"
  "    // storage.signedUrlKeys:\n"
  "    // Files holding the public keys V4 signed URLs are verified against under strict: a PEM public key, a PEM private key (only its public half is kept), a service-account JSON (private_key, client_email) or an RSA JWK, each at least 2048 bits. A V4 request whose signature does not verify against the canonical request, its signed headers included, answers 403 SignatureDoesNotMatch with the calculated StringToSign and CanonicalRequest. Unset or empty, the signature is not verified. V2 signed URLs are not verified. The files are read when the daemon starts; one that cannot be used stops the start. The emulator profile accepts an empty list but rejects a nonempty list. Default: no default.\n"
  "    // \"signedUrlKeys\": null\n"
  "\n"
  "    // storage.undeclaredBuckets:\n"
  "    // What an object operation on a bucket nothing declared does. Cloud Storage answers 404 for a bucket nobody created, so a typo in a bucket name passes every local test and fails in production. \"warn\" (the strict profile's default) serves the first write, creates the bucket and prints one note per bucket on standard error. \"create\" does the same silently, as the official emulator does (the emulator profile's only mode and default). productionExact selects \"refuse\" unless the key is explicit. \"refuse\" (strict only) answers 404 \"The specified bucket does not exist.\" to every operation on a bucket that does not exist, writes included, and creates nothing; a bucket exists when it is a default bucket, listed in storage.buckets or storage.publicBuckets, a firebase.json storage target, named by a deployed Storage trigger, or holds imported data. The 404 body of the JSON API is the one production gives for the bucket resource; the XML and Firebase API bodies follow Cloud Storage's documented shapes and have not been observed. Default: \"warn\". Governed by productionExact; leave omitted to follow it.\n"
  "    // \"undeclaredBuckets\": \"warn\"\n"
  "\n"
  "    // storage.publicBuckets:\n"
  "    // Buckets whose objects anyone can read through the public URL (GET /{bucket}/{object}, what file.publicUrl() builds) without a credential. It stands for a bucket whose IAM grants allUsers the object viewer role, which production sets in the console. Under strict that URL otherwise answers 403 AccessDenied for an object that was not made public in application code (file.makePublic(), predefinedAcl=publicRead or an allUsers READER ACL entry). Firebase download-token URLs and requests that carry an Authorization header are not affected. A bucket listed here also counts as declared. A name listed twice counts once. Each name must be one Cloud Storage accepts. The emulator profile serves the public URL to anyone and ignores this key. Default: no default.\n"
  "    // \"publicBuckets\": null\n"
  "\n"
  "    // storage.persistence:\n"
  "    // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "    // \"persistence\": null\n"
  "   }\n"
  "  ,\n"
  "\n"
  "  // events:\n"
  "  // No description in the schema. Default: no default.\n"
  "  \"events\": {\n"
  "\n"
  "    // events.delivery:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"delivery\": null\n"
  "\n"
  "    // events.maxAttempts:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"maxAttempts\": null\n"
  "   }\n"
  "  ,\n"
  "\n"
  "  // database:\n"
  "  // The Realtime Database emulator (served with --only database, emulators.database or daemon.databasePort). Default: no default.\n"
  "  \"database\": {\n"
  "\n"
  "    // database.defaultAccess:\n"
  "    // What a database instance without a rules file allows; an instance with one follows its rules. \"open\" (development default, as the official emulator): every request. \"locked\" (productionExact; strict profile only): only the emulator's owner credential (Authorization: Bearer owner), as a new production database in locked mode admits only administrators. Default: \"open\". Governed by productionExact; leave omitted to follow it.\n"
  "    // \"defaultAccess\": \"open\"\n"
  "   }\n"
  "  ,\n"
  "\n"
  "  // remoteConfig:\n"
  "  // Remote Config behaviour of the local administration (control listener). Default: no default.\n"
  "  \"remoteConfig\": {\n"
  "\n"
  "    // remoteConfig.updateUser:\n"
  "    // The identity reported as updateUser, as production reports the calling user: {email} on published and read versions and in v1 events, {email, name: \"\", imageUrl: \"\"} in v2 events, and email, name and imageUrl in version history. Absent (the default): updateUser is omitted everywhere. Default: no default.\n"
  "    \"updateUser\": {\n"
  "\n"
  "      // remoteConfig.updateUser.email:\n"
  "      // The reported email address. Default: no default.\n"
  "      // \"email\": null\n"
  "\n"
  "      // remoteConfig.updateUser.name:\n"
  "      // The name shown in version history (empty when omitted). Default: no default.\n"
  "      // \"name\": null\n"
  "\n"
  "      // remoteConfig.updateUser.imageUrl:\n"
  "      // The image URL shown in version history (empty when omitted). Default: no default.\n"
  "      // \"imageUrl\": null\n"
  "     }\n"
  "   }\n"
  "  ,\n"
  "\n"
  "  // hosting:\n"
  "  // Firebase Hosting behaviour that firebase.json has no counterpart for. Both keys are development defaults of the strict profile; the emulator profile always answers as the official emulator. Default: no default.\n"
  "  \"hosting\": {\n"
  "\n"
  "    // hosting.cacheControl:\n"
  "    // The Cache-Control of a deployed file whose headers rules set none. \"none\" (development default, as the official emulator): no header, so an edited file shows at once. \"production\" (productionExact; strict profile only): max-age=3600, as Hosting production answers. Default: \"none\". Governed by productionExact; leave omitted to follow it.\n"
  "    // \"cacheControl\": \"none\"\n"
  "\n"
  "    // hosting.clientCountry:\n"
  "    // Whether the X-Country-Code header and the firebase-country-override cookie of a request select localized (i18n) content. \"honoured\" (development default, as the official emulator): they do, which is the only way to test country content locally. \"ignored\" (productionExact; strict profile only): they do not, because Hosting production decides the country at its edge. Default: \"honoured\". Governed by productionExact; leave omitted to follow it.\n"
  "    // \"clientCountry\": \"honoured\"\n"
  "   }\n"
  "  ,\n"
  "\n"
  "  // pubsub:\n"
  "  // Pub/Sub emulator behaviour that the service configuration has no counterpart for. Default: no default.\n"
  "  \"pubsub\": {\n"
  "\n"
  "    // pubsub.pushMinimumRedeliveryIntervalMillis:\n"
  "    // Minimum interval kept between two push deliveries of the same message while the subscription has no retry policy. The default 0 follows production, which redelivers as soon as possible without a retry policy; a non-zero interval is an opt-in emulator protection against re-requesting a failing push endpoint with no interval at all. A retry policy always decides its own backoff. Default: 0.\n"
  "    \"pushMinimumRedeliveryIntervalMillis\": 0\n"
  "\n"
  "    // pubsub.projectNumbers:\n"
  "    // The real Pub/Sub project number of each source project, as a positive decimal string, used to name the service agent a dead-letter grant is for. Independent of the Auth project numbers. Under the strict profile, naming a number selects deadLetterAuthorization \"iam\" unless that key is set. Default: no default.\n"
  "    // \"projectNumbers\": null\n"
  "    ,\n"
  "\n"
  "    // pubsub.authentication:\n"
  "    // Strict-profile admission of Pub/Sub requests. Default: no default.\n"
  "    \"authentication\": {\n"
  "\n"
  "      // pubsub.authentication.localBearerToken:\n"
  "      // A local fixture credential: under the strict profile the Pub/Sub endpoint then accepts only one Authorization header exactly equal to \"Bearer <token>\". The emulator profile ignores it. Never reuse a production credential. Default: no default.\n"
  "      // \"localBearerToken\": null\n"
  "     }\n"
  "    ,\n"
  "\n"
  "    // pubsub.restNegativeCache:\n"
  "    // Production's REST frontend answers GET, PATCH and DELETE of a subscription with a cached 404 for about 10.35 seconds, on the same connection, after a real 404 of a GET or PATCH of it, even after the subscription exists. Off by default because it makes tests that create a resource right after probing it flaky. The value \"production\" is an explicit opt-in (strict profile only); productionExact does not select it. gRPC, topics, snapshots and requests with a query string are never affected. Two recordings show a GET 200 seven seconds before the 404 exempting it; four and 13 seconds remain unobserved. The model exempts a GET 200 within its window. DELETE 404 arming and never-created names remain unrecorded. The production window edge varies around 10.2 to 10.5 seconds; the deterministic model's edge is a known difference. Default: \"off\".\n"
  "    \"restNegativeCache\": \"off\"\n"
  "\n"
  "    // pubsub.deadLetterAuthorization:\n"
  "    // Whether strict dead-letter forwarding needs production's grants: the Pub/Sub service agent (service-<projectNumber>@gcp-sa-pubsub.iam.gserviceaccount.com) as roles/pubsub.subscriber on the source subscription and roles/pubsub.publisher on the dead-letter topic. The development default \"implicit\" forwards as if both were granted, so a test of dead lettering needs no project number and no SetIamPolicy calls. \"iam\" is production's rule (the default under productionExact, strict profile only): nothing is forwarded until both grants exist. Default: \"implicit\". Governed by productionExact; leave omitted to follow it.\n"
  "    // \"deadLetterAuthorization\": \"implicit\"\n"
  "   }\n"
  "  ,\n"
  "\n"
  "  // scheduler:\n"
  "  // No description in the schema. Default: no default.\n"
  "  \"scheduler\": {\n"
  "\n"
  "    // scheduler.clock:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"clock\": null\n"
  "\n"
  "    // scheduler.defaultTimeZone:\n"
  "    // IANA time zone of schedules that name none, and of calendar clock moves (clock:advance with duration, clock:set and clock:advanceTo with to) that send no timeZone. Unset, UTC. Default: no default.\n"
  "    // \"defaultTimeZone\": null\n"
  "\n"
  "    // scheduler.catchUp:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"catchUp\": null\n"
  "\n"
  "    // scheduler.maxCatchUpRuns:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"maxCatchUpRuns\": null\n"
  "\n"
  "    // scheduler.overlap:\n"
  "    // No description in the schema. Default: no default.\n"
  "    // \"overlap\": null\n"
  "   }\n"
  "  ,\n"
  "\n"
  "  // functions:\n"
  "  // No description in the schema. Default: no default.\n"
  "  \"functions\": {\n"
  "\n"
  "    // functions.authBlockingToken:\n"
  "    // The development default is emulated; productionExact selects production, which requires the strict profile. Production delivers a signed token and the Python runner verifies it using the SDK rules. Node functions receive the same production-shaped token but do not verify it, so they behave as before. Default: \"emulated\". Governed by productionExact; leave omitted to follow it.\n"
  "    // \"authBlockingToken\": \"emulated\"\n"
  "\n"
  "    // functions.taskNameReuse:\n"
  "    // How long a Cloud Tasks queue refuses a new task whose name belongs to a task that finished, was dropped or was deleted. The strict profile's development default is immediate (the name is free at once, so a test can enqueue the same id again); the emulator profile's default is retained. productionExact selects production, which requires the strict profile: the name is refused for up to 3600 seconds with 'existed too recently' (documented as about one hour; the refusal inside the window is recorded, the expiry was not observed). Both retained and production use completed-name history bounded across queues to 65536 names and 8 MiB of queue and task name text; oldest names are evicted when either limit is exceeded. An explicit value wins over productionExact. Default: \"immediate\". Governed by productionExact; leave omitted to follow it.\n"
  "    // \"taskNameReuse\": \"immediate\"\n"
  "\n"
  "    // functions.taskDispatchDeadlineSeconds:\n"
  "    // The dispatch deadline of a task that names none or sets it to 0s, in seconds (strict profile only; the emulator profile keeps the official emulator's deadline and refuses this key). The development default is 60; productionExact selects 600, which Cloud Tasks gave a task that named none in both recordings. An explicit value wins over productionExact. Default: 60. Governed by productionExact; leave omitted to follow it.\n"
  "    // \"taskDispatchDeadlineSeconds\": 60\n"
  "\n"
  "    // functions.taskRetryDefaults:\n"
  "    // The retry settings of a task queue function for each field it does not declare. emulated is the official emulator's (3 attempts); productionExact selects production, which requires the strict profile: 100 attempts, with a 0.1 second minimum backoff, a 3600 second maximum backoff and 16 doublings, which is what Cloud Tasks gave a function that declared no retry options (queue read-back, both recordings of 2026-11-11). A declared value is always kept. An explicit value wins over productionExact. Default: \"emulated\". Governed by productionExact; leave omitted to follow it.\n"
  "    // \"taskRetryDefaults\": \"emulated\"\n"
  "\n"
  "    // functions.taskRetryBackoff:\n"
  "    // The gap between the retries of a task that keeps failing. declared retries at the gaps the queue declares, as the official emulator does; productionExact selects production, which requires the strict profile: from the twelfth gap on the gaps grow past the declared maximum backoff, to 4 seconds (gaps 12 to 14), 8 seconds (15 and 16) and 10 seconds (17 on), as Cloud Tasks did for a queue with a 2 second maximum backoff in both recordings of 2026-11-11. How the growth depends on the declared maximum is not recorded, so production never retries sooner than the declared gap. An explicit value wins over productionExact. Default: \"declared\". Governed by productionExact; leave omitted to follow it.\n"
  "    // \"taskRetryBackoff\": \"declared\"\n"
  "\n"
  "    // functions.clock:\n"
  "    // No description in the schema. Default: no default.\n"
  "    \"clock\": {\n"
  "\n"
  "      // functions.clock.date:\n"
  "      // No description in the schema. Default: \"real\".\n"
  "      \"date\": \"real\"\n"
  "      ,\n"
  "\n"
  "      // functions.clock.timers:\n"
  "      // No description in the schema. Default: \"real\".\n"
  "      \"timers\": \"real\"\n"
  "      ,\n"
  "\n"
  "      // functions.clock.tasks:\n"
  "      // No description in the schema. Default: \"real\".\n"
  "      \"tasks\": \"real\"\n"
  "     }\n"
  "\n"
  "    // functions.manifest:\n"
  "    // Path of a canonical manifest JSON file (read from the working directory) that replaces what discovery reports as the served functions. One codebase only. The codebase is still loaded and must agree with it: Blocking Auth functions must match, and while App Check is active a callable cannot be listed as another trigger type, a callable and an onRequest function cannot be swapped, App Check options must equal the code's, and an HTTP function the code does not export is refused. Default: no default.\n"
  "    // \"manifest\": null\n"
  "\n"
  "    // functions.source:\n"
  "    // Functions codebase directory loaded by the runner (discovery). Default: no default.\n"
  "    // \"source\": null\n"
  "\n"
  "    // functions.runner:\n"
  "    // Runner command; default: node tools/runner-node/index.mjs Default: no default.\n"
  "    // \"runner\": null\n"
  "\n"
  "    // functions.maxGlobalConcurrency:\n"
  "    // Maximum concurrent HTTP, blocking Auth, background event and task invocations shared across functions. Default: 80.\n"
  "    // \"maxGlobalConcurrency\": 80\n"
  "\n"
  "    // functions.unservedTriggers:\n"
  "    // An exported trigger whose product fireemu does not serve: refuse discovery (default) or report each one and carry on. Default: no default.\n"
  "    // \"unservedTriggers\": null\n"
  "\n"
  "    // functions.isolation:\n"
  "    // Which processes serve a codebase. The development default is codebase; productionExact selects function. codebase: one runner process serves every function of the codebase (low startup cost; the functions share one module graph and one process environment, and FUNCTION_TARGET, FUNCTION_SIGNATURE_TYPE and K_SERVICE name the call that started last). function: one dedicated runner process per function, started with that function's identity and secrets in its environment, as a production instance serves one function. function: a dedicated runner starts on the first call, event or task of its function (Blocking Auth functions, and every function when --inspect-functions is given, start with the codebase). Written explicitly it is refused together with functions.runner or a fixed --inspect-functions port, and above 64 functions; selected only by productionExact it gives way to codebase for the first two. Measured on 10 to 22 functions: starting every runner costs about 120 MiB of resident memory and 0.1 s of start-up per function; a runner that starts on first use costs its cold start (about 1 s) on that first trigger instead. Default: \"codebase\". Governed by productionExact; leave omitted to follow it.\n"
  "    // \"isolation\": \"codebase\"\n"
  "   }\n"
  "  ,\n"
  "\n"
  "  // trace:\n"
  "  // No description in the schema. Default: no default.\n"
  "  \"trace\": {\n"
  "\n"
  "    // trace.enabled:\n"
  "    // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "    // \"enabled\": null\n"
  "\n"
  "    // trace.canonical:\n"
  "    // Currently has no effect. Default: no default. Accepted for forward compatibility; currently has no effect.\n"
  "    // \"canonical\": null\n"
  "   }\n"
  "}\n";

typedef struct {
  const char *profile, *firebase, *project, *bundle, *quota, *output;
  bool write;
  bool force, reference;
  int interaction;
} init_options;

static int error(int status, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  fputs("error: ", stderr);
  vfprintf(stderr, fmt, ap);
  fputc('\n', stderr);
  va_end(ap);
  return status;
}

static int io_error(const char *action, const char *path) {
  int code = errno;
  return error(1, "cannot %s %s: %s (os error %d)", action, path, strerror(code), code);
}

static int argument_error(const char *arg, bool profile) {
  fputs(profile ? "error: --profile \"" : "error: unknown init argument ", stderr);
  for (; *arg; arg++) {
    unsigned char c = *arg;
    uint32_t escape = femu_init_escape(c, profile);
    if (escape == 256U) fprintf(stderr, "\\u{%x}", c);
    else {
      if (escape) fputc('\\', stderr);
      fputc(escape ? (int)escape : c, stderr);
    }
  }
  fputs(profile ? "\" is not one of strict, emulator\n" : " (run `fireemu init --help` for the options)\n", stderr);
  return 2;
}

static int parse(init_options *o, int argc, char **argv) {
  for (int i = 2; i < argc; i++) {
    const char *arg = argv[i];
    const char **field = !strcmp(arg, "--profile") ? &o->profile :
                         !strcmp(arg, "--firebase-json") ? &o->firebase :
                         !strcmp(arg, "--from-project") ? &o->project :
                         !strcmp(arg, "--from-bundle") ? &o->bundle :
                         !strcmp(arg, "--quota-project") ? &o->quota :
                         !strcmp(arg, "--output") ? &o->output : NULL;
    if (field) {
      uint32_t action = femu_init_assignment(*field != NULL, true, i + 1 < argc);
      if (action == FEMU_INIT_DUPLICATE) return error(2, "%s may be supplied only once", arg);
      if (action == FEMU_INIT_MISSING) return error(2, "%s needs a value", arg);
      *field = argv[++i];
      if (field == &o->profile && !femu_init_profile(false, !**field, !strcmp(*field, "strict"), !strcmp(*field, "emulator")))
        return argument_error(*field, true);
    } else if (!strcmp(arg, "--write")) {
      if (o->write) return error(2, "--write may be supplied only once");
      o->write = true;
    } else if (!strcmp(arg, "--force") || !strcmp(arg, "--reference")) {
      bool *flag = !strcmp(arg, "--force") ? &o->force : &o->reference;
      if (femu_init_assignment(*flag, false, false) == FEMU_INIT_DUPLICATE) return error(2, "%s may be supplied only once", arg);
      *flag = true;
    } else if (!strcmp(arg, "--interactive") || !strcmp(arg, "--yes") || !strcmp(arg, "--no-interactive")) {
      if (o->interaction) return error(2, "use only one of --interactive, --yes, --no-interactive");
      o->interaction = !strcmp(arg, "--interactive") ? 1 : -1;
    } else {
      return argument_error(arg, false);
    }
  }
  if (!femu_init_import_options(o->project != NULL, o->bundle != NULL, o->quota != NULL, o->write, o->output != NULL, o->reference || o->interaction > 0))
    return error(2, "use --from-project [--quota-project ID] or --from-bundle with at most one of --write and --output");
  return 0;
}

static bool regular(const char *path) {
  struct stat st;
  return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

static char *prompt(const char *label, char **line, size_t *cap) {
  if (fputs(label, stdout) < 0 || fflush(stdout)) {
    io_error("write", "wizard output");
    return NULL;
  }
  if (getline(line, cap, stdin) < 0) {
    if (feof(stdin)) return "";
    io_error("read", "wizard input");
    return NULL;
  }
  char *s = *line;
  return s + femu_cli_trim_in_place((uint8_t *)s, strlen(s));
}

static int wizard(init_options *o, char **line, char **path) {
  const char *detected = regular("firebase.json") ? "firebase.json" : NULL;
  bool terminals = !o->interaction && isatty(0) && isatty(1);
  if (!femu_init_interactive(o->interaction, terminals)) {
    if (!o->firebase) o->firebase = detected;
    return 0;
  }
  size_t cap = 0;
  if (!o->profile) {
    puts("Profiles:\n  strict (recommended): behaves like production Firebase, including index and limit checks. Use it when migrating from the official emulator too.\n  emulator: reproduces the pinned official emulator behavior, including its limitations. Only for checking alignment with the official emulator; not needed when migrating.");
    while (!o->profile) {
      char *s = prompt("Profile [strict]: ", line, &cap);
      if (!s) return 1;
      uint32_t choice = femu_init_profile(true, !*s, !strcmp(s, "strict"), !strcmp(s, "emulator"));
      if (choice == FEMU_INIT_STRICT) o->profile = "strict";
      else if (choice == FEMU_INIT_EMULATOR) o->profile = "emulator";
      else puts("Enter strict or emulator.");
    }
  }
  if (!o->firebase) {
    puts("A Firebase configuration is loaded again on every fireemu start, so rules, indexes, Functions, and emulator ports stay current. Enter none to create no reference.");
    char *s = prompt(detected ? "Firebase configuration [firebase.json]: " : "Firebase configuration [none]: ", line, &cap);
    if (!s) return 1;
    if (!*s) o->firebase = detected;
    else if (strcmp(s, "none")) {
      *path = strdup(s);
      if (!*path) return error(1, "out of memory");
      o->firebase = *path;
    }
  }
  char *s = prompt("Create fireemu.toml? [Y/n] ", line, &cap);
  if (!s) return 1;
  uint32_t answer = femu_init_confirmation(!strcasecmp(s, "n") || !strcasecmp(s, "no"), *s != 0,
                                           !strcasecmp(s, "yes") || !strcasecmp(s, "y"));
  if (answer == FEMU_INIT_CANCEL) return error(1, "initialization cancelled");
  if (answer == FEMU_INIT_BAD_ANSWER) return error(1, "confirmation must be yes or no");
  return 0;
}

static int validate_document(const char *path, const char *buf, size_t size, femu_arena_t *arena) {
  femu_json_val_t root;
  size_t pos = 0;
  femu_json_parse_opts_t opts = {127U, false};
  if (!femu_utf8_validate((const uint8_t *)buf, size))
    return error(1, "cannot read %s: stream did not contain valid UTF-8", path);
  femu_json_err_t err = femu_json_parse_ex(femu_slice_from_bytes((const uint8_t *)buf, size), arena, opts, &root, &pos);
  if (err == FEMU_JSON_ERR_OOM) return error(1, "out of memory");
  if (err != FEMU_JSON_OK) {
    if (pos > size) pos = size;
    _Static_assert(FEMU_JSON_ERR_TRAILING_BYTES == 5 && FEMU_JSON_ERR_BAD_ESCAPE == 7 &&
                   FEMU_JSON_ERR_MAX_DEPTH == 12 && FEMU_JSON_ERR_NUMBER_RANGE == 11, "CLI parse error mapping");
    const uint8_t *bytes = (const uint8_t *)buf;
    size_t prev = femu_fs_trim_end(bytes, 0, pos);
    uint8_t before = prev ? bytes[prev - 1] : 0;
    uint8_t at = pos < size ? bytes[pos] : 0;
    uint32_t which = femu_init_parse_reason(err, before, at, pos == size);
    static const char *const reasons[] = {
      "expected value", "EOF while parsing a value", "trailing characters", "invalid escape", "recursion limit exceeded",
      "number out of range", "key must be a string", "EOF while parsing an object", "trailing comma", "expected ident"
    };
    if (which == FEMU_INIT_IDENTIFIER) {
      const char *word = at == 'n' ? "null" : at == 'f' ? "false" : "true";
      pos = femu_init_ident_end(bytes, size, pos, (const uint8_t *)word, strlen(word));
      if (pos == size) which = FEMU_INIT_EOF_VALUE;
    }
    size_t line = 1U + femu_gson_newlines(bytes, 0, pos);
    size_t column = pos - femu_gson_line_start(bytes, 0, pos);
    return error(1, "%s does not parse: %s at line %zu column %zu", path, reasons[which], line, column + (pos < size));
  }
  if (root.kind != FEMU_JSON_OBJECT) return error(1, "%s: firebase.json must be an object", path);
  if (femu_json_object_get(&root, femu_slice_from_cstr("schemaVersion")))
    return error(1, "%s: this is a fireemu canonical configuration (it has schemaVersion), not a firebase.json; pass it with --config", path);
  static const char *keys[] = {"firebaseJson","profile","productionExact","bind","projects","limits","rules","appCheck","events","eventarc","scheduler","trace","daemon",NULL};
  static const char *auth_keys[] = {"enabled","apiKeys","requireClientApiKey","projectIssuer","idTokenSigning","customTokenSigners","allowUnsignedCustomTokens","allowUnsignedIdTokens","allowCrossProjectIdTokens","idpSigners","idpAssertions","totp","mfa","authorizedDomains","multiTenant","tenants","tenantIdFormat","secretMaterialization","forwardInboundCredentials","improvedEmailPrivacy","logActionCodes","passwordPolicy","passwordPolicyOverrides","signIn","client","configOverrides","blockingFunctions","quota","quotaSimulation",NULL};
  for (int auth = 0; auth <= 1; auth++) {
    const femu_json_val_t *obj = auth ? femu_json_object_get(&root, femu_slice_from_cstr("auth")) : &root;
    for (const char **key = auth ? auth_keys : keys; *key; key++)
      if (femu_json_object_get(obj, femu_slice_from_cstr(*key)))
        return error(1, "%s: %s%s requires a fireemu canonical configuration; add \"schemaVersion\": 1 and pass it with --config", path, auth ? "auth." : "", *key);
  }
  return 0;
}

static int validate(const char *path) {
  FILE *in = fopen(path, "rb");
  if (!in) return io_error("read", path);
  char *buf = NULL;
  size_t size = 0, cap = 0;
  int rc;
  for (;;) {
    if (size == cap) {
      size_t next = femu_init_grow(cap, SIZE_MAX);
      char *grown = next ? realloc(buf, next) : NULL;
      if (!grown) { rc = error(1, "out of memory"); break; }
      buf = grown;
      cap = next;
    }
    size += fread(buf + size, 1, cap - size, in);
    if (ferror(in)) { rc = io_error("read", path); break; }
    if (!feof(in)) continue;
    femu_arena_t arena;
    if (!femu_arena_init(&arena, 65536U)) { rc = error(1, "out of memory"); break; }
    uint8_t state = femu_fbj_mask((uint8_t *)buf, size);
    rc = state >= 4 && state <= 6 ? error(1, "unterminated comment in %s", path) : validate_document(path, buf, size, &arena);
    femu_arena_destroy(&arena);
    break;
  }
  free(buf);
  fclose(in);
  return rc;
}

static char *quoted_path(const char *s) {
  size_t n = strlen(s);
  size_t cap = (size_t)femu_init_quote_capacity(n, SIZE_MAX);
  if (!cap) return NULL;
  char *out = malloc(cap);
  if (!out) return NULL;
  if (strpbrk(s, "\"\\") && femu_init_literal_allowed((const uint8_t *)s, n)) {
    snprintf(out, cap, "'%s'", s);
    return out;
  }
  char *p = out;
  *p++ = '"';
  for (; *s; s++) {
    unsigned char c = *s;
    uint32_t escape = femu_init_escape(c, true);
    if (escape == 256U) p += sprintf(p, "\\u%04X", c);
    else if (escape) {
      *p++ = '\\';
      *p++ = (char)escape;
    } else *p++ = c;
  }
  *p++ = '"';
  *p = 0;
  return out;
}

static int exists_error(const char *path, const char *quoted, bool partial) {
  if (partial) return error(1, "partial import prevents overwriting existing file %s, even with --force", path);
  if (!quoted) return error(1, "cannot create %s: already exists", path);
  return error(1, "cannot create %s: already exists; to link it without overwriting custom settings, set top-level `firebaseJson = %s` before any [table] header (or replace an existing `firebaseJson` entry) in %s and verify with `fireemu up --plan` (or pass --force to overwrite)", path, quoted, path);
}

static int check(const char *path, bool force, const char *quoted, bool partial, mode_t *mode) {
  struct stat st;
  if (lstat(path, &st)) return errno == ENOENT ? 0 : io_error("inspect", path);
  uint32_t target = femu_init_target(force, S_ISLNK(st.st_mode), S_ISREG(st.st_mode));
  if (target == FEMU_INIT_EXISTS) return exists_error(path, quoted, partial);
  if (target == FEMU_INIT_LINK) return error(1, "%s is a symbolic link and will not be replaced", path);
  if (target == FEMU_INIT_NOT_FILE) return error(1, "%s is not a regular file", path);
  if (mode) *mode = st.st_mode & 07777;
  return 0;
}

/* Publish a completed sibling with link for exclusive creation or rename for replacement. */
static int publish(const char *path, const char *data, bool force, const char *quoted, bool partial) {
  if (partial) force = false;
  mode_t mode = (mode_t)-1;
  if (check(path, force, quoted, partial, &mode)) return 1;
  static unsigned sequence;
  const char *slash = strrchr(path, '/');
#ifdef _WIN32
  const char *backslash = strrchr(path, '\\');
  if (backslash && (!slash || backslash > slash)) slash = backslash;
#endif
  const char *name = slash ? slash + 1 : path;
  size_t cap = femu_cli_reserve_size(strlen(path), 96U, SIZE_MAX);
  char *tmp = cap ? malloc(cap) : NULL;
  if (!tmp) return error(1, "out of memory");
  size_t dir = (size_t)(name - path);
  memcpy(tmp, path, dir);
  snprintf(tmp + dir, cap - dir, ".fireemu.%ld.%u.tmp", (long)getpid(), sequence++);
  int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0666);
  if (fd < 0) { int failure = io_error("create", tmp); free(tmp); return failure; }
  int rc = 0;
  size_t left = strlen(data);
  while (left) {
    ssize_t n = write(fd, data, left);
    uint32_t action = femu_cli_write_action(n, n < 0 && errno == EINTR);
    if (action == FEMU_CLI_RETRY) continue;
    if (action == FEMU_CLI_WRITE_ERROR) { rc = io_error("write", tmp); break; }
    left -= (size_t)n;
    data += n;
  }
  if (!rc && mode != (mode_t)-1 && fchmod(fd, mode)) rc = io_error("preserve permissions on", tmp);
  if (!rc && fsync(fd)) rc = io_error("sync", tmp);
  if (close(fd) && !rc) rc = io_error("write", tmp);
  uint32_t operation = femu_init_publication(rc != 0, force);
  if (operation == FEMU_INIT_RENAME && rename(tmp, path)) rc = io_error("replace", path);
  if (operation == FEMU_INIT_EXCLUSIVE && link(tmp, path))
    rc = errno == EEXIST ? exists_error(path, quoted, partial) : io_error("create", path);
  if ((rc || operation == FEMU_INIT_EXCLUSIVE) && unlink(tmp)) rc = io_error("remove", tmp);
  free(tmp);
  return rc;
}

static char *join(const char *cwd, const char *name) {
  if (femu_init_absolute(name[0], name[0] ? name[1] : 0, name[0] && name[1] ? name[2] : 0))
    return strdup(name);
  size_t size = femu_cli_join_capacity(strlen(cwd), strlen(name), SIZE_MAX);
  if (!size) return NULL;
  char *path = malloc(size);
  size_t n = strlen(cwd);
#ifdef _WIN32
  const char *seps = "/\\";
#else
  const char *seps = "/";
#endif
  if (path) snprintf(path, size, "%s%s%s", cwd, n && strchr(seps, cwd[n - 1]) ? "" : "/", name);
  return path;
}

static int suggest(const init_options *o) {
  if (o->output) {
    const char *suffix = strrchr(o->output, '.');
    if (!suffix || strcmp(suffix, ".toml")) return error(2, "--output must end with .toml");
  }
  char *quoted = NULL;
  if ((o->output && !femu_gcp_text((const uint8_t *)o->output, strlen(o->output))) ||
      (o->firebase && !femu_gcp_text((const uint8_t *)o->firebase, strlen(o->firebase))))
    return error(1, "invalid control character or UTF-8 in path");
  const char *target = o->write ? "fireemu.toml" : o->output;
#ifdef _WIN32
  const char *seps = "/\\";
#else
  const char *seps = "/";
#endif
  if (target) {
    const char *base = target;
    for (const char *sep; (sep = strpbrk(base, seps)); ) base = sep + 1;
    if (!strcmp(base, "fireemu.toml")) {
      char *json = strdup(target);
      if (!json) return error(1, "out of memory");
      memcpy(json + (base - target), "fireemu.json", sizeof "fireemu.json");
      struct stat st;
      int rc = 0;
      if (!lstat(json, &st))
        rc = error(1, "fireemu.json already exists; keep using it or remove it before creating fireemu.toml");
      else if (errno != ENOENT) rc = io_error("inspect", json);
      free(json);
      if (rc) return rc;
    }
  }
  if (o->firebase) {
    if (validate(o->firebase)) return 1;
    /* A relative firebaseJson is resolved beside the target, not beside the invoking shell. */
    char *absolute = o->output && strpbrk(o->output, seps) ? realpath(o->firebase, NULL) : NULL;
    if (absolute && !femu_gcp_text((const uint8_t *)absolute, strlen(absolute))) {
      free(absolute);
      return error(1, "invalid resolved firebase.json path");
    }
    quoted = quoted_path(absolute ? absolute : o->firebase);
    free(absolute);
    if (!quoted) return error(1, "out of memory");
  }
  bool partial = false;
  char *document = femu_cli_gcp_import(o->project, o->bundle, o->quota, o->profile ? o->profile : "strict", quoted, o->firebase ? o->firebase : o->output, &partial);
  int rc = 1;
  if (document && (o->write || o->output)) {
    char *cwd = getcwd(NULL, 0);
    char *dest = cwd ? join(cwd, o->output ? o->output : "fireemu.toml") : NULL;
    if (dest && femu_gcp_text((const uint8_t *)dest, strlen(dest))) rc = publish(dest, document, o->force, quoted, partial);
    else error(1, "cannot resolve destination");
    free(dest);
    free(cwd);
  } else if (document) {
    rc = fputs(document, stdout) == EOF || fflush(stdout) ? io_error("write", "stdout") : 0;
  }
  free(document);
  free(quoted);
  return rc;
}

int femu_cli_init(int argc, char **argv) {
  femu_init_warnings_t warnings = {0};
  init_options o = {0};
  int rc = parse(&o, argc, argv);
  if (rc) return rc;
  if (o.project || o.bundle) return suggest(&o);
  char *cwd = getcwd(NULL, 0);
  if (!cwd) return io_error("resolve", "the working directory");
  bool json = regular("fireemu.json");
  bool only = femu_init_reference_only(o.reference, o.profile != NULL, o.firebase != NULL, regular("fireemu.toml"), json);
  char *dest = join(cwd, "fireemu.toml");
  char *ref = join(cwd, json ? "fireemu.reference.jsonc" : "fireemu.reference.toml");
  char *line = NULL, *answer = NULL, *source = NULL, *quoted = NULL, *document = NULL;
  struct stat st;
  rc = 1;
  if (!dest || !ref) goto oom;
  if (!only) {
    if (!lstat("fireemu.json", &st)) {
      error(1, "fireemu.json already exists; keep using it or remove it before creating fireemu.toml");
      goto done;
    }
    if (errno != ENOENT) { io_error("inspect", "fireemu.json"); goto done; }
    if (wizard(&o, &line, &answer)) goto done;
    bool non_loopback_only = false;
    if (o.firebase) {
      source = join(cwd, o.firebase);
      if (!source) goto oom;
      if (validate(source)) goto done;
      femu_firebase_json_t fb_strict, fb_relaxed;
      char fb_err[512] = {0};
      bool strict_ok = femu_firebase_json_load_network(source, false, &fb_strict, NULL, NULL, fb_err, sizeof(fb_err));
      if (strict_ok) {
        free(fb_strict.databases);
        char *plan[] = {argv[0], "up", "--plan", "--firebase-json", source, NULL};
        if (femu_cli_exec(5, plan, true, &warnings)) goto done;
      } else {
        char relaxed_err[512] = {0};
        if (femu_firebase_json_load_network(source, true, &fb_relaxed, NULL, NULL, relaxed_err, sizeof(relaxed_err))) {
          free(fb_relaxed.databases);
          non_loopback_only = true;
        } else {
          char *plan[] = {argv[0], "up", "--plan", "--firebase-json", source, NULL};
          if (femu_cli_exec(5, plan, true, &warnings)) goto done;
        }
      }
      quoted = quoted_path(o.firebase);
      if (!quoted) goto oom;
    }
    if (check(dest, o.force, quoted, false, NULL) || (o.reference && check(ref, o.force, NULL, false, NULL))) goto done;
    size_t size = femu_cli_reserve_size(quoted ? strlen(quoted) : 0U, 512U + sizeof(FEMU_SCHEMA_REF), SIZE_MAX);
    if (!size) goto oom;
    document = malloc(size);
    if (!document) goto oom;
    snprintf(document, size, "#:schema " FEMU_INIT_SCHEMA_URL "\nschemaVersion = 1\nprofile = \"%s\"\n%s%s%sfirestore.apiMode = \"native\"\nfirestore.edition = \"standard\"\n",
             o.profile ? o.profile : "strict", quoted ? "firebaseJson = " : "", quoted ? quoted : "", quoted ? "\n" : "");
    if (publish(dest, document, o.force, quoted, false)) goto done;
    if (o.reference) {
      if (publish(ref, json ? reference_jsonc : reference_toml, o.force, NULL, false)) goto done;
      printf("created %s\n", ref);
    }
    printf("created %s\n", dest);
    if (non_loopback_only) {
      puts("note: firebase.json sets a non-loopback emulator host (such as 0.0.0.0); fireemu keeps loopback-only binding by default");
      printf("next: set network.allowNonLoopbackHosts = true in %s (to expose emulators) or change emulators.*.host in %s to 127.0.0.1, then run fireemu up --plan\n",
             json ? "fireemu.json" : "fireemu.toml", o.firebase);
      rc = 0;
      goto done;
    }
  } else if (o.reference) {
    if (publish(ref, json ? reference_jsonc : reference_toml, o.force, NULL, false)) goto done;
    printf("created %s\n", ref);
  }
  char *plan[] = {argv[0], "up", "--plan", NULL};
  if (femu_cli_exec(3, plan, true, &warnings)) goto done;
  if (warnings.missing_entry) puts("next: run npm run build in the Functions source directory, then run fireemu up --plan");
  if (warnings.missing_indexes) puts("next: create the missing index files, then run fireemu up --plan");
  if (warnings.missing_entry || warnings.missing_indexes) {
    rc = 0;
    goto done;
  }
  puts("ok configuration: up --plan passed");
  printf("next: fireemu up (%s in this directory is loaded automatically)\n", json ? "fireemu.json" : "fireemu.toml");
  rc = 0;
  goto done;
oom:
  rc = error(1, "out of memory");
done:
  free(document);
  free(quoted);
  free(source);
  free(answer);
  free(line);
  free(ref);
  free(dest);
  free(cwd);
  return rc;
}
