#include "femu_config_show.h"
#include "femu_config_show_filter.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_appcheck.h"
#include "femu_config.h"
#include "femu_config_port_source.h"
#include "femu_firebase_json.h"
#include "femu_firestore_admin.h"
#include "femu_product_registry.h"
#include "femu_ps_rest_json.h"
#include "femu_re2.h"
#include "femu_services_internal.h"
#include "femu_storage_config.h"

static const char kEnabledDescription[] =
    "true serves App Check with the registered apps and turns on the appCheck.services modes; false written in an "
    "appCheck block turns App Check off. Unset, the strict profile's development default still serves the exchange "
    "and callable enforcement (see debugTokens), so this key alone does not say what is served: fireemu config show "
    "prints the state in effect per surface next to it.";

static const char kEnabledNote[] =
    "appCheck.enabled = true serves App Check with the registered apps and turns on the appCheck.services modes; "
    "false written in an appCheck block turns App Check off. Unset, the strict profile's development default "
    "(appCheck.debugTokens \"any\", when there is no appCheck block) still serves the exchange and callable "
    "enforcement while every appCheck.services mode stays off. \"effective\" shows what this configuration serves for "
    "the selected products (every product, or config show --only).";

static const char kDebugDescription[] =
    "Which debug tokens the exchange accepts. The strict profile's development default is \"any\" when there is no "
    "appCheck block: any well-formed UUIDv4 debug token exchanges for any app with a standard app ID, which is "
    "registered on first use, so an enforceAppCheck callable works without registering apps or computing digests (a "
    "missing or malformed token is still refused). \"registered\" is production's rule, where only apps from apps[] "
    "with a registered digest exchange; it is the default under productionExact, under the emulator profile, and in "
    "any appCheck block that does not set this key.";

static const char kStorageDescription[] =
    "How server-side Cloud Storage JSON API traffic (the Admin SDK, gcloud) passes appCheck.services.storage "
    "\"enforced\". \"loopback\" admits a /storage/v1, /upload/storage/v1 or /download/storage/v1 request from a "
    "loopback peer that addresses a loopback Host (a DNS-rebound name is refused) and carries no browser evidence "
    "(no Origin, Sec-Fetch-Site, Sec-Fetch-Dest, Referer or Cookie header) and no \"Authorization: Firebase <token>\" "
    "client credential, a resumable upload continuation included; fireemu exec then exports the plain "
    "STORAGE_EMULATOR_HOST=http://host:port. Production does not apply App Check to the Admin SDK, which "
    "authenticates with a service account over OAuth, so this is production's behaviour, and productionExact does "
    "not change it. \"capability\" admits only the per-run capability fireemu exec carries as userinfo in "
    "STORAGE_EMULATOR_HOST (http://fireemu:<capability>@host:port), which @google-cloud/storage 8.1 and later "
    "(firebase-admin 14.4 and later) refuse, and which a resumable continuation URL does not carry. The Firebase "
    "Storage API (/v0, the client SDKs) always needs an App Check token under enforcement.";

/* Descriptions from the Rust config schema for the fields this command renders. */
static const struct { const char *key; const char *description; } kPriorityMetadata[] = {
    {"firebaseJson", "Firebase project configuration loaded relative to this canonical file."},
    {"auth.mfa.state", "The project's multi-factor state. Under the strict profile it is ENABLED when auth.mfa is absent (a development default), and unset under productionExact; a declared auth.mfa decides."},
    {"auth.improvedEmailPrivacy",
     "Email enumeration protection, as production enables it for every new project: wrong-password and unknown-address sign-ins answer INVALID_LOGIN_CREDENTIALS and a password reset for an unknown address is acknowledged. Defaults to true under the strict profile and to false, the official Auth emulator's default, under the emulator profile; false gives the official Auth emulator's EMAIL_NOT_FOUND and INVALID_PASSWORD answers."},
    {"daemon.clock",
     "How the virtual clock moves. realtime runs it with real time from its start; clock:advance, clock:advanceTo and clock:set add an offset on top. frozen keeps it still until it is moved. Unset, the clock follows real time from the start time of the daemon, and a pinned daemon.clockStart (a reproducible run, which a virtual functions.clock also needs) keeps it still. This is the mode the daemon starts in: clock:freeze and clock:resume switch it while the daemon runs."},
    {"daemon.databasePort",
     "Port of the Realtime Database emulator, the same setting as emulators.database.port in firebase.json and --database-port. Setting it starts the emulator; the official default port is 9000."},
    {"database.defaultAccess",
     "What a database instance without a rules file allows; an instance with one follows its rules. \"open\" (development default, as the official emulator): every request. \"locked\" (productionExact; strict profile only): only the emulator's owner credential (Authorization: Bearer owner), as a new production database in locked mode admits only administrators."},
    {"firestore.databaseCreateTime",
     "When the daemon's databases were created: the createTime they report and the instant before which a read_time is refused with INVALID_ARGUMENT. Defaults to the daemon's start; a run compared with a production database names that database's createTime. It must not be after the clock start."},
    {"firestore.deletedDatabaseIdCooldownSeconds",
     "How long the id of a deleted database stays unavailable to databases.create. Production's is 300 seconds; a comparison run may shorten it, because how long a transitional state lasts is not compared (FS-CONFIG-LIFECYCLE scope decision C10)."},
    {"firestore.missingIndexes",
     "What the strict profile does with a query whose composite index is not defined. refuse (the default under the strict profile, as in production): production's FAILED_PRECONDITION with its console link to the index. report (an explicit opt-out for a project that wants the query to run): run the query as if the index existed, but only where production would refuse it (a query production serves by merging indexes is not reported), and print once per database and index production's refusal text, with the console link, and the firestore.indexes.json entry (an index an Admin create is still building, or one that was deleted, also runs, and is reported in production's wording for that state); the query's answer carries the FS_MISSING_INDEX_REPORTED warning. productionExact does not move this key. The emulator profile always runs the query, as the official emulator checks no composite index, and refuse requires the strict profile."},
    {"functions.manifest", "Path of a canonical manifest JSON file (read from the working directory) that replaces what discovery reports as the served functions. One codebase only. The codebase is still loaded and must agree with it: Blocking Auth functions must match, and while App Check is active a callable cannot be listed as another trigger type, a callable and an onRequest function cannot be swapped, App Check options must equal the code's, and an HTTP function the code does not export is refused."},
    {"functions.runner", "Runner command; default: node tools/runner-node/index.mjs"},
    {"functions.source", "Functions codebase directory loaded by the runner (discovery)."},
    {"functions.taskDispatchDeadlineSeconds",
     "The dispatch deadline of a task that names none or sets it to 0s, in seconds (strict profile only; the emulator profile keeps the official emulator's deadline and refuses this key). The development default is 60; productionExact selects 600, which Cloud Tasks gave a task that named none in both recordings. An explicit value wins over productionExact."},
    {"functions.taskNameReuse",
     "How long a Cloud Tasks queue refuses a new task whose name belongs to a task that finished, was dropped or was deleted. The strict profile's development default is immediate (the name is free at once, so a test can enqueue the same id again); the emulator profile's default is retained. productionExact selects production, which requires the strict profile: the name is refused for up to 3600 seconds with 'existed too recently' (documented as about one hour; the refusal inside the window is recorded, the expiry was not observed). Both retained and production use completed-name history bounded across queues to 65536 names and 8 MiB of queue and task name text; oldest names are evicted when either limit is exceeded. An explicit value wins over productionExact."},
    {"productionExact",
     "fireemu is run mostly by tests in CI and on a developer's machine, so where production needs setup a test should not have to do (signed tokens, signing keys, Admin API calls), the default is the development behaviour, in both profiles. true restores production's behaviour for every such default; an explicit key still decides over it. Requires the strict profile. docs/compatibility-contract.md (\"Development defaults\") lists the keys it moves."},
    {"profile",
     "Compatibility profile (spec/compatibility/contract.json). strict is recommended, including when migrating from the official emulator; emulator is only for checking alignment with the pinned official emulator and is not needed for a migration. strict behaves like production Firebase where the official emulators do not (composite index validation with production's rules, Standard query limits, ID-token verification); emulator reproduces the pinned official emulators, including their documented limitations. The profile decides the index validation and the ID-token semantics of the Security Rules surfaces and sets the default of firestore.enforceLimits; an explicit enforceLimits wins over it."},
    {"projects.unknownProjects",
     "Under the strict profile, refuse a request naming a project other than the daemon's with production's 403 PERMISSION_DENIED (CONSUMER_INVALID) instead of serving it in its own session (scope decision C11 of FS-CONFIG-LIFECYCLE)."},
    {"pubsub.pushMinimumRedeliveryIntervalMillis",
     "Minimum interval kept between two push deliveries of the same message while the subscription has no retry policy. The default 0 follows production, which redelivers as soon as possible without a retry policy; a non-zero interval is an opt-in emulator protection against re-requesting a failing push endpoint with no interval at all. A retry policy always decides its own backoff."},
    {"storage.buckets",
     "Cloud Storage buckets the project owns besides its two default ones (<project>.appspot.com and "
     "<project>.firebasestorage.app). Under strict, storage.undeclaredBuckets controls an undeclared bucket: "
     "warn (the default) creates it on first write and reports it once on standard error, create does so "
     "silently, and refuse (selected by productionExact unless overridden) answers 404 without creating it. "
     "Declare a bucket here to avoid the note or refusal. A bucket named by firebase.json storage targets, by a "
     "deployed Storage trigger, or holding imported data exists without being listed. A name listed twice "
     "counts once. Each name must be one Cloud Storage accepts (3 to 222 lowercase letters, digits, '-', '_' "
     "and '.', starting and ending with a letter or digit). The emulator profile creates a bucket on first use "
     "without a note and ignores this key."},
    {"storage.defaultBucket",
     "Which of the project's two default buckets exist under strict. A production project has one: "
     "<project>.firebasestorage.app when Storage was set up after 2024-10-30, <project>.appspot.com before. A "
     "local run cannot know which, so both exist by default. Name the one your project has: the other name then "
     "counts as an undeclared bucket, so the bucket resource answers 404 until it exists; "
     "storage.undeclaredBuckets decides whether the first write creates it with a note (warn), silently "
     "(create), or is refused (refuse, selected by productionExact unless overridden). Production answers 404 "
     "for the name your project does not have. The emulator profile ignores this key."},
    {"storage.undeclaredBuckets",
     "What an object operation on a bucket nothing declared does. Cloud Storage answers 404 for a bucket nobody created, so a typo in a bucket name passes every local test and fails in production. \"warn\" (the strict profile's default) serves the first write, creates the bucket and prints one note per bucket on standard error. \"create\" does the same silently, as the official emulator does (the emulator profile's only mode and default). productionExact selects \"refuse\" unless the key is explicit. \"refuse\" (strict only) answers 404 \"The specified bucket does not exist.\" to every operation on a bucket that does not exist, writes included, and creates nothing; a bucket exists when it is a default bucket, listed in storage.buckets or storage.publicBuckets, a firebase.json storage target, named by a deployed Storage trigger, or holds imported data. The 404 body of the JSON API is the one production gives for the bucket resource; the XML and Firebase API bodies follow Cloud Storage's documented shapes and have not been observed."},
    {"auth.apiKeys",
     "The default project's Web API keys. When present, a client request with any other key is refused with production's 400 API_KEY_INVALID before the service reads it; when absent, any key is accepted, as by the official emulator."},
    {"auth.allowUnsignedCustomTokens",
     "Accept well-formed unsigned custom JWTs from the Admin SDK in emulator mode, in both strict and emulator profiles, even when customTokenSigners is configured. Defaults to true, and to false under productionExact. Set false to require signed custom tokens verified by customTokenSigners. Strict claim validation still applies. In the emulator profile, false also disables JSON fake custom tokens. This setting does not affect ID tokens or other credentials; see allowUnsignedIdTokens."},
    {"auth.allowUnsignedIdTokens",
     "Allow unsigned mock ID token fallback after normal verification fails on Firestore, Storage and Realtime Database Security Rules surfaces. Defaults to true in both profiles, and to false under productionExact; an explicit value wins. Under strict the fallback accepts only the createMockUserToken shape: exactly three JWT segments, header bytes {\"alg\":\"none\",\"type\":\"JWT\"}, an empty signature, a subject and the routed project as audience; exp is not checked by the fallback. Under emulator the fallback accepts any unsigned token with the required claims. false disables only this fallback: fireemu-issued unsigned ID tokens (header typ, not type) that pass normal verification remain accepted. Changing only an issued token's header to the SDK shape can still pass normal verification. For a refusal test, use the SDK helper's default iat 0 / exp 3600, or that exact shape and those times, with a clock after expiry including Firestore's 30-second allowance. Set auth.idTokenSigning to session-rsa to refuse all unsigned ID tokens. Callable Functions, Identity Toolkit and App Check are not affected."},
    {"pubsub.authentication.localBearerToken",
     "A local fixture credential: under the strict profile the Pub/Sub endpoint then accepts only one Authorization header exactly equal to \"Bearer <token>\". The emulator profile ignores it. Never reuse a production credential."},
    {"pubsub.deadLetterAuthorization",
     "Whether strict dead-letter forwarding needs production's grants: the Pub/Sub service agent (service-<projectNumber>@gcp-sa-pubsub.iam.gserviceaccount.com) as roles/pubsub.subscriber on the source subscription and roles/pubsub.publisher on the dead-letter topic. The development default \"implicit\" forwards as if both were granted, so a test of dead lettering needs no project number and no SetIamPolicy calls. \"iam\" is production's rule (the default under productionExact, strict profile only): nothing is forwarded until both grants exist."},
    {"storage.bufferedBodyBudgetBytes",
     "Process-wide budget for concurrently buffered Storage request bodies, in bytes. Defaults to 1073741824."},
    {"storage.spillObjectBytes",
     "Committed Storage objects of at least this many bytes keep their bytes in temporary files under the daemon's "
     "temp root instead of memory. Unset, every object stays in memory, as production has no such setting. Reads, "
     "digests, generations and limits are unchanged; a failed spill write answers 503 with Retry-After: 1. "
     "A resumable upload session keeps its received bytes in a temporary file once they reach that size."},
    {"storage.maxObjectBytes",
     "Maximum bytes in one Storage object. Defaults to 268435456; the request body limit is this value plus 4194304 bytes."},
    {"storage.maxStoredBytes",
     "The object data the Storage emulator retains, in bytes, a local bound production does not have. Unset, nothing is bounded. A write that would grow the total past it (upload, resumable finalize, copy) is refused with 402 and the message storage.maxStoredBytes limit exceeded, and changes nothing; a resumable session stays open. Each object counts its bytes once (a copy counts again). Import and snapshot restore are not checked against it; an import above it starts with a warning."},
    {"daemon.hubPort",
     "Port of the Emulator Hub, the same setting as emulators.hub.port in firebase.json and --hub-port. The default is the official 4400, best effort: a busy default disables discovery, a busy explicit port is an error. 0 turns the hub off."},
    {"daemon.uiPort",
     "Port of the web UI, the same setting as emulators.ui.port in firebase.json and --ui-port. The default is the official 4000, best effort: a busy default disables the UI, a busy explicit port is an error. 0 turns the UI off."},
};

static const char *show_description(const char *key) {
  for (size_t i = 0U; i < sizeof(kPriorityMetadata) / sizeof(kPriorityMetadata[0]); i++) {
    if (strcmp(kPriorityMetadata[i].key, key) == 0) return kPriorityMetadata[i].description;
  }
  return "";
}

static const char *const kServices[] = {"auth", "firestore", "storage"};

static const femu_json_val_t *show_member(const femu_json_val_t *value, const char *key) {
  return femu_json_object_get(value, femu_slice_from_cstr(key));
}

static const char *show_source(const femu_json_val_t *object, const char *key) {
  return show_member(object, key) != NULL ? "explicit" : "default";
}

static void show_string(femu_sbuf_t *out, const char *text) {
  (void)femu_sbuf_put_json_str(out, femu_slice_from_cstr(text));
}

static void show_origin_row(femu_sbuf_t *out, const char *path, const char *key, const char *description,
                            const char *source, const char *origin) {
  (void)femu_sbuf_puts(out, "{\"key\":");
  show_string(out, key);
  (void)femu_sbuf_puts(out, ",\"description\":");
  show_string(out, description);
  (void)femu_sbuf_puts(out, ",\"source\":");
  show_string(out, source);
  if (strcmp(source, "explicit") == 0) {
    (void)femu_sbuf_puts(out, ",\"file\":");
    show_string(out, path);
    (void)femu_sbuf_puts(out, ",\"originKey\":");
    show_string(out, origin);
  }
  (void)femu_sbuf_puts(out, ",\"value\":");
}

static void show_row(femu_sbuf_t *out, const char *path, const char *key, const char *description, const char *source) {
  show_origin_row(out, path, key, description, source, key);
}

static const char *show_mode(femu_appcheck_mode_t mode) {
  if (mode == FEMU_APPCHECK_MODE_ENFORCED) return "enforced";
  return mode == FEMU_APPCHECK_MODE_UNENFORCED ? "unenforced" : "off";
}

static void show_effective(femu_sbuf_t *out, const femu_appcheck_t *ac, unsigned targets, bool open, size_t count) {
  bool served = femu_appcheck_is_served(ac);
  char apps[64];
  (void)snprintf(apps, sizeof(apps), "on: %zu registered app(s)", count);
  const char *exchange = open ? "on: any well-formed debug token (appCheck.debugTokens \"any\")" : apps;
  (void)femu_sbuf_puts(out, ",\"effective\":{\"exchange\":");
  show_string(out, served ? exchange : "off");
  (void)femu_sbuf_puts(out, ",\"callables\":");
  show_string(out, served && (targets & FEMU_APPCHECK_TARGET_FUNCTIONS) != 0U
                       ? "on: enforceAppCheck is honoured per function" : "off");
  for (unsigned i = 0U; i < 3U; i++) {
    (void)femu_sbuf_put_byte(out, ',');
    show_string(out, kServices[i]);
    (void)femu_sbuf_put_byte(out, ':');
    show_string(out, show_mode(femu_appcheck_selected_mode(ac, (femu_appcheck_service_t)i)));
  }
  (void)femu_sbuf_puts(out, "},\"note\":");
  show_string(out, kEnabledNote);
}

static bool show_apps(femu_sbuf_t *out, const femu_appcheck_t *ac, size_t count) {
  (void)femu_sbuf_put_byte(out, '[');
  for (size_t i = 0U; i < count; i++) {
    femu_appcheck_app_summary_t app;
    if (!femu_appcheck_app_summary(ac, i, &app)) return false;
    if (i != 0U) (void)femu_sbuf_put_byte(out, ',');
    (void)femu_sbuf_puts(out, "{\"appId\":");
    (void)femu_sbuf_put_json_str(out, femu_slice_from_bytes((const uint8_t *)app.app_id, app.app_id_len));
    (void)femu_sbuf_puts(out, ",\"projectId\":");
    (void)femu_sbuf_put_json_str(out, femu_slice_from_bytes((const uint8_t *)app.project_id, app.project_id_len));
    (void)femu_sbuf_puts(out, ",\"projectNumber\":");
    show_string(out, app.project_number);
    (void)femu_sbuf_puts(out, app.enabled ? ",\"enabled\":true" : ",\"enabled\":false");
    (void)femu_sbuf_puts(out, ",\"debugTokenSha256\":[");
    for (size_t j = 0U; j < app.static_digest_count; j++) {
      if (j != 0U) (void)femu_sbuf_put_byte(out, ',');
      show_string(out, "[redacted]");
    }
    (void)femu_sbuf_puts(out, "]}");
  }
  return femu_sbuf_put_byte(out, ']');
}

typedef struct {
  femu_sbuf_t *out;
  const char *path;
  const femu_config_t *cfg;
  const femu_json_val_t *section;
  unsigned targets;
} appcheck_view_t;

static bool show_appcheck(const femu_appcheck_t *ac, void *context) {
  const appcheck_view_t *view = context;
  femu_sbuf_t *out = view->out;
  const char *path = view->path;
  const femu_config_t *cfg = view->cfg;
  const femu_json_val_t *section = view->section;
  const femu_json_val_t *enabled = show_member(section, "enabled");
  const bool open = cfg->profile.appcheck_debug_tokens == FEMU_APPCHECK_DEBUG_TOKENS_ANY;
  femu_appcheck_summary_t summary = femu_appcheck_summary(ac);
  (void)femu_sbuf_put_byte(out, '[');
  show_row(out, path, "appCheck.enabled", kEnabledDescription, show_source(section, "enabled"));
  (void)femu_sbuf_puts(out, enabled != NULL && enabled->u.bool_val ? "true" : "false");
  show_effective(out, ac, view->targets, open, summary.app_count);
  (void)femu_sbuf_puts(out, "},");

  show_row(out, path, "appCheck.debugTokens", kDebugDescription,
           femu_profile_development_default_source(&cfg->profile, FEMU_DEVDEF_APPCHECK_DEBUG_TOKENS));
  show_string(out, open ? "any" : "registered");
  (void)femu_sbuf_puts(out, "},");
  const femu_json_val_t *storage = show_member(section, "storageServerRequests");
  show_row(out, path, "appCheck.storageServerRequests", kStorageDescription, show_source(section, "storageServerRequests"));
  (void)femu_sbuf_put_json_str(out, storage != NULL ? storage->u.str_val : femu_slice_from_cstr("loopback"));
  (void)femu_sbuf_puts(out, "},");
  show_row(out, path, "appCheck.tokenSigning", "", show_source(section, "tokenSigning"));
  show_string(out, "instance-rsa");
  (void)femu_sbuf_puts(out, "},");
  show_row(out, path, "appCheck.tokenTtlSeconds", "", show_source(section, "tokenTtlSeconds"));
  char ttl[32];
  (void)snprintf(ttl, sizeof(ttl), "%" PRId64, summary.token_ttl_seconds);
  (void)femu_sbuf_puts(out, ttl);
  (void)femu_sbuf_puts(out, "},");
  show_row(out, path, "appCheck.apps", "", show_source(section, "apps"));
  if (!show_apps(out, ac, summary.app_count)) return false;
  (void)femu_sbuf_put_byte(out, '}');

  const femu_json_val_t *services = show_member(section, "services");
  for (unsigned i = 0U; i < 3U; i++) {
    char key[48];
    (void)snprintf(key, sizeof(key), "appCheck.services.%s", kServices[i]);
    (void)femu_sbuf_put_byte(out, ',');
    show_row(out, path, key, "", show_source(services, kServices[i]));
    show_string(out, show_mode(femu_appcheck_service_mode(ac, (femu_appcheck_service_t)i)));
    (void)femu_sbuf_put_byte(out, '}');
  }
  return !out->oom;
}

static const femu_json_val_t *show_setting(const femu_json_val_t *document, const char *key) {
  const char *separator;
  while ((separator = strchr(key, '.')) != NULL) {
    document = femu_json_object_get(document, femu_slice_from_bytes((const uint8_t *)key, (size_t)(separator - key)));
    if (document == NULL) return NULL;
    key = separator + 1;
  }
  return show_member(document, key);
}

static bool show_explicit(const femu_json_val_t *document, const char *key) {
  return show_setting(document, key) != NULL;
}

typedef struct {
  femu_sbuf_t *out;
  const char *path;
  const femu_json_val_t *document;
} show_document_t;

static void show_value(show_document_t view, femu_json_val_t value) {
  femu_slice_t encoded;
  if (femu_json_write(&value, view.out->arena, &encoded) != FEMU_JSON_OK) view.out->oom = true;
  else (void)femu_sbuf_put(view.out, encoded.ptr, encoded.len);
}

static void show_priority_row(show_document_t view, const char *key, const char *source, femu_json_val_t value) {
  if (source == NULL) {
    source = show_explicit(view.document, key) ? "explicit" : value.kind == FEMU_JSON_NULL ? "unset" : "default";
  }
  (void)femu_sbuf_put_byte(view.out, ',');
  show_row(view.out, view.path, key, show_description(key), source);
  show_value(view, value);
  (void)femu_sbuf_put_byte(view.out, '}');
}

/* These settings are accepted for compatibility but do not acquire runtime defaults. */
typedef struct {
  const char *key;
  const char *description;
  femu_json_kind_t kind;
  bool nullable;
  const char *choices[5];
} ignored_setting_t;

#include "femu_config_assets.inc"

static void show_ignored_settings(show_document_t view) {
  for (size_t i = 0U; i < sizeof(ignored_settings) / sizeof(ignored_settings[0]); i++) {
    const char *key = ignored_settings[i].key;
    const femu_json_val_t *value = show_setting(view.document, key);
    const char *description = ignored_settings[i].description;
    (void)femu_sbuf_put_byte(view.out, ',');
    show_row(view.out, view.path, key, description != NULL ? description : "Currently has no effect.", "accepted, no effect");
    if (value == NULL) (void)femu_sbuf_puts(view.out, "null");
    else show_value(view, *value);
    (void)femu_sbuf_put_byte(view.out, '}');
  }
}

static void show_priority_text(show_document_t view, const char *key, const char *source, const char *text) {
  femu_json_val_t value = {0};
  if (text != NULL) {
    value.kind = FEMU_JSON_STRING;
    value.u.str_val = femu_slice_from_cstr(text);
  }
  show_priority_row(view, key, source, value);
}

static void show_priority_boolean(show_document_t view, const char *key, const char *source, bool flag) {
  femu_json_val_t value = {.kind = FEMU_JSON_BOOL, .u.bool_val = flag};
  show_priority_row(view, key, source, value);
}

static void show_priority_number(show_document_t view, const char *key, const char *source, uint64_t number) {
  femu_json_val_t value = {.kind = FEMU_JSON_UINT64, .u.uint64_val = number};
  show_priority_row(view, key, source, value);
}

static void show_port(show_document_t view, const char *path, const char *key, const char *origin,
                      bool canonical, uint16_t port, bool overlay, uint16_t replacement, uint16_t fallback) {
  uint32_t source = femu_config_port_source(canonical, overlay);
  if (source == FEMU_PORT_DEFAULT || source == FEMU_PORT_CANONICAL) {
    show_priority_number(view, key, NULL, source == FEMU_PORT_DEFAULT ? fallback : port);
    return;
  }
  femu_sbuf_t *out = view.out;
  (void)femu_sbuf_put_byte(out, ',');
  show_origin_row(out, path, key, show_description(key), "explicit", origin);
  show_value(view, (femu_json_val_t){.kind = FEMU_JSON_UINT64, .u.uint64_val = replacement});
  if (source == FEMU_PORT_SHADOWED) {
    (void)femu_sbuf_puts(out, ",\"shadowed\":[{\"file\":");
    show_string(out, view.path);
    (void)femu_sbuf_puts(out, ",\"key\":");
    show_string(out, key);
    (void)femu_sbuf_puts(out, ",\"value\":");
    show_value(view, (femu_json_val_t){.kind = FEMU_JSON_UINT64, .u.uint64_val = port});
    (void)femu_sbuf_puts(out, "}]");
  }
  (void)femu_sbuf_put_byte(out, '}');
}

static void show_product_ports(show_document_t view, const femu_config_t *cfg, const char *path,
                               const femu_firebase_json_t *fb) {
  show_port(view, path, "daemon.httpPort", "emulators.auth.port", cfg->has_http_port, cfg->http_port,
            fb && fb->has_http_port, fb ? fb->http_port : 0U, FEMU_SERVER_DEFAULT_HTTP_PORT);
  show_port(view, path, "daemon.firestorePort", "emulators.firestore.port", cfg->has_firestore_port, cfg->firestore_port,
            fb && fb->has_firestore_port, fb ? fb->firestore_port : 0U, FEMU_SERVER_DEFAULT_FIRESTORE_PORT);
  show_port(view, path, "daemon.functionsPort", "emulators.functions.port", cfg->has_functions_port, cfg->functions_port,
            fb && fb->has_functions_port, fb ? fb->functions_port : 0U, FEMU_SERVER_DEFAULT_FUNCTIONS_PORT);
  show_port(view, path, "daemon.storagePort", "emulators.storage.port", cfg->has_storage_port, cfg->storage_port,
            fb && fb->has_storage_port, fb ? fb->storage_port : 0U, FEMU_STORAGE_DEFAULT_PORT);
  show_port(view, path, "daemon.databasePort", "emulators.database.port", cfg->has_database_port, cfg->database_port,
            fb && fb->has_database_port, fb ? fb->database_port : 0U, femu_product_default_port(FEMU_PRODUCT_DATABASE));
  show_port(view, path, "daemon.pubsubPort", "emulators.pubsub.port", cfg->has_pubsub_port, cfg->pubsub_port,
            fb && fb->has_pubsub_port, fb ? fb->pubsub_port : 0U, femu_product_default_port(FEMU_PRODUCT_PUBSUB));
  show_port(view, path, "daemon.tasksPort", "emulators.tasks.port", cfg->has_tasks_port, cfg->tasks_port,
            fb && fb->has_tasks_port, fb ? fb->tasks_port : 0U, femu_product_default_port(FEMU_PRODUCT_TASKS));
  show_port(view, path, "daemon.eventarcPort", "emulators.eventarc.port", cfg->has_eventarc_port, cfg->eventarc_port,
            fb && fb->has_eventarc_port, fb ? fb->eventarc_port : 0U, femu_product_default_port(FEMU_PRODUCT_EVENTARC));
  show_port(view, path, "daemon.hostingPort", "emulators.hosting.port", cfg->has_hosting_port, cfg->hosting_port,
            fb && fb->has_hosting_port, fb ? fb->hosting_port : 0U, 5000U);
  show_port(view, path, "daemon.loggingPort", "emulators.logging.port", cfg->has_logging_port, cfg->logging_port,
            fb && fb->has_logging_port, fb ? fb->logging_port : 0U, 4500U);
  show_port(view, path, "daemon.hubPort", "emulators.hub.port", cfg->has_hub_port, cfg->hub_port,
            fb && fb->has_hub_port, fb ? fb->hub_port : 0U, 4400U);
  show_port(view, path, "daemon.uiPort", "emulators.ui.port", cfg->has_ui_port, cfg->ui_port,
            fb && fb->has_ui_port, fb ? fb->ui_port : 0U, 4000U);
}

static void show_priority_time(show_document_t view, const char *key, bool specified, femu_i128_t time) {
  char timestamp[FEMU_RFC3339_MAX_BYTES];
  bool present = specified && femu_format_rfc3339(time, false, timestamp, NULL) == FEMU_CLOCK_OK;
  show_priority_text(view, key, NULL, present ? timestamp : NULL);
}

static void show_priority_default(show_document_t view, const femu_profile_t *profile,
                                  const char *key, femu_devdef_key_t default_key) {
  char scratch[16];
  show_priority_text(view, key, femu_profile_development_default_source(profile, default_key),
                     femu_profile_development_default_value(profile, default_key, scratch));
}

static void show_functions_runner(show_document_t view, char *const *runner) {
  if (runner == NULL) {
    show_priority_text(view, "functions.runner", NULL, NULL);
    return;
  }
  femu_sbuf_t *out = view.out;
  (void)femu_sbuf_put_byte(out, ',');
  show_row(out, view.path, "functions.runner", show_description("functions.runner"), "explicit");
  (void)femu_sbuf_puts(out, "[");
  for (size_t i = 0U; runner[i] != NULL; i++) {
    if (i != 0U) (void)femu_sbuf_put_byte(out, ',');
    show_string(out, runner[i]);
  }
  (void)femu_sbuf_puts(out, "]}");
}

static void show_storage_buckets(show_document_t view, const femu_storage_settings_t *settings) {
  const char *key = "storage.buckets";
  femu_sbuf_t *out = view.out;
  (void)femu_sbuf_put_byte(out, ',');
  show_row(out, view.path, key, show_description(key), show_explicit(view.document, key) ? "explicit" : "default");
  (void)femu_sbuf_put_byte(out, '[');
  const femu_storage_names_t buckets = settings != NULL ? settings->buckets : (femu_storage_names_t){0};
  for (size_t i = 0U; i < buckets.count; i++) {
    if (i != 0U) (void)femu_sbuf_put_byte(out, ',');
    (void)femu_sbuf_put_json_str(out, buckets.items[i]);
  }
  (void)femu_sbuf_puts(out, "]}");

  const char *default_bucket = "both";
  switch (femu_storage_settings_default_buckets(settings)) {
    case FEMU_STORAGE_DEFAULT_BUCKETS_APPSPOT_COM: default_bucket = "appspot.com"; break;
    case FEMU_STORAGE_DEFAULT_BUCKETS_FIREBASESTORAGE_APP: default_bucket = "firebasestorage.app"; break;
    case FEMU_STORAGE_DEFAULT_BUCKETS_BOTH: break;
  }
  show_priority_text(view, "storage.defaultBucket", NULL, default_bucket);
}

static void show_mfa(show_document_t view, const femu_profile_t *profile) {
  femu_mfa_state_t state = femu_profile_effective_mfa_state(profile);
  static const char *const names[] = {NULL, "DISABLED", "ENABLED", "MANDATORY"};
  show_priority_text(view, "auth.mfa.state", femu_profile_development_default_source(profile, FEMU_DEVDEF_AUTH_MFA_STATE), names[state]);
  bool declared = profile->auth_mfa_seed_from_file;
  bool phone = state != FEMU_MFA_STATE_UNSET && (!declared || profile->auth_mfa_phone_sms);
  bool totp = state != FEMU_MFA_STATE_UNSET && (!declared || profile->auth_mfa_has_totp);
  char config[160];
  const char *provider_state = !declared || profile->auth_mfa_totp_state == 1U ? "ENABLED" :
                               profile->auth_mfa_totp_state == 2U ? "MANDATORY" : "DISABLED";
  unsigned window = declared ? profile->auth_mfa_totp_window : 0U;
  if (window > 0U && window != 255U) {
    (void)snprintf(config, sizeof(config), "[{\"state\":\"%s\",\"totpProviderConfig\":{\"adjacentIntervals\":%u}}]", provider_state, window);
  } else {
    (void)snprintf(config, sizeof(config), "[{\"state\":\"%s\",\"totpProviderConfig\":{}}]", provider_state);
  }
  const char *keys[] = {"auth.mfa.enabledProviders", "auth.mfa.providerConfigs"};
  const char *values[] = {phone ? "[\"PHONE_SMS\"]" : "null", totp ? config : "null"};
  for (size_t i = 0U; i < 2U; i++) {
    femu_json_val_t value;
    if (femu_json_parse(femu_slice_from_cstr(values[i]), view.out->arena, &value) != FEMU_JSON_OK) {
      view.out->oom = true;
      return;
    }
    show_priority_row(view, keys[i], NULL, value);
  }
}

static void show_priority(show_document_t view, const femu_config_t *cfg) {
  const femu_profile_t *p = &cfg->profile;
  show_mfa(view, p);
  const femu_json_val_t *schema = show_member(view.document, "$schema");
  show_priority_row(view, "$schema", NULL, schema != NULL ? *schema : (femu_json_val_t){0});
  show_priority_number(view, "schemaVersion", NULL, 1U);
  show_priority_text(view, "profile", NULL, femu_profile_name(p->kind));
  show_priority_boolean(view, "productionExact", NULL, p->production_exact);
  show_priority_boolean(view, "projects.requireDemoPrefix", NULL, cfg->require_demo_prefix);
  show_priority_text(view, "projects.unknownProjects", NULL, p->refuse_unknown_projects ? "refuse" : "serve");

  show_priority_number(view, "daemon.seed", NULL, cfg->has_functions_seed ? cfg->functions_seed : 42U);
  show_priority_time(view, "daemon.clockStart", cfg->has_clock_start, cfg->clock_start);
  show_priority_text(view, "daemon.clock", NULL, cfg->clock_frozen ? "frozen" : "realtime");
  if (cfg->firebase_json[0] == '\0') show_product_ports(view, cfg, NULL, NULL);

  show_priority_text(view, "firestore.edition", NULL, p->firestore_enterprise ? "enterprise" : "standard");
  show_priority_time(view, "firestore.databaseCreateTime", cfg->has_firestore_create_time, cfg->firestore_create_time);
  show_priority_number(view, "firestore.deletedDatabaseIdCooldownSeconds",
                       cfg->has_deleted_database_id_cooldown ? "explicit" : "default (schema)",
                       cfg->has_deleted_database_id_cooldown ? (uint64_t)cfg->deleted_database_id_cooldown_seconds
                                                            : FEMU_FS_ADMIN_DEFAULT_DELETE_COOLDOWN_SECONDS);
  show_priority_text(view, "firestore.missingIndexes",
                     show_explicit(view.document, "firestore.missingIndexes") ? "explicit" : "derived from profile",
                     p->missing_indexes == FEMU_MISSING_INDEXES_REFUSE ? "refuse" : "report");
  show_priority_text(view, "auth.idTokenSigning", NULL, p->id_token_signing_session_rsa ? "session-rsa" : "unsigned-emulator");
  show_priority_boolean(view, "auth.improvedEmailPrivacy",
                        p->auth_improved_email_privacy_explicit ? "explicit" : "derived from profile",
                        p->auth_improved_email_privacy);

  const char *api_keys = "auth.apiKeys";
  (void)femu_sbuf_put_byte(view.out, ',');
  show_row(view.out, view.path, api_keys, show_description(api_keys), show_explicit(view.document, api_keys) ? "explicit" : "default");
  (void)femu_sbuf_put_byte(view.out, '[');
  for (size_t i = 0U; i < p->auth_api_key_count; i++) {
    if (i != 0U) (void)femu_sbuf_put_byte(view.out, ',');
    show_string(view.out, "[redacted]");
  }
  (void)femu_sbuf_puts(view.out, "]}");
  show_priority_boolean(view, "auth.allowUnsignedCustomTokens",
                        femu_profile_development_default_source(p, FEMU_DEVDEF_AUTH_ALLOW_UNSIGNED_CUSTOM_TOKENS),
                        p->auth_allow_unsigned_custom_tokens);
  show_priority_boolean(view, "auth.allowUnsignedIdTokens",
                        femu_profile_development_default_source(p, FEMU_DEVDEF_AUTH_ALLOW_UNSIGNED_ID_TOKENS),
                        p->auth_allow_unsigned_id_tokens);
  show_priority_number(view, "storage.bufferedBodyBudgetBytes", NULL,
                       p->storage_buffered_body_budget_bytes != 0U ? p->storage_buffered_body_budget_bytes
                                                                  : UINT64_C(1073741824));
  if (p->storage_spill_object_bytes != 0U) {
    show_priority_number(view, "storage.spillObjectBytes", NULL, p->storage_spill_object_bytes);
  } else {
    show_priority_text(view, "storage.spillObjectBytes", NULL, NULL);
  }
  show_priority_number(view, "storage.maxObjectBytes", NULL,
                       p->storage_max_object_bytes != 0U ? p->storage_max_object_bytes : FEMU_STORAGE_CONFIG_DEFAULT_OBJECT_BYTES);
  if (p->storage_max_stored_bytes != 0U) {
    show_priority_number(view, "storage.maxStoredBytes", NULL, p->storage_max_stored_bytes);
  } else {
    show_priority_text(view, "storage.maxStoredBytes", NULL, NULL);
  }
  show_storage_buckets(view, cfg->storage_settings);
  show_priority_default(view, p, "storage.undeclaredBuckets", FEMU_DEVDEF_STORAGE_UNDECLARED_BUCKETS);
  show_priority_text(view, "functions.manifest", cfg->has_functions_manifest ? "explicit" : "unset",
                     cfg->has_functions_manifest ? cfg->functions_manifest : NULL);
  show_functions_runner(view, cfg->functions_runner);
  show_priority_text(view, "functions.clock.tasks", NULL, cfg->functions_tasks_virtual ? "virtual" : "real");
  show_priority_text(view, "functions.clock.date", NULL, cfg->functions_date_virtual ? "virtual" : "real");
  show_priority_number(view, "functions.maxGlobalConcurrency", NULL,
                       cfg->functions_max_running != 0U ? cfg->functions_max_running : FEMU_SERVER_DEFAULT_FUNCTIONS_CONCURRENCY);
  show_priority_number(view, "functions.taskDispatchDeadlineSeconds",
                       femu_profile_development_default_source(p, FEMU_DEVDEF_FUNCTIONS_TASK_DISPATCH_DEADLINE_SECONDS),
                       p->functions_task_dispatch_deadline_seconds);
  show_priority_default(view, p, "functions.taskNameReuse", FEMU_DEVDEF_FUNCTIONS_TASK_NAME_REUSE);
  show_priority_default(view, p, "database.defaultAccess", FEMU_DEVDEF_DATABASE_DEFAULT_ACCESS);
  show_priority_number(view, "pubsub.pushMinimumRedeliveryIntervalMillis", NULL,
                       (uint64_t)cfg->pubsub_push_minimum_redelivery_interval_millis);
  show_priority_default(view, p, "pubsub.deadLetterAuthorization", FEMU_DEVDEF_PUBSUB_DEAD_LETTER_AUTHORIZATION);
  show_priority_text(view, "pubsub.authentication.localBearerToken", NULL,
                     cfg->pubsub_local_bearer_token != NULL ? "[redacted]" : NULL);
}

static bool show_project_settings(show_document_t view, const femu_config_t *cfg, char *err, size_t err_cap) {
  static const char key[] = "functions.source";
  const femu_json_val_t *canonical = show_setting(view.document, key);
  if (cfg->firebase_json[0] != '\0') {
    char path[FEMU_FIREBASE_JSON_MAX_PATH];
    if (!femu_firebase_json_join(view.path, cfg->firebase_json, path, sizeof(path))) {
      (void)snprintf(err, err_cap, "firebaseJson: the path is too long");
      return false;
    }
    femu_firebase_json_t firebase;
    if (!femu_firebase_json_load_network(path, cfg->allow_non_loopback_hosts, &firebase, NULL, NULL, err, err_cap)) return false;
    show_priority_text(view, "firebaseJson", NULL, path);
    show_product_ports(view, cfg, path, &firebase);
    if (firebase.functions_source[0] != '\0') {
      femu_sbuf_t *out = view.out;
      (void)femu_sbuf_puts(out, ",{\"key\":\"functions.source\",\"description\":");
      show_string(out, show_description(key));
      (void)femu_sbuf_puts(out, ",\"source\":\"explicit\",\"file\":");
      show_string(out, path);
      (void)femu_sbuf_puts(out, ",\"originKey\":\"functions\",\"value\":");
      show_string(out, firebase.functions_source);
      if (canonical != NULL) {
        (void)femu_sbuf_puts(out, ",\"shadowed\":[{\"file\":");
        show_string(out, view.path);
        (void)femu_sbuf_puts(out, ",\"key\":\"functions.source\",\"value\":");
        show_value(view, *canonical);
        (void)femu_sbuf_puts(out, "}]");
      }
      return femu_sbuf_put_byte(out, '}');
    }
  } else show_priority_text(view, "firebaseJson", NULL, NULL);
  show_priority_row(view, key, NULL, canonical != NULL ? *canonical : (femu_json_val_t){.kind = FEMU_JSON_NULL});
  return !view.out->oom;
}

static bool show_raw(femu_sbuf_t *out, const femu_json_val_t *text) {
  return text != NULL && text->kind == FEMU_JSON_STRING &&
         femu_sbuf_put(out, text->u.str_val.ptr, text->u.str_val.len);
}

static bool show_text_row(femu_sbuf_t *out, const femu_json_val_t *row, const char *only, const char *path) {
  const femu_json_val_t *key = show_member(row, "key"), *src = show_member(row, "source");
  const femu_json_val_t *value = show_member(row, "value");
  if (!show_raw(out, key) || !femu_sbuf_puts(out, " = ") || !src || src->kind != FEMU_JSON_STRING || !value) return false;
  if (femu_slice_eq(src->u.str_val, femu_slice_from_cstr("unset"))) return femu_sbuf_puts(out, "(unset)\n");
  show_document_t view = {out, path, NULL};
  if (value->kind == FEMU_JSON_NULL && femu_slice_eq(src->u.str_val, femu_slice_from_cstr("accepted, no effect")))
    (void)femu_sbuf_puts(out, "(unset)");
  else show_value(view, *value);
  if (!femu_sbuf_puts(out, " (") || !show_raw(out, src)) return false;

  const femu_json_val_t *file = show_member(row, "file"), *origin = show_member(row, "originKey");
  const femu_json_val_t *shadow = show_member(row, "shadowed");
  if (file && origin && file->kind == FEMU_JSON_STRING && origin->kind == FEMU_JSON_STRING &&
      femu_config_show_origin(femu_slice_eq(key->u.str_val, origin->u.str_val),
                              femu_slice_eq(file->u.str_val, femu_slice_from_cstr(path)), shadow != NULL)) {
    if (!femu_sbuf_puts(out, ", ") || !show_raw(out, file) || !femu_sbuf_put_byte(out, ' ') || !show_raw(out, origin)) return false;
  }
  if (shadow && shadow->kind == FEMU_JSON_ARRAY) {
    for (size_t i = 0U; i < shadow->u.array_val.count; i++) {
      const femu_json_val_t *prev = &shadow->u.array_val.items[i];
      const femu_json_val_t *old = show_member(prev, "value");
      if (!old || !femu_sbuf_puts(out, "; shadows ") || !show_raw(out, show_member(prev, "file")) ||
          !femu_sbuf_put_byte(out, ' ') || !show_raw(out, show_member(prev, "key")) || !femu_sbuf_puts(out, " = ")) return false;
      show_value(view, *old);
    }
  }
  if (!femu_sbuf_puts(out, ")\n")) return false;
  const femu_json_val_t *effective = show_member(row, "effective");
  if (effective && effective->kind == FEMU_JSON_OBJECT) {
    (void)femu_sbuf_puts(out, "  in effect (");
    if (only) (void)femu_sbuf_puts(out, "--only ");
    (void)femu_sbuf_puts(out, only ? only : "every product selected");
    (void)femu_sbuf_puts(out, "): ");
    for (size_t i = 0U; i < effective->u.object_val.count; i++) {
      const femu_json_member_t *surface = &effective->u.object_val.members[i];
      if (i > 0U) (void)femu_sbuf_puts(out, "; ");
      if (!femu_sbuf_put(out, surface->key.ptr, surface->key.len) || !femu_sbuf_puts(out, " = ") ||
          !show_raw(out, surface->value)) return false;
    }
    (void)femu_sbuf_put_byte(out, '\n');
    const femu_json_val_t *note = show_member(row, "note");
    if (note && (!femu_sbuf_puts(out, "  note: ") || !show_raw(out, note) || !femu_sbuf_put_byte(out, '\n'))) return false;
  }
  return !out->oom;
}

/* Apply the filter after deriving origins, including overrides from firebase.json. */
typedef struct {
  const char *key, *description, *base, *strict, *exact;
} show_field_t;

static const show_field_t show_fields[] = {
#include "femu_config_schema.inc"
};
#define SHOW_FIELD_COUNT (sizeof(show_fields) / sizeof(show_fields[0]))

static bool show_flag(const femu_json_val_t *object, const char *key) {
  const femu_json_val_t *value = object ? show_member(object, key) : NULL;
  return value && value->kind == FEMU_JSON_BOOL && value->u.bool_val;
}

static void show_providers(show_document_t view, const femu_json_val_t *providers) {
  static const char *const strings[] = {"clientId", "displayName", "issuer", "name"};
  if (providers->kind != FEMU_JSON_ARRAY) {
    show_string(view.out, "[redacted]");
    return;
  }
  (void)femu_sbuf_put_byte(view.out, '[');
  for (size_t i = 0U; i < providers->u.array_val.count; ++i) {
    const femu_json_val_t *item = &providers->u.array_val.items[i];
    if (i != 0U) (void)femu_sbuf_put_byte(view.out, ',');
    const femu_json_val_t *secret = show_member(item, "clientSecret");
    const femu_json_val_t *response = show_member(item, "responseType");
    (void)femu_sbuf_puts(view.out, "{\"clientSecret\":");
    (void)femu_sbuf_puts(view.out, secret && secret->kind != FEMU_JSON_NULL ? "\"[redacted]\"" : "null");
    for (size_t j = 0U; j < sizeof(strings) / sizeof(strings[0]); ++j) {
      const femu_json_val_t *value = show_member(item, strings[j]);
      (void)femu_sbuf_put_byte(view.out, ',');
      show_string(view.out, strings[j]);
      (void)femu_sbuf_put_byte(view.out, ':');
      if (value && value->kind == FEMU_JSON_STRING) show_value(view, *value);
      else (void)femu_sbuf_puts(view.out, "null");
    }
    (void)femu_sbuf_puts(view.out, ",\"enabled\":");
    (void)femu_sbuf_puts(view.out, show_flag(item, "enabled") ? "true" : "false");
    (void)femu_sbuf_puts(view.out, ",\"responseType\":{\"code\":");
    (void)femu_sbuf_puts(view.out, show_flag(response, "code") ? "true" : "false");
    (void)femu_sbuf_puts(view.out, ",\"idToken\":");
    (void)femu_sbuf_puts(view.out, !response || show_flag(response, "idToken") ? "true" : "false");
    (void)femu_sbuf_puts(view.out, ",\"token\":");
    (void)femu_sbuf_puts(view.out, show_flag(response, "token") ? "true" : "false");
    (void)femu_sbuf_puts(view.out, "}}");
  }
  (void)femu_sbuf_put_byte(view.out, ']');
}

/* The report includes schema settings even when no service has been started. */
static void show_schema_settings(show_document_t view, const femu_config_t *cfg) {
  const femu_profile_t *profile = &cfg->profile;
  for (size_t i = 0U; i < SHOW_FIELD_COUNT; ++i) {
    const show_field_t *field = &show_fields[i];
    if (!field->base) continue;
    const char *key = field->key;
    const femu_json_val_t *value = show_setting(view.document, key);
    if (strcmp(key, "functions.taskRetryDefaults") == 0 || strcmp(key, "functions.taskRetryBackoff") == 0 ||
        strcmp(key, "functions.authBlockingToken") == 0) {
      femu_devdef_key_t option =
          strcmp(key, "functions.taskRetryDefaults") == 0
              ? FEMU_DEVDEF_FUNCTIONS_TASK_RETRY_DEFAULTS
              : (strcmp(key, "functions.taskRetryBackoff") == 0 ? FEMU_DEVDEF_FUNCTIONS_TASK_RETRY_BACKOFF
                                                                : FEMU_DEVDEF_FUNCTIONS_AUTH_BLOCKING_TOKEN);
      char scratch[16];
      (void)femu_sbuf_put_byte(view.out, ',');
      show_row(view.out, view.path, key, field->description, femu_profile_development_default_source(profile, option));
      show_string(view.out, femu_profile_development_default_value(profile, option, scratch));
      (void)femu_sbuf_put_byte(view.out, '}');
      continue;
    }
    if (strcmp(key, "auth.logActionCodes") == 0) {
      (void)femu_sbuf_put_byte(view.out, ',');
      show_row(view.out, view.path, key, field->description, value ? "explicit" : "default");
      (void)femu_sbuf_puts(view.out, profile->auth_log_action_codes ? "true}" : "false}");
      continue;
    }
    if (strcmp(key, "rules.denialLog") == 0) {
      (void)femu_sbuf_put_byte(view.out, ',');
      show_row(view.out, view.path, key, field->description, value ? "explicit" : "default");
      (void)femu_sbuf_puts(view.out, profile->rules_denial_log ? "\"summary\"}" : "\"off\"}");
      continue;
    }
    if (strcmp(key, "events.maxAttempts") == 0) {
      char num[32];
      uint32_t eff = cfg->events_max_attempts != 0U ? cfg->events_max_attempts : 4U;
      snprintf(num, sizeof(num), "%u}", (unsigned)eff);
      (void)femu_sbuf_put_byte(view.out, ',');
      show_row(view.out, view.path, key, field->description, value ? "explicit" : "default");
      (void)femu_sbuf_puts(view.out, num);
      continue;
    }
    if (strcmp(key, "network.allowNonLoopbackHosts") == 0) {
      (void)femu_sbuf_put_byte(view.out, ',');
      show_row(view.out, view.path, key, field->description, value ? "explicit" : "default");
      (void)femu_sbuf_puts(view.out, cfg->allow_non_loopback_hosts ? "true}" : "false}");
      continue;
    }
    if (strcmp(key, "network.allowedHosts") == 0) {
      (void)femu_sbuf_put_byte(view.out, ',');
      show_row(view.out, view.path, key, field->description, value ? "explicit" : "default");
      (void)femu_sbuf_put_byte(view.out, '[');
      for (size_t hi = 0U; hi < cfg->host_policy.count; ++hi) {
        if (hi != 0U) (void)femu_sbuf_put_byte(view.out, ',');
        show_string(view.out, cfg->host_policy.entries[hi].value);
      }
      (void)femu_sbuf_puts(view.out, "]}");
      continue;
    }
    const char *fallback = profile->kind == FEMU_PROFILE_STRICT && field->strict ? field->strict : field->base;
    const char *source;
    if (femu_config_show_exact(value != NULL, profile->production_exact, field->exact != NULL)) {
      fallback = field->exact;
      source = "productionExact";
    } else if (value) source = "explicit";
    else if (strcmp(key, "firestore.enforceLimits") == 0) source = "derived from profile";
    else if (strcmp(key, "firestore.history.maxBytes") == 0) source = "default (schema)";
    else if (strcmp(key, "auth.multiTenant.allowTenants") == 0) source = "default";
    else if (profile->auth_totp_configured &&
             (strcmp(key, "auth.totp.periodSeconds") == 0 || strcmp(key, "auth.totp.digits") == 0 ||
              strcmp(key, "auth.totp.windowSteps") == 0 || strcmp(key, "auth.totp.enrollmentSessionTtlSeconds") == 0)) {
      source = "default";
    } else source = strcmp(fallback, "null") == 0 ? "unset" : "default";
    (void)femu_sbuf_put_byte(view.out, ',');
    show_row(view.out, view.path, key, field->description, source);
    if (!value) {
      if (profile->auth_totp_configured && strcmp(key, "auth.totp.periodSeconds") == 0) {
        char num[32];
        snprintf(num, sizeof(num), "%u", (unsigned)profile->auth_totp_period_seconds);
        (void)femu_sbuf_puts(view.out, num);
      } else if (profile->auth_totp_configured && strcmp(key, "auth.totp.digits") == 0) {
        char num[32];
        snprintf(num, sizeof(num), "%u", (unsigned)profile->auth_totp_digits);
        (void)femu_sbuf_puts(view.out, num);
      } else if (profile->auth_totp_configured && strcmp(key, "auth.totp.windowSteps") == 0) {
        char num[32];
        snprintf(num, sizeof(num), "%u", (unsigned)profile->auth_totp_window_steps);
        (void)femu_sbuf_puts(view.out, num);
      } else if (profile->auth_totp_configured && strcmp(key, "auth.totp.enrollmentSessionTtlSeconds") == 0) {
        char num[32];
        snprintf(num, sizeof(num), "%" PRId64, profile->auth_totp_enrollment_session_ttl_seconds);
        (void)femu_sbuf_puts(view.out, num);
      } else {
        (void)femu_sbuf_puts(view.out, fallback);
      }
    } else if (value->kind == FEMU_JSON_NULL) (void)femu_sbuf_puts(view.out, "null");
    else if (strcmp(key, "auth.authorizedDomains") == 0 && profile->auth_authorized_domains_present) {
      (void)femu_sbuf_put_byte(view.out, '[');
      for (size_t di = 0U; di < profile->auth_authorized_domain_count; ++di) {
        if (di != 0U) (void)femu_sbuf_put_byte(view.out, ',');
        femu_json_val_t item;
        item.kind = FEMU_JSON_STRING;
        item.u.str_val = profile->auth_authorized_domains[di];
        show_value(view, item);
      }
      (void)femu_sbuf_put_byte(view.out, ']');
    } else if (strcmp(key, "auth.client.permissions") == 0) {
      (void)femu_sbuf_puts(view.out, "{\"disabledUserDeletion\":");
      (void)femu_sbuf_puts(view.out, profile->auth_disable_user_deletion ? "true" : "false");
      (void)femu_sbuf_puts(view.out, ",\"disabledUserSignup\":");
      (void)femu_sbuf_puts(view.out, profile->auth_disable_user_signup ? "true}" : "false}");
    } else if (strcmp(key, "auth.configOverrides") == 0) {
      (void)femu_sbuf_put_byte(view.out, '[');
      for (size_t oi = 0U; oi < profile->auth_config_override_count; ++oi) {
        const femu_auth_config_override_t *ov = &profile->auth_config_overrides[oi];
        if (oi != 0U) (void)femu_sbuf_put_byte(view.out, ',');
        (void)femu_sbuf_puts(view.out, "{\"config\":{\"client\":");
        if (ov->has_client_permissions) {
          (void)femu_sbuf_puts(view.out, "{\"permissions\":{\"disabledUserDeletion\":");
          (void)femu_sbuf_puts(view.out, ov->disabled_user_deletion ? "true" : "false");
          (void)femu_sbuf_puts(view.out, ",\"disabledUserSignup\":");
          (void)femu_sbuf_puts(view.out, ov->disabled_user_signup ? "true}}" : "false}}");
        } else {
          (void)femu_sbuf_puts(view.out, "null");
        }
        (void)femu_sbuf_puts(view.out, ",\"improvedEmailPrivacy\":");
        if (ov->has_improved_email_privacy) {
          (void)femu_sbuf_puts(view.out, ov->improved_email_privacy ? "true" : "false");
        } else {
          (void)femu_sbuf_puts(view.out, "null");
        }
        (void)femu_sbuf_puts(view.out, "},\"projectId\":");
        (void)femu_sbuf_put_json_str(view.out, ov->project_id);
        (void)femu_sbuf_puts(view.out, ",\"tenantId\":");
        if (ov->tenant_id.len > 0U) {
          (void)femu_sbuf_put_json_str(view.out, ov->tenant_id);
        } else {
          (void)femu_sbuf_puts(view.out, "null");
        }
        (void)femu_sbuf_put_byte(view.out, '}');
      }
      (void)femu_sbuf_put_byte(view.out, ']');
    } else if (strcmp(key, "auth.passwordPolicyOverrides") == 0) {
      (void)femu_sbuf_put_byte(view.out, '[');
      for (size_t oi = 0U; oi < profile->auth_pw_override_count; ++oi) {
        const femu_auth_pw_override_t *ov = &profile->auth_pw_overrides[oi];
        const femu_auth_pw_policy_t *pol = &ov->policy;
        char num[32];
        if (oi != 0U) (void)femu_sbuf_put_byte(view.out, ',');
        (void)femu_sbuf_puts(view.out, "{\"passwordPolicy\":{\"constraints\":{\"maxLength\":");
        if (pol->has_max_length) {
          (void)snprintf(num, sizeof(num), "%u", pol->max_length);
          (void)femu_sbuf_puts(view.out, num);
        } else {
          (void)femu_sbuf_puts(view.out, "null");
        }
        (void)snprintf(num, sizeof(num), ",\"minLength\":%u", pol->min_length);
        (void)femu_sbuf_puts(view.out, num);
        (void)femu_sbuf_puts(view.out, ",\"requireLowercase\":");
        (void)femu_sbuf_puts(view.out, pol->require_lower ? "true" : "false");
        (void)femu_sbuf_puts(view.out, ",\"requireNonAlphanumeric\":");
        (void)femu_sbuf_puts(view.out, pol->require_non_alnum ? "true" : "false");
        (void)femu_sbuf_puts(view.out, ",\"requireNumeric\":");
        (void)femu_sbuf_puts(view.out, pol->require_numeric ? "true" : "false");
        (void)femu_sbuf_puts(view.out, ",\"requireUppercase\":");
        (void)femu_sbuf_puts(view.out, pol->require_upper ? "true" : "false");
        (void)femu_sbuf_puts(view.out, "},\"enforcementState\":");
        show_string(view.out, pol->enforce ? "ENFORCE" : "OFF");
        (void)femu_sbuf_puts(view.out, ",\"forceUpgradeOnSignin\":");
        (void)femu_sbuf_puts(view.out, pol->force_upgrade ? "true}" : "false}");
        (void)femu_sbuf_puts(view.out, ",\"projectId\":");
        (void)femu_sbuf_put_json_str(view.out, ov->project_id);
        (void)femu_sbuf_puts(view.out, ",\"tenantId\":");
        if (ov->tenant_id.len > 0U) {
          (void)femu_sbuf_put_json_str(view.out, ov->tenant_id);
        } else {
          (void)femu_sbuf_puts(view.out, "null");
        }
        (void)femu_sbuf_put_byte(view.out, '}');
      }
      (void)femu_sbuf_put_byte(view.out, ']');
    } else if (strcmp(key, "auth.tenants") == 0) {
      (void)femu_sbuf_put_byte(view.out, '[');
      for (size_t ti = 0U; ti < profile->auth_tenant_seed_count; ++ti) {
        if (ti != 0U) (void)femu_sbuf_put_byte(view.out, ',');
        femu_slice_t raw = profile->auth_tenant_seeds[ti].raw_doc_json;
        (void)femu_sbuf_put(view.out, raw.ptr, raw.len);
      }
      (void)femu_sbuf_put_byte(view.out, ']');
    } else if (strcmp(key, "auth.providers.oidc") == 0 && profile->auth_provider_oidc_present) {
      (void)femu_sbuf_put_byte(view.out, '[');
      for (size_t pi = 0U; pi < profile->auth_provider_oidc_count; ++pi) {
        if (pi != 0U) (void)femu_sbuf_put_byte(view.out, ',');
        femu_slice_t s = profile->auth_provider_oidc_seeds[pi].show_json;
        (void)femu_sbuf_put(view.out, s.ptr, s.len);
      }
      (void)femu_sbuf_put_byte(view.out, ']');
    } else if (strcmp(key, "auth.providers.saml") == 0 && profile->auth_provider_saml_present) {
      (void)femu_sbuf_put_byte(view.out, '[');
      for (size_t pi = 0U; pi < profile->auth_provider_saml_count; ++pi) {
        if (pi != 0U) (void)femu_sbuf_put_byte(view.out, ',');
        femu_slice_t s = profile->auth_provider_saml_seeds[pi].show_json;
        (void)femu_sbuf_put(view.out, s.ptr, s.len);
      }
      (void)femu_sbuf_put_byte(view.out, ']');
    } else if (strcmp(key, "auth.passwordPolicy") == 0 && profile->auth_password_policy_present) {
      char num[32];
      (void)femu_sbuf_puts(view.out, "{\"constraints\":{\"maxLength\":");
      if (profile->auth_password_policy_has_max_length) {
        (void)snprintf(num, sizeof(num), "%u", profile->auth_password_policy_max_length);
        (void)femu_sbuf_puts(view.out, num);
      } else {
        (void)femu_sbuf_puts(view.out, "null");
      }
      (void)snprintf(num, sizeof(num), ",\"minLength\":%u", profile->auth_password_policy_min_length);
      (void)femu_sbuf_puts(view.out, num);
      (void)femu_sbuf_puts(view.out, ",\"requireLowercase\":");
      (void)femu_sbuf_puts(view.out, profile->auth_password_policy_require_lower ? "true" : "false");
      (void)femu_sbuf_puts(view.out, ",\"requireNonAlphanumeric\":");
      (void)femu_sbuf_puts(view.out, profile->auth_password_policy_require_non_alnum ? "true" : "false");
      (void)femu_sbuf_puts(view.out, ",\"requireNumeric\":");
      (void)femu_sbuf_puts(view.out, profile->auth_password_policy_require_numeric ? "true" : "false");
      (void)femu_sbuf_puts(view.out, ",\"requireUppercase\":");
      (void)femu_sbuf_puts(view.out, profile->auth_password_policy_require_upper ? "true" : "false");
      (void)femu_sbuf_puts(view.out, "},\"enforcementState\":");
      show_string(view.out, profile->auth_password_policy_enforce ? "ENFORCE" : "OFF");
      (void)femu_sbuf_puts(view.out, ",\"forceUpgradeOnSignin\":");
      (void)femu_sbuf_puts(view.out, profile->auth_password_policy_force_upgrade ? "true}" : "false}");
    } else if (strcmp(key, "auth.quota") == 0 && profile->auth_signup_quota_explicit) {
      if (!profile->auth_signup_quota_present) {
        (void)femu_sbuf_puts(view.out, "{\"signUpQuotaConfig\":null}");
      } else {
        char start_rfc[FEMU_RFC3339_MAX_BYTES];
        size_t start_len = 0U;
        bool start_ok = femu_format_rfc3339(profile->auth_signup_quota_start, false, start_rfc, &start_len) == FEMU_CLOCK_OK;
        unsigned __int128 total_ns = (unsigned __int128)femu_i128_to_native(profile->auth_signup_quota_duration);
        unsigned __int128 qsecs = total_ns / 1000000000U;
        uint32_t qnanos = (uint32_t)(total_ns % 1000000000U);
        char sec_rev[40];
        size_t sec_n = 0U;
        do {
          sec_rev[sec_n++] = (char)('0' + (int)(qsecs % 10U));
          qsecs /= 10U;
        } while (qsecs > 0U && sec_n < sizeof(sec_rev));
        char dur[64];
        size_t dpos = 0U;
        while (sec_n > 0U) dur[dpos++] = sec_rev[--sec_n];
        (void)snprintf(dur + dpos, sizeof(dur) - dpos, ".%09us", (unsigned)qnanos);
        (void)femu_sbuf_puts(view.out, "{\"signUpQuotaConfig\":{\"quota\":");
        femu_json_val_t qv;
        qv.kind = FEMU_JSON_STRING;
        qv.u.str_val = profile->auth_signup_quota_value;
        show_value(view, qv);
        (void)femu_sbuf_puts(view.out, ",\"quotaDuration\":");
        show_string(view.out, dur);
        (void)femu_sbuf_puts(view.out, ",\"startTime\":");
        if (start_ok) {
          femu_json_val_t sv;
          sv.kind = FEMU_JSON_STRING;
          sv.u.str_val = femu_slice_from_bytes((const uint8_t *)start_rfc, start_len);
          show_value(view, sv);
        } else {
          (void)femu_sbuf_puts(view.out, "null");
        }
        (void)femu_sbuf_puts(view.out, "}}");
      }
    } else if (strcmp(key, "auth.quotaSimulation") == 0 && profile->auth_quota_sim_explicit) {
      static const char *const k_modes[3] = {"off", "observe", "enforce"};
      char buf[160];
      (void)snprintf(buf, sizeof(buf),
                     "{\"algorithm\":\"fixed-window-v1\",\"defaultQuotaPerHour\":%" PRIu64
                     ",\"maxTrackedBuckets\":%" PRIu64 ",\"mode\":\"%s\"}",
                     profile->auth_quota_sim_default_per_hour, profile->auth_quota_sim_max_buckets,
                     k_modes[profile->auth_quota_sim_mode < 3U ? profile->auth_quota_sim_mode : 0U]);
      (void)femu_sbuf_puts(view.out, buf);
    } else if (strcmp(key, "auth.blockingFunctions") == 0 && profile->auth_blocking_functions_configured) {
      (void)femu_sbuf_puts(view.out, "{\"forwardInboundCredentials\":");
      if (profile->auth_blocking_forward_present) {
        (void)femu_sbuf_puts(view.out, "{\"accessToken\":");
        (void)femu_sbuf_puts(view.out, profile->auth_blocking_forward_access_token ? "true" : "false");
        (void)femu_sbuf_puts(view.out, ",\"idToken\":");
        (void)femu_sbuf_puts(view.out, profile->auth_blocking_forward_id_token ? "true" : "false");
        (void)femu_sbuf_puts(view.out, ",\"refreshToken\":");
        (void)femu_sbuf_puts(view.out, profile->auth_blocking_forward_refresh_token ? "true}" : "false}");
      } else {
        (void)femu_sbuf_puts(view.out, "null");
      }
      (void)femu_sbuf_puts(view.out, ",\"triggers\":");
      if (profile->auth_blocking_triggers_present) {
        (void)femu_sbuf_puts(view.out, "{\"beforeCreate\":");
        if (profile->auth_blocking_before_create_present) {
          (void)femu_sbuf_puts(view.out, "{\"function\":");
          femu_json_val_t s = {.kind = FEMU_JSON_STRING, .u.str_val = profile->auth_blocking_before_create_function};
          show_value(view, s);
          (void)femu_sbuf_puts(view.out, ",\"region\":");
          if (profile->auth_blocking_before_create_region.len > 0U) {
            femu_json_val_t r = {.kind = FEMU_JSON_STRING, .u.str_val = profile->auth_blocking_before_create_region};
            show_value(view, r);
          } else {
            (void)femu_sbuf_puts(view.out, "null");
          }
          (void)femu_sbuf_put_byte(view.out, '}');
        } else {
          (void)femu_sbuf_puts(view.out, "null");
        }
        (void)femu_sbuf_puts(view.out, ",\"beforeSignIn\":");
        if (profile->auth_blocking_before_sign_in_present) {
          (void)femu_sbuf_puts(view.out, "{\"function\":");
          femu_json_val_t s = {.kind = FEMU_JSON_STRING, .u.str_val = profile->auth_blocking_before_sign_in_function};
          show_value(view, s);
          (void)femu_sbuf_puts(view.out, ",\"region\":");
          if (profile->auth_blocking_before_sign_in_region.len > 0U) {
            femu_json_val_t r = {.kind = FEMU_JSON_STRING, .u.str_val = profile->auth_blocking_before_sign_in_region};
            show_value(view, r);
          } else {
            (void)femu_sbuf_puts(view.out, "null");
          }
          (void)femu_sbuf_put_byte(view.out, '}');
        } else {
          (void)femu_sbuf_puts(view.out, "null");
        }
        (void)femu_sbuf_put_byte(view.out, '}');
      } else {
        (void)femu_sbuf_puts(view.out, "null");
      }
      (void)femu_sbuf_put_byte(view.out, '}');
    } else if (strcmp(key, "auth.customTokenSigners") == 0) show_string(view.out, "[redacted]");
    else if (strcmp(key, "auth.providers.oidc") == 0) show_providers(view, value);
    else show_value(view, *value);
    (void)femu_sbuf_put_byte(view.out, '}');
  }
}

static bool show_filtered(femu_sbuf_t *out, femu_arena_t *arena, bool explicit_only, bool changed,
                          bool json, const char *only, const char *path) {
  femu_json_val_t rows;
  if (femu_json_parse_preserve_number_kinds(femu_slice_from_bytes(out->buf, out->len), arena, &rows) != FEMU_JSON_OK ||
      rows.kind != FEMU_JSON_ARRAY) return false;
  if (rows.u.array_val.count != SHOW_FIELD_COUNT) return false;
  const femu_json_val_t *ordered[SHOW_FIELD_COUNT] = {0};
  for (size_t i = 0U; i < SHOW_FIELD_COUNT; ++i) {
    const femu_json_val_t *key = show_member(&rows.u.array_val.items[i], "key");
    if (!key || key->kind != FEMU_JSON_STRING) return false;
    size_t j = 0U;
    while (j < SHOW_FIELD_COUNT && !femu_slice_eq(key->u.str_val, femu_slice_from_cstr(show_fields[j].key))) ++j;
    if (j == SHOW_FIELD_COUNT || ordered[j]) return false;
    ordered[j] = &rows.u.array_val.items[i];
  }
  bool ok = false;
  femu_sbuf_t filtered;
  femu_sbuf_init(&filtered, arena, 4096U);
  for (size_t i = 0U; i < rows.u.array_val.count; i++) {
    const femu_json_val_t *row = ordered[i];
    const femu_json_val_t *source = show_member(row, "source"), *value = show_member(row, "value");
    if (source == NULL || source->kind != FEMU_JSON_STRING) goto done;
    femu_slice_t src = source->u.str_val;
    bool written = (src.len >= 8U && memcmp(src.ptr, "explicit", 8U) == 0) || femu_slice_eq(src, femu_slice_from_cstr(".firebaserc"));
    bool standard = femu_slice_eq(src, femu_slice_from_cstr("default")) || femu_slice_eq(src, femu_slice_from_cstr("unset")) ||
                    femu_slice_eq(src, femu_slice_from_cstr("default (schema)"));
    bool ignored = femu_slice_eq(src, femu_slice_from_cstr("accepted, no effect"));
    if ((explicit_only || changed) && !femu_config_show_keep(explicit_only, written, standard, ignored, value != NULL && value->kind != FEMU_JSON_NULL)) continue;
    if (!json) {
      if (!show_text_row(&filtered, row, only, path)) goto done;
      continue;
    }
    femu_slice_t text;
    if (femu_json_write(row, arena, &text) != FEMU_JSON_OK) goto done;
    if (!femu_sbuf_put_byte(&filtered, filtered.len == 0U ? '[' : ',') || !femu_sbuf_put(&filtered, text.ptr, text.len)) goto done;
  }
  if (json && !femu_sbuf_puts(&filtered, filtered.len == 0U ? "[]\n" : "]\n")) goto done;
  ok = !filtered.oom && (filtered.len == 0U || fwrite(filtered.buf, 1U, filtered.len, stdout) == filtered.len);
done:
  femu_sbuf_free(&filtered);
  return ok;
}

#define IGNORED_COUNT (sizeof(ignored_settings) / sizeof(ignored_settings[0]))

static int io_error(const char *action, const char *path, int code) {
  char *label = femu_config_display_path(path);
  fprintf(stderr, "error: cannot %s %s: %s (os error %d)\n", action, label ? label : "", strerror(code), code);
  free(label);
  return 1;
}

static int schema_command(int argc, char **argv) {
  const size_t len = sizeof(config_schema) - 1U;
  if (argc == 3) {
    (void)signal(SIGPIPE, SIG_IGN);
    if ((fwrite(config_schema, 1U, len, stdout) == len && fflush(stdout) == 0) || errno == EPIPE) return 0;
    return io_error("write", "the schema", errno);
  }
  if (strcmp(argv[3], "--out") != 0 || argc > 5) {
    fprintf(stderr, "error: unknown argument %s\nusage: fireemu config show [--config <path>] [--firebase-json <path>] [--only <services>] [--changed|--explicit] [--json]\n"
                    "       fireemu config lint [--config <path>] [--firebase-json <path>] [--json] [--deny-ineffective] [--allow <key>]... [--allow-file <path>]\n"
                    "       fireemu config schema [--out <path>]\n", strcmp(argv[3], "--out") ? argv[3] : argv[5]);
    return 2;
  }
  if (argc == 4) {
    fprintf(stderr, "error: --out needs a value\n");
    return 2;
  }
  const char *path = argv[4];
  struct stat st;
  bool exists = lstat(path, &st) == 0;
  if (!exists && errno != ENOENT) return io_error("inspect", path, errno);
  if (exists && !S_ISREG(st.st_mode)) {
    char *label = femu_config_display_path(path);
    fprintf(stderr, "error: %s is %s\n", label ? label : "", S_ISLNK(st.st_mode) ?
            "a symbolic link and will not be replaced" : "not a regular file");
    free(label);
    return 1;
  }
  const char *slash = strrchr(path, '/');
  const char *name = slash ? slash + 1 : path;
  char tmp[PATH_MAX];
  int n = snprintf(tmp, sizeof(tmp), "%.*s.%s.%ld.0.tmp", (int)(name - path), path, name, (long)getpid());
  if (n < 0 || (size_t)n >= sizeof(tmp)) return io_error("create", path, ENAMETOOLONG);
  int fd = open(tmp, O_CREAT | O_EXCL | O_WRONLY, 0666);
  if (fd < 0) return io_error("create", tmp, errno);
  int error = 0;
  for (size_t pos = 0; pos < len;) {
    ssize_t wrote = write(fd, config_schema + pos, len - pos);
    if (wrote < 0 && errno == EINTR) continue;
    if (wrote <= 0) {
      error = wrote == 0 ? EIO : errno;
      break;
    }
    pos += (size_t)wrote;
  }
  const char *action = "write";
  if (!error && exists && fchmod(fd, st.st_mode & 07777) != 0) {
    error = errno;
    action = "preserve permissions on";
  }
  if (!error && fsync(fd) != 0) {
    error = errno;
    action = "sync";
  }
  if (close(fd) != 0 && !error) error = errno;
  if (!error && rename(tmp, path) == 0) return 0;
  int result = 1;
  if (error) result = io_error(action, tmp, error);
  else {
    int code = errno;
    char *label = femu_config_display_path(path), *temporary = femu_config_display_path(tmp);
    fprintf(stderr, "error: cannot replace %s with %s: %s (os error %d)\n", label ? label : "", temporary ? temporary : "", strerror(code), code);
    free(label);
    free(temporary);
  }
  unlink(tmp);
  return result;
}

typedef struct {
  const char *config, *firebase, *only, *project;
  bool manifest, discovery, json, deny, deny_skips;
  bool allowed[IGNORED_COUNT];
} inspect_options_t;

static bool covers(const char *entry, const char *key) {
  size_t n = strlen(entry);
  if (n >= 2 && strcmp(entry + n - 2, ".*") == 0) return strncmp(entry, key, n - 1) == 0;
  return strcmp(entry, key) == 0;
}

static bool allow_entry(inspect_options_t *options, const char *entry, size_t len) {
  bool valid = !memchr(entry, 0, len);
  for (size_t i = 0; valid && i < SHOW_FIELD_COUNT; ++i) {
    if (!covers(entry, show_fields[i].key)) continue;
    for (size_t j = 0; j < IGNORED_COUNT; ++j) {
      if (covers(entry, ignored_settings[j].key)) options->allowed[j] = true;
    }
    return true;
  }
  femu_ps_buf_t quoted;
  femu_ps_buf_init(&quoted);
  femu_ps_buf_debug_str(&quoted, (const uint8_t *)entry, len);
  fprintf(stderr, "error: --allow: %s names no configuration key (write a key such as bind or firestore.textSearch.fidelity, or a prefix such as firestore.textSearch.*)\n", quoted.failed ? "" : quoted.ptr);
  femu_ps_buf_free(&quoted);
  return false;
}

static bool allow_file(inspect_options_t *options, const char *path) {
  FILE *file = fopen(path, "rb");
  int error = file ? 0 : errno;
  femu_ps_buf_t data;
  femu_ps_buf_init(&data);
  if (file) {
    char block[4096];
    size_t n;
    while ((n = fread(block, 1, sizeof(block), file)) != 0) {
      femu_ps_buf_bytes(&data, block, n);
      if (data.failed) break;
    }
    if (data.failed) error = ENOMEM;
    else if (ferror(file)) error = errno ? errno : EIO;
    fclose(file);
  }
  bool ok = !error && (!data.len || femu_utf8_validate((const uint8_t *)data.ptr, data.len));
  if (!ok) {
    char *display = femu_config_display_path(path);
    if (error) fprintf(stderr, "error: --allow-file %s: cannot read: %s (os error %d)\n", display ? display : path, strerror(error), error);
    else fprintf(stderr, "error: --allow-file %s: the file is not valid UTF-8 (save it as UTF-8, with or without a byte order mark)\n", display ? display : path);
    free(display);
  }
  size_t offset = data.len >= 3 && !memcmp(data.ptr, "\xef\xbb\xbf", 3) ? 3 : 0;
  while (ok && offset < data.len) {
    char *start = data.ptr + offset;
    char *end = memchr(start, '\n', data.len - offset);
    offset = end ? (size_t)(end - data.ptr) + 1 : data.len;
    if (!end) end = data.ptr + data.len;
    char *comment = memchr(start, '#', (size_t)(end - start));
    femu_slice_t trimmed = femu_cli_trim(start, comment ? comment : end);
    if (trimmed.len) {
      char *entry = start + (trimmed.ptr - (const uint8_t *)start);
      entry[trimmed.len] = 0;
      ok = allow_entry(options, entry, trimmed.len);
    }
  }
  femu_ps_buf_free(&data);
  return ok;
}

static bool parse_inspection(int argc, char **argv, inspect_options_t *o) {
  for (int i = o->manifest ? 2 : 3; i < argc; ++i) {
    const char *arg = argv[i];
    const char **dest = NULL;
    if (strcmp(arg, "--json") == 0) o->json = true;
    else if (!o->manifest && strcmp(arg, "--deny-ineffective") == 0) o->deny = true;
    else if (!o->manifest && strcmp(arg, "--deny-skipped-services") == 0) o->deny_skips = true;
    else if (o->manifest && strcmp(arg, "--no-config-discovery") == 0) o->discovery = false;
    else {
      if (strcmp(arg, "--config") == 0) dest = &o->config;
      else if (strcmp(arg, "--firebase-json") == 0) dest = &o->firebase;
      else if (strcmp(arg, "--only") == 0) dest = &o->only;
      else if (o->manifest && (!strcmp(arg, "-P") || !strcmp(arg, "--project"))) dest = &o->project;
      else if (o->manifest || (strcmp(arg, "--allow") && strcmp(arg, "--allow-file"))) {
        fprintf(stderr, "error: unknown argument %s%s\n", arg, o->manifest ? " (run `fireemu capabilities --help` for the options)" : "");
        return false;
      }
      if (++i == argc) {
        fprintf(stderr, "error: %s needs a value\n", arg);
        return false;
      }
      if (dest) *dest = argv[i];
      else if (!strcmp(arg, "--allow") ? !allow_entry(o, argv[i], strlen(argv[i])) : !allow_file(o, argv[i])) return false;
    }
  }
  return true;
}

static bool print_manifest(femu_arena_t *arena, const femu_profile_t *profile) {
  femu_slice_t defaults;
  femu_json_val_t rows;
  if (!femu_profile_development_defaults_json(profile, arena, &defaults) ||
      femu_json_parse(defaults, arena, &rows) != FEMU_JSON_OK || rows.kind != FEMU_JSON_ARRAY) return false;
  printf("%s,\n  \"developmentDefaults\": [", manifest_prefix);
  for (size_t i = 0; i < rows.u.array_val.count; ++i) {
    const femu_json_val_t *row = &rows.u.array_val.items[i];
    printf("%s\n    {", i ? "," : "");
    const char *keys[] = {"key", "source", "value"};
    for (size_t j = 0; j < 3; ++j) {
      const femu_json_val_t *value = show_member(row, keys[j]);
      femu_slice_t text;
      if (!value || femu_json_write(value, arena, &text) != FEMU_JSON_OK) return false;
      printf("%s\n      \"%s\": %.*s", j ? "," : "", keys[j], (int)text.len, (const char *)text.ptr);
    }
    printf("\n    }");
  }
  printf("\n  ],\n  \"productionExact\": %s,\n  \"profile\": \"%s\",\n  \"version\": \"0.79.3\"\n}\n",
         profile->production_exact ? "true" : "false", femu_profile_name(profile->kind));
  return true;
}

static int finish_inspection_output(void) {
  int error = ferror(stdout) ? errno : 0;
  if (fflush(stdout) != 0) error = errno;
  if (!ferror(stdout) && !error) return 0;
  return error == EPIPE ? 0 : io_error("write", "stdout", error ? error : EIO);
}

static int report_inspection(const inspect_options_t *o, femu_arena_t *arena, const femu_profile_t *profile,
                             const femu_json_val_t *doc, const char *path, const char *firebase, const char *skip) {
  femu_sbuf_t out;
  femu_sbuf_init(&out, arena, 4096U);
  size_t denied = 0, count = 0;
  const char *keys[IGNORED_COUNT];
  if (o->json) {
    femu_sbuf_puts(&out, "{\n  \"config\": ");
    if (path) show_string(&out, path);
    else femu_sbuf_puts(&out, "null");
    femu_sbuf_puts(&out, ",\n  \"denied\": [");
  }
  for (size_t i = 0; path && i < IGNORED_COUNT; ++i) {
    const char *key = ignored_settings[i].key;
    if (o->allowed[i] || !show_explicit(doc, key)) continue;
    if (o->json) {
      femu_sbuf_puts(&out, denied ? ",\n    " : "\n    ");
      show_string(&out, key);
    }
    keys[denied++] = key;
  }
  if (o->json) {
    if (denied) femu_sbuf_puts(&out, "\n  ");
    femu_sbuf_puts(&out, "],\n  \"ineffective\": [");
  }
  for (size_t i = 0; path && i < IGNORED_COUNT; ++i) {
    const char *key = ignored_settings[i].key;
    if (!show_explicit(doc, key)) continue;
    char note[256];
    snprintf(note, sizeof(note), "%s %s", key, !strcmp(key, "firestore.rules") ?
             "is accepted but never read; set the Firestore rules file with rules.source (or firestore.rules in firebase.json)" :
             "is accepted for forward compatibility and currently has no effect");
    if (o->manifest) fprintf(stderr, "note: %s: %s\n", path, note);
    else if (o->json) {
      if (count) femu_sbuf_put_byte(&out, ',');
      femu_sbuf_puts(&out, "\n    {\n      \"allowed\": ");
      femu_sbuf_puts(&out, o->allowed[i] ? "true" : "false");
      femu_sbuf_puts(&out, ",\n      \"key\": ");
      show_string(&out, key);
      femu_sbuf_puts(&out, ",\n      \"note\": ");
      show_string(&out, note);
      femu_sbuf_puts(&out, "\n    }");
    } else printf("%s: %s (%s)\n", o->allowed[i] ? "allowed" : "ineffective", note, path);
    ++count;
  }
  if (o->manifest) {
    if (skip) fprintf(stderr, "note: %s: hosting: %s; Hosting is not started (name it in --only to make this an error)\n", firebase, skip);
    femu_sbuf_free(&out);
    return print_manifest(arena, profile) ? finish_inspection_output() : 1;
  }
  if (o->json) {
    if (count) femu_sbuf_puts(&out, "\n  ");
    femu_sbuf_puts(&out, "],\n  \"skippedServices\": [");
    if (skip) {
      femu_sbuf_puts(&out, "\n    {\n      \"path\": ");
      show_string(&out, firebase);
      femu_sbuf_puts(&out, ",\n      \"reason\": ");
      show_string(&out, skip);
      femu_sbuf_puts(&out, ",\n      \"service\": \"hosting\"\n    }\n  ");
    }
    femu_sbuf_puts(&out, "]\n}\n");
    if (out.oom) {
      femu_sbuf_free(&out);
      return 1;
    }
    if (fwrite(out.buf, 1, out.len, stdout) != out.len && errno != EPIPE) {
      int error = errno;
      femu_sbuf_free(&out);
      return io_error("write", "stdout", error ? error : EIO);
    }
  } else {
    if (path && !count) printf("%s: no ineffective settings\n", path);
    if (!path && !skip) puts("no fireemu.toml or fireemu.json to lint; nothing is checked");
    if (skip) {
      char *display = femu_config_display_path(skip);
      printf("skipped: hosting: %s (%s)\n", display ? display : "", firebase);
      free(display);
    }
  }
  femu_sbuf_free(&out);
  if (finish_inspection_output()) return 1;
  if (!femu_config_lint_refuse(o->deny, denied != 0, o->deny_skips, skip != NULL)) return 0;
  if (o->deny && denied) {
    const char *pronoun = denied == 1 ? "it" : "them";
    fprintf(stderr, "error: %s: %zu %s no effect (", path, denied,
            denied == 1 ? "setting is accepted but has" : "settings are accepted but have");
    for (size_t i = 0; i < denied; ++i) fprintf(stderr, "%s%s", i ? ", " : "", keys[i]);
    fprintf(stderr, "); remove %s, or allow %s with --allow <key> or --allow-file <path>\n", pronoun, pronoun);
  } else fprintf(stderr, "error: configured service was skipped due to configuration errors (hosting); fix the configuration or exclude with --only\n");
  return 1;
}

static const char *hosting_site(const femu_json_val_t *site, char *message, size_t cap, bool *oom) {
  if (site->kind != FEMU_JSON_OBJECT) return "hosting site must be an object";
  const femu_json_val_t *pub = show_member(site, "public");
  if (!pub || pub->kind != FEMU_JSON_STRING) return "hosting.public must be a string";
  const char *fields[] = {"site", "target", "cleanUrls", "trailingSlash", "rewrites", "redirects", "headers"};
  const char *errors[] = {"hosting.site must be a string", "hosting.target must be a string",
    "hosting.cleanUrls must be a boolean", "hosting.trailingSlash must be a boolean",
    "hosting.rewrites must be an array", "hosting.redirects must be an array", "hosting.headers must be an array"};
  for (size_t i = 0; i < sizeof(fields)/sizeof(fields[0]); ++i) {
    const femu_json_val_t *value = show_member(site, fields[i]);
    if (!value) continue;
    if (i < 2) {
      if (value->kind != FEMU_JSON_STRING || !value->u.str_val.len) return errors[i];
    } else if (i < 4) {
      if (value->kind != FEMU_JSON_BOOL) return errors[i];
    } else {
      if (value->kind != FEMU_JSON_ARRAY) return errors[i];
      for (size_t j = 0; j < value->u.array_val.count; ++j) {
        const femu_json_val_t *rule = &value->u.array_val.items[j];
        if (rule->kind != FEMU_JSON_OBJECT) {
          return i == 4 ? "hosting.rewrites entries must be objects" : i == 5 ?
                 "hosting.redirects entries must be objects" : "hosting.headers entries must be objects";
        }
        const femu_json_val_t *regex = show_member(rule, "regex");
        if (!regex) continue;
        if (regex->kind != FEMU_JSON_STRING) return "hosting regex must be a string";
        femu_slice_t pattern = regex->u.str_val;
        /* Rust regex crate rejects unescaped '{...}' outside character classes unless it is a valid {m}, {m,}, or {m,n}
         * quantifier attached to a preceding atom (unlike RE2 which treats malformed '{no}' as literal). */
        const char *brace_err = NULL;
        size_t brace_pos = 0;
        {
          bool in_class = false;
          bool has_atom = false;
          for (size_t k = 0; k < pattern.len; ++k) {
            uint8_t ch = pattern.ptr[k];
            if (ch == '\\') {
              if (k + 1U < pattern.len) ++k;
              if (!in_class) has_atom = true;
              continue;
            }
            if (in_class) {
              if (ch == ']') {
                in_class = false;
                has_atom = true;
              }
              continue;
            }
            if (ch == '[') {
              in_class = true;
              continue;
            }
            if (ch == '(' || ch == '|') {
              has_atom = false;
              continue;
            }
            if (ch == '{') {
              size_t p = k + 1U;
              size_t d1 = 0U;
              while (p < pattern.len && pattern.ptr[p] >= '0' && pattern.ptr[p] <= '9') { ++p; ++d1; }
              bool valid = false;
              if (d1 > 0U && p < pattern.len && pattern.ptr[p] == '}') {
                valid = true;
              } else if (d1 > 0U && p < pattern.len && pattern.ptr[p] == ',') {
                ++p;
                while (p < pattern.len && pattern.ptr[p] >= '0' && pattern.ptr[p] <= '9') ++p;
                if (p < pattern.len && pattern.ptr[p] == '}') valid = true;
              }
              if (!valid) {
                if (p < pattern.len && (d1 == 0U || pattern.ptr[p] != '}')) {
                  brace_pos = p;
                  brace_err = "repetition quantifier expects a valid decimal";
                } else {
                  brace_pos = k;
                  brace_err = "unclosed counted repetition";
                }
                break;
              }
              if (!has_atom) {
                brace_pos = k;
                brace_err = "repetition operator missing expression";
                break;
              }
              k = p;
              continue;
            }
            has_atom = true;
          }
        }
        if (brace_err) {
          snprintf(message, cap, "hosting regex: regex parse error:\n    %.*s\n    %*s^\nerror: %s",
                   (int)pattern.len, (const char *)pattern.ptr, (int)brace_pos, "", brace_err);
          return message;
        }
        femu_re2_prog_t prog;
        femu_re2_err_t status = femu_re2_compile(pattern, &prog);
        if (status == FEMU_RE2_OK) femu_re2_destroy(&prog);
        else if (status == FEMU_RE2_ERR_OOM) {
          *oom = true;
          return "hosting regex: out of memory";
        } else {
          const char *why = "invalid regular expression";
          size_t pos = 0;
          for (size_t k = 0; k < pattern.len; ++k) {
            if (pattern.ptr[k] == '\\') { ++k; continue; }
            if (k == 0 && (pattern.ptr[k] == '*' || pattern.ptr[k] == '+' || pattern.ptr[k] == '?')) {
              why = "repetition operator missing expression";
              break;
            }
            if (pattern.ptr[k] == '(' || pattern.ptr[k] == '[') {
              pos = k;
              why = pattern.ptr[k] == '(' ? "unclosed group" : "unclosed character class";
            }
          }
          snprintf(message, cap, "hosting regex: regex parse error:\n    %.*s\n    %*s^\nerror: %s",
                     (int)pattern.len, (const char *)pattern.ptr, (int)pos, "", why);
          return message;
        }
      }
    }
  }
  return NULL;
}

static const char *hosting_error(const femu_json_val_t *root, bool allow, char *err, size_t cap, bool *oom) {
  const femu_json_val_t *hosting = show_member(root, "hosting");
  if (hosting) {
    bool array = hosting->kind == FEMU_JSON_ARRAY;
    if (!array && hosting->kind != FEMU_JSON_OBJECT) return "hosting must be an object or an array of site objects";
    size_t n = array ? hosting->u.array_val.count : 1;
    if (!n) return "hosting must contain at least one site";
    for (size_t i = 0; i < n; ++i) {
      const femu_json_val_t *site = array ? &hosting->u.array_val.items[i] : hosting;
      char message[768];
      const char *reason = hosting_site(site, message, sizeof(message), oom);
      if (reason) {
        if (!array && reason != message) return reason;
        if (!array) { snprintf(err, cap, "%s", reason); return err; }
        snprintf(err, cap, "hosting[%zu]: %s", i, reason);
        return err;
      }
      bool named = show_member(site, "site") != NULL, targeted = show_member(site, "target") != NULL;
      if (named == targeted && (array || named)) {
        if (!array) return "hosting must specify either site or target, not both";
        snprintf(err, cap, "hosting[%zu] must specify %s", i, named ? "either site or target, not both" : "site or target");
        return err;
      }
    }
  }
  const femu_json_val_t *entry = show_setting(root, "emulators.hosting");
  if (entry && !femu_firebase_json_check_hosting(entry, allow, err, cap)) return err;
  return NULL;
}

static bool regular_file(const char *path) {
  struct stat st;
  return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

static void discovery_warning(const char *path, const char *reason) {
  fprintf(stderr, "warning: config discovery skipped %s: it %s, so it may have been put there by someone else; the built-in defaults apply. Load a file explicitly with --config or --firebase-json, or pass --no-config-discovery to silence this warning\n", path, reason);
}

static bool discover_inspection(inspect_options_t *o, char *parent, size_t cap) {
  char dir[PATH_MAX];
  if (!getcwd(dir, sizeof(dir))) return true;
  bool working = true;
  for (;;) {
    struct stat st;
    if (stat(dir, &st) != 0) break;
    if ((st.st_mode & S_IWOTH) || (!working && st.st_uid && st.st_uid != geteuid())) {
      if (working) discovery_warning(dir, "can be written by any user, so it is not searched");
      break;
    }
    if (working) {
      if (regular_file("fireemu.toml")) o->config = "fireemu.toml";
      if (regular_file("fireemu.json")) {
        if (o->config) {
          fprintf(stderr, "error: both fireemu.toml and fireemu.json exist; remove one or select a file with --config\n");
          return false;
        }
        o->config = "fireemu.json";
      }
      if (!o->config && regular_file("firebase.json")) o->firebase = "firebase.json";
      if (o->config || o->firebase) break;
    } else {
      int len = snprintf(parent, cap, "%s/firebase.json", !strcmp(dir, "/") ? "" : dir);
      if (len > 0 && (size_t)len < cap && regular_file(parent)) {
        o->firebase = parent;
        break;
      }
    }
    if (!strcmp(dir, "/")) break;
    char *slash = strrchr(dir, '/');
    if (!slash) break;
    slash[slash == dir ? 1 : 0] = 0;
    working = false;
  }
  return true;
}

static const char discovered_hint[] = " (this file was found by searching from the working directory, not named on the command line; pass --config or --firebase-json to choose the file, or --no-config-discovery to use none)";

static bool inspect_read(const char *path, bool discovered, femu_arena_t *arena, femu_slice_t *text) {
  int fd = open(path, O_RDONLY | O_NONBLOCK);
  if (fd < 0) {
    io_error("read", path, errno);
    return false;
  }
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    close(fd);
    io_error("read", path, EISDIR);
    return false;
  }
  if (discovered && ((st.st_mode & S_IWOTH) || (st.st_uid && st.st_uid != geteuid()))) {
    char why[100];
    snprintf(why, sizeof(why), "is owned by an untrusted user (uid %u)", (unsigned)st.st_uid);
    discovery_warning(path, st.st_uid && st.st_uid != geteuid() ? why : "can be written by any user");
    close(fd);
    *text = (femu_slice_t){0};
    return true;
  }
  FILE *fp = fdopen(fd, "rb");
  if (!fp) {
    close(fd);
    return false;
  }
  uint8_t *buf = femu_arena_alloc(arena, FEMU_CONFIG_MAX_BYTES + 1U);
  size_t n = buf ? fread(buf, 1, FEMU_CONFIG_MAX_BYTES + 1U, fp) : 0;
  int error = !buf ? ENOMEM : ferror(fp) ? errno : 0;
  fclose(fp);
  if (error) {
    io_error("read", path, error);
    return false;
  }
  if (!femu_utf8_validate(buf, n)) {
    char *label = femu_config_display_path(path);
    fprintf(stderr, "error: cannot read %s: stream did not contain valid UTF-8%s\n", label ? label : "", discovered ? discovered_hint : "");
    free(label);
    return false;
  }
  *text = femu_slice_from_bytes(buf, n);
  return true;
}

static bool check_firebase_keys(const femu_json_val_t *root, const char *path, const char *hint) {
  const char *keys[] = {"firebaseJson", "profile", "productionExact", "bind", "projects", "limits", "rules",
                        "appCheck", "events", "eventarc", "scheduler", "trace", "daemon", "auth.enabled",
                        "auth.apiKeys", "auth.requireClientApiKey", "auth.projectIssuer", "auth.idTokenSigning",
                        "auth.customTokenSigners", "auth.allowUnsignedCustomTokens", "auth.allowUnsignedIdTokens",
                        "auth.idpSigners", "auth.idpAssertions", "auth.totp", "auth.mfa", "auth.authorizedDomains",
                        "auth.multiTenant", "auth.tenants", "auth.tenantIdFormat", "auth.secretMaterialization",
                        "auth.forwardInboundCredentials", "auth.improvedEmailPrivacy", "auth.logActionCodes",
                        "auth.passwordPolicy", "auth.passwordPolicyOverrides", "auth.signIn", "auth.client",
                        "auth.configOverrides", "auth.blockingFunctions", "auth.quota", "auth.quotaSimulation"};
  for (size_t i = 0; i < sizeof(keys)/sizeof(keys[0]); ++i) {
    if (show_explicit(root, keys[i])) {
      fprintf(stderr, "error: %s: %s requires a fireemu canonical configuration; add \"schemaVersion\": 1 and pass it with --config%s\n", path, keys[i], hint);
      return false;
    }
  }
  return true;
}

static bool valid_config_json(femu_slice_t text, const char *path, const char *hint) {
  femu_ps_buf_t why;
  femu_ps_buf_init(&why);
  bool ok = femu_ps_serde_json_check(text, &why);
  if (!ok) {
    char *label = femu_config_display_path(path);
    fprintf(stderr, "error: %s does not parse: %s%s\n", label ? label : "", why.failed ? "out of memory" : why.ptr, hint);
    free(label);
  }
  femu_ps_buf_free(&why);
  return ok;
}

static bool catalog_id(femu_slice_t value, const char *prefix) {
  size_t n = strlen(prefix);
  if (value.len != n + 10 || memcmp(value.ptr, prefix, n)) return false;
  for (size_t i = 0; i < 10; ++i) {
    uint8_t b = value.ptr[n+i];
    if (i == 4 || i == 7 ? b != '-' : b < '0' || b > '9') return false;
  }
  return true;
}

static bool setting_is(const femu_json_val_t *doc, const char *key, const char *expected) {
  const femu_json_val_t *value = show_setting(doc, key);
  return value && value->kind == FEMU_JSON_STRING && femu_slice_eq(value->u.str_val, femu_slice_from_cstr(expected));
}

/* config_shape::cross_field considers only explicit pairs, never profile defaults. */
static const char *cross_field_error(const femu_json_val_t *doc, char *message, size_t cap) {
  const femu_json_val_t *catalog = show_setting(doc, "limits.catalog");
  const femu_json_val_t *query = show_setting(doc, "limits.queryCatalog");
  bool standard = setting_is(doc, "firestore.edition", "standard");
  bool enterprise = setting_is(doc, "firestore.edition", "enterprise");
  if (catalog && catalog->kind == FEMU_JSON_STRING && (standard || enterprise) &&
      !catalog_id(catalog->u.str_val, standard ? "firestore-standard-" : "firestore-enterprise-native-")) {
    snprintf(message, cap, "limits.catalog \"%.*s\" does not belong to firestore.edition \"%s\"",
             (int)catalog->u.str_val.len, (const char *)catalog->u.str_val.ptr, standard ? "standard" : "enterprise");
    return message;
  }
  if (standard && query && query->kind == FEMU_JSON_NULL)
    return "firestore.edition \"standard\" needs a limits.queryCatalog; remove the key to leave it unset";
  if (enterprise && query && query->kind == FEMU_JSON_STRING) {
    snprintf(message, cap, "firestore.edition \"enterprise\" cannot use the Standard query catalog \"%.*s\"; use null",
             (int)query->u.str_val.len, (const char *)query->u.str_val.ptr);
    return message;
  }
  if (setting_is(doc, "firestore.pipeline.executionMode", "proxy"))
    return "firestore.pipeline.executionMode \"proxy\" forwards to a real Firestore backend, which fireemu never does";
  if (setting_is(doc, "firestore.textSearch.fidelity", "upstream-proxy"))
    return "firestore.textSearch.fidelity \"upstream-proxy\" forwards to a real Firestore backend, which fireemu never does";
  const femu_json_val_t *lag = show_setting(doc, "firestore.textSearch.visibilityLag");
  if (setting_is(doc, "firestore.textSearch.visibilityPolicy", "virtual-lag") && (!lag || lag->kind == FEMU_JSON_NULL))
    return "firestore.textSearch.visibilityPolicy \"virtual-lag\" needs firestore.textSearch.visibilityLag";
  if (setting_is(doc, "firestore.textSearch.fidelity", "strict-validation-only") &&
      setting_is(doc, "firestore.textSearch.scorePrecision", "exact"))
    return "firestore.textSearch.fidelity \"strict-validation-only\" cannot use scorePrecision \"exact\"";
  return NULL;
}

static bool known_child(const char *parent, femu_slice_t child) {
  size_t n = strlen(parent);
  for (size_t i = 0; i < SHOW_FIELD_COUNT; ++i) {
    const char *key = show_fields[i].key;
    if (strncmp(parent, key, n) || key[n] != '.') continue;
    const char *name = key + n + 1;
    if (strcspn(name, ".") == child.len && !memcmp(child.ptr, name, child.len)) return true;
  }
  return false;
}

/* The runtime does not consume these values. Inspection still checks their schema constraints. */
static bool validate_ignored(const femu_json_val_t *doc, const char *path, const char *hint) {
  static const char *const kinds[] = {"null", "a boolean", "an integer", "a number", "a string", "an array", "an object", "an integer"};
  static const char *const parents[] = {"firestore.pipeline", "firestore.textSearch", "firestore.textSearch.warnings",
                                         "rules.compiledSize", "rules.diagnostics"};
  for (size_t i = 0; i < sizeof(parents) / sizeof(parents[0]); ++i) {
    const femu_json_val_t *section = show_setting(doc, parents[i]);
    if (!section) continue;
    if (section->kind != FEMU_JSON_OBJECT) {
      fprintf(stderr, "error: %s: %s must be an object, found %s%s\n", path, parents[i], kinds[section->kind], hint);
      return false;
    }
    for (size_t j = 0; j < section->u.object_val.count; ++j) {
      femu_slice_t child = section->u.object_val.members[j].key;
      if (!known_child(parents[i], child)) {
        fprintf(stderr, "error: %s: unknown config key %s.%.*s%s\n", path, parents[i], (int)child.len, (const char *)child.ptr, hint);
        return false;
      }
    }
  }
  for (size_t i = 0; i < IGNORED_COUNT; ++i) {
    const ignored_setting_t *setting = &ignored_settings[i];
    const char *key = setting->key;
    const femu_json_val_t *v = show_setting(doc, key);
    if (!v || (v->kind == FEMU_JSON_NULL && setting->nullable)) continue;
    bool limits = !strncmp(key, "limits.", 7);
    char err[1024] = {0};
    if (limits && v->kind != FEMU_JSON_STRING) snprintf(err, sizeof(err), "must be a string");
    else if (limits && !strcmp(key, "limits.enforcement")) {
      if (femu_slice_eq(v->u.str_val, femu_slice_from_cstr("strict")))
        snprintf(err, sizeof(err), "is not implemented; use \"observe\"");
      else if (!femu_slice_eq(v->u.str_val, femu_slice_from_cstr("observe")))
        snprintf(err, sizeof(err), "has an unsupported value \"%.*s\"", (int)v->u.str_val.len, (const char *)v->u.str_val.ptr);
    } else if (limits) {
      bool valid = !strcmp(key, "limits.catalog") ?
          catalog_id(v->u.str_val, "firestore-standard-") || catalog_id(v->u.str_val, "firestore-enterprise-native-") :
          catalog_id(v->u.str_val, !strcmp(key, "limits.queryCatalog") ? "firestore-standard-query-" : "firebase-rules-");
      if (!valid) snprintf(err, sizeof(err), "has an invalid catalog id");
    } else if (setting->choices[0]) {
      bool matches = false;
      femu_ps_buf_t list;
      femu_ps_buf_init(&list);
      for (size_t j = 0; setting->choices[j]; ++j) {
        const char *choice = setting->choices[j];
        if (v->kind == FEMU_JSON_STRING && femu_slice_eq(v->u.str_val, femu_slice_from_cstr(choice))) matches = true;
        if (j) femu_ps_buf_str(&list, ", ");
        femu_ps_buf_debug_str(&list, (const uint8_t *)choice, strlen(choice));
      }
      if (list.failed) snprintf(err, sizeof(err), "out of memory");
      else if (!matches && v->kind == FEMU_JSON_STRING) snprintf(err, sizeof(err), "must be one of %s", list.ptr);
      else if (!matches) snprintf(err, sizeof(err), "must be a string (one of %s), found %s", list.ptr, kinds[v->kind]);
      femu_ps_buf_free(&list);
    } else if (v->kind != setting->kind && !(setting->kind == FEMU_JSON_INT64 && v->kind == FEMU_JSON_UINT64)) {
      snprintf(err, sizeof(err), "must be %s%s, found %s", setting->nullable ? "null or " : "", kinds[setting->kind], kinds[v->kind]);
    } else if (!strcmp(key, "bind")) {
      femu_slice_t host = v->u.str_val;
      if (!femu_slice_eq(host, femu_slice_from_cstr("localhost")) && !femu_slice_eq(host, femu_slice_from_cstr("127.0.0.1")) &&
          !femu_slice_eq(host, femu_slice_from_cstr("::1")) && !femu_slice_eq(host, femu_slice_from_cstr("[::1]"))) {
        femu_ps_buf_t quoted;
        femu_ps_buf_init(&quoted);
        femu_ps_buf_debug_str(&quoted, host.ptr, host.len);
        snprintf(err, sizeof(err), "%s: only loopback hosts are accepted (127.0.0.1, localhost, ::1); fireemu serves without a credential on loopback, so a routable host such as 0.0.0.0 or :: is refused rather than exposing the suite to the network", quoted.failed ? "" : quoted.ptr);
        femu_ps_buf_free(&quoted);
      }
    } else if (v->kind == FEMU_JSON_INT64 && v->u.int64_val < 0) snprintf(err, sizeof(err), "must be at least 0");
    else if (v->kind == FEMU_JSON_ARRAY) {
      for (size_t j = 0; j < v->u.array_val.count; ++j) {
        femu_json_kind_t kind = v->u.array_val.items[j].kind;
        if (kind != FEMU_JSON_STRING) {
          fprintf(stderr, "error: %s: %s[%zu] must be a string, found %s%s\n", path, key, j, kinds[kind], hint);
          return false;
        }
      }
    } else if (v->kind == FEMU_JSON_OBJECT) {
      for (size_t j = 0; j < v->u.object_val.count; ++j) {
        femu_slice_t child = v->u.object_val.members[j].key;
        if (!femu_slice_eq(child, femu_slice_from_cstr("maxLogicalDelayMillis"))) {
          fprintf(stderr, "error: %s: unknown config key %s.%.*s%s\n", path, key, (int)child.len, (const char *)child.ptr, hint);
          return false;
        }
      }
      const femu_json_val_t *delay = show_member(v, "maxLogicalDelayMillis");
      key = "firestore.textSearch.visibilityLag.maxLogicalDelayMillis";
      if (!delay) snprintf(err, sizeof(err), "is required");
      else if (delay->kind != FEMU_JSON_INT64 && delay->kind != FEMU_JSON_UINT64)
        snprintf(err, sizeof(err), "must be an integer, found %s", kinds[delay->kind]);
      else if (delay->kind == FEMU_JSON_INT64 && delay->u.int64_val < 0) snprintf(err, sizeof(err), "must be at least 0");
    }
    if (err[0]) {
      fprintf(stderr, "error: %s: %s %s%s\n", path, key, err, hint);
      return false;
    }
  }
  char message[256];
  const char *reason = cross_field_error(doc, message, sizeof(message));
  if (reason) {
    fprintf(stderr, "error: %s: %s%s\n", path, reason, hint);
    return false;
  }
  return true;
}

static int inspect_command(int argc, char **argv, bool manifest) {
  inspect_options_t o = {.manifest = manifest, .discovery = true};
  femu_product_selection_t selection;
  if (!parse_inspection(argc, argv, &o) ||
      !femu_product_selection_cli(o.only, &selection, manifest ? "error: " : "error: --only: ")) return 2;
  bool discovery = o.discovery && !o.config && !o.firebase;
  char parent[PATH_MAX];
  if (discovery && !discover_inspection(&o, parent, sizeof(parent))) return 1;
  const char *hint = discovery && (o.config || o.firebase) ? discovered_hint : "";
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 16384U)) return 1;
  femu_config_t cfg = {0};
  femu_profile_init(&cfg.profile);
  femu_profile_set(&cfg.profile, FEMU_PROFILE_STRICT);
  femu_profile_set_production_exact(&cfg.profile, false);
  femu_json_val_t doc = {0}, fb_root = {0};
  femu_slice_t fb_text = {0};
  char err[1024] = {0}, reference[PATH_MAX], reason[1024];
  const char *skip = NULL;
  char *path = NULL, *fb_label = NULL;
  int result = 1;
  if (o.config) {
    femu_slice_t text;
    if (!inspect_read(o.config, discovery, &arena, &text)) goto done;
    const char *ext = strrchr(o.config, '.');
    if (text.ptr && (!ext || strcasecmp(ext, ".toml")) && !valid_config_json(text, o.config, hint)) goto done;
    if (!text.ptr) o.config = NULL;
    else if ((!ext || strcasecmp(ext, ".toml")) && femu_json_parse(text, &arena, &fb_root) == FEMU_JSON_OK &&
             !show_member(&fb_root, "schemaVersion")) {
      if (!check_firebase_keys(&fb_root, o.config, hint)) goto done;
      if (!o.firebase) {
        o.firebase = o.config;
        fb_text = text;
      }
      o.config = NULL;
    } else {
      path = femu_config_display_path(o.config);
      if (!path || !femu_config_inspect_text(o.config, text, &cfg, &arena, &doc, hint)) goto done;
      if (!validate_ignored(&doc, path, hint)) goto done;
      if (!o.firebase && cfg.firebase_json[0]) {
        if (!femu_firebase_json_join(o.config, cfg.firebase_json, reference, sizeof(reference))) {
          fprintf(stderr, "error: firebaseJson: the path is too long\n");
          goto done;
        }
        o.firebase = reference;
      }
    }
  }
  femu_firebase_json_t fb = {0};
  if (o.firebase && !fb_text.ptr) {
    if (!inspect_read(o.firebase, discovery && !o.config, &arena, &fb_text)) goto done;
    if (!fb_text.ptr) o.firebase = NULL;
    else if (!valid_config_json(fb_text, o.firebase, hint)) goto done;
  }
  if (o.firebase) {
    fb_label = femu_config_display_path(o.firebase);
    char base[PATH_MAX] = ".";
    const char *slash = strrchr(o.firebase, '/');
    if (slash) {
      size_t n = slash == o.firebase ? 1 : (size_t)(slash - o.firebase);
      if (n >= sizeof(base)) goto done;
      memcpy(base, o.firebase, n);
      base[n] = 0;
    }
    if (!fb_label || !femu_firebase_json_parse_network_for_lint(cfg.allow_non_loopback_hosts, fb_text, fb_label, base,
                                                                &fb, NULL, NULL, err, sizeof(err))) goto done;
    if (femu_json_parse(fb_text, &arena, &fb_root) != FEMU_JSON_OK || !check_firebase_keys(&fb_root, fb_label, hint)) goto done;
    bool oom = false;
    if (!selection.given || selection.hosting) skip = hosting_error(&fb_root, cfg.allow_non_loopback_hosts, reason, sizeof(reason), &oom);
    if (skip && (selection.given || oom)) {
      fprintf(stderr, "error: %s%s\n", skip, hint);
      goto done;
    }
  }
  const femu_json_val_t *hosting = o.firebase && !skip && (!selection.given || selection.hosting) ? show_member(&fb_root, "hosting") : NULL;
  if (!femu_firebase_json_inspect_project(o.firebase, &fb, discovery, o.project, cfg.auth_project, hosting, err, sizeof(err))) goto done;
  (void)signal(SIGPIPE, SIG_IGN);
  result = report_inspection(&o, &arena, &cfg.profile, &doc, path, fb_label, skip);
done:
  if (result && err[0]) fprintf(stderr, "error: %s%s\n", err, hint);
  free(path);
  free(fb_label);
  femu_config_destroy(&cfg);
  femu_arena_destroy(&arena);
  return result;
}

int femu_cli_config_show(int argc, char **argv) {
  if (argc >= 2 && !strcmp(argv[1], "capabilities")) return inspect_command(argc, argv, true);
  if (argc >= 3 && !strcmp(argv[2], "schema")) return schema_command(argc, argv);
  if (argc >= 3 && !strcmp(argv[2], "lint")) return inspect_command(argc, argv, false);
  const char *path = NULL, *only = NULL;
  bool json = false, explicit_only = false, changed = false;
  for (int i = 3; i < argc; i++) {
    if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) path = argv[++i];
    else if (strcmp(argv[i], "--only") == 0) {
      if (i + 1 == argc) {
        fprintf(stderr, "error: --only needs a value\n");
        return 2;
      }
      only = argv[++i];
    } else if (strcmp(argv[i], "--json") == 0) json = true;
    else if (strcmp(argv[i], "--explicit") == 0) explicit_only = true;
    else if (strcmp(argv[i], "--changed") == 0) changed = true;
    else {
      fprintf(stderr, "usage: femu_cli config show --config FILE [--only SERVICES] [--explicit] [--changed] [--json]\n");
      return 2;
    }
  }
  femu_product_selection_t selection;
  if (!femu_product_selection_cli(only, &selection, "error: --only: ")) return 2;
  if (argc < 3 || strcmp(argv[2], "show") != 0 || path == NULL) {
    fprintf(stderr, "usage: femu_cli config show --config FILE [--only SERVICES] [--explicit] [--changed] [--json]\n");
    return 2;
  }
  char err[512] = {0};
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 16384U)) {
    fprintf(stderr, "error: %s: out of memory\n", path);
    return 1;
  }
  femu_config_t cfg;
  femu_json_val_t document;
  if (!femu_config_load_cli(path, &cfg, NULL, NULL, &arena, &document)) {
    femu_arena_destroy(&arena);
    return 1;
  }
  femu_sbuf_t output;
  femu_sbuf_init(&output, &arena, 4096U);
  char *display_path = femu_config_display_path(path);
  appcheck_view_t appcheck = {&output, display_path, &cfg, show_member(&document, "appCheck"), selection.appcheck_targets};
  const bool implicit = cfg.profile.kind == FEMU_PROFILE_STRICT && !cfg.profile.production_exact;
  bool ok = display_path != NULL && femu_appcheck_inspect_config(appcheck.section, appcheck.targets, implicit, show_appcheck, &appcheck, err, sizeof(err));
  if (ok) {
    show_document_t view = {&output, path, &document};
    show_priority(view, &cfg);
    show_ignored_settings(view);
    show_schema_settings(view, &cfg);
    ok = show_project_settings(view, &cfg, err, sizeof(err)) && femu_sbuf_puts(&output, "]\n") &&
         show_filtered(&output, &arena, explicit_only, changed, json, only, display_path) && fflush(stdout) == 0;
  }
  free(display_path);
  femu_sbuf_free(&output);
  femu_config_destroy(&cfg);
  femu_arena_destroy(&arena);
  if (!ok && strncmp(err, "firebase.json: emulators.", sizeof("firebase.json: emulators.") - 1U) == 0)
    fprintf(stderr, "error: %s\n", err);
  else if (!ok) fprintf(stderr, "error: %s: %s\n", path, err[0] != '\0' ? err : "cannot render configuration");
  return ok ? 0 : 1;
}
