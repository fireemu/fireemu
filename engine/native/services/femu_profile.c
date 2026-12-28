#include "femu_profile.h"
#include "femu_authcfg_profile_append.h"
#include "femu_authcfg_profile_rules.h"
#include "femu_authcfg_profile_values.h"
#include "femu_auth_token_scan.h"

#include <stdio.h>
#include <string.h>

_Static_assert(FEMU_PROFILE_EMULATOR == 0 && FEMU_PROFILE_STRICT == 1, "profile labels");
_Static_assert(FEMU_TRISTATE_UNSET == 0 && FEMU_MFA_STATE_UNSET == 0, "femu_profile_setup_default's unset");

_Static_assert(FEMU_APPCHECK_DEBUG_TOKENS_REGISTERED == 0 && FEMU_APPCHECK_DEBUG_TOKENS_ANY == 1, "debug mode");
_Static_assert(FEMU_UNDECLARED_BUCKETS_CREATE == 0 && FEMU_UNDECLARED_BUCKETS_WARN == 1 && FEMU_UNDECLARED_BUCKETS_REFUSE == 2, "bucket mode");
_Static_assert(FEMU_TASK_NAME_REUSE_RETAINED == 0 && FEMU_TASK_NAME_REUSE_IMMEDIATE == 1 && FEMU_TASK_NAME_REUSE_PRODUCTION == 2, "task mode");
_Static_assert(FEMU_MFA_STATE_DISABLED == 1 && FEMU_MFA_STATE_ENABLED == 2 && FEMU_MFA_STATE_MANDATORY == 3, "MFA labels");
_Static_assert(FEMU_TRISTATE_FALSE == 1 && FEMU_TRISTATE_TRUE == 2, "tenant labels");
_Static_assert(FEMU_DEVDEF_COUNT <= 32, "development default bitset");
_Static_assert(FEMU_DEVDEF_AUTH_IDP_ASSERTIONS == 2 &&
               FEMU_DEVDEF_EVENTARC_AUTHENTICATION == 3 &&
               FEMU_DEVDEF_FIRESTORE_LISTEN_STREAM_LIFETIME == 4 &&
               FEMU_DEVDEF_AUTH_TENANT_ID_FORMAT == 5 &&
               FEMU_DEVDEF_PUBSUB_DEAD_LETTER_AUTHORIZATION == 8 &&
               FEMU_DEVDEF_APPCHECK_DEBUG_TOKENS == 9 &&
               FEMU_DEVDEF_DATABASE_DEFAULT_ACCESS == 10 &&
               FEMU_DEVDEF_FUNCTIONS_AUTH_BLOCKING_TOKEN == 11 &&
               FEMU_DEVDEF_FUNCTIONS_ISOLATION == 12 &&
               FEMU_DEVDEF_HOSTING_CACHE_CONTROL == 13 &&
               FEMU_DEVDEF_HOSTING_CLIENT_COUNTRY == 14 &&
               FEMU_DEVDEF_FUNCTIONS_TASK_RETRY_DEFAULTS == 18 &&
               FEMU_DEVDEF_FUNCTIONS_TASK_RETRY_BACKOFF == 19 &&
               FEMU_DEVDEF_DAEMON_CALLER_TIMES == 21, "binary development defaults");

/* Reference `crates/fireemu/src/config.rs`: `CompatibilityProfile` (264-369), `set_profile` (5030-5058),
 * `set_production_exact` (5068-5155), `record_development_defaults` (5157-5330), `effective_allow_tenants` and
 * `effective_auth_mfa` (3551-3573); `main.rs` (5032-5037) for the banner; `control.rs` (1040-1052) for the manifest. */

void femu_profile_init(femu_profile_t *p) {
  memset(p, 0, sizeof(*p));
  p->auth_totp_period_seconds = 30U;
  p->auth_totp_digits = 6U;
  p->auth_totp_window_steps = 1U;
  p->auth_totp_enrollment_session_ttl_seconds = 900LL;
  p->firestore_location = femu_slice_from_cstr("nam5");
  p->auth_quota_sim_mode = 0U;
  p->auth_quota_sim_default_per_hour = 100ULL;
  p->auth_quota_sim_max_buckets = 4096ULL;
  p->auth_log_action_codes = true;
  p->rules_denial_log = true;
  femu_profile_set(p, FEMU_PROFILE_EMULATOR);
  femu_profile_set_production_exact(p, false);
}

void femu_profile_set(femu_profile_t *p, femu_profile_kind_t kind) {
  bool strict = kind == FEMU_PROFILE_STRICT;
  uint8_t mode = femu_profile_default_mode(strict, false);
  p->kind = kind;
  p->enforce_limits = strict;
  p->firestore_assertion_port = false;
  p->missing_indexes = strict ? FEMU_MISSING_INDEXES_REFUSE : FEMU_MISSING_INDEXES_REPORT;
  p->undeclared_buckets = (femu_undeclared_buckets_t)mode;
  p->storage_cors_unlisted_none = false;
  p->lone_surrogates = strict ? FEMU_LONE_SURROGATES_PRODUCTION : FEMU_LONE_SURROGATES_OFFICIAL;
  p->token_acceptance = strict ? FEMU_TOKEN_ACCEPTANCE_VERIFIED : FEMU_TOKEN_ACCEPTANCE_EMULATOR_MOCK;
  p->implicit_database_creation = !strict;
  p->refuse_without_ruleset = strict;
  p->end_user_transactions = !strict;
  p->official_query_answers = !strict;
  /* The official emulator keeps a finished task's name forever; strict's development default frees it at once. */
  p->functions_task_name_reuse = (femu_task_name_reuse_t)mode;
  p->appcheck_debug_tokens = (femu_appcheck_debug_tokens_t)femu_profile_debug_mode(strict, false);
  /* A new production project protects against email enumeration; the official Auth emulator starts with it off. */
  bool configured = p->auth_improved_email_privacy_explicit;
  p->auth_improved_email_privacy = femu_profile_email_privacy(strict, configured, configured && p->auth_improved_email_privacy);
}

void femu_profile_set_production_exact(femu_profile_t *p, bool exact) {
  bool strict = p->kind == FEMU_PROFILE_STRICT;
  uint8_t mode = femu_profile_default_mode(strict, exact);
  p->production_exact = exact;
  p->undeclared_buckets = (femu_undeclared_buckets_t)mode;
  p->storage_cors_unlisted_none = exact;
  p->auth_allow_unsigned_custom_tokens = !exact;
  p->auth_allow_unsigned_id_tokens = !exact;
  p->auth_allow_cross_project_id_tokens = false;
  p->auth_totp_reveal_codes = !exact;
  p->caller_times_clock = exact;
  p->auth_idp_assertions_signed = exact;
  p->eventarc_authentication_production = exact;
  p->listen_stream_lifetime_one_hour = exact;
  p->auth_tenant_id_format_generated = exact;
  p->pubsub_dead_letter_iam = exact;
  p->database_default_access_locked = exact;
  p->functions_auth_blocking_token_production = exact;
  p->functions_task_name_reuse = (femu_task_name_reuse_t)mode;
  p->functions_task_dispatch_deadline_seconds = exact ? 600U : 60U;
  p->functions_task_retry_defaults_production = exact;
  p->functions_task_retry_backoff_production = exact;
  p->functions_isolation_function = exact;
  p->hosting_cache_control_production = exact;
  p->hosting_client_country_ignored = exact;
  p->appcheck_debug_tokens = (femu_appcheck_debug_tokens_t)femu_profile_debug_mode(strict, exact);
}

bool femu_profile_parse(femu_slice_t text, femu_profile_kind_t *out) {
  if (femu_auth_text_is(text.ptr, text.len, (const uint8_t *)"emulator", 8U)) {
    *out = FEMU_PROFILE_EMULATOR;
    return true;
  }
  if (femu_auth_text_is(text.ptr, text.len, (const uint8_t *)"strict", 6U)) {
    *out = FEMU_PROFILE_STRICT;
    return true;
  }
  return false;
}

femu_tristate_t femu_profile_effective_allow_tenants(const femu_profile_t *p) {
  return (femu_tristate_t)femu_profile_setup_default((uint8_t)p->auth_allow_tenants_configured, p->kind == FEMU_PROFILE_STRICT,
                                                     p->production_exact, FEMU_TRISTATE_TRUE);
}

femu_mfa_state_t femu_profile_effective_mfa_state(const femu_profile_t *p) {
  return (femu_mfa_state_t)femu_profile_setup_default((uint8_t)p->auth_mfa_configured, p->kind == FEMU_PROFILE_STRICT,
                                                      p->production_exact, FEMU_MFA_STATE_ENABLED);
}

/* The value of one development default as `record_development_defaults` spells it; `scratch` holds a number. */
const char *femu_profile_development_default_value(const femu_profile_t *p, femu_devdef_key_t key, char scratch[16]) {
  switch (key) {
    case FEMU_DEVDEF_AUTH_ALLOW_UNSIGNED_CUSTOM_TOKENS:
      return femu_profile_switch_text(p->auth_allow_unsigned_custom_tokens);
    case FEMU_DEVDEF_AUTH_ALLOW_UNSIGNED_ID_TOKENS:
      return femu_profile_switch_text(p->auth_allow_unsigned_id_tokens);
    case FEMU_DEVDEF_AUTH_IDP_ASSERTIONS:
      return femu_profile_binary_text((uint32_t)key, p->auth_idp_assertions_signed);
    case FEMU_DEVDEF_EVENTARC_AUTHENTICATION:
      return femu_profile_binary_text((uint32_t)key, p->eventarc_authentication_production);
    case FEMU_DEVDEF_FIRESTORE_LISTEN_STREAM_LIFETIME:
      return femu_profile_binary_text((uint32_t)key, p->listen_stream_lifetime_one_hour);
    case FEMU_DEVDEF_AUTH_TENANT_ID_FORMAT:
      return femu_profile_binary_text((uint32_t)key, p->auth_tenant_id_format_generated);
    case FEMU_DEVDEF_AUTH_MULTI_TENANT_ALLOW_TENANTS: {
      femu_tristate_t t = femu_profile_effective_allow_tenants(p);
      return femu_profile_tenant_text((uint32_t)t);
    }
    case FEMU_DEVDEF_AUTH_MFA_STATE:
      return femu_profile_mfa_text((uint32_t)femu_profile_effective_mfa_state(p));
    case FEMU_DEVDEF_PUBSUB_DEAD_LETTER_AUTHORIZATION:
      return femu_profile_binary_text((uint32_t)key, p->pubsub_dead_letter_iam);
    case FEMU_DEVDEF_APPCHECK_DEBUG_TOKENS:
      return femu_profile_binary_text((uint32_t)key, p->appcheck_debug_tokens == FEMU_APPCHECK_DEBUG_TOKENS_ANY);
    case FEMU_DEVDEF_DATABASE_DEFAULT_ACCESS:
      return femu_profile_binary_text((uint32_t)key, p->database_default_access_locked);
    case FEMU_DEVDEF_FUNCTIONS_AUTH_BLOCKING_TOKEN:
      return femu_profile_binary_text((uint32_t)key, p->functions_auth_blocking_token_production);
    case FEMU_DEVDEF_FUNCTIONS_ISOLATION:
      return femu_profile_binary_text((uint32_t)key, p->functions_isolation_function);
    case FEMU_DEVDEF_HOSTING_CACHE_CONTROL:
      return femu_profile_binary_text((uint32_t)key, p->hosting_cache_control_production);
    case FEMU_DEVDEF_HOSTING_CLIENT_COUNTRY:
      return femu_profile_binary_text((uint32_t)key, p->hosting_client_country_ignored);
    case FEMU_DEVDEF_STORAGE_UNDECLARED_BUCKETS:
      return femu_profile_bucket_text((uint32_t)p->undeclared_buckets);
    case FEMU_DEVDEF_FUNCTIONS_TASK_NAME_REUSE:
      return femu_profile_task_text((uint32_t)p->functions_task_name_reuse);
    case FEMU_DEVDEF_FUNCTIONS_TASK_DISPATCH_DEADLINE_SECONDS:
      (void)snprintf(scratch, 16U, "%u", (unsigned)p->functions_task_dispatch_deadline_seconds);
      return scratch;
    case FEMU_DEVDEF_FUNCTIONS_TASK_RETRY_DEFAULTS:
      return femu_profile_binary_text((uint32_t)key, p->functions_task_retry_defaults_production);
    case FEMU_DEVDEF_FUNCTIONS_TASK_RETRY_BACKOFF:
      return femu_profile_binary_text((uint32_t)key, p->functions_task_retry_backoff_production);
    case FEMU_DEVDEF_AUTH_TOTP_REVEAL_CODES:
      return femu_profile_switch_text(p->auth_totp_reveal_codes);
    case FEMU_DEVDEF_DAEMON_CALLER_TIMES:
      return femu_profile_binary_text((uint32_t)key, p->caller_times_clock);
    case FEMU_DEVDEF_COUNT:
      break;
  }
  return "";
}

const char *const femu_devdef_names[FEMU_DEVDEF_COUNT] = {
    "auth.allowUnsignedCustomTokens",
    "auth.allowUnsignedIdTokens",
    "auth.idpAssertions",
    "eventarc.authentication",
    "firestore.listenStreamLifetime",
    "auth.tenantIdFormat",
    "auth.multiTenant.allowTenants",
    "auth.mfa.state",
    "pubsub.deadLetterAuthorization",
    "appCheck.debugTokens",
    "database.defaultAccess",
    "functions.authBlockingToken",
    "functions.isolation",
    "hosting.cacheControl",
    "hosting.clientCountry",
    "storage.undeclaredBuckets",
    "functions.taskNameReuse",
    "functions.taskDispatchDeadlineSeconds",
    "functions.taskRetryDefaults",
    "functions.taskRetryBackoff",
    "auth.totp.revealCodes",
    "daemon.callerTimes",
};

/* Where a development default's value came from (`record_development_defaults`): written by the configuration,
 * `productionExact`, the `appCheck` block's own rule, or the profile's default. */
const char *femu_profile_development_default_source(const femu_profile_t *p, femu_devdef_key_t key) {
  return femu_profile_source_text((uint32_t)key, femu_profile_explicit_key(p->explicit_keys, (uint32_t)key),
                                  p->auth_idp_assertions_from_signers, p->pubsub_dead_letter_from_project_numbers,
                                  p->eventarc_from_credentials, p->production_exact, p->appcheck_block);
}

/* Appends `text` to `buf` at `*len`; `false` when it does not fit. The texts are fixed spellings without characters
 * JSON escapes. */
static bool put(char *buf, size_t cap, size_t *len, const char *text) {
  return femu_profile_append((uint8_t *)buf, cap, len, (const uint8_t *)text, strlen(text));
}

static bool put_development_defaults(const femu_profile_t *p, char *buf, size_t cap, size_t *len) {
  if (!put(buf, cap, len, "[")) return false;
  for (unsigned k = 0U; k < (unsigned)FEMU_DEVDEF_COUNT; k++) {
    char scratch[16];
    femu_devdef_key_t key = (femu_devdef_key_t)k;
    if ((k > 0U && !put(buf, cap, len, ",")) || !put(buf, cap, len, "{\"key\":\"") ||
        !put(buf, cap, len, femu_devdef_names[k]) || !put(buf, cap, len, "\",\"source\":\"") ||
        !put(buf, cap, len, femu_profile_development_default_source(p, key)) || !put(buf, cap, len, "\",\"value\":\"") ||
        !put(buf, cap, len, femu_profile_development_default_value(p, key, scratch)) || !put(buf, cap, len, "\"}")) {
      return false;
    }
  }
  return put(buf, cap, len, "]");
}

/* Large enough for every development default with its longest spelling. */
#define FEMU_PROFILE_JSON_CAP 4096U

static bool finish(femu_arena_t *arena, const char *buf, size_t len, femu_slice_t *out) {
  uint8_t *dst = (uint8_t *)femu_arena_alloc(arena, len + 1U);
  if (dst == NULL) return false;
  memcpy(dst, buf, len + 1U);
  *out = femu_slice_from_bytes(dst, len);
  return true;
}

bool femu_profile_development_defaults_json(const femu_profile_t *p, femu_arena_t *arena, femu_slice_t *out) {
  char buf[FEMU_PROFILE_JSON_CAP] = {0};
  size_t len = 0U;
  return put_development_defaults(p, buf, sizeof(buf), &len) && finish(arena, buf, len, out);
}

bool femu_profile_capabilities_json(const femu_profile_t *p, uint16_t assertion_port, femu_arena_t *arena, femu_slice_t *out) {
  char buf[FEMU_PROFILE_JSON_CAP] = {0};
  size_t len = 0U;
  char assertion[80] = "";
  if (assertion_port != 0U) {
    (void)snprintf(assertion, sizeof(assertion), ",\"firestoreAssertHost\":\"127.0.0.1:%u\"", (unsigned)assertion_port);
  }
  bool ok = put(buf, sizeof(buf), &len, "{\"developmentDefaults\":") &&
            put_development_defaults(p, buf, sizeof(buf), &len) && put(buf, sizeof(buf), &len, assertion) &&
            put(buf, sizeof(buf), &len, ",\"functions\":true,\"h2cGrpc\":true,\"productionExact\":") &&
            put(buf, sizeof(buf), &len, femu_profile_switch_text(p->production_exact)) &&
            put(buf, sizeof(buf), &len, ",\"profile\":\"") && put(buf, sizeof(buf), &len, femu_profile_name(p->kind)) &&
            put(buf, sizeof(buf), &len, "\",\"schemaVersion\":1,\"snapshots\":true,\"version\":\"" FEMU_VERSION
                                        "\",\"virtualClock\":true}");
  return ok && finish(arena, buf, len, out);
}
