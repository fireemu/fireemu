#include "femu_profile.h"

#include <stdio.h>
#include <string.h>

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
  p->kind = kind;
  p->enforce_limits = strict;
  p->missing_indexes = strict ? FEMU_MISSING_INDEXES_REFUSE : FEMU_MISSING_INDEXES_REPORT;
  p->undeclared_buckets = strict ? FEMU_UNDECLARED_BUCKETS_WARN : FEMU_UNDECLARED_BUCKETS_CREATE;
  p->storage_cors_unlisted_none = false;
  p->lone_surrogates = strict ? FEMU_LONE_SURROGATES_PRODUCTION : FEMU_LONE_SURROGATES_OFFICIAL;
  p->token_acceptance = strict ? FEMU_TOKEN_ACCEPTANCE_VERIFIED : FEMU_TOKEN_ACCEPTANCE_EMULATOR_MOCK;
  p->implicit_database_creation = !strict;
  p->refuse_without_ruleset = strict;
  p->end_user_transactions = !strict;
  p->official_query_answers = !strict;
  /* The official emulator keeps a finished task's name forever; strict's development default frees it at once. */
  p->functions_task_name_reuse = strict ? FEMU_TASK_NAME_REUSE_IMMEDIATE : FEMU_TASK_NAME_REUSE_RETAINED;
  p->appcheck_debug_tokens = strict ? FEMU_APPCHECK_DEBUG_TOKENS_ANY : FEMU_APPCHECK_DEBUG_TOKENS_REGISTERED;
  /* A new production project protects against email enumeration; the official Auth emulator starts with it off. */
  if (!p->auth_improved_email_privacy_explicit) p->auth_improved_email_privacy = strict;
}

void femu_profile_set_production_exact(femu_profile_t *p, bool exact) {
  bool strict = p->kind == FEMU_PROFILE_STRICT;
  p->production_exact = exact;
  p->undeclared_buckets = exact ? FEMU_UNDECLARED_BUCKETS_REFUSE
                                : (strict ? FEMU_UNDECLARED_BUCKETS_WARN : FEMU_UNDECLARED_BUCKETS_CREATE);
  p->storage_cors_unlisted_none = exact;
  p->auth_allow_unsigned_custom_tokens = !exact;
  p->auth_allow_unsigned_id_tokens = !exact;
  p->auth_totp_reveal_codes = !exact;
  p->caller_times_clock = exact;
  p->auth_idp_assertions_signed = exact;
  p->eventarc_authentication_production = exact;
  p->listen_stream_lifetime_one_hour = exact;
  p->auth_tenant_id_format_generated = exact;
  p->pubsub_dead_letter_iam = exact;
  p->database_default_access_locked = exact;
  p->functions_auth_blocking_token_production = exact;
  p->functions_task_name_reuse = exact ? FEMU_TASK_NAME_REUSE_PRODUCTION
                                       : (strict ? FEMU_TASK_NAME_REUSE_IMMEDIATE : FEMU_TASK_NAME_REUSE_RETAINED);
  p->functions_task_dispatch_deadline_seconds = exact ? 600U : 60U;
  p->functions_task_retry_defaults_production = exact;
  p->functions_task_retry_backoff_production = exact;
  p->functions_isolation_function = exact;
  p->hosting_cache_control_production = exact;
  p->hosting_client_country_ignored = exact;
  p->appcheck_debug_tokens =
      (!exact && strict) ? FEMU_APPCHECK_DEBUG_TOKENS_ANY : FEMU_APPCHECK_DEBUG_TOKENS_REGISTERED;
}

bool femu_profile_parse(femu_slice_t text, femu_profile_kind_t *out) {
  if (femu_slice_eq(text, femu_slice_from_cstr("emulator"))) {
    *out = FEMU_PROFILE_EMULATOR;
    return true;
  }
  if (femu_slice_eq(text, femu_slice_from_cstr("strict"))) {
    *out = FEMU_PROFILE_STRICT;
    return true;
  }
  return false;
}

const char *femu_profile_name(femu_profile_kind_t kind) {
  return kind == FEMU_PROFILE_STRICT ? "strict" : "emulator";
}

/* The development default applies where neither the configuration nor production's setup says otherwise
 * (`setup_free_project_enablement`). */
static bool setup_free_project_enablement(const femu_profile_t *p) {
  return p->kind == FEMU_PROFILE_STRICT && !p->production_exact;
}

femu_tristate_t femu_profile_effective_allow_tenants(const femu_profile_t *p) {
  if (p->auth_allow_tenants_configured != FEMU_TRISTATE_UNSET) return p->auth_allow_tenants_configured;
  return setup_free_project_enablement(p) ? FEMU_TRISTATE_TRUE : FEMU_TRISTATE_UNSET;
}

femu_mfa_state_t femu_profile_effective_mfa_state(const femu_profile_t *p) {
  if (p->auth_mfa_configured != FEMU_MFA_STATE_UNSET) return p->auth_mfa_configured;
  return setup_free_project_enablement(p) ? FEMU_MFA_STATE_ENABLED : FEMU_MFA_STATE_UNSET;
}

const char *femu_profile_banner_line(femu_profile_kind_t kind) {
  return kind == FEMU_PROFILE_STRICT
             ? "  profile: strict (behaves like production Firebase where the official emulators do not)"
             : "  profile: emulator (reproduces the official emulators, including their documented limitations)";
}

static const char *bool_text(bool b) {
  return b ? "true" : "false";
}

/* The value of one development default as `record_development_defaults` spells it; `scratch` holds a number. */
const char *femu_profile_development_default_value(const femu_profile_t *p, femu_devdef_key_t key, char scratch[16]) {
  switch (key) {
    case FEMU_DEVDEF_AUTH_ALLOW_UNSIGNED_CUSTOM_TOKENS:
      return bool_text(p->auth_allow_unsigned_custom_tokens);
    case FEMU_DEVDEF_AUTH_ALLOW_UNSIGNED_ID_TOKENS:
      return bool_text(p->auth_allow_unsigned_id_tokens);
    case FEMU_DEVDEF_AUTH_IDP_ASSERTIONS:
      return p->auth_idp_assertions_signed ? "signed" : "fixture";
    case FEMU_DEVDEF_EVENTARC_AUTHENTICATION:
      return p->eventarc_authentication_production ? "production" : "permissive";
    case FEMU_DEVDEF_FIRESTORE_LISTEN_STREAM_LIFETIME:
      return p->listen_stream_lifetime_one_hour ? "oneHour" : "unlimited";
    case FEMU_DEVDEF_AUTH_TENANT_ID_FORMAT:
      return p->auth_tenant_id_format_generated ? "generated" : "readable";
    case FEMU_DEVDEF_AUTH_MULTI_TENANT_ALLOW_TENANTS: {
      femu_tristate_t t = femu_profile_effective_allow_tenants(p);
      return t == FEMU_TRISTATE_TRUE ? "true" : (t == FEMU_TRISTATE_FALSE ? "false" : "unset");
    }
    case FEMU_DEVDEF_AUTH_MFA_STATE: {
      static const char *const k_states[] = {"unset", "DISABLED", "ENABLED", "MANDATORY"};
      return k_states[femu_profile_effective_mfa_state(p)];
    }
    case FEMU_DEVDEF_PUBSUB_DEAD_LETTER_AUTHORIZATION:
      return p->pubsub_dead_letter_iam ? "iam" : "implicit";
    case FEMU_DEVDEF_APPCHECK_DEBUG_TOKENS:
      return p->appcheck_debug_tokens == FEMU_APPCHECK_DEBUG_TOKENS_ANY ? "any" : "registered";
    case FEMU_DEVDEF_DATABASE_DEFAULT_ACCESS:
      return p->database_default_access_locked ? "locked" : "open";
    case FEMU_DEVDEF_FUNCTIONS_AUTH_BLOCKING_TOKEN:
      return p->functions_auth_blocking_token_production ? "production" : "emulated";
    case FEMU_DEVDEF_FUNCTIONS_ISOLATION:
      return p->functions_isolation_function ? "function" : "codebase";
    case FEMU_DEVDEF_HOSTING_CACHE_CONTROL:
      return p->hosting_cache_control_production ? "production" : "none";
    case FEMU_DEVDEF_HOSTING_CLIENT_COUNTRY:
      return p->hosting_client_country_ignored ? "ignored" : "honoured";
    case FEMU_DEVDEF_STORAGE_UNDECLARED_BUCKETS: {
      static const char *const k_modes[] = {"create", "warn", "refuse"};
      return k_modes[p->undeclared_buckets];
    }
    case FEMU_DEVDEF_FUNCTIONS_TASK_NAME_REUSE: {
      static const char *const k_modes[] = {"retained", "immediate", "production"};
      return k_modes[p->functions_task_name_reuse];
    }
    case FEMU_DEVDEF_FUNCTIONS_TASK_DISPATCH_DEADLINE_SECONDS:
      (void)snprintf(scratch, 16U, "%u", (unsigned)p->functions_task_dispatch_deadline_seconds);
      return scratch;
    case FEMU_DEVDEF_FUNCTIONS_TASK_RETRY_DEFAULTS:
      return p->functions_task_retry_defaults_production ? "production" : "emulated";
    case FEMU_DEVDEF_FUNCTIONS_TASK_RETRY_BACKOFF:
      return p->functions_task_retry_backoff_production ? "production" : "declared";
    case FEMU_DEVDEF_AUTH_TOTP_REVEAL_CODES:
      return bool_text(p->auth_totp_reveal_codes);
    case FEMU_DEVDEF_DAEMON_CALLER_TIMES:
      return p->caller_times_clock ? "clock" : "clockOrWall";
    case FEMU_DEVDEF_COUNT:
      break;
  }
  return "";
}

static const char *const k_devdef_names[FEMU_DEVDEF_COUNT] = {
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
  if ((p->explicit_keys & (1U << (unsigned)key)) != 0U) return "explicit";
  if (key == FEMU_DEVDEF_AUTH_IDP_ASSERTIONS && p->auth_idp_assertions_from_signers) return "derived from auth.idpSigners";
  if (key == FEMU_DEVDEF_PUBSUB_DEAD_LETTER_AUTHORIZATION && p->pubsub_dead_letter_from_project_numbers) {
    return "derived from pubsub.projectNumbers";
  }
  if (key == FEMU_DEVDEF_EVENTARC_AUTHENTICATION && p->eventarc_from_credentials) return "derived from eventarc.oauthCredentials";
  if (p->production_exact) return "productionExact";
  if (key == FEMU_DEVDEF_APPCHECK_DEBUG_TOKENS && p->appcheck_block) return "derived from the appCheck block";
  return "default";
}

/* Appends `text` to `buf` at `*len`; `false` when it does not fit. The texts are fixed spellings without characters
 * JSON escapes. */
static bool put(char *buf, size_t cap, size_t *len, const char *text) {
  size_t n = strlen(text);
  if (n >= cap - *len) return false;
  memcpy(buf + *len, text, n);
  *len += n;
  buf[*len] = '\0';
  return true;
}

static bool put_development_defaults(const femu_profile_t *p, char *buf, size_t cap, size_t *len) {
  if (!put(buf, cap, len, "[")) return false;
  for (unsigned k = 0U; k < (unsigned)FEMU_DEVDEF_COUNT; k++) {
    char scratch[16];
    femu_devdef_key_t key = (femu_devdef_key_t)k;
    if ((k > 0U && !put(buf, cap, len, ",")) || !put(buf, cap, len, "{\"key\":\"") ||
        !put(buf, cap, len, k_devdef_names[k]) || !put(buf, cap, len, "\",\"source\":\"") ||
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
  char buf[FEMU_PROFILE_JSON_CAP];
  size_t len = 0U;
  buf[0] = '\0';
  return put_development_defaults(p, buf, sizeof(buf), &len) && finish(arena, buf, len, out);
}

bool femu_profile_capabilities_json(const femu_profile_t *p, femu_arena_t *arena, femu_slice_t *out) {
  char buf[FEMU_PROFILE_JSON_CAP];
  size_t len = 0U;
  buf[0] = '\0';
  bool ok = put(buf, sizeof(buf), &len, "{\"developmentDefaults\":") &&
            put_development_defaults(p, buf, sizeof(buf), &len) &&
            put(buf, sizeof(buf), &len, ",\"functions\":true,\"h2cGrpc\":true,\"productionExact\":") &&
            put(buf, sizeof(buf), &len, bool_text(p->production_exact)) &&
            put(buf, sizeof(buf), &len, ",\"profile\":\"") && put(buf, sizeof(buf), &len, femu_profile_name(p->kind)) &&
            put(buf, sizeof(buf), &len, "\",\"schemaVersion\":1,\"snapshots\":true,\"version\":\"" FEMU_VERSION
                                        "\",\"virtualClock\":true}");
  return ok && finish(arena, buf, len, out);
}
