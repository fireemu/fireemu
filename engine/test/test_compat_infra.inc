/* Compatibility regressions for the strict profile, the configuration file, the CLI and the per-product extra-route tables.
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_COMPAT_INFRA and in
   test/suites/12-compat-infra.suite, so the main table and the shared files need no edit to add one. */

#include "femu_auth_internal.h"
#include "femu_config.h"
#include "femu_profile.h"
#include "../tools/femu_cli_reload.h"

#define FEMU_TEST_SUITES_COMPAT_INFRA(X)        \
  X(test_compat_infra_profile_derivations)      \
  X(test_compat_infra_profile_matrix)           \
  X(test_compat_infra_config_json)              \
  X(test_compat_infra_config_toml)              \
  X(test_compat_infra_config_refusals)          \
  X(test_compat_infra_config_sections)          \
  X(test_compat_infra_toml_edges)               \
  X(test_compat_infra_server_profile)           \
  X(test_compat_infra_server_rules_at_init)     \
  X(test_compat_infra_route_tables_decline)     \
  X(test_compat_infra_ready_after_banner)       \
  X(test_compat_infra_process_group)            \
  X(test_compat_infra_count_power)              \
  X(test_compat_infra_vector_distance)          \
  X(test_compat_infra_publish_ready)            \
  X(test_compat_infra_cli)                      \
  X(test_compat_infra_checkout_runner)          \
  X(test_compat_infra_auth_token_flags)

/* The values `set_profile` and `set_production_exact` write (reference `config.rs` 264-369, 5030-5155). */
static FEMU_TEST_NOINLINE void test_compat_infra_profile_derivations(void) {
  femu_profile_t p;
  memset(&p, 0xA5, sizeof(p));
  femu_profile_init(&p);
  /* This build's default: the emulator profile, every development default, nothing explicit. */
  CHECK(p.kind == FEMU_PROFILE_EMULATOR && !p.production_exact && p.explicit_keys == 0U && !p.appcheck_block);
  CHECK(!p.enforce_limits && p.missing_indexes == FEMU_MISSING_INDEXES_REPORT);
  CHECK(p.undeclared_buckets == FEMU_UNDECLARED_BUCKETS_CREATE && !p.storage_cors_unlisted_none);
  CHECK(p.lone_surrogates == FEMU_LONE_SURROGATES_OFFICIAL && p.token_acceptance == FEMU_TOKEN_ACCEPTANCE_EMULATOR_MOCK);
  CHECK(p.implicit_database_creation && !p.refuse_without_ruleset && p.end_user_transactions && p.official_query_answers);
  CHECK(p.functions_task_name_reuse == FEMU_TASK_NAME_REUSE_RETAINED);
  CHECK(p.appcheck_debug_tokens == FEMU_APPCHECK_DEBUG_TOKENS_REGISTERED && !p.auth_improved_email_privacy);
  CHECK(p.auth_allow_unsigned_custom_tokens && p.auth_allow_unsigned_id_tokens && p.auth_totp_reveal_codes);
  CHECK(!p.caller_times_clock && !p.auth_idp_assertions_signed && !p.eventarc_authentication_production);
  CHECK(!p.listen_stream_lifetime_one_hour && !p.auth_tenant_id_format_generated && !p.pubsub_dead_letter_iam);
  CHECK(!p.database_default_access_locked && !p.functions_auth_blocking_token_production);
  CHECK(p.functions_task_dispatch_deadline_seconds == 60U && !p.functions_task_retry_defaults_production);
  CHECK(!p.functions_task_retry_backoff_production && !p.functions_isolation_function);
  CHECK(!p.hosting_cache_control_production && !p.hosting_client_country_ignored);
  CHECK(femu_profile_effective_allow_tenants(&p) == FEMU_TRISTATE_UNSET);
  CHECK(femu_profile_effective_mfa_state(&p) == FEMU_MFA_STATE_UNSET);

  /* `strict`: every derived switch flips, and the setup-free project enablement applies. */
  femu_profile_set(&p, FEMU_PROFILE_STRICT);
  femu_profile_set_production_exact(&p, false);
  CHECK(p.kind == FEMU_PROFILE_STRICT && !p.production_exact);
  CHECK(p.enforce_limits && p.missing_indexes == FEMU_MISSING_INDEXES_REFUSE);
  CHECK(p.undeclared_buckets == FEMU_UNDECLARED_BUCKETS_WARN && !p.storage_cors_unlisted_none);
  CHECK(p.lone_surrogates == FEMU_LONE_SURROGATES_PRODUCTION && p.token_acceptance == FEMU_TOKEN_ACCEPTANCE_VERIFIED);
  CHECK(!p.implicit_database_creation && p.refuse_without_ruleset && !p.end_user_transactions && !p.official_query_answers);
  CHECK(p.functions_task_name_reuse == FEMU_TASK_NAME_REUSE_IMMEDIATE);
  CHECK(p.appcheck_debug_tokens == FEMU_APPCHECK_DEBUG_TOKENS_ANY && p.auth_improved_email_privacy);
  CHECK(p.auth_allow_unsigned_custom_tokens && p.auth_allow_unsigned_id_tokens && p.auth_totp_reveal_codes);
  CHECK(femu_profile_effective_allow_tenants(&p) == FEMU_TRISTATE_TRUE);
  CHECK(femu_profile_effective_mfa_state(&p) == FEMU_MFA_STATE_ENABLED);

  /* `productionExact`: production's value of every development default; the strict enablement no longer applies. */
  femu_profile_set_production_exact(&p, true);
  CHECK(p.production_exact && p.undeclared_buckets == FEMU_UNDECLARED_BUCKETS_REFUSE && p.storage_cors_unlisted_none);
  CHECK(!p.auth_allow_unsigned_custom_tokens && !p.auth_allow_unsigned_id_tokens && !p.auth_totp_reveal_codes);
  CHECK(p.caller_times_clock && p.auth_idp_assertions_signed && p.eventarc_authentication_production);
  CHECK(p.listen_stream_lifetime_one_hour && p.auth_tenant_id_format_generated && p.pubsub_dead_letter_iam);
  CHECK(p.database_default_access_locked && p.functions_auth_blocking_token_production);
  CHECK(p.functions_task_name_reuse == FEMU_TASK_NAME_REUSE_PRODUCTION);
  CHECK(p.functions_task_dispatch_deadline_seconds == 600U && p.functions_task_retry_defaults_production);
  CHECK(p.functions_task_retry_backoff_production && p.functions_isolation_function);
  CHECK(p.hosting_cache_control_production && p.hosting_client_country_ignored);
  CHECK(p.appcheck_debug_tokens == FEMU_APPCHECK_DEBUG_TOKENS_REGISTERED);
  CHECK(femu_profile_effective_allow_tenants(&p) == FEMU_TRISTATE_UNSET);
  CHECK(femu_profile_effective_mfa_state(&p) == FEMU_MFA_STATE_UNSET);
  /* Leaving `productionExact` restores the strict profile's development defaults. */
  femu_profile_set_production_exact(&p, false);
  CHECK(p.undeclared_buckets == FEMU_UNDECLARED_BUCKETS_WARN && p.functions_task_name_reuse == FEMU_TASK_NAME_REUSE_IMMEDIATE);
  CHECK(p.appcheck_debug_tokens == FEMU_APPCHECK_DEBUG_TOKENS_ANY && !p.storage_cors_unlisted_none);

  /* A configured multi-tenant switch or MFA state wins over the enablement in both directions. */
  p.auth_allow_tenants_configured = FEMU_TRISTATE_FALSE;
  p.auth_mfa_configured = FEMU_MFA_STATE_MANDATORY;
  CHECK(femu_profile_effective_allow_tenants(&p) == FEMU_TRISTATE_FALSE);
  CHECK(femu_profile_effective_mfa_state(&p) == FEMU_MFA_STATE_MANDATORY);
  femu_profile_set_production_exact(&p, true);
  CHECK(femu_profile_effective_allow_tenants(&p) == FEMU_TRISTATE_FALSE);

  /* An explicit `auth.improvedEmailPrivacy` survives a later profile choice. */
  femu_profile_init(&p);
  p.auth_improved_email_privacy_explicit = true;
  p.auth_improved_email_privacy = false;
  femu_profile_set(&p, FEMU_PROFILE_STRICT);
  CHECK(!p.auth_improved_email_privacy);
  p.auth_improved_email_privacy_explicit = false;
  femu_profile_set(&p, FEMU_PROFILE_STRICT);
  CHECK(p.auth_improved_email_privacy);
  femu_profile_set(&p, FEMU_PROFILE_EMULATOR);
  CHECK(!p.auth_improved_email_privacy);

  /* Names (`parse_config` / `as_str`): only the two canonical spellings. */
  femu_profile_kind_t k = FEMU_PROFILE_STRICT;
  CHECK(femu_profile_parse(femu_slice_from_cstr("emulator"), &k) && k == FEMU_PROFILE_EMULATOR);
  CHECK(femu_profile_parse(femu_slice_from_cstr("strict"), &k) && k == FEMU_PROFILE_STRICT);
  static const char *const k_refused[] = {"", "Strict", "firebase", "strict ", "emulato", "emulators"};
  for (size_t i = 0U; i < sizeof(k_refused) / sizeof(k_refused[0]); i++) {
    CHECK(!femu_profile_parse(femu_slice_from_cstr(k_refused[i]), &k) && k == FEMU_PROFILE_STRICT);
  }
  CHECK(strcmp(femu_profile_name(FEMU_PROFILE_STRICT), "strict") == 0);
  CHECK(strcmp(femu_profile_name(FEMU_PROFILE_EMULATOR), "emulator") == 0);

  /* The banner line (`main.rs` 5032-5037), as `firestore-probe` reads it: `^  profile: (strict|emulator) \(...\)$`. */
  CHECK(strcmp(femu_profile_banner_line(FEMU_PROFILE_STRICT),
               "  profile: strict (behaves like production Firebase where the official emulators do not)") == 0);
  CHECK(strcmp(femu_profile_banner_line(FEMU_PROFILE_EMULATOR),
               "  profile: emulator (reproduces the official emulators, including their documented limitations)") == 0);
}

/* `fireemu capabilities --config` of the reference over a PICT table of profile x productionExact x the explicit keys
 * this build reads (verification model: scratchpad profile-matrix.pict with its seed rows). Use the explicit
 * emulator profile for rows originally recorded against the official emulator compatibility settings. */
typedef struct {
  const char *config;
  bool ok;
  const char *expected; /* the manifest's profile part, or the error message */
} ci_matrix_row_t;

static const ci_matrix_row_t k_ci_matrix[] = {
    {"{\"schemaVersion\":1,\"profile\":\"emulator\"}", true, "{\"developmentDefaults\":[{\"key\":\"auth.allowUnsignedCustomTokens\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.allowUnsignedIdTokens\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.idpAssertions\",\"source\":\"default\",\"value\":\"fixture\"},{\"key\":\"eventarc.authentication\",\"source\":\"default\",\"value\":\"permissive\"},{\"key\":\"firestore.listenStreamLifetime\",\"source\":\"default\",\"value\":\"unlimited\"},{\"key\":\"auth.tenantIdFormat\",\"source\":\"default\",\"value\":\"readable\"},{\"key\":\"auth.multiTenant.allowTenants\",\"source\":\"default\",\"value\":\"unset\"},{\"key\":\"auth.mfa.state\",\"source\":\"default\",\"value\":\"unset\"},{\"key\":\"pubsub.deadLetterAuthorization\",\"source\":\"default\",\"value\":\"implicit\"},{\"key\":\"appCheck.debugTokens\",\"source\":\"default\",\"value\":\"registered\"},{\"key\":\"database.defaultAccess\",\"source\":\"default\",\"value\":\"open\"},{\"key\":\"functions.authBlockingToken\",\"source\":\"default\",\"value\":\"emulated\"},{\"key\":\"functions.isolation\",\"source\":\"default\",\"value\":\"codebase\"},{\"key\":\"hosting.cacheControl\",\"source\":\"default\",\"value\":\"none\"},{\"key\":\"hosting.clientCountry\",\"source\":\"default\",\"value\":\"honoured\"},{\"key\":\"storage.undeclaredBuckets\",\"source\":\"default\",\"value\":\"create\"},{\"key\":\"functions.taskNameReuse\",\"source\":\"default\",\"value\":\"retained\"},{\"key\":\"functions.taskDispatchDeadlineSeconds\",\"source\":\"default\",\"value\":\"60\"},{\"key\":\"functions.taskRetryDefaults\",\"source\":\"default\",\"value\":\"emulated\"},{\"key\":\"functions.taskRetryBackoff\",\"source\":\"default\",\"value\":\"declared\"},{\"key\":\"auth.totp.revealCodes\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"daemon.callerTimes\",\"source\":\"default\",\"value\":\"clockOrWall\"}],\"productionExact\":false,\"profile\":\"emulator\"}"}, /* emulator absent absent absent absent */
    {"{\"schemaVersion\":1,\"profile\":\"strict\",\"productionExact\":true}", true, "{\"developmentDefaults\":[{\"key\":\"auth.allowUnsignedCustomTokens\",\"source\":\"productionExact\",\"value\":\"false\"},{\"key\":\"auth.allowUnsignedIdTokens\",\"source\":\"productionExact\",\"value\":\"false\"},{\"key\":\"auth.idpAssertions\",\"source\":\"productionExact\",\"value\":\"signed\"},{\"key\":\"eventarc.authentication\",\"source\":\"productionExact\",\"value\":\"production\"},{\"key\":\"firestore.listenStreamLifetime\",\"source\":\"productionExact\",\"value\":\"oneHour\"},{\"key\":\"auth.tenantIdFormat\",\"source\":\"productionExact\",\"value\":\"generated\"},{\"key\":\"auth.multiTenant.allowTenants\",\"source\":\"productionExact\",\"value\":\"unset\"},{\"key\":\"auth.mfa.state\",\"source\":\"productionExact\",\"value\":\"unset\"},{\"key\":\"pubsub.deadLetterAuthorization\",\"source\":\"productionExact\",\"value\":\"iam\"},{\"key\":\"appCheck.debugTokens\",\"source\":\"productionExact\",\"value\":\"registered\"},{\"key\":\"database.defaultAccess\",\"source\":\"productionExact\",\"value\":\"locked\"},{\"key\":\"functions.authBlockingToken\",\"source\":\"productionExact\",\"value\":\"production\"},{\"key\":\"functions.isolation\",\"source\":\"productionExact\",\"value\":\"function\"},{\"key\":\"hosting.cacheControl\",\"source\":\"productionExact\",\"value\":\"production\"},{\"key\":\"hosting.clientCountry\",\"source\":\"productionExact\",\"value\":\"ignored\"},{\"key\":\"storage.undeclaredBuckets\",\"source\":\"productionExact\",\"value\":\"refuse\"},{\"key\":\"functions.taskNameReuse\",\"source\":\"productionExact\",\"value\":\"production\"},{\"key\":\"functions.taskDispatchDeadlineSeconds\",\"source\":\"productionExact\",\"value\":\"600\"},{\"key\":\"functions.taskRetryDefaults\",\"source\":\"productionExact\",\"value\":\"production\"},{\"key\":\"functions.taskRetryBackoff\",\"source\":\"productionExact\",\"value\":\"production\"},{\"key\":\"auth.totp.revealCodes\",\"source\":\"productionExact\",\"value\":\"false\"},{\"key\":\"daemon.callerTimes\",\"source\":\"productionExact\",\"value\":\"clock\"}],\"productionExact\":true,\"profile\":\"strict\"}"}, /* strict true absent absent absent */
    {"{\"schemaVersion\":1,\"profile\":\"emulator\",\"productionExact\":true}", false, "productionExact requires the strict profile"}, /* emulator true absent absent absent */
    {"{\"schemaVersion\":1,\"profile\":\"strict\",\"productionExact\":false,\"storage\":{\"undeclaredBuckets\":\"warn\"},\"functions\":{\"taskNameReuse\":\"production\"},\"appCheck\":{\"debugTokens\":\"any\"}}", true, "{\"developmentDefaults\":[{\"key\":\"auth.allowUnsignedCustomTokens\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.allowUnsignedIdTokens\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.idpAssertions\",\"source\":\"default\",\"value\":\"fixture\"},{\"key\":\"eventarc.authentication\",\"source\":\"default\",\"value\":\"permissive\"},{\"key\":\"firestore.listenStreamLifetime\",\"source\":\"default\",\"value\":\"unlimited\"},{\"key\":\"auth.tenantIdFormat\",\"source\":\"default\",\"value\":\"readable\"},{\"key\":\"auth.multiTenant.allowTenants\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.mfa.state\",\"source\":\"default\",\"value\":\"ENABLED\"},{\"key\":\"pubsub.deadLetterAuthorization\",\"source\":\"default\",\"value\":\"implicit\"},{\"key\":\"appCheck.debugTokens\",\"source\":\"explicit\",\"value\":\"any\"},{\"key\":\"database.defaultAccess\",\"source\":\"default\",\"value\":\"open\"},{\"key\":\"functions.authBlockingToken\",\"source\":\"default\",\"value\":\"emulated\"},{\"key\":\"functions.isolation\",\"source\":\"default\",\"value\":\"codebase\"},{\"key\":\"hosting.cacheControl\",\"source\":\"default\",\"value\":\"none\"},{\"key\":\"hosting.clientCountry\",\"source\":\"default\",\"value\":\"honoured\"},{\"key\":\"storage.undeclaredBuckets\",\"source\":\"explicit\",\"value\":\"warn\"},{\"key\":\"functions.taskNameReuse\",\"source\":\"explicit\",\"value\":\"production\"},{\"key\":\"functions.taskDispatchDeadlineSeconds\",\"source\":\"default\",\"value\":\"60\"},{\"key\":\"functions.taskRetryDefaults\",\"source\":\"default\",\"value\":\"emulated\"},{\"key\":\"functions.taskRetryBackoff\",\"source\":\"default\",\"value\":\"declared\"},{\"key\":\"auth.totp.revealCodes\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"daemon.callerTimes\",\"source\":\"default\",\"value\":\"clockOrWall\"}],\"productionExact\":false,\"profile\":\"strict\"}"}, /* strict false warn production any */
    {"{\"schemaVersion\":1,\"profile\":\"emulator\",\"storage\":{\"undeclaredBuckets\":\"warn\"}}", false, "storage.undeclaredBuckets \"warn\" requires the strict profile"}, /* emulator absent warn absent absent */
    {"{\"schemaVersion\":1,\"profile\":\"strict\",\"productionExact\":true,\"storage\":{\"undeclaredBuckets\":\"create\"},\"functions\":{\"taskNameReuse\":\"immediate\"},\"appCheck\":{}}", true, "{\"developmentDefaults\":[{\"key\":\"auth.allowUnsignedCustomTokens\",\"source\":\"productionExact\",\"value\":\"false\"},{\"key\":\"auth.allowUnsignedIdTokens\",\"source\":\"productionExact\",\"value\":\"false\"},{\"key\":\"auth.idpAssertions\",\"source\":\"productionExact\",\"value\":\"signed\"},{\"key\":\"eventarc.authentication\",\"source\":\"productionExact\",\"value\":\"production\"},{\"key\":\"firestore.listenStreamLifetime\",\"source\":\"productionExact\",\"value\":\"oneHour\"},{\"key\":\"auth.tenantIdFormat\",\"source\":\"productionExact\",\"value\":\"generated\"},{\"key\":\"auth.multiTenant.allowTenants\",\"source\":\"productionExact\",\"value\":\"unset\"},{\"key\":\"auth.mfa.state\",\"source\":\"productionExact\",\"value\":\"unset\"},{\"key\":\"pubsub.deadLetterAuthorization\",\"source\":\"productionExact\",\"value\":\"iam\"},{\"key\":\"appCheck.debugTokens\",\"source\":\"productionExact\",\"value\":\"registered\"},{\"key\":\"database.defaultAccess\",\"source\":\"productionExact\",\"value\":\"locked\"},{\"key\":\"functions.authBlockingToken\",\"source\":\"productionExact\",\"value\":\"production\"},{\"key\":\"functions.isolation\",\"source\":\"productionExact\",\"value\":\"function\"},{\"key\":\"hosting.cacheControl\",\"source\":\"productionExact\",\"value\":\"production\"},{\"key\":\"hosting.clientCountry\",\"source\":\"productionExact\",\"value\":\"ignored\"},{\"key\":\"storage.undeclaredBuckets\",\"source\":\"explicit\",\"value\":\"create\"},{\"key\":\"functions.taskNameReuse\",\"source\":\"explicit\",\"value\":\"immediate\"},{\"key\":\"functions.taskDispatchDeadlineSeconds\",\"source\":\"productionExact\",\"value\":\"600\"},{\"key\":\"functions.taskRetryDefaults\",\"source\":\"productionExact\",\"value\":\"production\"},{\"key\":\"functions.taskRetryBackoff\",\"source\":\"productionExact\",\"value\":\"production\"},{\"key\":\"auth.totp.revealCodes\",\"source\":\"productionExact\",\"value\":\"false\"},{\"key\":\"daemon.callerTimes\",\"source\":\"productionExact\",\"value\":\"clock\"}],\"productionExact\":true,\"profile\":\"strict\"}"}, /* strict true create immediate empty */
    {"{\"schemaVersion\":1,\"profile\":\"strict\"}", true, "{\"developmentDefaults\":[{\"key\":\"auth.allowUnsignedCustomTokens\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.allowUnsignedIdTokens\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.idpAssertions\",\"source\":\"default\",\"value\":\"fixture\"},{\"key\":\"eventarc.authentication\",\"source\":\"default\",\"value\":\"permissive\"},{\"key\":\"firestore.listenStreamLifetime\",\"source\":\"default\",\"value\":\"unlimited\"},{\"key\":\"auth.tenantIdFormat\",\"source\":\"default\",\"value\":\"readable\"},{\"key\":\"auth.multiTenant.allowTenants\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.mfa.state\",\"source\":\"default\",\"value\":\"ENABLED\"},{\"key\":\"pubsub.deadLetterAuthorization\",\"source\":\"default\",\"value\":\"implicit\"},{\"key\":\"appCheck.debugTokens\",\"source\":\"default\",\"value\":\"any\"},{\"key\":\"database.defaultAccess\",\"source\":\"default\",\"value\":\"open\"},{\"key\":\"functions.authBlockingToken\",\"source\":\"default\",\"value\":\"emulated\"},{\"key\":\"functions.isolation\",\"source\":\"default\",\"value\":\"codebase\"},{\"key\":\"hosting.cacheControl\",\"source\":\"default\",\"value\":\"none\"},{\"key\":\"hosting.clientCountry\",\"source\":\"default\",\"value\":\"honoured\"},{\"key\":\"storage.undeclaredBuckets\",\"source\":\"default\",\"value\":\"warn\"},{\"key\":\"functions.taskNameReuse\",\"source\":\"default\",\"value\":\"immediate\"},{\"key\":\"functions.taskDispatchDeadlineSeconds\",\"source\":\"default\",\"value\":\"60\"},{\"key\":\"functions.taskRetryDefaults\",\"source\":\"default\",\"value\":\"emulated\"},{\"key\":\"functions.taskRetryBackoff\",\"source\":\"default\",\"value\":\"declared\"},{\"key\":\"auth.totp.revealCodes\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"daemon.callerTimes\",\"source\":\"default\",\"value\":\"clockOrWall\"}],\"productionExact\":false,\"profile\":\"strict\"}"}, /* strict absent absent absent absent */
    {"{\"schemaVersion\":1,\"profile\":\"emulator\"}", true, "{\"developmentDefaults\":[{\"key\":\"auth.allowUnsignedCustomTokens\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.allowUnsignedIdTokens\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.idpAssertions\",\"source\":\"default\",\"value\":\"fixture\"},{\"key\":\"eventarc.authentication\",\"source\":\"default\",\"value\":\"permissive\"},{\"key\":\"firestore.listenStreamLifetime\",\"source\":\"default\",\"value\":\"unlimited\"},{\"key\":\"auth.tenantIdFormat\",\"source\":\"default\",\"value\":\"readable\"},{\"key\":\"auth.multiTenant.allowTenants\",\"source\":\"default\",\"value\":\"unset\"},{\"key\":\"auth.mfa.state\",\"source\":\"default\",\"value\":\"unset\"},{\"key\":\"pubsub.deadLetterAuthorization\",\"source\":\"default\",\"value\":\"implicit\"},{\"key\":\"appCheck.debugTokens\",\"source\":\"default\",\"value\":\"registered\"},{\"key\":\"database.defaultAccess\",\"source\":\"default\",\"value\":\"open\"},{\"key\":\"functions.authBlockingToken\",\"source\":\"default\",\"value\":\"emulated\"},{\"key\":\"functions.isolation\",\"source\":\"default\",\"value\":\"codebase\"},{\"key\":\"hosting.cacheControl\",\"source\":\"default\",\"value\":\"none\"},{\"key\":\"hosting.clientCountry\",\"source\":\"default\",\"value\":\"honoured\"},{\"key\":\"storage.undeclaredBuckets\",\"source\":\"default\",\"value\":\"create\"},{\"key\":\"functions.taskNameReuse\",\"source\":\"default\",\"value\":\"retained\"},{\"key\":\"functions.taskDispatchDeadlineSeconds\",\"source\":\"default\",\"value\":\"60\"},{\"key\":\"functions.taskRetryDefaults\",\"source\":\"default\",\"value\":\"emulated\"},{\"key\":\"functions.taskRetryBackoff\",\"source\":\"default\",\"value\":\"declared\"},{\"key\":\"auth.totp.revealCodes\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"daemon.callerTimes\",\"source\":\"default\",\"value\":\"clockOrWall\"}],\"productionExact\":false,\"profile\":\"emulator\"}"}, /* emulator absent absent absent absent */
    {"{\"schemaVersion\":1,\"profile\":\"emulator\",\"productionExact\":true,\"storage\":{\"undeclaredBuckets\":\"refuse\"},\"functions\":{\"taskNameReuse\":\"production\"},\"appCheck\":{\"debugTokens\":\"registered\"}}", false, "productionExact requires the strict profile"}, /* emulator true refuse production registered */
    {"{\"schemaVersion\":1,\"profile\":\"emulator\",\"storage\":{\"undeclaredBuckets\":\"refuse\"},\"functions\":{\"taskNameReuse\":\"immediate\"},\"appCheck\":{\"debugTokens\":\"any\"}}", false, "storage.undeclaredBuckets \"refuse\" requires the strict profile"}, /* emulator absent refuse immediate any */
    {"{\"schemaVersion\":1,\"profile\":\"emulator\",\"productionExact\":false,\"functions\":{\"taskNameReuse\":\"production\"},\"appCheck\":{}}", false, "functions.taskNameReuse \"production\" requires the strict profile"}, /* emulator false absent production empty */
    {"{\"schemaVersion\":1,\"profile\":\"emulator\",\"productionExact\":false,\"storage\":{\"undeclaredBuckets\":\"create\"},\"appCheck\":{\"debugTokens\":\"any\"}}", true, "{\"developmentDefaults\":[{\"key\":\"auth.allowUnsignedCustomTokens\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.allowUnsignedIdTokens\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.idpAssertions\",\"source\":\"default\",\"value\":\"fixture\"},{\"key\":\"eventarc.authentication\",\"source\":\"default\",\"value\":\"permissive\"},{\"key\":\"firestore.listenStreamLifetime\",\"source\":\"default\",\"value\":\"unlimited\"},{\"key\":\"auth.tenantIdFormat\",\"source\":\"default\",\"value\":\"readable\"},{\"key\":\"auth.multiTenant.allowTenants\",\"source\":\"default\",\"value\":\"unset\"},{\"key\":\"auth.mfa.state\",\"source\":\"default\",\"value\":\"unset\"},{\"key\":\"pubsub.deadLetterAuthorization\",\"source\":\"default\",\"value\":\"implicit\"},{\"key\":\"appCheck.debugTokens\",\"source\":\"explicit\",\"value\":\"any\"},{\"key\":\"database.defaultAccess\",\"source\":\"default\",\"value\":\"open\"},{\"key\":\"functions.authBlockingToken\",\"source\":\"default\",\"value\":\"emulated\"},{\"key\":\"functions.isolation\",\"source\":\"default\",\"value\":\"codebase\"},{\"key\":\"hosting.cacheControl\",\"source\":\"default\",\"value\":\"none\"},{\"key\":\"hosting.clientCountry\",\"source\":\"default\",\"value\":\"honoured\"},{\"key\":\"storage.undeclaredBuckets\",\"source\":\"explicit\",\"value\":\"create\"},{\"key\":\"functions.taskNameReuse\",\"source\":\"default\",\"value\":\"retained\"},{\"key\":\"functions.taskDispatchDeadlineSeconds\",\"source\":\"default\",\"value\":\"60\"},{\"key\":\"functions.taskRetryDefaults\",\"source\":\"default\",\"value\":\"emulated\"},{\"key\":\"functions.taskRetryBackoff\",\"source\":\"default\",\"value\":\"declared\"},{\"key\":\"auth.totp.revealCodes\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"daemon.callerTimes\",\"source\":\"default\",\"value\":\"clockOrWall\"}],\"productionExact\":false,\"profile\":\"emulator\"}"}, /* emulator false create absent any */
    {"{\"schemaVersion\":1,\"profile\":\"emulator\",\"storage\":{\"undeclaredBuckets\":\"create\"},\"functions\":{\"taskNameReuse\":\"retained\"},\"appCheck\":{\"enabled\":false}}", true, "{\"developmentDefaults\":[{\"key\":\"auth.allowUnsignedCustomTokens\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.allowUnsignedIdTokens\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.idpAssertions\",\"source\":\"default\",\"value\":\"fixture\"},{\"key\":\"eventarc.authentication\",\"source\":\"default\",\"value\":\"permissive\"},{\"key\":\"firestore.listenStreamLifetime\",\"source\":\"default\",\"value\":\"unlimited\"},{\"key\":\"auth.tenantIdFormat\",\"source\":\"default\",\"value\":\"readable\"},{\"key\":\"auth.multiTenant.allowTenants\",\"source\":\"default\",\"value\":\"unset\"},{\"key\":\"auth.mfa.state\",\"source\":\"default\",\"value\":\"unset\"},{\"key\":\"pubsub.deadLetterAuthorization\",\"source\":\"default\",\"value\":\"implicit\"},{\"key\":\"appCheck.debugTokens\",\"source\":\"derived from the appCheck block\",\"value\":\"registered\"},{\"key\":\"database.defaultAccess\",\"source\":\"default\",\"value\":\"open\"},{\"key\":\"functions.authBlockingToken\",\"source\":\"default\",\"value\":\"emulated\"},{\"key\":\"functions.isolation\",\"source\":\"default\",\"value\":\"codebase\"},{\"key\":\"hosting.cacheControl\",\"source\":\"default\",\"value\":\"none\"},{\"key\":\"hosting.clientCountry\",\"source\":\"default\",\"value\":\"honoured\"},{\"key\":\"storage.undeclaredBuckets\",\"source\":\"explicit\",\"value\":\"create\"},{\"key\":\"functions.taskNameReuse\",\"source\":\"explicit\",\"value\":\"retained\"},{\"key\":\"functions.taskDispatchDeadlineSeconds\",\"source\":\"default\",\"value\":\"60\"},{\"key\":\"functions.taskRetryDefaults\",\"source\":\"default\",\"value\":\"emulated\"},{\"key\":\"functions.taskRetryBackoff\",\"source\":\"default\",\"value\":\"declared\"},{\"key\":\"auth.totp.revealCodes\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"daemon.callerTimes\",\"source\":\"default\",\"value\":\"clockOrWall\"}],\"productionExact\":false,\"profile\":\"emulator\"}"}, /* emulator absent create retained disabled */
    {"{\"schemaVersion\":1,\"profile\":\"emulator\",\"productionExact\":false,\"storage\":{\"undeclaredBuckets\":\"warn\"},\"functions\":{\"taskNameReuse\":\"immediate\"}}", false, "storage.undeclaredBuckets \"warn\" requires the strict profile"}, /* emulator false warn immediate absent */
    {"{\"schemaVersion\":1,\"profile\":\"strict\",\"productionExact\":false,\"storage\":{\"undeclaredBuckets\":\"create\"},\"functions\":{\"taskNameReuse\":\"retained\"},\"appCheck\":{\"debugTokens\":\"registered\"}}", true, "{\"developmentDefaults\":[{\"key\":\"auth.allowUnsignedCustomTokens\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.allowUnsignedIdTokens\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.idpAssertions\",\"source\":\"default\",\"value\":\"fixture\"},{\"key\":\"eventarc.authentication\",\"source\":\"default\",\"value\":\"permissive\"},{\"key\":\"firestore.listenStreamLifetime\",\"source\":\"default\",\"value\":\"unlimited\"},{\"key\":\"auth.tenantIdFormat\",\"source\":\"default\",\"value\":\"readable\"},{\"key\":\"auth.multiTenant.allowTenants\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.mfa.state\",\"source\":\"default\",\"value\":\"ENABLED\"},{\"key\":\"pubsub.deadLetterAuthorization\",\"source\":\"default\",\"value\":\"implicit\"},{\"key\":\"appCheck.debugTokens\",\"source\":\"explicit\",\"value\":\"registered\"},{\"key\":\"database.defaultAccess\",\"source\":\"default\",\"value\":\"open\"},{\"key\":\"functions.authBlockingToken\",\"source\":\"default\",\"value\":\"emulated\"},{\"key\":\"functions.isolation\",\"source\":\"default\",\"value\":\"codebase\"},{\"key\":\"hosting.cacheControl\",\"source\":\"default\",\"value\":\"none\"},{\"key\":\"hosting.clientCountry\",\"source\":\"default\",\"value\":\"honoured\"},{\"key\":\"storage.undeclaredBuckets\",\"source\":\"explicit\",\"value\":\"create\"},{\"key\":\"functions.taskNameReuse\",\"source\":\"explicit\",\"value\":\"retained\"},{\"key\":\"functions.taskDispatchDeadlineSeconds\",\"source\":\"default\",\"value\":\"60\"},{\"key\":\"functions.taskRetryDefaults\",\"source\":\"default\",\"value\":\"emulated\"},{\"key\":\"functions.taskRetryBackoff\",\"source\":\"default\",\"value\":\"declared\"},{\"key\":\"auth.totp.revealCodes\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"daemon.callerTimes\",\"source\":\"default\",\"value\":\"clockOrWall\"}],\"productionExact\":false,\"profile\":\"strict\"}"}, /* strict false create retained registered */
    {"{\"schemaVersion\":1,\"profile\":\"emulator\",\"productionExact\":true,\"storage\":{\"undeclaredBuckets\":\"warn\"},\"functions\":{\"taskNameReuse\":\"retained\"},\"appCheck\":{\"enabled\":false}}", false, "productionExact requires the strict profile"}, /* emulator true warn retained disabled */
    {"{\"schemaVersion\":1,\"profile\":\"emulator\",\"functions\":{\"taskNameReuse\":\"immediate\"},\"appCheck\":{\"debugTokens\":\"registered\"}}", true, "{\"developmentDefaults\":[{\"key\":\"auth.allowUnsignedCustomTokens\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.allowUnsignedIdTokens\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.idpAssertions\",\"source\":\"default\",\"value\":\"fixture\"},{\"key\":\"eventarc.authentication\",\"source\":\"default\",\"value\":\"permissive\"},{\"key\":\"firestore.listenStreamLifetime\",\"source\":\"default\",\"value\":\"unlimited\"},{\"key\":\"auth.tenantIdFormat\",\"source\":\"default\",\"value\":\"readable\"},{\"key\":\"auth.multiTenant.allowTenants\",\"source\":\"default\",\"value\":\"unset\"},{\"key\":\"auth.mfa.state\",\"source\":\"default\",\"value\":\"unset\"},{\"key\":\"pubsub.deadLetterAuthorization\",\"source\":\"default\",\"value\":\"implicit\"},{\"key\":\"appCheck.debugTokens\",\"source\":\"explicit\",\"value\":\"registered\"},{\"key\":\"database.defaultAccess\",\"source\":\"default\",\"value\":\"open\"},{\"key\":\"functions.authBlockingToken\",\"source\":\"default\",\"value\":\"emulated\"},{\"key\":\"functions.isolation\",\"source\":\"default\",\"value\":\"codebase\"},{\"key\":\"hosting.cacheControl\",\"source\":\"default\",\"value\":\"none\"},{\"key\":\"hosting.clientCountry\",\"source\":\"default\",\"value\":\"honoured\"},{\"key\":\"storage.undeclaredBuckets\",\"source\":\"default\",\"value\":\"create\"},{\"key\":\"functions.taskNameReuse\",\"source\":\"explicit\",\"value\":\"immediate\"},{\"key\":\"functions.taskDispatchDeadlineSeconds\",\"source\":\"default\",\"value\":\"60\"},{\"key\":\"functions.taskRetryDefaults\",\"source\":\"default\",\"value\":\"emulated\"},{\"key\":\"functions.taskRetryBackoff\",\"source\":\"default\",\"value\":\"declared\"},{\"key\":\"auth.totp.revealCodes\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"daemon.callerTimes\",\"source\":\"default\",\"value\":\"clockOrWall\"}],\"productionExact\":false,\"profile\":\"emulator\"}"}, /* emulator absent absent immediate registered */
    {"{\"schemaVersion\":1,\"profile\":\"strict\",\"productionExact\":false,\"storage\":{\"undeclaredBuckets\":\"refuse\"},\"functions\":{\"taskNameReuse\":\"retained\"}}", true, "{\"developmentDefaults\":[{\"key\":\"auth.allowUnsignedCustomTokens\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.allowUnsignedIdTokens\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.idpAssertions\",\"source\":\"default\",\"value\":\"fixture\"},{\"key\":\"eventarc.authentication\",\"source\":\"default\",\"value\":\"permissive\"},{\"key\":\"firestore.listenStreamLifetime\",\"source\":\"default\",\"value\":\"unlimited\"},{\"key\":\"auth.tenantIdFormat\",\"source\":\"default\",\"value\":\"readable\"},{\"key\":\"auth.multiTenant.allowTenants\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.mfa.state\",\"source\":\"default\",\"value\":\"ENABLED\"},{\"key\":\"pubsub.deadLetterAuthorization\",\"source\":\"default\",\"value\":\"implicit\"},{\"key\":\"appCheck.debugTokens\",\"source\":\"default\",\"value\":\"any\"},{\"key\":\"database.defaultAccess\",\"source\":\"default\",\"value\":\"open\"},{\"key\":\"functions.authBlockingToken\",\"source\":\"default\",\"value\":\"emulated\"},{\"key\":\"functions.isolation\",\"source\":\"default\",\"value\":\"codebase\"},{\"key\":\"hosting.cacheControl\",\"source\":\"default\",\"value\":\"none\"},{\"key\":\"hosting.clientCountry\",\"source\":\"default\",\"value\":\"honoured\"},{\"key\":\"storage.undeclaredBuckets\",\"source\":\"explicit\",\"value\":\"refuse\"},{\"key\":\"functions.taskNameReuse\",\"source\":\"explicit\",\"value\":\"retained\"},{\"key\":\"functions.taskDispatchDeadlineSeconds\",\"source\":\"default\",\"value\":\"60\"},{\"key\":\"functions.taskRetryDefaults\",\"source\":\"default\",\"value\":\"emulated\"},{\"key\":\"functions.taskRetryBackoff\",\"source\":\"default\",\"value\":\"declared\"},{\"key\":\"auth.totp.revealCodes\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"daemon.callerTimes\",\"source\":\"default\",\"value\":\"clockOrWall\"}],\"productionExact\":false,\"profile\":\"strict\"}"}, /* strict false refuse retained absent */
    {"{\"schemaVersion\":1,\"profile\":\"emulator\",\"storage\":{\"undeclaredBuckets\":\"warn\"},\"appCheck\":{\"debugTokens\":\"registered\"}}", false, "storage.undeclaredBuckets \"warn\" requires the strict profile"}, /* emulator absent warn absent registered */
    {"{\"schemaVersion\":1,\"profile\":\"strict\",\"productionExact\":false,\"storage\":{\"undeclaredBuckets\":\"create\"},\"functions\":{\"taskNameReuse\":\"production\"},\"appCheck\":{\"enabled\":false}}", true, "{\"developmentDefaults\":[{\"key\":\"auth.allowUnsignedCustomTokens\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.allowUnsignedIdTokens\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.idpAssertions\",\"source\":\"default\",\"value\":\"fixture\"},{\"key\":\"eventarc.authentication\",\"source\":\"default\",\"value\":\"permissive\"},{\"key\":\"firestore.listenStreamLifetime\",\"source\":\"default\",\"value\":\"unlimited\"},{\"key\":\"auth.tenantIdFormat\",\"source\":\"default\",\"value\":\"readable\"},{\"key\":\"auth.multiTenant.allowTenants\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.mfa.state\",\"source\":\"default\",\"value\":\"ENABLED\"},{\"key\":\"pubsub.deadLetterAuthorization\",\"source\":\"default\",\"value\":\"implicit\"},{\"key\":\"appCheck.debugTokens\",\"source\":\"derived from the appCheck block\",\"value\":\"registered\"},{\"key\":\"database.defaultAccess\",\"source\":\"default\",\"value\":\"open\"},{\"key\":\"functions.authBlockingToken\",\"source\":\"default\",\"value\":\"emulated\"},{\"key\":\"functions.isolation\",\"source\":\"default\",\"value\":\"codebase\"},{\"key\":\"hosting.cacheControl\",\"source\":\"default\",\"value\":\"none\"},{\"key\":\"hosting.clientCountry\",\"source\":\"default\",\"value\":\"honoured\"},{\"key\":\"storage.undeclaredBuckets\",\"source\":\"explicit\",\"value\":\"create\"},{\"key\":\"functions.taskNameReuse\",\"source\":\"explicit\",\"value\":\"production\"},{\"key\":\"functions.taskDispatchDeadlineSeconds\",\"source\":\"default\",\"value\":\"60\"},{\"key\":\"functions.taskRetryDefaults\",\"source\":\"default\",\"value\":\"emulated\"},{\"key\":\"functions.taskRetryBackoff\",\"source\":\"default\",\"value\":\"declared\"},{\"key\":\"auth.totp.revealCodes\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"daemon.callerTimes\",\"source\":\"default\",\"value\":\"clockOrWall\"}],\"productionExact\":false,\"profile\":\"strict\"}"}, /* strict false create production disabled */
    {"{\"schemaVersion\":1,\"profile\":\"strict\",\"productionExact\":false,\"appCheck\":{\"enabled\":false}}", true, "{\"developmentDefaults\":[{\"key\":\"auth.allowUnsignedCustomTokens\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.allowUnsignedIdTokens\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.idpAssertions\",\"source\":\"default\",\"value\":\"fixture\"},{\"key\":\"eventarc.authentication\",\"source\":\"default\",\"value\":\"permissive\"},{\"key\":\"firestore.listenStreamLifetime\",\"source\":\"default\",\"value\":\"unlimited\"},{\"key\":\"auth.tenantIdFormat\",\"source\":\"default\",\"value\":\"readable\"},{\"key\":\"auth.multiTenant.allowTenants\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.mfa.state\",\"source\":\"default\",\"value\":\"ENABLED\"},{\"key\":\"pubsub.deadLetterAuthorization\",\"source\":\"default\",\"value\":\"implicit\"},{\"key\":\"appCheck.debugTokens\",\"source\":\"derived from the appCheck block\",\"value\":\"registered\"},{\"key\":\"database.defaultAccess\",\"source\":\"default\",\"value\":\"open\"},{\"key\":\"functions.authBlockingToken\",\"source\":\"default\",\"value\":\"emulated\"},{\"key\":\"functions.isolation\",\"source\":\"default\",\"value\":\"codebase\"},{\"key\":\"hosting.cacheControl\",\"source\":\"default\",\"value\":\"none\"},{\"key\":\"hosting.clientCountry\",\"source\":\"default\",\"value\":\"honoured\"},{\"key\":\"storage.undeclaredBuckets\",\"source\":\"default\",\"value\":\"warn\"},{\"key\":\"functions.taskNameReuse\",\"source\":\"default\",\"value\":\"immediate\"},{\"key\":\"functions.taskDispatchDeadlineSeconds\",\"source\":\"default\",\"value\":\"60\"},{\"key\":\"functions.taskRetryDefaults\",\"source\":\"default\",\"value\":\"emulated\"},{\"key\":\"functions.taskRetryBackoff\",\"source\":\"default\",\"value\":\"declared\"},{\"key\":\"auth.totp.revealCodes\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"daemon.callerTimes\",\"source\":\"default\",\"value\":\"clockOrWall\"}],\"productionExact\":false,\"profile\":\"strict\"}"}, /* strict false absent absent disabled */
    {"{\"schemaVersion\":1,\"profile\":\"strict\",\"storage\":{\"undeclaredBuckets\":\"create\"},\"functions\":{\"taskNameReuse\":\"production\"}}", true, "{\"developmentDefaults\":[{\"key\":\"auth.allowUnsignedCustomTokens\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.allowUnsignedIdTokens\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.idpAssertions\",\"source\":\"default\",\"value\":\"fixture\"},{\"key\":\"eventarc.authentication\",\"source\":\"default\",\"value\":\"permissive\"},{\"key\":\"firestore.listenStreamLifetime\",\"source\":\"default\",\"value\":\"unlimited\"},{\"key\":\"auth.tenantIdFormat\",\"source\":\"default\",\"value\":\"readable\"},{\"key\":\"auth.multiTenant.allowTenants\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"auth.mfa.state\",\"source\":\"default\",\"value\":\"ENABLED\"},{\"key\":\"pubsub.deadLetterAuthorization\",\"source\":\"default\",\"value\":\"implicit\"},{\"key\":\"appCheck.debugTokens\",\"source\":\"default\",\"value\":\"any\"},{\"key\":\"database.defaultAccess\",\"source\":\"default\",\"value\":\"open\"},{\"key\":\"functions.authBlockingToken\",\"source\":\"default\",\"value\":\"emulated\"},{\"key\":\"functions.isolation\",\"source\":\"default\",\"value\":\"codebase\"},{\"key\":\"hosting.cacheControl\",\"source\":\"default\",\"value\":\"none\"},{\"key\":\"hosting.clientCountry\",\"source\":\"default\",\"value\":\"honoured\"},{\"key\":\"storage.undeclaredBuckets\",\"source\":\"explicit\",\"value\":\"create\"},{\"key\":\"functions.taskNameReuse\",\"source\":\"explicit\",\"value\":\"production\"},{\"key\":\"functions.taskDispatchDeadlineSeconds\",\"source\":\"default\",\"value\":\"60\"},{\"key\":\"functions.taskRetryDefaults\",\"source\":\"default\",\"value\":\"emulated\"},{\"key\":\"functions.taskRetryBackoff\",\"source\":\"default\",\"value\":\"declared\"},{\"key\":\"auth.totp.revealCodes\",\"source\":\"default\",\"value\":\"true\"},{\"key\":\"daemon.callerTimes\",\"source\":\"default\",\"value\":\"clockOrWall\"}],\"productionExact\":false,\"profile\":\"strict\"}"}, /* strict absent create production absent */
    {"{\"schemaVersion\":1,\"profile\":\"emulator\",\"storage\":{\"undeclaredBuckets\":\"refuse\"},\"appCheck\":{}}", false, "storage.undeclaredBuckets \"refuse\" requires the strict profile"}, /* emulator absent refuse absent empty */
    {"{\"schemaVersion\":1,\"profile\":\"emulator\",\"productionExact\":true,\"functions\":{\"taskNameReuse\":\"retained\"},\"appCheck\":{\"debugTokens\":\"any\"}}", false, "productionExact requires the strict profile"}, /* emulator true absent retained any */
    {"{\"schemaVersion\":1,\"profile\":\"emulator\",\"storage\":{\"undeclaredBuckets\":\"refuse\"},\"functions\":{\"taskNameReuse\":\"immediate\"},\"appCheck\":{\"enabled\":false}}", false, "storage.undeclaredBuckets \"refuse\" requires the strict profile"}, /* emulator absent refuse immediate disabled */
    {"{\"schemaVersion\":1,\"profile\":\"emulator\",\"productionExact\":false,\"storage\":{\"undeclaredBuckets\":\"warn\"},\"functions\":{\"taskNameReuse\":\"retained\"},\"appCheck\":{}}", false, "storage.undeclaredBuckets \"warn\" requires the strict profile"}, /* emulator false warn retained empty */
};

static void ci_collect_note(void *ctx, const char *text) {
  char *buf = (char *)ctx;
  size_t used = strlen(buf);
  int n = snprintf(buf + used, 4096U - used, "%s\n", text);
  CHECK(n > 0 && (size_t)n < 4096U - used);
}

static FEMU_TEST_NOINLINE void test_compat_infra_profile_matrix(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 16384U));
  for (size_t i = 0U; i < sizeof(k_ci_matrix) / sizeof(k_ci_matrix[0]); i++) {
    const ci_matrix_row_t *row = &k_ci_matrix[i];
    femu_config_t cfg;
    char err[512] = {0};
    char notes[4096] = {0};
    bool ok = femu_config_parse(femu_slice_from_cstr(row->config), false, "t.json", &cfg, ci_collect_note, notes, err,
                                sizeof(err));
    if (ok != row->ok) fprintf(stderr, "row %zu: %s -> %s\n", i, row->config, err);
    CHECK(ok == row->ok);
    if (!ok) {
      if (strcmp(err, row->expected) != 0) fprintf(stderr, "row %zu: got %s\n", i, err);
      CHECK(strcmp(err, row->expected) == 0);
      continue;
    }
    femu_slice_t defaults;
    CHECK(femu_profile_development_defaults_json(&cfg.profile, &arena, &defaults));
    char got[4096];
    int n = snprintf(got, sizeof(got), "{\"developmentDefaults\":%.*s,\"productionExact\":%s,\"profile\":\"%s\"}",
                     (int)defaults.len, (const char *)defaults.ptr, cfg.profile.production_exact ? "true" : "false",
                     femu_profile_name(cfg.profile.kind));
    CHECK(n > 0 && (size_t)n < sizeof(got));
    if (strcmp(got, row->expected) != 0) fprintf(stderr, "row %zu: got %s\n", i, got);
    CHECK(strcmp(got, row->expected) == 0);
    /* The block the App Check service receives is the configuration's own block. */
    CHECK((cfg.appcheck_json != NULL) == (strstr(row->config, "\"appCheck\"") != NULL));
    CHECK(notes[0] == '\0');
    femu_config_destroy(&cfg);
    CHECK(cfg.appcheck_json == NULL);
    femu_arena_reset_state(&arena);
  }
  femu_arena_destroy(&arena);
}

typedef struct {
  const char *config;
  const char *error;
} ci_refusal_t;

/* The reference's messages (`fireemu capabilities --config t.json`, 0.79.0), without `error: t.json: `. */
static const ci_refusal_t k_ci_refusals[] = {
    {"{\"schemaVersion\":1,\"bogus\":1}", "unknown config key \"bogus\""},
    {"{\"schemaVersion\":1,\"profile\":\"firebase\"}",
     "profile \"firebase\" was renamed to \"emulator\" in fireemu 0.7.0; the profiles are \"strict\" (production "
     "behaviour, the default) and \"emulator\" (the pinned official emulators)"},
    {"{\"schemaVersion\":1,\"profile\":\"lenient\"}", "unknown profile \"lenient\""},
    {"{\"schemaVersion\":1,\"profile\":\"str\\u0000ict\"}", "unknown profile \"str\\0ict\""},
    {"{\"schemaVersion\":1,\"profile\":\"a\\\"b\\\\c\\n\"}", "unknown profile \"a\\\"b\\\\c\\n\""},
    {"{\"schemaVersion\":1,\"profile\":true}", "profile must be a string"},
    {"{\"schemaVersion\":1,\"profile\":\"emulator\",\"productionExact\":true}", "productionExact requires the strict profile"},
    {"{\"schemaVersion\":1,\"productionExact\":\"yes\"}", "productionExact must be a boolean"},
    {"{\"schemaVersion\":2}", "schemaVersion must be 1"},
    {"{\"schemaVersion\":\"1\"}", "schemaVersion must be 1"},
    {"{\"schemaVersion\":1.0}", "schemaVersion must be 1"},
    {"{\"profile\":\"strict\"}", "schemaVersion must be 1"},
    {"[1]", "config must be a JSON object"},
    {"{\"schemaVersion\":1,\"daemon\":\"x\"}", "daemon must be an object"},
    {"{\"schemaVersion\":1,\"daemon\":{\"bogus\":1}}", "unknown config key daemon.bogus"},
    {"{\"schemaVersion\":1,\"daemon\":{\"httpPort\":\"x\"}}", "daemon.httpPort must be an integer, found a string"},
    {"{\"schemaVersion\":1,\"daemon\":{\"httpPort\":1.5}}", "daemon.httpPort must be an integer, found a number"},
    {"{\"schemaVersion\":1,\"daemon\":{\"firestorePort\":70000}}", "daemon.firestorePort must be at most 65535"},
    {"{\"schemaVersion\":1,\"daemon\":{\"storagePort\":65536}}", "daemon.storagePort must be at most 65535"},
    {"{\"schemaVersion\":1,\"daemon\":{\"functionsPort\":-1}}", "daemon.functionsPort must be at least 0"},
    {"{\"schemaVersion\":1,\"daemon\":{\"clock\":\"slow\"}}", "daemon.clock must be \"realtime\" or \"frozen\""},
    {"{\"schemaVersion\":1,\"daemon\":{\"clockStart\":5}}", "daemon.clockStart must be an RFC 3339 time string"},
    {"{\"schemaVersion\":1,\"daemon\":{\"clockStart\":\"yesterday\"}}",
     "daemon.clockStart: invalid RFC 3339 timestamp at byte 0"},
    {"{\"schemaVersion\":1,\"daemon\":{\"eventarcPort\":65536}}",
     "daemon.eventarcPort must be at most 65535"},
    /* The scheduler checks catchUp, clock and maxCatchUpRuns in that order, regardless of key order. */
    {"{\"schemaVersion\":1,\"scheduler\":{\"maxCatchUpRuns\":0,\"clock\":\"wall\",\"catchUp\":false}}",
     "scheduler.catchUp must be one of all, latest, none"},
    {"{\"schemaVersion\":1,\"scheduler\":{\"maxCatchUpRuns\":0,\"clock\":\"wall\",\"catchUp\":\"all\"}}",
     "scheduler.clock \"wall\" is declared but not implemented; use \"virtual\""},
    {"{\"schemaVersion\":1,\"scheduler\":{\"maxCatchUpRuns\":0,\"clock\":false,\"catchUp\":\"none\"}}",
     "scheduler.clock must be \"virtual\" (\"wall\" is declared but not implemented)"},
    {"{\"schemaVersion\":1,\"scheduler\":{\"maxCatchUpRuns\":0,\"clock\":\"virtual\",\"catchUp\":\"latest\"}}",
     "scheduler.maxCatchUpRuns must be an integer from 1 to 100000"},
    {"{\"schemaVersion\":1,\"firestore\":\"x\"}", "firestore must be an object, found a string"},
    {"{\"schemaVersion\":1,\"firestore\":{\"bogus\":1}}", "unknown config key firestore.bogus"},
    {"{\"schemaVersion\":1,\"firestore\":{\"rules\":5}}", "firestore.rules must be a string, found an integer"},
    {"{\"schemaVersion\":1,\"rules\":\"x\"}", "rules must be an object, found a string"},
    {"{\"schemaVersion\":1,\"rules\":{\"bogus\":5}}", "unknown config key rules.bogus"},
    {"{\"schemaVersion\":1,\"rules\":{\"source\":5}}", "rules.source must be a string, found an integer"},
    {"{\"schemaVersion\":1,\"storage\":\"x\"}", "storage must be an object, found a string"},
    {"{\"schemaVersion\":1,\"storage\":{\"bogus\":1}}", "unknown config key storage.bogus"},
    {"{\"schemaVersion\":1,\"storage\":{\"rules\":5}}", "storage.rules must be a string, found an integer"},
    {"{\"schemaVersion\":1,\"storage\":{\"undeclaredBuckets\":\"maybe\"}}",
     "storage.undeclaredBuckets must be \"create\", \"warn\" or \"refuse\""},
    {"{\"schemaVersion\":1,\"functions\":\"x\"}", "functions must be an object, found a string"},
    {"{\"schemaVersion\":1,\"functions\":{\"bogus\":1}}", "unknown config key functions.bogus"},
    {"{\"schemaVersion\":1,\"functions\":{\"source\":5}}", "functions.source must be a string, found an integer"},
    {"{\"schemaVersion\":1,\"firestore\":{\"edition\":\"x\"}}", "unknown firestore.edition \"x\""},
    {"{\"schemaVersion\":1,\"firestore\":{\"edition\":5}}",
     "firestore.edition must be a string (one of \"standard\", \"enterprise\"), found an integer"},
    {"{\"schemaVersion\":1,\"functions\":{\"taskNameReuse\":\"x\"}}",
     "functions.taskNameReuse must be \"retained\", \"immediate\" or \"production\""},
    {"{\"schemaVersion\":1,\"appCheck\":\"x\"}", "appCheck must be an object"},
    {"{\"schemaVersion\":1,\"appCheck\":{\"bogus\":1}}", "unknown config key appCheck.bogus"},
    {"{\"schemaVersion\":1,\"appCheck\":{\"debugTokens\":\"some\"}}", "appCheck.debugTokens must be \"any\" or \"registered\""},
    {"{\"schemaVersion\":1,\"appCheck\":{\"enabled\":\"yes\"}}", "appCheck.enabled must be a boolean"},
    {"{\"schemaVersion\":1,\"functions\":{\"runner\":\"node\"}}", "functions.runner must be a non-empty array of strings"},
    {"{\"schemaVersion\":1,\"functions\":{\"runner\":[\"node\",false]}}",
     "functions.runner[1] must be a string, found a boolean"},
    {"{\"schemaVersion\":1,\"functions\":{\"manifest\":null}}", "functions.manifest must be a string, found null"},
    {"{\"schemaVersion\":1,\"functions\":{\"runner\":[\"node\"],\"isolation\":\"function\"}}",
     "functions.isolation \"function\" cannot be combined with functions.runner: a custom runner command is started once per codebase"},
    {"{\"schemaVersion\":1,\"auth\":\"x\"}", "auth must be an object"},
    {"{\"schemaVersion\":1,\"auth\":{\"bogus\":1}}", "unknown config key auth.bogus"},
    {"{\"schemaVersion\":1,\"auth\":{\"improvedEmailPrivacy\":\"x\"}}", "auth.improvedEmailPrivacy must be a boolean"},
    {"{\"schemaVersion\":1,\"projects\":{\"bogus\":1}}", "unknown config key projects.bogus"},
    {"{\"schemaVersion\":1,\"profile\":\"strict\"} x", "config does not parse"},
    {"", "config does not parse"},
};

static FEMU_TEST_NOINLINE void test_compat_infra_config_json(void) {
  for (size_t i = 0U; i < sizeof(k_ci_refusals) / sizeof(k_ci_refusals[0]); i++) {
    femu_config_t cfg;
    char err[512] = {0};
    bool ok = femu_config_parse(femu_slice_from_cstr(k_ci_refusals[i].config), false, "t.json", &cfg, NULL, NULL, err,
                                sizeof(err));
    if (ok || strcmp(err, k_ci_refusals[i].error) != 0) {
      fprintf(stderr, "refusal %zu: %s -> %s\n", i, k_ci_refusals[i].config, ok ? "(accepted)" : err);
    }
    CHECK(!ok && strcmp(err, k_ci_refusals[i].error) == 0);
    CHECK(cfg.appcheck_json == NULL);
  }

  /* Every key this build reads, at once. */
  static const char k_full[] =
      "{\"$schema\":\"https://raw.githubusercontent.com/fireemu/fireemu/v0.79.0/spec/config/fireemu.schema.json\","
      "\"schemaVersion\":1,\"profile\":\"strict\",\"productionExact\":true,"
      "\"daemon\":{\"httpPort\":9101,\"firestorePort\":0,\"storagePort\":9199,\"functionsPort\":65535,"
      "\"clockStart\":\"2026-01-02T03:04:05Z\",\"hubPort\":0,\"uiPort\":4000},"
      "\"rules\":{\"source\":\"firestore.rules\"},"
      "\"storage\":{\"rules\":\"/abs/storage.rules\",\"undeclaredBuckets\":\"create\"},"
      "\"functions\":{\"source\":\"functions\",\"taskNameReuse\":\"retained\",\"runner\":[\"node\",\"runner.mjs\"]},"
      "\"auth\":{\"improvedEmailPrivacy\":false,\"logActionCodes\":true},"
      "\"firestore\":{\"rules\":\"ignored.rules\",\"edition\":\"standard\"},"
      "\"appCheck\":{\"enabled\":true,\"debugTokens\":\"any\",\"apps\":[]}}";
  femu_config_t cfg;
  char err[512] = {0};
  char notes[4096] = {0};
  CHECK(femu_config_parse(femu_slice_from_cstr(k_full), false, "t.json", &cfg, ci_collect_note, notes, err, sizeof(err)));
  CHECK(cfg.profile.kind == FEMU_PROFILE_STRICT && cfg.profile.production_exact);
  CHECK(cfg.profile.functions_isolation_function);
  CHECK((cfg.profile.explicit_keys & (1U << FEMU_DEVDEF_FUNCTIONS_ISOLATION)) == 0U);
  CHECK(!cfg.profile.firestore_enterprise);
  CHECK(cfg.has_http_port && cfg.http_port == 9101U && cfg.has_firestore_port && cfg.firestore_port == 0U);
  CHECK(cfg.has_storage_port && cfg.storage_port == 9199U && cfg.has_functions_port && cfg.functions_port == 65535U);
  CHECK(cfg.has_hub_port && cfg.hub_port == 0U);
  CHECK(cfg.has_clock_start && cfg.clock_frozen);
  CHECK(femu_i128_eq(cfg.clock_start, femu_i128_from_sec_nanos(1767323045LL, 0U)));
  CHECK(strcmp(cfg.rules_source, "firestore.rules") == 0 && strcmp(cfg.storage_rules, "/abs/storage.rules") == 0);
  CHECK(strcmp(cfg.functions_source, "functions") == 0);
  CHECK(cfg.functions_runner != NULL && strcmp(cfg.functions_runner[0], "node") == 0 &&
        strcmp(cfg.functions_runner[1], "runner.mjs") == 0 && cfg.functions_runner[2] == NULL);
  /* Explicit keys beat productionExact, and are reported as explicit. */
  CHECK(cfg.profile.undeclared_buckets == FEMU_UNDECLARED_BUCKETS_CREATE);
  CHECK(cfg.profile.functions_task_name_reuse == FEMU_TASK_NAME_REUSE_RETAINED);
  CHECK(cfg.profile.appcheck_debug_tokens == FEMU_APPCHECK_DEBUG_TOKENS_ANY && cfg.profile.appcheck_block);
  CHECK(cfg.profile.explicit_keys == ((1U << FEMU_DEVDEF_STORAGE_UNDECLARED_BUCKETS) |
                                      (1U << FEMU_DEVDEF_FUNCTIONS_TASK_NAME_REUSE) |
                                      (1U << FEMU_DEVDEF_APPCHECK_DEBUG_TOKENS)));
  CHECK(!cfg.profile.auth_improved_email_privacy && cfg.profile.auth_improved_email_privacy_explicit);
  CHECK(strcmp(cfg.appcheck_json, "{\"appCheck\":{\"apps\":[],\"debugTokens\":\"any\",\"enabled\":true}}") == 0);
  /* Each key the reference reads and this build does not is named once, in the reference's reading order. */
  static const char k_notes[] =
      "firestore.rules is accepted but never read; set the Firestore rules file with rules.source (or firestore.rules in "
      "firebase.json)\n";
  if (strcmp(notes, k_notes) != 0) fprintf(stderr, "notes:\n%s", notes);
  CHECK(strcmp(notes, k_notes) == 0);
  femu_config_destroy(&cfg);

  static const char *const mfa_docs[] = {
      "{\"schemaVersion\":1,\"auth\":{\"mfa\":{}}}",
      "{\"schemaVersion\":1,\"auth\":{\"mfa\":{\"state\":\"MANDATORY\",\"enabledProviders\":[\"PHONE_SMS\"],\"providerConfigs\":[{\"state\":\"ENABLED\",\"totpProviderConfig\":{\"adjacentIntervals\":2}}]}}}",
      "{\"schemaVersion\":1,\"auth\":{\"mfa\":null}}"};
  for (size_t i = 0U; i < sizeof(mfa_docs) / sizeof(mfa_docs[0]); i++) {
    CHECK(femu_config_parse(femu_slice_from_cstr(mfa_docs[i]), false, "t.json", &cfg, NULL, NULL, err, sizeof(err)));
    CHECK(cfg.profile.auth_mfa_configured == (i == 0U ? FEMU_MFA_STATE_DISABLED : i == 1U ? FEMU_MFA_STATE_MANDATORY : FEMU_MFA_STATE_UNSET));
    CHECK(cfg.profile.auth_mfa_seed_from_file == (i != 2U));
    CHECK(cfg.profile.auth_mfa_phone_sms == (i == 1U));
    CHECK(cfg.profile.auth_mfa_has_totp == (i == 1U));
    if (i == 1U) CHECK(cfg.profile.auth_mfa_totp_state == 1U && cfg.profile.auth_mfa_totp_window == 2U);
    femu_config_destroy(&cfg);
  }
  CHECK(!femu_config_parse(femu_slice_from_cstr("{\"schemaVersion\":1,\"auth\":{\"mfa\":{\"state\":\"WRONG\"}}}"),
                           false, "t.json", &cfg, NULL, NULL, err, sizeof(err)));
  CHECK(strstr(err, "config.mfa.state") != NULL);
  CHECK(!femu_config_parse(femu_slice_from_cstr("{\"schemaVersion\":1,\"auth\":{\"mfa\":{\"state\":2}}}"),
                           false, "t.json", &cfg, NULL, NULL, err, sizeof(err)));
  CHECK(strstr(err, "the value is not an Identity Platform mfa config") != NULL);
  CHECK(!femu_config_parse(femu_slice_from_cstr("{\"schemaVersion\":1,\"auth\":{\"mfa\":{\"providerConfigs\":[{\"state\":\"ENABLED\",\"totpProviderConfig\":{\"adjacentIntervals\":\"2\"}}]}}}"),
                           false, "t.json", &cfg, NULL, NULL, err, sizeof(err)));


  notes[0] = '\0';
  CHECK(femu_config_parse(femu_slice_from_cstr(
                              "{\"schemaVersion\":1,\"firestore\":{\"edition\":\"enterprise\",\"apiMode\":\"native\"}}"),
                          false, "t.json", &cfg, ci_collect_note, notes, err, sizeof(err)));
  CHECK(cfg.profile.firestore_enterprise);
  CHECK(!cfg.firestore_mongodb && !notes[0]);
  femu_config_destroy(&cfg);

  /* The clock: a pinned start stands still unless `daemon.clock` says realtime; without one it follows real time
   * unless `daemon.clock` says frozen. */
  static const struct {
    const char *daemon;
    bool has_start;
    bool frozen;
  } k_clocks[] = {
      {"{}", false, false},
      {"{\"clock\":\"frozen\"}", false, true},
      {"{\"clockStart\":\"2026-01-01T00:00:00Z\"}", true, true},
      {"{\"clockStart\":\"2026-01-01T00:00:00Z\",\"clock\":\"realtime\"}", true, false},
      {"{\"clockStart\":\"2026-01-01T00:00:00Z\",\"clock\":\"frozen\"}", true, true},
  };
  for (size_t i = 0U; i < sizeof(k_clocks) / sizeof(k_clocks[0]); i++) {
    char doc[256];
    snprintf(doc, sizeof(doc), "{\"schemaVersion\":1,\"daemon\":%s}", k_clocks[i].daemon);
    CHECK(femu_config_parse(femu_slice_from_cstr(doc), false, "t.json", &cfg, NULL, NULL, err, sizeof(err)));
    CHECK(cfg.has_clock_start == k_clocks[i].has_start && cfg.clock_frozen == k_clocks[i].frozen);
    CHECK(!cfg.has_http_port && !cfg.has_firestore_port && !cfg.has_storage_port && !cfg.has_functions_port);
    CHECK(cfg.rules_source[0] == '\0' && cfg.storage_rules[0] == '\0' && cfg.functions_source[0] == '\0');
    CHECK(cfg.appcheck_json == NULL && cfg.profile.kind == FEMU_PROFILE_STRICT && !cfg.profile.production_exact);
    femu_config_destroy(&cfg);
  }

  /* An `appCheck` block without `debugTokens` takes the registered tokens, whatever the profile defaults to. */
  CHECK(femu_config_parse(femu_slice_from_cstr("{\"schemaVersion\":1,\"profile\":\"strict\",\"appCheck\":{}}"), false,
                          "t.json", &cfg, NULL, NULL, err, sizeof(err)));
  CHECK(cfg.profile.appcheck_debug_tokens == FEMU_APPCHECK_DEBUG_TOKENS_REGISTERED && cfg.profile.appcheck_block);
  CHECK(cfg.profile.explicit_keys == 0U && strcmp(cfg.appcheck_json, "{\"appCheck\":{}}") == 0);
  femu_config_destroy(&cfg);

  /* `femu_config_load` picks the format from the extension and prefixes nothing itself. */
  char dir[] = "/tmp/femu_ci_cfg_XXXXXX";
  CHECK(mkdtemp(dir) != NULL);
  char json_path[128], toml_path[128], missing[128];
  snprintf(json_path, sizeof(json_path), "%s/fireemu.json", dir);
  snprintf(toml_path, sizeof(toml_path), "%s/fireemu.TOML", dir);
  snprintf(missing, sizeof(missing), "%s/none.json", dir);
  FILE *fp = fopen(json_path, "wb");
  CHECK(fp != NULL && fputs("{\"schemaVersion\":1,\"profile\":\"strict\"}", fp) >= 0 && fclose(fp) == 0);
  fp = fopen(toml_path, "wb");
  CHECK(fp != NULL && fputs("schemaVersion = 1\nprofile = \"strict\"\n", fp) >= 0 && fclose(fp) == 0);
  CHECK(femu_config_load(json_path, &cfg, NULL, NULL, err, sizeof(err)) && cfg.profile.kind == FEMU_PROFILE_STRICT);
  femu_config_destroy(&cfg);
  CHECK(femu_config_load(toml_path, &cfg, NULL, NULL, err, sizeof(err)) && cfg.profile.kind == FEMU_PROFILE_STRICT);
  femu_config_destroy(&cfg);
  CHECK(!femu_config_load(missing, &cfg, NULL, NULL, err, sizeof(err)));
  CHECK(strncmp(err, "cannot read: ", 13U) == 0);
  CHECK(unlink(json_path) == 0 && unlink(toml_path) == 0 && rmdir(dir) == 0);
}

typedef struct {
  const char *toml;
  const char *json; /* the same document, or NULL when refused */
  const char *error;
} ci_toml_case_t;

static const ci_toml_case_t k_ci_toml[] = {
    {"schemaVersion = 1\nprofile = \"strict\"\n", "{\"schemaVersion\":1,\"profile\":\"strict\"}", NULL},
    {"# comment\n\n  schemaVersion=1 # trailing\r\nproductionExact = true\n[daemon]\nhttpPort = 9_099\n"
     "clockStart = '2026-01-02T03:04:05Z'\n[ storage ]\nrules = \"a\\\\b\\u00e9\\t\"\n",
     "{\"schemaVersion\":1,\"productionExact\":true,\"daemon\":{\"httpPort\":9099,\"clockStart\":\"2026-01-02T03:04:05Z\"},"
     "\"storage\":{\"rules\":\"a\\\\b\\u00e9\\t\"}}",
     NULL},
    {"auth.improvedEmailPrivacy = false\n\"app\".'x y' = -3\n[a.b]\nc = [1, 'two', [true], {d = +4}, ]\n"
     "e = [\n  1, # one\n  2,\n]\nf = {}\n",
     "{\"auth\":{\"improvedEmailPrivacy\":false},\"app\":{\"x y\":-3},\"a\":{\"b\":{\"c\":[1,\"two\",[true],{\"d\":4}],"
     "\"e\":[1,2],\"f\":{}}}}",
     NULL},
    {"[x]\n[x.y]\nz = 1\n[w]\n", "{\"x\":{\"y\":{\"z\":1}},\"w\":{}}", NULL},
    {"schemaVersion = 1\nprofile = \"strict\n", NULL, "t.toml:2:18: invalid basic string, expected `\"`"},
    {"a = 1\na = 2\n", NULL, "t.toml:2:1: duplicate key"},
    {"[a]\n[a]\n", NULL, "t.toml:2:2: duplicate key"},
    {"a = 1\n[a]\n", NULL, "t.toml:2:2: duplicate key"},
    {"a = 1\na.b = 2\n", NULL, "t.toml:2:1: cannot extend value of type integer with a dotted key"},
    {"x.a = 1\nx.a.b = 2\n", NULL, "t.toml:2:3: cannot extend value of type integer with a dotted key"},
    {"[a]\nb = 1\n[a.b.c]\n", NULL, "t.toml:3:4: cannot extend value of type integer with a dotted key"},
    /* Tables of arrays (toml-test valid/table/array-*), and the redefinitions TOML forbids (toml-test invalid/table). */
    {"[[a.b]]\nx = 1\n[[a.b]]\nx = 2\n", "{\"a\":{\"b\":[{\"x\":1},{\"x\":2}]}}", NULL},
    {"[[a]]\n[a.b]\nx = 1\n[[a]]\n[a.b]\n", "{\"a\":[{\"b\":{\"x\":1}},{\"b\":{}}]}", NULL},
    {"[fruit]\napple.color = 1\n[fruit.apple.texture]\nsmooth = true\n",
     "{\"fruit\":{\"apple\":{\"color\":1,\"texture\":{\"smooth\":true}}}}", NULL},
    {"[fruit]\napple.color = 1\n[fruit.apple]\n", NULL, "t.toml:3:8: duplicate key"},
    {"[fruit]\napple.taste.sweet = true\n[fruit.apple.taste]\n", NULL, "t.toml:3:14: duplicate key"},
    {"[a.b.c]\nz = 9\n[a]\nb.c.t = 1\n", NULL, "t.toml:4:3: duplicate key"},
    {"[t1]\nt2.t3.v = 0\n[t1.t2]\n", NULL, "t.toml:3:5: duplicate key"},
    {"[a.b.c]\n[a]\nb.d = 1\n", NULL, "t.toml:3:3: duplicate key"},
    {"[[a.b]]\n[a]\nb.y = 2\n", NULL, "t.toml:3:3: duplicate key"},
    /* A dotted key may cross a table a header only implied (found by the differential mutants). */
    {"[fruit.apple.texture]\nx = 1\n[fruit]\napple.taste.sweet = true\n",
     "{\"fruit\":{\"apple\":{\"texture\":{\"x\":1},\"taste\":{\"sweet\":true}}}}", NULL},
    {"a = {x = 1}\n[a]\n", NULL, "t.toml:2:2: duplicate key"},
    {"[[a]]\n[a]\n", NULL, "t.toml:2:2: duplicate key"},
    {"a = [1]\n[[a]]\n", NULL, "t.toml:2:3: duplicate key"},
    {"[a]\n[[a]]\n", NULL, "t.toml:2:3: duplicate key"},
    {"a = {b = 1, b = 2}\n", NULL, "t.toml:1:13: duplicate key"},
    {"a = {b.c = 1, b = 2}\n", NULL, "t.toml:1:15: duplicate key"},
    {"a = {b = 1, b.c = 2}\n", NULL, "t.toml:1:13: cannot extend value of type integer with a dotted key"},
    {"a = 1.5\n", "{\"a\":1.5}", NULL},
    /* Datetimes parse (toml-test valid/datetime) and are refused after the document, in the reference's order. */
    {"a = 1979-05-27\n", NULL, "a TOML configuration must set schemaVersion = 1 (firebase.json is JSON only)"},
    {"schemaVersion = 1\na = 1979-05-27\n", NULL, "a: TOML datetime values are not supported; use a quoted string"},
    {"schemaVersion = 1\na = 1980-02-29 07:32:00-07:00\n", NULL, "a: TOML datetime values are not supported; use a quoted string"},
    {"schemaVersion = 1\na = 1979-05-27T07:32Z\nb = [nan]\n", NULL, "b[0]: non-finite TOML numbers are not supported"},
    {"schemaVersion = 1\nb = [1979-05-27]\nc = nan\n", NULL, "c: non-finite TOML numbers are not supported"},
    {"schemaVersion = 1\nb = nan\nc = 07:32:00.999\n", NULL, "c: TOML datetime values are not supported; use a quoted string"},
    {"a = 1979-02-29\n", NULL, "t.toml:1:5: invalid date, expected day between 01 and 28"},
    {"a = 1979-13-01\n", NULL, "t.toml:1:5: invalid date, expected month between 01 and 12"},
    /* toml_datetime 0.7.5's Datetime::from_str, token by token (oracle: tools/conformance-oracle toml). */
    {"a = 1979-05\n", NULL, "t.toml:1:5: invalid date, expected `-` (MM-DD)"},
    {"a = 1979-\n", NULL, "t.toml:1:5: invalid date, expected month"},
    {"a = 1-79-05-27\n", NULL, "t.toml:1:5: invalid date, expected a four-digit year (YYYY)"},
    {"a = 07:2\n", NULL, "t.toml:1:5: invalid time, expected a two-digit minute (MM)"},
    {"a = 07:32+\n", NULL, "t.toml:1:5: invalid datetime"},
    {"a = 07:32:00.\n", NULL, "t.toml:1:5: invalid time, expected nanosecond"},
    {"a = 1979-05-27+\n", NULL, "t.toml:1:5: invalid date-time, expected `T` between date and time"},
    {"a = 1979-05-27  07:32:00Z\n", NULL, "t.toml:1:5: invalid time, expected hour"},
    {"a = 1979-05-27 07:32.00Z\n", NULL, "t.toml:1:5: invalid offset, expected `Z`, +OFFSET, -OFFSET"},
    {"a = 1979-05-27T07:32:00-07:0\n", NULL, "t.toml:1:5: invalid offset, expected a two-digit minute (MM)"},
    {"a = 1979-05-27T00:00:00+24:00\n", NULL, "t.toml:1:5: invalid offset, expected hours between 00 and 23"},
    {"a = +1979-05-27\n", NULL, "t.toml:1:5: invalid datetime, expected year or hour"},
    {"a = 0-7:32\n", NULL, "t.toml:1:5: invalid date, expected `-` (MM-DD)"},
    /* decode_invalid: only a datetime may hold a blank */
    {"a = x y\'\'\'\n", NULL, "t.toml:1:5: missing opening quote, expected `\'\'\'`"},
    {"a = x y\"\"\"\n", NULL, "t.toml:1:5: missing opening quote, expected `\"\"\"`"},
    {"a = x y\'\n", NULL, "t.toml:1:5: missing opening quote, expected `\'`"},
    {"a = x y\"\n", NULL, "t.toml:1:5: missing opening quote, expected `\"`"},
    {"a = -1-2 x\n", NULL, "t.toml:1:5: string values must be quoted, expected literal string"},
    {"a = 1.5 x\n", NULL, "t.toml:1:5: string values must be quoted, expected literal string"},
    {"a = 2000-02-29T23:59:60.123456789123z\n", NULL, "a TOML configuration must set schemaVersion = 1 (firebase.json is JSON only)"},
    {"a = 0x10\n", "{\"a\":16}", NULL},
    {"a = \"\"\"x\"\"\"\n", "{\"a\":\"x\"}", NULL},
    {"[[a]]\n", "{\"a\":[{}]}", NULL},
    {"a = \"\\q\"\n", NULL, "t.toml:1:7: missing escaped value, expected `b`, `e`, `f`, `n`, `r`, `\\`, `\"`, `x`, `u`, `U`"},
    {"a = \"\\ud800\"\n", NULL, "t.toml:1:8: invalid value, expected unicode hexadecimal value"},
    {"a = 1 b\n", NULL, "t.toml:1:5: string values must be quoted, expected literal string"},
    {"= 1\n", NULL, "t.toml:1:1: unquoted keys cannot be empty, expected letters, numbers, `-`, `_`"},
    {"a 1\n", NULL, "t.toml:1:3: key with no value, expected `=`"},
    {"a = [1,\n", NULL, "t.toml:1:8: unclosed array, expected `]`"},
    {"a = {b = 1\n", NULL, "t.toml:1:11: unclosed inline table, expected `}`"},
    {"a = 99999999999999999999\n", NULL, "t.toml:1:5: invalid type: integer `99999999999999999999` as i128, expected any valid TOML value"},
    {"a = 01\n", NULL, "t.toml:1:5: unexpected leading zero, expected nothing"},
    {"a = \"x\ty\"\n", "{\"a\":\"x\\ty\"}", NULL},
    {"a = \"x\x01y\"\n", NULL, "t.toml:1:7: invalid basic string, expected non-double-quote visible characters, `\\`"},
    {"[a\n", NULL, "t.toml:1:3: unclosed table, expected `]`"},
};

static FEMU_TEST_NOINLINE void test_compat_infra_config_toml(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 16384U));
  for (size_t i = 0U; i < sizeof(k_ci_toml) / sizeof(k_ci_toml[0]); i++) {
    const ci_toml_case_t *tc = &k_ci_toml[i];
    femu_slice_t json;
    char err[256] = {0};
    bool ok = femu_config_toml_to_json(femu_slice_from_cstr(tc->toml), "t.toml", &arena, &json, err, sizeof(err));
    if (ok != (tc->json != NULL)) fprintf(stderr, "toml %zu: %s\n", i, ok ? "(accepted)" : err);
    CHECK(ok == (tc->json != NULL));
    if (!ok) {
      if (strcmp(err, tc->error) != 0) fprintf(stderr, "toml %zu: got %s\n", i, err);
      CHECK(strcmp(err, tc->error) == 0);
      continue;
    }
    femu_json_val_t got, want;
    CHECK(femu_json_parse(json, &arena, &got) == FEMU_JSON_OK);
    CHECK(femu_json_parse(femu_slice_from_cstr(tc->json), &arena, &want) == FEMU_JSON_OK);
    if (!femu_json_value_eq(&got, &want)) fprintf(stderr, "toml %zu: got %.*s\n", i, (int)json.len, (const char *)json.ptr);
    CHECK(femu_json_value_eq(&got, &want));
    femu_arena_reset_state(&arena);
  }
  femu_arena_destroy(&arena);

  /* Through `femu_config_parse`, a TOML document reads as its JSON twin, and its syntax errors keep their position. */
  femu_config_t cfg;
  char err[256] = {0};
  CHECK(femu_config_parse(femu_slice_from_cstr("schemaVersion = 1\nprofile = \"strict\"\n[daemon]\nhttpPort = 7\n"), true,
                          "t.toml", &cfg, NULL, NULL, err, sizeof(err)));
  CHECK(cfg.profile.kind == FEMU_PROFILE_STRICT && cfg.has_http_port && cfg.http_port == 7U);
  femu_config_destroy(&cfg);
  CHECK(!femu_config_parse(femu_slice_from_cstr("schemaVersion = 1\nbogus = 2\n"), true, "t.toml", &cfg, NULL, NULL, err,
                           sizeof(err)));
  CHECK(strcmp(err, "unknown config key \"bogus\"") == 0);
  CHECK(!femu_config_parse(femu_slice_from_cstr("schemaVersion = 1\nprofile = \"emulator\n"), true, "t.toml", &cfg, NULL,
                           NULL, err, sizeof(err)));
  CHECK(strcmp(err, "t.toml:2:20: invalid basic string, expected `\"`") == 0);
}

/* Hostile documents: a NUL byte, invalid UTF-8, an oversized file, nesting deeper than the parser allows, control
 * characters and overlong paths are refused before anything is used. */
static FEMU_TEST_NOINLINE void test_compat_infra_config_refusals(void) {
  femu_config_t cfg;
  char err[512] = {0};
  static const uint8_t k_nul[] = "{\"schemaVersion\":1,\x00\"profile\":\"strict\"}";
  CHECK(!femu_config_parse(femu_slice_from_bytes(k_nul, sizeof(k_nul) - 1U), false, "t.json", &cfg, NULL, NULL, err,
                           sizeof(err)));
  CHECK(strcmp(err, "config holds a NUL byte") == 0);
  CHECK(!femu_config_parse(femu_slice_from_bytes(k_nul, sizeof(k_nul) - 1U), true, "t.toml", &cfg, NULL, NULL, err,
                           sizeof(err)));
  CHECK(strcmp(err, "t.toml:1:1: invalid key-value pair, expected key") == 0);
  static const uint8_t k_utf8[] = "{\"schemaVersion\":1,\"profile\":\"\xff\"}";
  CHECK(!femu_config_parse(femu_slice_from_bytes(k_utf8, sizeof(k_utf8) - 1U), false, "t.json", &cfg, NULL, NULL, err,
                           sizeof(err)));
  CHECK(strcmp(err, "config does not parse") == 0);
  CHECK(!femu_config_parse(femu_slice_from_cstr("profile = \"\xc3\""), true, "t.toml", &cfg, NULL, NULL, err, sizeof(err)));
  CHECK(strcmp(err, "config is not UTF-8") == 0);

  size_t big = (size_t)FEMU_CONFIG_MAX_BYTES + 1U;
  char *doc = (char *)malloc(big + 1U);
  CHECK(doc != NULL);
  memset(doc, ' ', big);
  doc[big] = '\0';
  memcpy(doc, "{\"schemaVersion\":1}", 19U);
  CHECK(!femu_config_parse(femu_slice_from_bytes((const uint8_t *)doc, big), false, "t.json", &cfg, NULL, NULL, err,
                           sizeof(err)));
  CHECK(strcmp(err, "config is larger than 1048576 bytes") == 0);
  /* Exactly at the bound it is read. */
  CHECK(femu_config_parse(femu_slice_from_bytes((const uint8_t *)doc, big - 1U), false, "t.json", &cfg, NULL, NULL, err,
                          sizeof(err)));
  femu_config_destroy(&cfg);
  free(doc);

  char deep[400];
  size_t n = 0U;
  n += (size_t)snprintf(deep, sizeof(deep), "{\"schemaVersion\":1,\"auth\":{\"configOverrides\":");
  for (size_t i = 0U; i < 100U; i++) deep[n++] = '[';
  for (size_t i = 0U; i < 100U; i++) deep[n++] = ']';
  deep[n++] = '}';
  deep[n++] = '}';
  deep[n] = '\0';
  CHECK(!femu_config_parse(femu_slice_from_cstr(deep), false, "t.json", &cfg, NULL, NULL, err, sizeof(err)));
  CHECK(strcmp(err, "config does not parse") == 0);
  char deep_toml[400];
  n = (size_t)snprintf(deep_toml, sizeof(deep_toml), "a = ");
  for (size_t i = 0U; i < 100U; i++) deep_toml[n++] = '[';
  for (size_t i = 0U; i < 100U; i++) deep_toml[n++] = ']';
  deep_toml[n] = '\0';
  CHECK(!femu_config_parse(femu_slice_from_cstr(deep_toml), true, "t.toml", &cfg, NULL, NULL, err, sizeof(err)));
  CHECK(strcmp(err, "t.toml:1:85: cannot recurse further; max recursion depth met") == 0);

  /* A path may not hold a control character, and must fit. */
  CHECK(!femu_config_parse(femu_slice_from_cstr("{\"schemaVersion\":1,\"rules\":{\"source\":\"a\\u0000b\"}}"), false,
                           "t.json", &cfg, NULL, NULL, err, sizeof(err)));
  CHECK(strcmp(err, "rules.source must be a path without control characters") == 0);
  CHECK(!femu_config_parse(femu_slice_from_cstr("{\"schemaVersion\":1,\"storage\":{\"rules\":\"a\\nb\"}}"), false, "t.json",
                           &cfg, NULL, NULL, err, sizeof(err)));
  CHECK(strcmp(err, "storage.rules must be a path without control characters") == 0);
  CHECK(!femu_config_parse(femu_slice_from_cstr("{\"schemaVersion\":1,\"functions\":{\"source\":\"\\u007f\"}}"), false,
                           "t.json", &cfg, NULL, NULL, err, sizeof(err)));
  CHECK(strcmp(err, "functions.source must be a path without control characters") == 0);
  CHECK(!femu_config_parse(femu_slice_from_cstr("{\"schemaVersion\":1,\"rules\":{\"source\":\"\"}}"), false, "t.json", &cfg,
                           NULL, NULL, err, sizeof(err)));
  CHECK(strcmp(err, "rules.source must not be empty") == 0);
  char longpath[FEMU_CONFIG_MAX_PATH + 64U];
  n = (size_t)snprintf(longpath, sizeof(longpath), "{\"schemaVersion\":1,\"rules\":{\"source\":\"");
  for (size_t i = 0U; i < FEMU_CONFIG_MAX_PATH; i++) longpath[n++] = 'a';
  memcpy(longpath + n, "\"}}", 4U);
  CHECK(!femu_config_parse(femu_slice_from_cstr(longpath), false, "t.json", &cfg, NULL, NULL, err, sizeof(err)));
  CHECK(strcmp(err, "rules.source is longer than 1023 bytes") == 0);
  /* One byte shorter fits. */
  memcpy(longpath + n - 1U, "\"}}", 4U);
  CHECK(femu_config_parse(femu_slice_from_cstr(longpath), false, "t.json", &cfg, NULL, NULL, err, sizeof(err)));
  CHECK(strlen(cfg.rules_source) == FEMU_CONFIG_MAX_PATH - 1U);
  femu_config_destroy(&cfg);
  /* A message names at most what fits in the caller's buffer. */
  char tiny[8];
  CHECK(!femu_config_parse(femu_slice_from_cstr("{\"schemaVersion\":2}"), false, "t.json", &cfg, NULL, NULL, tiny,
                           sizeof(tiny)));
  CHECK(strcmp(tiny, "schemaV") == 0);
}

/* Configuration sections with known keys: an unknown key is refused, a non-object is refused,
 * only unimplemented keys produce a note. Also the top-level keys this build ignores, the quoting of an unknown profile, paths
 * with spaces, and the smallest documents. */
static FEMU_TEST_NOINLINE void test_compat_infra_config_sections(void) {
  /* `projects`, `pubsub`, `database`, `network` and `events` are read now. */
  static const char *const k_sections[] = {"limits", "eventarc",
                                           "hosting", "scheduler", "remoteConfig", "trace"};
  static const char *const k_known[] = {"catalog", "authentication",
                                        "cacheControl", "clock", "updateUser",
                                        "enabled"};
  for (size_t i = 0U; i < sizeof(k_sections) / sizeof(k_sections[0]); i++) {
    femu_config_t cfg;
    char doc[256], want[256], err[256] = {0};
    char notes[4096] = {0};
    snprintf(doc, sizeof(doc), "{\"schemaVersion\":1,\"%s\":{\"bogus\":1}}", k_sections[i]);
    CHECK(!femu_config_parse(femu_slice_from_cstr(doc), false, "t.json", &cfg, NULL, NULL, err, sizeof(err)));
    bool hosting = strcmp(k_sections[i], "hosting") == 0;
    bool limits = strcmp(k_sections[i], "limits") == 0;
    if (hosting) strcpy(want, "hosting: unknown key \"bogus\"");
    else snprintf(want, sizeof(want), "unknown config key %s.bogus", k_sections[i]);
    CHECK(strcmp(err, want) == 0);
    snprintf(doc, sizeof(doc), "{\"schemaVersion\":1,\"%s\":[]}", k_sections[i]);
    CHECK(!femu_config_parse(femu_slice_from_cstr(doc), false, "t.json", &cfg, NULL, NULL, err, sizeof(err)));
    bool eventarc = strcmp(k_sections[i], "eventarc") == 0;
    if (eventarc) snprintf(want, sizeof(want), "eventarc.oauthCredentials must map lowercase SHA-256 digests to objects containing unique nonempty string scopes");
    else if (hosting || limits) snprintf(want, sizeof(want), "%s must be an object", k_sections[i]);
    else snprintf(want, sizeof(want), "%s must be an object, found an array", k_sections[i]);
    CHECK(strcmp(err, want) == 0);
    bool scheduler = strcmp(k_sections[i], "scheduler") == 0;
    bool remote = strcmp(k_sections[i], "remoteConfig") == 0;
    const char *value = hosting ? "\"none\"" : limits ? "\"firestore-standard-2025-01-01\"" :
                        remote ? "{\"email\":\"test@example.org\"}" : scheduler ? "\"virtual\"" : eventarc ? "\"permissive\"" : "1";
    snprintf(doc, sizeof(doc), "{\"schemaVersion\":1,\"%s\":{\"%s\":%s}}", k_sections[i], k_known[i], value);
    CHECK(femu_config_parse(femu_slice_from_cstr(doc), false, "t.json", &cfg, ci_collect_note, notes, err, sizeof(err)));
    if (remote) CHECK(strcmp(cfg.profile.remote_update_user[0], "test@example.org") == 0);
    if (limits) strcpy(want, "limits.catalog is accepted for forward compatibility and currently has no effect\n");
    else if (scheduler || eventarc || remote || hosting) want[0] = '\0';
    else snprintf(want, sizeof(want), "%s.%s is not implemented by fireemu and is ignored\n", k_sections[i], k_known[i]);
    if (strcmp(notes, want) != 0) fprintf(stderr, "section %s: %s", k_sections[i], notes);
    CHECK(strcmp(notes, want) == 0);
    femu_config_destroy(&cfg);
  }
  {
    femu_config_t cfg;
    char err[256] = {0};
    const char *valid = "{\"schemaVersion\":1,\"scheduler\":{\"overlap\":\"reject\","
                        "\"catchUp\":\"latest\",\"maxCatchUpRuns\":2}}";
    CHECK(femu_config_parse(femu_slice_from_cstr(valid), false, "t.json", &cfg, NULL, NULL, err, sizeof(err)));
    CHECK(cfg.scheduler.overlap == FEMU_SCHED_OVERLAP_REJECT);
    CHECK(cfg.scheduler.catch_up == FEMU_SCHED_CATCH_UP_LATEST);
    CHECK(cfg.scheduler.max_catch_up_runs == 2U);
    femu_config_destroy(&cfg);
    const char *invalid = "{\"schemaVersion\":1,\"scheduler\":{\"overlap\":1}}";
    CHECK(!femu_config_parse(femu_slice_from_cstr(invalid), false, "t.json", &cfg, NULL, NULL, err, sizeof(err)));
    CHECK(strcmp(err, "scheduler.overlap must be one of allow, skip, queue, reject, skip-in-flight") == 0);
  }
  /* Two sections at once are both read (the walk does not stop after one). */
  {
    femu_config_t cfg;
    char err[256] = {0}, notes[4096] = {0};
    CHECK(femu_config_parse(
        femu_slice_from_cstr("{\"schemaVersion\":1,\"network\":{\"allowedHosts\":[]},\"limits\":{\"catalog\":\"firestore-standard-2025-01-01\"},"
                             "\"trace\":{\"enabled\":true},\"remoteConfig\":{\"updateUser\":{\"email\":\"test@example.org\"}},\"bind\":\"localhost\","
                             "\"firebaseJson\":\"f\"}"),
        false, "t.json", &cfg, ci_collect_note, notes, err, sizeof(err)));
    CHECK(strcmp(notes,
                 "trace.enabled is not implemented by fireemu and is ignored\n"
                 "bind is accepted for forward compatibility and currently has no effect\n"
                 "limits.catalog is accepted for forward compatibility and currently has no effect\n") == 0);
    CHECK(strcmp(cfg.firebase_json, "f") == 0);
    femu_config_destroy(&cfg);
  }

  /* An unknown profile is quoted as Rust's `{:?}` quotes it: a space stays, other control characters are escaped,
   * and a long value is cut to what the message holds. */
  static const struct {
    const char *profile;
    const char *error;
  } k_quoted[] = {
      {"a b", "unknown profile \"a b\""},
      {"a\\u001fb", "unknown profile \"a\\u{1f}b\""},
      {"a\\u0001\\u007f!", "unknown profile \"a\\u{1}\\u{7f}!\""},
      {"tab\\tcr\\r", "unknown profile \"tab\\tcr\\r\""},
  };
  for (size_t i = 0U; i < sizeof(k_quoted) / sizeof(k_quoted[0]); i++) {
    femu_config_t cfg;
    char doc[256], err[256] = {0};
    snprintf(doc, sizeof(doc), "{\"schemaVersion\":1,\"profile\":\"%s\"}", k_quoted[i].profile);
    CHECK(!femu_config_parse(femu_slice_from_cstr(doc), false, "t.json", &cfg, NULL, NULL, err, sizeof(err)));
    if (strcmp(err, k_quoted[i].error) != 0) fprintf(stderr, "quoted %zu: %s\n", i, err);
    CHECK(strcmp(err, k_quoted[i].error) == 0);
  }
  {
    char doc[400], want[400], err[400] = {0};
    char name[201];
    memset(name, 'a', 200U);
    name[200] = '\0';
    femu_config_t cfg;
    snprintf(doc, sizeof(doc), "{\"schemaVersion\":1,\"profile\":\"%s\"}", name);
    CHECK(!femu_config_parse(femu_slice_from_cstr(doc), false, "t.json", &cfg, NULL, NULL, err, sizeof(err)));
    /* `"` + 157 characters + `"` fill the 160-byte quote with its NUL. */
    snprintf(want, sizeof(want), "unknown profile \"%.157s\"", name);
    CHECK(strcmp(err, want) == 0);
  }

  /* A path may hold a space and any printable character; U+001F is still a control character. */
  {
    femu_config_t cfg;
    char err[256] = {0};
    CHECK(femu_config_parse(femu_slice_from_cstr("{\"schemaVersion\":1,\"rules\":{\"source\":\"my rules/a b!.rules\"}}"),
                            false, "t.json", &cfg, NULL, NULL, err, sizeof(err)));
    CHECK(strcmp(cfg.rules_source, "my rules/a b!.rules") == 0);
    femu_config_destroy(&cfg);
    CHECK(!femu_config_parse(femu_slice_from_cstr("{\"schemaVersion\":1,\"rules\":{\"source\":\"a\\u001fb\"}}"), false,
                             "t.json", &cfg, NULL, NULL, err, sizeof(err)));
    CHECK(strcmp(err, "rules.source must be a path without control characters") == 0);
  }

  /* The smallest documents: one NUL byte, one byte that is not UTF-8. */
  {
    femu_config_t cfg;
    char err[256] = {0};
    static const uint8_t k_nul1[] = {0U};
    static const uint8_t k_ff1[] = {0xFFU};
    CHECK(!femu_config_parse(femu_slice_from_bytes(k_nul1, 1U), false, "t.json", &cfg, NULL, NULL, err, sizeof(err)));
    CHECK(strcmp(err, "config holds a NUL byte") == 0);
    CHECK(!femu_config_parse(femu_slice_from_bytes(k_ff1, 1U), true, "t.toml", &cfg, NULL, NULL, err, sizeof(err)));
    CHECK(strcmp(err, "config is not UTF-8") == 0);
    CHECK(!femu_config_parse(femu_slice_from_bytes(k_ff1, 0U), true, "t.toml", &cfg, NULL, NULL, err, sizeof(err)));
    CHECK(strcmp(err, "a TOML configuration must set schemaVersion = 1 (firebase.json is JSON only)") == 0);
  }

  /* A one-byte message buffer holds the terminator only, for JSON and TOML errors alike. */
  {
    femu_config_t cfg;
    char one[2] = {'Z', 'Z'};
    CHECK(!femu_config_parse(femu_slice_from_cstr("{\"schemaVersion\":2}"), false, "t.json", &cfg, NULL, NULL, one, 1U));
    CHECK(one[0] == '\0' && one[1] == 'Z');
    one[0] = 'Z';
    CHECK(!femu_config_parse(femu_slice_from_cstr("a = \"x"), true, "t.toml", &cfg, NULL, NULL, one, 1U));
    CHECK(one[0] == '\0' && one[1] == 'Z');
  }

  /* Only a name ending in `.toml` (any case) is read as TOML. */
  {
    char dir[] = "/tmp/femu_ci_ext_XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    char path[128];
    snprintf(path, sizeof(path), "%s/fireemu.tomx", dir);
    FILE *fp = fopen(path, "wb");
    CHECK(fp != NULL && fputs("{\"schemaVersion\":1}", fp) >= 0 && fclose(fp) == 0);
    femu_config_t cfg;
    char err[256] = {0};
    CHECK(femu_config_load(path, &cfg, NULL, NULL, err, sizeof(err)));
    femu_config_destroy(&cfg);
    CHECK(unlink(path) == 0);
    snprintf(path, sizeof(path), "%s/x.ToMl", dir);
    fp = fopen(path, "wb");
    CHECK(fp != NULL && fputs("schemaVersion = 1\n", fp) >= 0 && fclose(fp) == 0);
    CHECK(femu_config_load(path, &cfg, NULL, NULL, err, sizeof(err)));
    femu_config_destroy(&cfg);
    CHECK(unlink(path) == 0 && rmdir(dir) == 0);
  }
}

/* The TOML reader at its edges: line ends, escapes at every UTF-8 width, the bare-key alphabet, integer bounds,
 * unterminated arrays and tables, long keys in messages, and input that is not NUL-terminated. */
static const ci_toml_case_t k_ci_toml_edges[] = {
    {"a = 1\r\nb = 2\r\n", "{\"a\":1,\"b\":2}", NULL},
    {"a = 1\rb = 2\n", NULL, "t.toml:1:7: carriage return must be followed by newline, expected newline"},
    {"a = 1\nb", NULL, "t.toml:2:2: key with no value, expected `=`"},
    {"a = \"\\u0030\\u0039\\u0061\\u0066\\u0041\\u0046\\u00C9\\u00e9\"",
     "{\"a\":\"09afAF\\u00c9\\u00e9\"}", NULL},
    {"a = \"\\u007f\\u0080\\u07FF\\u0800\\uFFFF\\U00010000\\U0010FFFF\\uD7FF\\uE000\"",
     "{\"a\":\"\\u007f\\u0080\\u07ff\\u0800\\uffff\\ud800\\udc00\\udbff\\udfff\\ud7ff\\ue000\"}", NULL},
    {"a = \"\\u00/0\"", NULL, "t.toml:1:10: too few unicode value digits, expected unicode hexadecimal value"},
    {"a = \"\\u00:0\"", NULL, "t.toml:1:10: too few unicode value digits, expected unicode hexadecimal value"},
    {"a = \"\\u00`0\"", NULL, "t.toml:1:10: too few unicode value digits, expected unicode hexadecimal value"},
    {"a = \"\\u00g0\"", NULL, "t.toml:1:10: too few unicode value digits, expected unicode hexadecimal value"},
    {"a = \"\\u00@0\"", NULL, "t.toml:1:10: too few unicode value digits, expected unicode hexadecimal value"},
    {"a = \"\\u00G0\"", NULL, "t.toml:1:10: too few unicode value digits, expected unicode hexadecimal value"},
    {"a = \"\\U00110000\"", NULL, "t.toml:1:8: invalid value, expected unicode hexadecimal value"},
    {"a = \"\\uDFFF\"", NULL, "t.toml:1:8: invalid value, expected unicode hexadecimal value"},
    {"a = \"\\u00e9", NULL, "t.toml:1:12: invalid basic string, expected `\"`"},
    {"a = \"\\u00e", NULL, "t.toml:1:11: invalid basic string, expected `\"`"},
    {"a = \"\\", NULL, "t.toml:1:7: invalid basic string, expected `\"`"},
    {"a = \"x\x1fy\"", NULL, "t.toml:1:7: invalid basic string, expected non-double-quote visible characters, `\\`"},
    {"a = 'x\x7fy'", NULL, "t.toml:1:7: invalid literal string, expected non-single-quote visible characters"},
    {"AZaz09_- = 1", "{\"AZaz09_-\":1}", NULL},
    {"a@ = 1", NULL, "t.toml:1:2: invalid unquoted key, expected letters, numbers, `-`, `_`"},
    {"a[ = 1", NULL, "t.toml:1:2: key with no value, expected `=`"},
    {"a` = 1", NULL, "t.toml:1:2: invalid unquoted key, expected letters, numbers, `-`, `_`"},
    {"a{ = 1", NULL, "t.toml:1:2: key with no value, expected `=`"},
    {"a/ = 1", NULL, "t.toml:1:2: invalid unquoted key, expected letters, numbers, `-`, `_`"},
    {"a: = 1", NULL, "t.toml:1:2: invalid unquoted key, expected letters, numbers, `-`, `_`"},
    {"@ = 1", NULL, "t.toml:1:1: invalid unquoted key, expected letters, numbers, `-`, `_`"},
    {"a = 9223372036854775807\nb = -9223372036854775808\nc = -0\nd = 0\ne = +1_000",
     "{\"a\":9223372036854775807,\"b\":-9223372036854775808,\"c\":0,\"d\":0,\"e\":1000}", NULL},
    {"a = 9223372036854775808", NULL, "t.toml:1:5: u64 value was too large"},
    {"a = -9223372036854775809", NULL, "t.toml:1:5: invalid type: integer `-9223372036854775809` as i128, expected any valid TOML value"},
    {"a = 18446744073709551615", NULL, "t.toml:1:5: u64 value was too large"},
    {"a = 18446744073709551616", NULL, "t.toml:1:5: invalid type: integer `18446744073709551616` as i128, expected any valid TOML value"},
    {"a = 1__0", NULL, "t.toml:1:6: `_` may only go between digits, expected nothing"},
    {"a = _1", NULL, "t.toml:1:5: `_` may only go between digits, expected nothing"},
    {"a = 1_", NULL, "t.toml:1:6: `_` may only go between digits, expected nothing"},
    {"a = +", NULL, "t.toml:1:5: string values must be quoted, expected literal string"},
    {"a = -", NULL, "t.toml:1:5: string values must be quoted, expected literal string"},
    {"a = 1:0", NULL, "t.toml:1:5: invalid time, expected a two-digit hour (HH)"},
    {"a = 1/2", NULL, "t.toml:1:5: string values must be quoted, expected literal string"},
    {"a = [", NULL, "t.toml:1:6: unclosed array, expected `]`"},
    {"a = [1", NULL, "t.toml:1:7: unclosed array, expected `]`"},
    {"a = [1 2]", NULL, "t.toml:1:6: string values must be quoted, expected literal string"},
    {"a = {b = 1,", NULL, "t.toml:1:12: unclosed inline table, expected `}`"},
    {"a = {b = 1 c}", NULL, "t.toml:1:10: string values must be quoted, expected literal string"},
    {"a = {b = 1\r\n", NULL, "t.toml:1:11: unclosed inline table, expected `}`"},
    {"a = {b = 1, b = 2}", NULL, "t.toml:1:13: duplicate key"},
    {"a = {b.c = 1, b.d = 2}", "{\"a\":{\"b\":{\"c\":1,\"d\":2}}}", NULL},
    /* Each of these ends at the last byte of the input, where an off-by-one stops early. */
    {"a = \"\\u0aAf\"", "{\"a\":\"\\u0aaf\"}", NULL},
    {"a = {b = 1,}", "{\"a\":{\"b\":1}}", NULL},
    {"a = [1]", "{\"a\":[1]}", NULL},
    {"a = 1_2", "{\"a\":12}", NULL},
    /* Separator neighbours at the top of each digit range (tmtc survivors on femu_toml_digit thresholds). */
    {"a = 9_9.9_9", "{\"a\":99.99}", NULL},
    {"a = 0xf_f", "{\"a\":255}", NULL},
    {"a = 0x1_f", "{\"a\":31}", NULL},
    {"a = 0o7_7", "{\"a\":63}", NULL},
    {"a = 0b1_1", "{\"a\":3}", NULL},
    {"a = 0x1__2", NULL, "t.toml:1:8: `_` may only go between digits, expected nothing"},
    {"a = 9__9.0", NULL, "t.toml:1:6: `_` may only go between digits, expected nothing"},
    {"a = [+1_0.0_1e+0_1, 0xF_f, 0o1_7, 0b1_0]", "{\"a\":[10.01e+01,255,15,2]}", NULL},
    {"a = -0.0", "{\"a\":-0.0}", NULL},
    {"a = 0x1_", NULL, "t.toml:1:8: `_` may only go between digits, expected nothing"},
    {"a = 1.0e+", NULL, "t.toml:1:10: invalid exponent, expected digits"},
    {"a = +0b1", NULL, "t.toml:1:5: integers with a radix cannot be signed, expected nothing"},
    {"a = 0", "{\"a\":0}", NULL},
    {"a = 09", NULL, "t.toml:1:5: unexpected leading zero, expected nothing"},
    {"a = 0a", NULL, "t.toml:1:5: string values must be quoted, expected literal string"},
    {"a = e1", NULL, "t.toml:1:5: string values must be quoted, expected literal string"},
    {"a = ", NULL, "t.toml:1:5: string values must be quoted, expected literal string"},
    {"a = ++1", NULL, "t.toml:1:6: redundant numeric sign, expected nothing"},
    {"a = -Inf", NULL, "t.toml:1:6: invalid float, expected `inf`"},
    {"a = NaN", NULL, "t.toml:1:5: invalid float, expected `nan`"},
    {"a = 1.0_", NULL, "t.toml:1:8: `_` may only go between digits, expected nothing"},
    {"a = 1e0_", NULL, "t.toml:1:8: `_` may only go between digits, expected nothing"},
    {"a = 1.0e", NULL, "t.toml:1:9: invalid exponent, expected digits"},
    {"a = 1e_9", NULL, "t.toml:1:7: `_` may only go between digits, expected nothing"},
    {"a = 1e_a", NULL, "t.toml:1:7: invalid exponent, expected digits"},
    {"a = 1e_", NULL, "t.toml:1:7: invalid exponent, expected digits"},
    {"a = 1._", NULL, "t.toml:1:7: invalid fraction, expected digits"},
    {"a = 0b1_2", NULL, "t.toml:1:9: invalid binary number"},
    {"a = 0o7_8", NULL, "t.toml:1:9: invalid octal number"},
    {"a = 0x1-1", NULL, "t.toml:1:8: invalid hexadecimal number"},
    {"a = 170141183460469231731687303715884105728", NULL,
     "t.toml:1:5: invalid type: integer `170141183460469231731687303715884105728` as u128, expected any valid TOML value"},
    {"schemaVersion = 1\n\"x.\" = [nan]\ny = { k = [42] }", NULL, "\"x.\"[0]: non-finite TOML numbers are not supported"},
    {"a = 1e309", NULL, "t.toml:1:5: floating-point number overflowed"},
    {"a = +1e2", "{\"a\":1e2}", NULL},
    {"a = -1E-1", "{\"a\":-1E-1}", NULL},
    {"a = 1e+_2", NULL, "t.toml:1:8: `_` may only go between digits, expected nothing"},
    {"a = 1._2", NULL, "t.toml:1:7: `_` may only go between digits, expected nothing"},
    {"a = 1.", NULL, "t.toml:1:7: invalid fraction, expected digits"},
    {"a = .1", NULL, "t.toml:1:5: invalid mantissa, expected digits"},
    {"a = 1e2e3", NULL, "t.toml:1:8: invalid float, expected nothing"},
    {"a = 0X1", NULL, "t.toml:1:5: radix must be lowercase, expected `0x`"},
    {"a = 0b", NULL, "t.toml:1:5: integer number overflowed"},
    {"a = 0b2", NULL, "t.toml:1:7: invalid binary number"},
    {"a = 0o8", NULL, "t.toml:1:7: invalid octal number"},
    {"a = 0xG", NULL, "t.toml:1:7: invalid hexadecimal number"},
    {"a = 0x+1", NULL, "t.toml:1:7: unexpected sign, expected nothing"},
    {"a = 0x1_00000000_00000000_00000000_00000000", NULL, "t.toml:1:5: integer number overflowed"},
    {"a = 0xffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff", NULL,
     "t.toml:1:5: invalid type: integer `340282366920938463463374607431768211455` as u128, expected any valid TOML value"},
    {"a = -170141183460469231731687303715884105728", NULL,
     "t.toml:1:5: invalid type: integer `-170141183460469231731687303715884105728` as i128, expected any valid TOML value"},
    {"schemaVersion = 1\na = nan\nb.x = [inf, -inf, 2]\nc = 42", NULL, "b.x[1]: non-finite TOML numbers are not supported"},
    {"schemaVersion = 1\n\"x.y\" = { k = +nan }", NULL, "\"x.y\".k: non-finite TOML numbers are not supported"},
    {"a = inf", NULL, "a TOML configuration must set schemaVersion = 1 (firebase.json is JSON only)"},
    {"a = 1 ", "{\"a\":1}", NULL},
    {"a = 1 # c", "{\"a\":1}", NULL},
    {"a = 1 b", NULL, "t.toml:1:5: string values must be quoted, expected literal string"},
    {"a = [ # c", NULL, "t.toml:1:6: unclosed array, expected `]`"},
};

static FEMU_TEST_NOINLINE void test_compat_infra_toml_edges(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 16384U));
  for (size_t i = 0U; i < sizeof(k_ci_toml_edges) / sizeof(k_ci_toml_edges[0]); i++) {
    const ci_toml_case_t *tc = &k_ci_toml_edges[i];
    femu_slice_t json;
    char err[256] = {0};
    bool ok = femu_config_toml_to_json(femu_slice_from_cstr(tc->toml), "t.toml", &arena, &json, err, sizeof(err));
    if (ok != (tc->json != NULL) || (!ok && strcmp(err, tc->error) != 0)) {
      fprintf(stderr, "toml edge %zu: %s\n", i, ok ? "(accepted)" : err);
    }
    CHECK(ok == (tc->json != NULL));
    if (!ok) {
      CHECK(strcmp(err, tc->error) == 0);
    } else {
      femu_json_val_t got, want;
      CHECK(femu_json_parse(json, &arena, &got) == FEMU_JSON_OK);
      CHECK(femu_json_parse(femu_slice_from_cstr(tc->json), &arena, &want) == FEMU_JSON_OK);
      if (!femu_json_value_eq(&got, &want)) fprintf(stderr, "toml edge %zu: got %.*s\n", i, (int)json.len, (const char *)json.ptr);
      CHECK(femu_json_value_eq(&got, &want));
    }
    femu_arena_reset_state(&arena);
  }

  /* The reader stays inside the slice it is given: every case, and every case of the main table, reads the same
   * when the byte after the slice is not a NUL but text that would change the answer. */
  static const char k_poisons[][3] = {"XX", "  ", "\n\n", "\"\"", "]]", "}}", "11", "__", "\r\r", "##",
                                      "ee", "xx", "++", "--", "_1", "+1", "-1"};
  for (size_t table = 0U; table < 2U; table++) {
    const ci_toml_case_t *cases = table == 0U ? k_ci_toml : k_ci_toml_edges;
    size_t count = table == 0U ? sizeof(k_ci_toml) / sizeof(k_ci_toml[0]) : sizeof(k_ci_toml_edges) / sizeof(k_ci_toml_edges[0]);
    for (size_t i = 0U; i < count; i++) {
      size_t n = strlen(cases[i].toml);
      for (size_t pi = 0U; pi < sizeof(k_poisons) / sizeof(k_poisons[0]); pi++) {
        uint8_t *copy = (uint8_t *)malloc(n + 2U);
        CHECK(copy != NULL);
        memcpy(copy, cases[i].toml, n);
        memcpy(copy + n, k_poisons[pi], 2U);
        femu_slice_t json;
        char err[256] = {0};
        bool ok = femu_config_toml_to_json(femu_slice_from_bytes(copy, n), "t.toml", &arena, &json, err, sizeof(err));
        if (ok != (cases[i].json != NULL) || (!ok && strcmp(err, cases[i].error) != 0)) {
          fprintf(stderr, "poisoned toml %zu/%zu '%s': %s\n", table, i, k_poisons[pi], ok ? "(accepted)" : err);
        }
        CHECK(ok == (cases[i].json != NULL));
        if (!ok) CHECK(strcmp(err, cases[i].error) == 0);
        free(copy);
        femu_arena_reset_state(&arena);
      }
    }
  }

  /* Like the reference, a duplicate is reported at the repeated part's position, however long the key. */
  {
    char doc[700], err[512] = {0};
    char key[301];
    memset(key, 'k', 300U);
    key[300] = '\0';
    snprintf(doc, sizeof(doc), "%s.b = 1\n%s.b = 2\n", key, key);
    femu_slice_t json;
    CHECK(!femu_config_toml_to_json(femu_slice_from_cstr(doc), "t.toml", &arena, &json, err, sizeof(err)));
    if (strcmp(err, "t.toml:2:302: duplicate key") != 0) fprintf(stderr, "long key: %s\n", err);
    CHECK(strcmp(err, "t.toml:2:302: duplicate key") == 0);
    femu_arena_reset_state(&arena);
    snprintf(doc, sizeof(doc), "a.%.250s.c = 1\na.%.250s.c = 2\n", key, key);
    CHECK(!femu_config_toml_to_json(femu_slice_from_cstr(doc), "t.toml", &arena, &json, err, sizeof(err)));
    if (strcmp(err, "t.toml:2:254: duplicate key") != 0) fprintf(stderr, "long dotted key: %s\n", err);
    CHECK(strcmp(err, "t.toml:2:254: duplicate key") == 0);
    femu_arena_reset_state(&arena);
    /* The reader itself refuses text that is not UTF-8 (found by the TOML fuzz target): its JSON must parse. */
    static const uint8_t k_bad_key[] = "a = 1\n\"\xdc\" = 1\n";
    CHECK(!femu_config_toml_to_json(femu_slice_from_bytes(k_bad_key, sizeof(k_bad_key) - 1U), "t.toml", &arena, &json,
                                    err, sizeof(err)));
    CHECK(strcmp(err, "config is not UTF-8") == 0);
  }
  femu_arena_destroy(&arena);
}

/* The server takes the profile it is given (the emulator profile when none) into the services, and the control
 * plane's capability manifest reports it as the reference does (`control.rs` 1040-1052). */
static FEMU_TEST_NOINLINE void test_compat_infra_server_profile(void) {
  static uint8_t resp[16384];
  for (int round = 0; round < 3; round++) {
    femu_profile_t profile;
    femu_profile_init(&profile);
    if (round >= 1) femu_profile_set(&profile, FEMU_PROFILE_STRICT);
    if (round == 2) femu_profile_set_production_exact(&profile, true);
    femu_server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.project_id = "demo-test";
    cfg.pinned_clock = true;
    cfg.clock_start = femu_i128_from_sec_nanos(1700003000LL, 0U);
    cfg.profile = round == 0 ? NULL : &profile;
    femu_server_t srv;
    CHECK(femu_server_init(&srv, &cfg));
    CHECK(srv.services.profile.kind == (round == 0 ? FEMU_PROFILE_EMULATOR : FEMU_PROFILE_STRICT));
    CHECK(srv.services.profile.production_exact == (round == 2));
    CHECK(srv.services.profile.token_acceptance ==
          (round == 0 ? FEMU_TOKEN_ACCEPTANCE_EMULATOR_MOCK : FEMU_TOKEN_ACCEPTANCE_VERIFIED));
    /* The services keep their own copy: the caller's struct may go away. */
    profile.kind = FEMU_PROFILE_EMULATOR;
    CHECK(srv.services.profile.kind == (round == 0 ? FEMU_PROFILE_EMULATOR : FEMU_PROFILE_STRICT));
    const char *r = ao_send(&srv, srv.bound_http_port, "GET", "/v1/capabilities", "", "", resp, sizeof(resp));
    CHECK(strncmp(r, "HTTP/1.1 200 OK\r\n", 17U) == 0);
    const char *body = strstr(r, "\r\n\r\n");
    CHECK(body != NULL);
    body += 4;
    femu_arena_t arena;
    CHECK(femu_arena_init(&arena, 16384U));
    femu_slice_t want;
    CHECK(femu_profile_capabilities_json(&srv.services.profile, srv.assert_bound_firestore_port, &arena, &want));
    CHECK(strlen(body) == want.len && memcmp(body, want.ptr, want.len) == 0);
    femu_json_val_t root;
    CHECK(femu_json_parse(want, &arena, &root) == FEMU_JSON_OK && root.kind == FEMU_JSON_OBJECT);
    const femu_json_val_t *prof = femu_json_object_get(&root, femu_slice_from_cstr("profile"));
    CHECK(prof != NULL && femu_slice_eq(prof->u.str_val, femu_slice_from_cstr(round == 0 ? "emulator" : "strict")));
    const femu_json_val_t *exact = femu_json_object_get(&root, femu_slice_from_cstr("productionExact"));
    CHECK(exact != NULL && exact->kind == FEMU_JSON_BOOL && exact->u.bool_val == (round == 2));
    const femu_json_val_t *ver = femu_json_object_get(&root, femu_slice_from_cstr("version"));
    CHECK(ver != NULL && femu_slice_eq(ver->u.str_val, femu_slice_from_cstr(FEMU_VERSION)));
    const femu_json_val_t *defs = femu_json_object_get(&root, femu_slice_from_cstr("developmentDefaults"));
    CHECK(defs != NULL && defs->kind == FEMU_JSON_ARRAY && defs->u.array_val.count == (size_t)FEMU_DEVDEF_COUNT);
    /* This build's own feature flags stay. */
    static const char *const k_flags[] = {"functions", "h2cGrpc", "snapshots", "virtualClock"};
    for (size_t i = 0U; i < 4U; i++) {
      const femu_json_val_t *f = femu_json_object_get(&root, femu_slice_from_cstr(k_flags[i]));
      CHECK(f != NULL && f->kind == FEMU_JSON_BOOL && f->u.bool_val);
    }
    const femu_json_val_t *sv = femu_json_object_get(&root, femu_slice_from_cstr("schemaVersion"));
    CHECK(sv != NULL && sv->kind == FEMU_JSON_INT64 && sv->u.int64_val == 1);
    femu_arena_destroy(&arena);
    femu_server_destroy(&srv);
  }
}

/* Rules the configuration names are in force when `femu_server_init` returns; a source that does not compile, even a
 * one-byte one, stops the start; an empty source loads nothing. */
static FEMU_TEST_NOINLINE void test_compat_infra_server_rules_at_init(void) {
  static const char k_fs[] = "rules_version = '2';\nservice cloud.firestore { match /{d=**} { allow read; } }\n";
  static const char k_st[] = "rules_version = '2';\nservice firebase.storage { match /b/{b}/o/{o=**} { allow read; } }\n";
  static const struct {
    const char *firestore;
    const char *storage;
    bool ok;
  } k_cases[] = {
      {"", "", true}, {k_fs, "", true}, {"", k_st, true}, {k_fs, k_st, true},
      {"x", "", false}, {"", "x", false}, {k_fs, "x", false}, {"x", k_st, false},
  };
  for (size_t i = 0U; i < sizeof(k_cases) / sizeof(k_cases[0]); i++) {
    femu_server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.project_id = "demo-test";
    cfg.pinned_clock = true;
    cfg.clock_start = femu_i128_from_sec_nanos(1700003000LL, 0U);
    cfg.firestore_rules = femu_slice_from_cstr(k_cases[i].firestore);
    cfg.storage_rules = femu_slice_from_cstr(k_cases[i].storage);
    femu_server_t srv;
    bool ok = femu_server_init(&srv, &cfg);
    if (ok != k_cases[i].ok) fprintf(stderr, "rules case %zu\n", i);
    CHECK(ok == k_cases[i].ok);
    if (!ok) continue;
    CHECK((srv.services.active_rules != NULL) == (k_cases[i].firestore[0] != '\0'));
    CHECK((srv.services.storage_rules != NULL) == (k_cases[i].storage[0] != '\0'));
    femu_server_destroy(&srv);
  }
}

/* The extra-route tables are empty receivers: every registered entry declines, so a route nothing implements is
 * answered as before (404 on the data port, 404 on the control port, UNIMPLEMENTED for an unknown gRPC method). */
static FEMU_TEST_NOINLINE void test_compat_infra_route_tables_decline(void) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-test";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(1700003000LL, 0U);
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 16384U));
  femu_http1_req_t req;
  memset(&req, 0, sizeof(req));
  req.method = femu_slice_from_cstr("GET");
  req.path_raw = femu_slice_from_cstr("/identitytoolkit.googleapis.com/v1/projects/demo-test/nothing");
  femu_rest_path_t rp;
  memset(&rp, 0, sizeof(rp));
  CHECK(femu_rest_split_and_decode_path(req.path_raw, &arena, &rp) == FEMU_WIRE_OK);
  femu_qparams_t qp;
  memset(&qp, 0, sizeof(qp));

  /* Auth: every entry of the table declines and leaves the reply untouched. */
  CHECK(femu_auth_extra_route_count() == 4U);
  for (size_t i = 0U; i < femu_auth_extra_route_count(); i++) {
    uint16_t st = 999U;
    const char *reason = "untouched", *ct = "untouched";
    femu_slice_t body = femu_slice_from_cstr("untouched");
    femu_auth_route_fn_t fn = femu_auth_extra_route_at(i);
    CHECK(fn != NULL);
    CHECK(!fn(&srv.services, &req, &rp, &qp, femu_slice_from_cstr("demo-test"), false, femu_i128_zero(), &arena, &st,
              &reason, &ct, &body));
    CHECK(st == 999U && strcmp(reason, "untouched") == 0 && strcmp(ct, "untouched") == 0);
    CHECK(femu_slice_eq(body, femu_slice_from_cstr("untouched")));
  }
  CHECK(femu_auth_extra_route_at(femu_auth_extra_route_count()) == NULL);

  /* Server tables. */
  static const femu_server_table_t k_tables[] = {FEMU_SERVER_TABLE_CONTROL_HTTP1, FEMU_SERVER_TABLE_DATA_HTTP1};
  for (size_t t = 0U; t < 2U; t++) {
    /* The data table also carries the Firestore Admin API (femu_firestore_admin.c) and the session's JWKS
     * (femu_bearer.c), the control table the session registry (femu_control_sessions.c), the test worlds
     * (femu_world_clone.c) and the diagnostic bundle (femu_diag_bundle.c). */
    CHECK(femu_server_http1_route_count(k_tables[t]) == (k_tables[t] == FEMU_SERVER_TABLE_CONTROL_HTTP1 ? 4U : 3U));
    for (size_t i = 0U; i < femu_server_http1_route_count(k_tables[t]); i++) {
      femu_server_route_reply_t reply;
      memset(&reply, 0, sizeof(reply));
      reply.status = 999U;
      femu_server_http1_route_fn_t fn = femu_server_http1_route_at(k_tables[t], i);
      CHECK(fn != NULL && !fn(&srv, &req, true, femu_i128_zero(), &reply));
      CHECK(reply.status == 999U && reply.header_count == 0U && reply.body.len == 0U);
    }
    CHECK(femu_server_http1_route_at(k_tables[t], femu_server_http1_route_count(k_tables[t])) == NULL);
  }
  /* The gRPC table carries the Firestore Admin API (femu_fs_admin_grpc.c), which declines the Firestore service. */
  CHECK(femu_server_grpc_unary_route_count() == 1U && femu_server_grpc_unary_route_at(1U) == NULL);
  {
    uint32_t gst = 99U;
    const char *gmsg = NULL;
    uint8_t *framed = NULL;
    size_t flen = 0U;
    bool mutated = false;
    CHECK(!femu_server_grpc_unary_route_at(0U)(&srv, femu_slice_from_cstr("/google.firestore.v1.Firestore/GetDocument"),
                                               femu_slice_from_cstr(""), femu_slice_from_cstr(""), femu_i128_zero(),
                                               &gst, &gmsg, &framed, &flen, &mutated));
    CHECK(gst == 99U && framed == NULL && !mutated);
  }
  CHECK(femu_server_http1_route_count((femu_server_table_t)7) == 0U);
  CHECK(femu_server_http1_route_at((femu_server_table_t)7, 0U) == NULL);

  /* Live: the answers of routes nothing serves are unchanged. */
  static uint8_t resp[16384];
  const char *r = ao_send(&srv, srv.bound_http_port, "GET", "/v1/no-such-route", "", "", resp, sizeof(resp));
  CHECK(strncmp(r, "HTTP/1.1 404 Not Found\r\n", 24U) == 0);
  r = ao_send(&srv, srv.bound_firestore_port, "GET", "/v1/no-such-route", "", "", resp, sizeof(resp));
  CHECK(strstr(r, "HTTP/1.1 400 Bad Request\r\n") == r &&
        strstr(r, "\r\n\r\n{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\"}}") != NULL);
  r = ao_send(&srv, srv.bound_firestore_port, "GET", "/emulator/v1/no-such-route", "", "", resp, sizeof(resp));
  CHECK(strstr(r, "HTTP/1.1 404 Not Found\r\n") == r && strstr(r, "\r\n\r\nNot Found\n") != NULL);
  r = ao_send(&srv, srv.bound_firestore_port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:nothing?key=k", "",
              "{}", resp, sizeof(resp));
  CHECK(strstr(r, "HTTP/1.1 404 Not Found\r\n") == r && strstr(r, "<title>Error 404 (Not Found)</title>") != NULL);
  femu_arena_destroy(&arena);
  femu_server_destroy(&srv);
}

/* `make test-leaks` runs the tests under leaks(1) with MallocStackLogging set. Every process that inherits it (the
 * command `femu_cli exec` runs, too) writes `name(pid) MallocStackLogging: ...` notices on stderr, and unsetting the
 * variable only changes the notice. Those lines come from libmalloc, not from femu_cli, so they are dropped here. */
static void ci_drop_malloc_notices(char *text) {
  char *w = text;
  for (const char *r = text; *r != '\0';) {
    const char *eol = strchr(r, '\n');
    size_t n = eol != NULL ? (size_t)(eol - r) + 1U : strlen(r);
    const char *mark = strstr(r, ") MallocStackLogging: ");
    if (mark == NULL || mark >= r + n) {
      memmove(w, r, n);
      w += n;
    }
    r += n;
  }
  *w = '\0';
}

/* Runs `./build/femu_cli` with `args` (NULL-terminated) and `stdin` from /dev/null; collects stdout and stderr. */
static int ci_run_cli(const char *const *args, char *out, size_t out_cap, char *errout, size_t err_cap) {
  int po[2], pe[2];
  CHECK(pipe(po) == 0 && pipe(pe) == 0);
  pid_t pid = fork();
  CHECK(pid >= 0);
  if (pid == 0) {
    int devnull = open("/dev/null", O_RDONLY);
    if (devnull < 0 || dup2(devnull, 0) < 0 || dup2(po[1], 1) < 0 || dup2(pe[1], 2) < 0) _exit(127);
    close(po[0]);
    close(pe[0]);
    execv("./build/femu_cli", (char *const *)(uintptr_t)args);
    _exit(127);
  }
  close(po[1]);
  close(pe[1]);
  size_t on = 0U, en = 0U;
  bool o_open = true, e_open = true;
  while (o_open || e_open) {
    if (o_open) {
      ssize_t k = read(po[0], out + on, out_cap - 1U - on);
      if (k <= 0) o_open = false;
      else on += (size_t)k;
    }
    if (e_open) {
      ssize_t k = read(pe[0], errout + en, err_cap - 1U - en);
      if (k <= 0) e_open = false;
      else en += (size_t)k;
    }
  }
  out[on] = '\0';
  errout[en] = '\0';
  ci_drop_malloc_notices(errout);
  close(po[0]);
  close(pe[0]);
  int wstatus = 0;
  CHECK(waitpid(pid, &wstatus, 0) == pid && WIFEXITED(wstatus));
  return WEXITSTATUS(wstatus);
}

/* A parent and its new child both make the child a group leader, as `exec` and the Functions workers do. Neither call may
 * report a failure, whichever comes first. On a loaded macOS machine bare setpgid calls fail for about 1 child in 300. */
/* Exact values. In each table, glibc's cbrt or pow misses the second line and Apple's the third. */
static FEMU_TEST_NOINLINE void test_compat_infra_count_power(void) {
  static const struct { uint32_t count; double power; } roots[] = {
    {0U, 0.0}, {1U, 1.0}, {8U, 2.0}, {27U, 3.0}, {1000000U, 100.0},
    {2U, 0x1.428a2f98d728bp+0}, {5U, 0x1.b5c0fbcfec4d4p+0}, {7U, 0x1.e9b5dba58189ep+0}, {10U, 0x1.13c484138704fp+1},
    {297U, 0x1.ab0111c4f6768p+2}, {319U, 0x1.b54c20a21c37ap+2}, {409U, 0x1.db1106631291dp+2},
    {UINT32_MAX, 0x1.965fea534f6e8p+10},
  };
  for (size_t i = 0; i < sizeof(roots) / sizeof(*roots); ++i) CHECK(femu_cube_root(roots[i].count) == roots[i].power);
  static const struct { uint32_t count; double power; } powers[] = {
    {0U, 0.0}, {1U, 1.0}, {16U, 8.0}, {81U, 27.0}, {10000U, 1000.0},
    {84U, 0x1.bbf1fe2792414p+4}, {1344U, 0x1.bbf1fe2792414p+7}, {2172U, 0x1.3e28d38fedd15p+8},
    {518U, 0x1.b2514685f0753p+6}, {1366U, 0x1.c16269efd208fp+7}, {3641U, 0x1.d4b8e11807946p+8},
    {UINT32_MAX, 0x1.fffffffe80000p+23},
  };
  for (size_t i = 0; i < sizeof(powers) / sizeof(*powers); ++i)
    CHECK(femu_three_quarter_power(powers[i].count) == powers[i].power);
}

/* Expected values: the documented order of operations in Python floats, which never fuse. Each row's dot product changes
 * when fused, and its two cosine distances differ from each other. */
static FEMU_TEST_NOINLINE void test_compat_infra_vector_distance(void) {
  static const struct { double a[3], b[3], euclidean, dot, cosine, pipeline; } rows[] = {
    {{0.7, 1.2, 0.1}, {0.9, 0.6, -0.6}, 0x1.e30513d6a7202p-1, 0x1.4a3d70a3d70a4p+0, 0x1.0144d5cca7238p-2, 0x1.0144d5cca7234p-2},
    {{-0.2, -0.8, -0.3}, {-0.7, -1.2, 0.5}, 0x1.06526aa25a13ap+0, 0x1.e666666666665p-1, 0x1.1127d4a9ed538p-2, 0x1.1127d4a9ed53ap-2},
    {{-0.3, 0.8, -0.1}, {1.2, 1.3, -1.1}, 0x1.deeea11683f48p+0, 0x1.947ae147ae148p-1, 0x1.1e4c2a6364bb4p-1, 0x1.1e4c2a6364bb6p-1},
    {{0.2, 0.2, 0.7}, {-0.2, -0.5, 0.8}, 0x1.9ff3656bdf345p-1, 0x1.ae147ae147ae0p-2, 0x1.b14ba00a9e3e0p-2, 0x1.b14ba00a9e3e2p-2},
    {{0.3, -0.5, -1.3}, {0.8, -1.3, 0.9}, 0x1.326621f479397p+1, -0x1.1eb851eb851eep-2, 0x1.1c642bb36cdc4p+0, 0x1.1c642bb36cdc3p+0},
    {{0.1, 0.2, -0.8}, {-1.2, 0.8, 0.6}, 0x1.0051de6ddd53fp+1, -0x1.c28f5c28f5c28p-2, 0x1.56cf890dc440dp+0, 0x1.56cf890dc440ep+0},
  };
  double got;
  for (size_t i = 0; i < sizeof(rows) / sizeof(*rows); ++i) {
    CHECK(femu_vector_euclidean(rows[i].a, rows[i].b, 3U, &got) && got == rows[i].euclidean);
    CHECK(femu_vector_dot(rows[i].a, rows[i].b, 3U, &got) && got == rows[i].dot);
    CHECK(femu_vector_cosine(rows[i].a, rows[i].b, 3U, &got) && got == rows[i].cosine);
    CHECK(femu_vector_pipeline_cosine(rows[i].a, rows[i].b, 3U, &got) && got == rows[i].pipeline);
  }
  /* Squares that would overflow or vanish still give a distance, except in a pipeline's cosine. */
  static const double far[2] = {3e200, 0.0}, up[2] = {0.0, 4e200}, tiny[2] = {3e-300, 0.0}, low[2] = {0.0, 4e-300};
  CHECK(femu_vector_euclidean(far, up, 2U, &got) && fabs(got / 5e200 - 1.0) < 1e-15);
  CHECK(femu_vector_euclidean(tiny, low, 2U, &got) && fabs(got / 5e-300 - 1.0) < 1e-15);
  CHECK(femu_vector_cosine(far, up, 2U, &got) && got == 1.0 && femu_vector_cosine(tiny, tiny, 2U, &got) && got == 0.0);
  CHECK(!femu_vector_pipeline_cosine(far, up, 2U, &got) && !femu_vector_pipeline_cosine(tiny, low, 2U, &got));
  /* Refused: a difference or a product out of range, a zero vector's direction, and values that are not finite. */
  static const double most[2] = {DBL_MAX, 1.0}, least[2] = {-DBL_MAX, 1.0}, zero[2] = {0.0, -0.0}, inf[2] = {INFINITY, 1.0};
  CHECK(!femu_vector_euclidean(most, least, 2U, &got) && !femu_vector_dot(most, least, 2U, &got));
  CHECK(femu_vector_euclidean(zero, zero, 2U, &got) && got == 0.0 && femu_vector_dot(zero, most, 2U, &got) && got == 0.0);
  CHECK(femu_vector_euclidean((double[]){0.0, 3.0, 0.0, 4.0}, (double[4]){0.0}, 4U, &got) && got == 5.0);
  CHECK(!femu_vector_cosine(zero, far, 2U, &got) && !femu_vector_cosine(far, zero, 2U, &got));
  CHECK(!femu_vector_cosine(inf, far, 2U, &got) && !femu_vector_euclidean(inf, far, 2U, &got));
  static const double nan[2] = {NAN, 1.0}, all[2] = {DBL_MAX, DBL_MAX};
  CHECK(!femu_vector_euclidean(nan, far, 2U, &got) && !femu_vector_dot(nan, far, 2U, &got));
  CHECK(!femu_vector_cosine(far, nan, 2U, &got) && !femu_vector_pipeline_cosine(nan, far, 2U, &got));
  CHECK(!femu_vector_dot(inf, zero, 2U, &got) && !femu_vector_pipeline_cosine(inf, far, 2U, &got));
  CHECK(!femu_vector_euclidean(all, zero, 2U, &got)); /* Every component fits, and the distance does not. */
  CHECK(femu_vector_euclidean(zero, zero, 0U, &got) && got == 0.0 && !femu_vector_cosine(zero, zero, 0U, &got));

  FILE *cases = fopen("verification/pict/vector-pipeline-input.tsv", "r");
  char line[100];
  CHECK(cases != NULL && fgets(line, sizeof(line), cases));
  size_t seen = 0U;
  while (fgets(line, sizeof(line), cases)) {
    static const char *const names[] = {"Positive", "Negative", "Zero", "NaN", "Infinity"};
    static const double values[] = {1.0, -1.0, 0.0, NAN, INFINITY};
    char *fields[4];
    CHECK(split_tsv_cols(line, fields, 4U) == 3U);
    size_t pos[2] = {0U, 0U};
    for (size_t k = 0U; k < 2U; ++k) {
      while (pos[k] < 5U && strcmp(fields[k], names[pos[k]])) ++pos[k];
      CHECK(pos[k] < 5U);
    }
    CHECK(!strcmp(fields[2], "One") || !strcmp(fields[2], "Empty"));
    size_t n = !strcmp(fields[2], "One") ? 1U : 0U;
    bool ok = femu_vector_pipeline_cosine(&values[pos[0]], &values[pos[1]], n, &got);
    CHECK(ok == (n && pos[0] < 2U && pos[1] < 2U));
    if (ok) CHECK(got == (pos[0] == pos[1] ? 0.0 : 2.0));
    ++seen;
  }
  CHECK(!ferror(cases) && fclose(cases) == 0 && seen >= 25U);

  /* Cross-check the native math library on boundary encodings used by the symbolic classifier. */
  cases = fopen("verification/pict/cbmc-finite.tsv", "r");
  CHECK(cases != NULL && fgets(line, sizeof(line), cases));
  seen = 0U;
  while (fgets(line, sizeof(line), cases)) {
    char *fields[4];
    CHECK(split_tsv_cols(line, fields, 4U) == 3U);
    uint64_t sign = strtoull(fields[0], NULL, 10);
    uint64_t exponent = strtoull(fields[1], NULL, 10);
    uint64_t fraction = strtoull(fields[2], NULL, 10);
    CHECK(sign <= 1U && exponent <= 2047U && fraction < (UINT64_C(1) << 52U));
    uint64_t bits = (sign << 63U) | (exponent << 52U) | fraction;
    double d;
    memcpy(&d, &bits, sizeof(d));
    CHECK((isfinite(d) != 0) == (exponent != 2047U));
    ++seen;
  }
  CHECK(!ferror(cases) && fclose(cases) == 0 && seen >= 20U);
}

/* Ends a forked child without _exit: `leaks --atExit` stops a process there until someone continues it. */
static _Noreturn void compat_infra_child_end(bool ok) {
  signal(SIGUSR1, SIG_DFL);
  signal(SIGUSR2, SIG_DFL);
  for (;;) raise(ok ? SIGUSR1 : SIGUSR2);
}

static bool compat_infra_child_ok(pid_t child) {
  int status = 0;
  return waitpid(child, &status, 0) == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGUSR1;
}

static FEMU_TEST_NOINLINE void test_compat_infra_process_group(void) {
  /* A session leader always gets EPERM from setpgid although it leads its group: the refusal alone is no failure. */
  pid_t leader = fork();
  CHECK(leader >= 0);
  if (leader == 0) {
    bool refused = setsid() >= 0 && setpgid(0, 0) == -1 && errno == EPERM;
    compat_infra_child_end(refused && femu_process_group_lead(0) == 0);
  }
  CHECK(compat_infra_child_ok(leader));
  errno = 0;
  CHECK(femu_process_group_lead(leader) == -1 && errno == ESRCH);
  /* The same refusal seen from the parent. The child holds its session until the pipe closes. */
  int up[2], down[2];
  char byte = 0;
  CHECK(pipe(up) == 0 && pipe(down) == 0);
  leader = fork();
  CHECK(leader >= 0);
  if (leader == 0) {
    close(down[1]);
    compat_infra_child_end(setsid() >= 0 && write(up[1], "s", 1U) == 1 && read(down[0], &byte, 1U) == 0);
  }
  close(down[0]);
  close(up[1]); /* A child that fails early must end this read, not block it. */
  CHECK(read(up[0], &byte, 1U) == 1);
  CHECK(setpgid(leader, leader) == -1 && errno == EPERM && femu_process_group_lead(leader) == 0);
  close(down[1]);
  close(up[0]);
  CHECK(compat_infra_child_ok(leader));
  for (int i = 0; i < 1500; i++) {
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) compat_infra_child_end(femu_process_group_lead(0) == 0 && getpgid(0) == getpid());
    /* The child may already be gone, which is no failure to group it. */
    CHECK(femu_process_group_lead(child) == 0 || errno == ESRCH);
    CHECK(compat_infra_child_ok(child));
  }
}

/* `defer_ready` keeps the descriptor back until femu_server_publish_ready, which publishes it at most once. */
static FEMU_TEST_NOINLINE void test_compat_infra_publish_ready(void) {
  char dir[] = "/tmp/femu-ready-api-XXXXXX", path[64];
  CHECK(mkdtemp(dir) != NULL);
  snprintf(path, sizeof(path), "%s/ready.json", dir);
  CHECK(femu_server_publish_ready(NULL, path) == EINVAL);
  static femu_server_t srv;
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-ready";
  cfg.defer_ready = true;
  /* Nothing was asked for, so nothing is kept. */
  CHECK(femu_server_init(&srv, &cfg));
  CHECK(srv.ready_pending == NULL && femu_server_publish_ready(&srv, path) == EINVAL && access(path, F_OK) != 0);
  femu_server_destroy(&srv);
  cfg.ready_file = path;
  /* Destroyed before publication: the file never appears. */
  CHECK(femu_server_init(&srv, &cfg));
  CHECK(srv.ready_pending != NULL && access(path, F_OK) != 0);
  femu_server_destroy(&srv);
  CHECK(access(path, F_OK) != 0);
  for (int fail = 0; fail < 2; fail++) {
    CHECK(femu_server_init(&srv, &cfg));
    int error = femu_server_publish_ready(&srv, fail != 0 ? "/dev/null/ready" : path);
    CHECK(error == (fail != 0 ? ENOTDIR : 0) && (access(path, F_OK) == 0) == (fail == 0));
    CHECK(srv.ready_pending == NULL && srv.ready_pending_len == 0U && femu_server_publish_ready(&srv, path) == EINVAL);
    femu_server_destroy(&srv);
    CHECK(access(path, F_OK) != 0);
  }
  CHECK(rmdir(dir) == 0);
}

/* A full inherited pipe must allow readiness. Once drained, it must receive the queued banner. */
static FEMU_TEST_NOINLINE void test_compat_infra_ready_after_banner(void) {
  char dir[] = "/tmp/femu-ready-order-XXXXXX", ready[64];
  CHECK(mkdtemp(dir) != NULL);
  snprintf(ready, sizeof(ready), "%s/ready.json", dir);
  int po[2], owner[2];
  CHECK(pipe(po) == 0 && pipe(owner) == 0);
  CHECK(fcntl(po[0], F_SETFL, O_NONBLOCK) == 0 && fcntl(po[1], F_SETFL, O_NONBLOCK) == 0);
  static char fill[4096], out[16384];
  memset(fill, '#', sizeof(fill));
  while (write(po[1], fill, sizeof(fill)) > 0) {
  }
  while (write(po[1], fill, 1U) > 0) {
  }
  CHECK(errno == EAGAIN && fcntl(po[1], F_SETFL, 0) == 0);
  pid_t pid = fork();
  CHECK(pid >= 0);
  if (pid == 0) {
    if (dup2(owner[0], 0) < 0 || dup2(po[1], 1) < 0) _exit(127);
    close(po[0]);
    close(po[1]);
    close(owner[0]);
    close(owner[1]);
    if (setenv("TMPDIR", dir, 1) != 0) _exit(127);
    execl("./build/femu_cli", "femu_cli", "up", "--no-config-discovery", "--project", "demo-banner", "--only", "auth",
          "--auth-port", "0", "--hub-port", "auto", "--ui-port", "0", "--logging-port", "0", "--ready-file", ready,
          "--owner-stdin", (char *)NULL);
    _exit(127);
  }
  close(po[1]);
  close(owner[0]);
  struct timespec tick = {0, 10000000L};
  for (int i = 0; i < 3000 && access(ready, F_OK) != 0; i++) nanosleep(&tick, NULL);
  CHECK(access(ready, F_OK) == 0);
  size_t got = 0U;
  for (int i = 0; i < 3000; i++) {
    ssize_t k;
    while ((k = read(po[0], fill, sizeof(fill))) > 0) {
      for (ssize_t j = 0; j < k; j++) {
        if (fill[j] != '#' && got < sizeof(out) - 1U) out[got++] = fill[j];
      }
    }
    out[got] = '\0';
    if (strstr(out, "\n  clock mode: ")) break;
    nanosleep(&tick, NULL);
  }
  CHECK(strstr(out, "fireemu up (v" FEMU_VERSION ")\n") == out && strstr(out, "\n  clock mode: ") != NULL);
  /* Read only the version prefix of the private locator. */
  char locator[80];
  snprintf(locator, sizeof(locator), "%s/hub-demo-banner.json", dir);
  static const char prefix[] = "{\"version\":\"" FEMU_VERSION "\",";
  char observed[sizeof(prefix) - 1U];
  int fd = open(locator, O_RDONLY);
  CHECK(fd >= 0);
  CHECK(read(fd, observed, sizeof(observed)) == (ssize_t)sizeof(observed));
  CHECK(close(fd) == 0);
  CHECK(memcmp(observed, prefix, sizeof(observed)) == 0);
  close(owner[1]);
  int status = 0;
  CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
  close(po[0]);
  CHECK(access(ready, F_OK) != 0 && rmdir(dir) == 0);
}

static void ci_touch(const char *dir, const char *name) {
  char path[256];
  int n = snprintf(path, sizeof(path), "%s/%s", dir, name);
  CHECK(n > 0 && (size_t)n < sizeof(path));
  FILE *fp = fopen(path, "wb");
  CHECK(fp != NULL && fclose(fp) == 0);
}

/* A binary built inside a checkout uses the checkout's Node runner. The checkout is recognized by engine/Makefile together
 * with spec/config/fireemu.schema.json. Any other parent directory that holds the runner path is refused. */
static FEMU_TEST_NOINLINE void test_compat_infra_checkout_runner(void) {
  static const struct { bool cargo, makefile, schema, runner, found; } rows[] = {
    {false, false, false, true, false}, {true, false, false, true, false}, {false, true, false, true, false},
    {false, false, true, true, false}, {true, true, true, false, false}, {false, true, true, true, true},
  };
  for (size_t i = 0U; i < sizeof(rows) / sizeof(*rows); i++) {
    char dir[] = "/tmp/femu_ci_checkout_XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    char cmd[512];
    int n = snprintf(cmd, sizeof(cmd),
                     "mkdir -p '%s/engine/build' '%s/spec/config' '%s/tools/runner-node' && cp build/femu_cli '%s/engine/build/femu_cli'",
                     dir, dir, dir, dir);
    CHECK(n > 0 && (size_t)n < sizeof(cmd) && system(cmd) == 0);
    if (rows[i].cargo) ci_touch(dir, "Cargo.toml");
    if (rows[i].makefile) ci_touch(dir, "engine/Makefile");
    if (rows[i].schema) ci_touch(dir, "spec/config/fireemu.schema.json");
    if (rows[i].runner) ci_touch(dir, "tools/runner-node/index.mjs");
    n = snprintf(cmd, sizeof(cmd),
                 "cd '%s' && env -u FIREEMU_RUNNER_NODE -u FIREEMU_RUNNER_SCRIPT ./engine/build/femu_cli doctor 2>/dev/null", dir);
    CHECK(n > 0 && (size_t)n < sizeof(cmd));
    FILE *doctor = popen(cmd, "r");
    CHECK(doctor != NULL);
    static char out[8192];
    out[fread(out, 1U, sizeof(out) - 1U, doctor)] = '\0';
    CHECK(pclose(doctor) != -1);
    CHECK((strstr(out, "/tools/runner-node/index.mjs (workspace source tree)\n") != NULL) == rows[i].found);
    CHECK((strstr(out, "!! functions runner            not found\n") != NULL) == !rows[i].found);
    n = snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
    CHECK(n > 0 && (size_t)n < sizeof(cmd) && system(cmd) == 0);
  }
}

/* `femu_cli --version` (`main.rs` 328-332) and `femu_cli up --config`: a configuration error stops the start with the
 * reference's `error: <file>: <message>`; a strict configuration starts the daemon under it and prints the banner
 * line exactly once. */
static FEMU_TEST_NOINLINE void test_compat_infra_cli(void) {
  CHECK(femu_reload_delay(0U, false) == 750U);
  CHECK(femu_reload_warn(true, false));
  CHECK(!femu_reload_warn(true, true));
  CHECK(!femu_reload_warn(false, false));
  static char out[8192], errout[8192];
  static const char *const k_version[] = {"femu_cli", "--version", NULL};
  CHECK(ci_run_cli(k_version, out, sizeof(out), errout, sizeof(errout)) == 0);
  CHECK(strcmp(out, "fireemu " FEMU_VERSION "\n") == 0 && errout[0] == '\0');
  static const char *const k_short[] = {"femu_cli", "-V", NULL};
  CHECK(ci_run_cli(k_short, out, sizeof(out), errout, sizeof(errout)) == 0);
  CHECK(strcmp(out, "fireemu " FEMU_VERSION "\n") == 0);
  static const char *const k_extra[] = {"femu_cli", "--version", "x", NULL};
  CHECK(ci_run_cli(k_extra, out, sizeof(out), errout, sizeof(errout)) == 2);
  CHECK(out[0] == '\0' && strcmp(errout, "error: usage: fireemu --version\n") == 0);

  char dir[] = "/tmp/femu_ci_cli_XXXXXX";
  CHECK(mkdtemp(dir) != NULL);
  char bad[128], strict_cfg[128], ready[128], rules[128];
  snprintf(bad, sizeof(bad), "%s/bad.json", dir);
  snprintf(strict_cfg, sizeof(strict_cfg), "%s/strict.json", dir);
  snprintf(ready, sizeof(ready), "%s/ready.json", dir);
  snprintf(rules, sizeof(rules), "%s/firestore.rules", dir);
  FILE *fp = fopen(bad, "wb");
  CHECK(fp != NULL && fputs("{\"schemaVersion\":1,\"profile\":\"lenient\"}", fp) >= 0 && fclose(fp) == 0);
  const char *const k_bad[] = {"femu_cli", "up", "--config", bad, "--http-port", "0", "--firestore-port", "0", NULL};
  CHECK(ci_run_cli(k_bad, out, sizeof(out), errout, sizeof(errout)) == 1);
  char want[512];
  snprintf(want, sizeof(want), "error: %s: unknown profile \"lenient\"\n", bad);
  CHECK(out[0] == '\0' && strcmp(errout, want) == 0);

  char manifest[160], data[160], ns[192];
  snprintf(manifest, sizeof(manifest), "%s/firebase-export-metadata.json", dir);
  snprintf(data, sizeof(data), "%s/database_export", dir);
  snprintf(ns, sizeof(ns), "%s/demo-t.json", data);
  CHECK(mkdir(data, 0700) == 0);
  fp = fopen(manifest, "wb");
  CHECK(fp && fputs("{\"version\":\"1\",\"database\":{\"path\":\"database_export\"}}", fp) >= 0 && fclose(fp) == 0);
  fp = fopen(ns, "wb");
  CHECK(fp && fputs("{\".value\":null}", fp) >= 0 && fclose(fp) == 0);
  const char *const invalid_import[] = {"femu_cli", "up", "--only", "database", "--database-port", "0",
                                        "--project", "demo-t", "--import", dir, "--ready-file", ready, NULL};
  CHECK(ci_run_cli(invalid_import, out, sizeof(out), errout, sizeof(errout)) == 1);
  snprintf(want, sizeof(want), "error: --import %s: database: %s: Invalid data; couldn't parse JSON object, array, or value.\n", dir, ns);
  CHECK(unlink(ns) == 0 && unlink(manifest) == 0 && rmdir(data) == 0);
  CHECK(access(ready, F_OK) != 0 && strcmp(errout, want) == 0);

  /* A rules source that does not compile stops the start too. */
  fp = fopen(rules, "wb");
  CHECK(fp != NULL && fputs("rules_version = '2';\nservice cloud.firestore { nope", fp) >= 0 && fclose(fp) == 0);
  fp = fopen(strict_cfg, "wb");
  CHECK(fp != NULL);
  fprintf(fp, "{\"schemaVersion\":1,\"profile\":\"strict\",\"rules\":{\"source\":\"%s\"},\"daemon\":{\"hubPort\":0}}", rules);
  CHECK(fclose(fp) == 0);
  const char *const k_strict[] = {"femu_cli", "up", "--config", strict_cfg, "--http-port", "0", "--firestore-port", "0", "--storage-port", "0",
                                  "--ready-file", ready, "--owner-stdin", NULL};
  CHECK(ci_run_cli(k_strict, out, sizeof(out), errout, sizeof(errout)) == 1);
  CHECK(strstr(errout, "does not compile") != NULL && access(ready, F_OK) != 0);

  /* A good one: the daemon starts (and stops at once, its stdin being /dev/null) under the strict profile. */
  fp = fopen(rules, "wb");
  CHECK(fp != NULL && fputs("rules_version = '2';\nservice cloud.firestore { match /{d=**} { allow read; } }\n", fp) >= 0 &&
        fclose(fp) == 0);
  CHECK(ci_run_cli(k_strict, out, sizeof(out), errout, sizeof(errout)) == 0);
  CHECK(strstr(out, "fireemu up (v" FEMU_VERSION ")\n  config:           ") == out);
  CHECK(strstr(out, "  firestore rules:  enforced from ") && strstr(out, rules));
  char banner[256];
  snprintf(banner, sizeof(banner), "%s\n", femu_profile_banner_line(FEMU_PROFILE_STRICT));
  CHECK(strstr(out, banner) != NULL && strstr(strstr(out, banner) + 1, "  profile: ") == NULL);
  snprintf(want, sizeof(want), "note: %s: daemon.hubPort is not implemented by fireemu and is ignored\n", strict_cfg);
  CHECK(strstr(errout, want) == NULL);
  /* Without a configuration the banner names the strict development profile. */
  const char *const k_plain[] = {"femu_cli", "up", "--http-port", "0", "--firestore-port", "0", "--storage-port", "0", "--owner-stdin", NULL};
  CHECK(ci_run_cli(k_plain, out, sizeof(out), errout, sizeof(errout)) == 0);
  snprintf(banner, sizeof(banner), "%s\n", femu_profile_banner_line(FEMU_PROFILE_STRICT));
  CHECK(strstr(out, banner) != NULL && !*errout);
  const char *const run[] = {"./build/femu_cli", "exec", "--only", "auth", "--auth-port", "0", "--hub-port", "0", "--", "echo", "child", NULL};
  CHECK(ci_run_cli(run, out, sizeof(out), errout, sizeof(errout)) == 0);
  CHECK(strstr(out, "  running command\nchild\n") != NULL && !*errout);
  const char *const failed_start[] = {"femu_cli", "up", "--only", "auth", "--auth-port", "0", "--hub-port", "0", "--ui-port", "0",
                                      "--ready-file", "/dev/null/ready", "--owner-stdin", NULL};
  CHECK(ci_run_cli(failed_start, out, sizeof(out), errout, sizeof(errout)) == 1);
  CHECK(!strcmp(errout, "error: ready file: Not a directory (os error 20)\n") && strstr(out, "fireemu up (v" FEMU_VERSION ")") == out);
  const char *const failed_ready[] = {"./build/femu_cli", "exec", "--only", "auth", "--auth-port", "0", "--hub-port", "0",
                                      "--ready-file", "/dev/null/ready", "--", "echo", "child", NULL};
  CHECK(ci_run_cli(failed_ready, out, sizeof(out), errout, sizeof(errout)) == 1);
  CHECK(!strcmp(errout, "error: ready file: Not a directory (os error 20)\n") && !strstr(out, "running command"));
  const char *const seed[] = {"./build/femu_cli", "exec", "--only", "auth", "--auth-port", "0", "--hub-port", "0",
                              "--seed", "echo seed", "--", "true", NULL};
  CHECK(ci_run_cli(seed, out, sizeof(out), errout, sizeof(errout)) == 0);
  CHECK(strstr(out, "  running seed command: echo seed\nseed\n  seed command completed\n  running command\n"));
  const char *const unknown[] = {"femu_cli", "emulators:exec", "--bad", NULL};
  CHECK(ci_run_cli(unknown, out, sizeof(out), errout, sizeof(errout)) == 2);
  CHECK(!*out && !strcmp(errout, "error: unknown argument --bad (run `fireemu emulators:exec --help` for the options)\n"));
  const char *const config[] = {"femu_cli", "config", "bogus", NULL};
  CHECK(ci_run_cli(config, out, sizeof(out), errout, sizeof(errout)) == 2);
  CHECK(!*out && strstr(errout, "error: unknown config command bogus; usage: fireemu config show") == errout);
  const char *const limit_show[] = {"femu_cli", "config", "show", "--config", strict_cfg, "--explicit", "--json", NULL};
  fp = fopen(strict_cfg, "wb");
  CHECK(fp != NULL && fputs("{\"schemaVersion\":1,\"daemon\":{\"maxConnections\":42,\"h2MaxConcurrentStreams\":43,\"maxActiveTransactions\":44}}", fp) >= 0 && fclose(fp) == 0);
  const char *const variables[] = {"FIREEMU_MAX_CONNECTIONS", "FIREEMU_H2_MAX_CONCURRENT_STREAMS", "FIREEMU_MAX_ACTIVE_TRANSACTIONS"};
  const char *const invalid[] = {"-1", "4097", "0"};
  const char *const valid[] = {"1201", "1202", "1203"};
  for (size_t i = 0U; i < 3U; ++i) {
    CHECK(setenv(variables[i], invalid[i], 1) == 0);
    CHECK(ci_run_cli(k_plain, out, sizeof(out), errout, sizeof(errout)) == 1 && strstr(errout, variables[i]));
    CHECK(setenv(variables[i], valid[i], 1) == 0);
  }
  CHECK(ci_run_cli(limit_show, out, sizeof(out), errout, sizeof(errout)) == 0);
  for (size_t i = 0U; i < 3U; ++i) {
    CHECK(strstr(out, variables[i]) && strstr(out, valid[i]));
    CHECK(setenv(variables[i], "", 1) == 0);
  }
  CHECK(ci_run_cli(limit_show, out, sizeof(out), errout, sizeof(errout)) == 0);
  CHECK(strstr(out, "42") && strstr(out, "43") && strstr(out, "44"));
  for (size_t i = 0U; i < 3U; ++i) CHECK(unsetenv(variables[i]) == 0);
  const char *const pinned[] = {"femu_cli", "up", "--only", "auth", "--http-port", "0", "--hub-port", "0",
                                "--logging-port", "0", "--ui-port", "0", "--clock-start", "2026-08-29T12:01:00Z",
                                "--owner-stdin", NULL};
  CHECK(ci_run_cli(pinned, out, sizeof(out), errout, sizeof(errout)) == 0);
  CHECK(strstr(out, "  totp clock:       TOTP codes are checked at the emulator clock,") != NULL);
  fp = fopen(strict_cfg, "wb");
  CHECK(fp != NULL && fputs("{\"schemaVersion\":1,\"auth\":{\"idTokenSigning\":\"session-rsa\"}}", fp) >= 0 && fclose(fp) == 0);
  CHECK(ci_run_cli(k_strict, out, sizeof(out), errout, sizeof(errout)) == 0);
  CHECK(strstr(out, "  id tokens:        RS256 (kid ") != NULL);
  /* Flags this build has no product for are refused, never dropped. */
  const char *const k_eventarc[] = {"femu_cli", "up", "--eventarc-port", "65536", NULL};
  CHECK(ci_run_cli(k_eventarc, out, sizeof(out), errout, sizeof(errout)) == 2);
  CHECK(strcmp(errout, "error: --eventarc-port: number too large to fit in target type\n") == 0);
  const char *const k_tasks[] = {"femu_cli", "up", "--tasks-port", "65536", NULL};
  CHECK(ci_run_cli(k_tasks, out, sizeof(out), errout, sizeof(errout)) == 2);
  CHECK(strcmp(errout, "error: --tasks-port: number too large to fit in target type\n") == 0);
  CHECK(unlink(bad) == 0 && unlink(strict_cfg) == 0 && unlink(rules) == 0 && rmdir(dir) == 0);
}

static FEMU_TEST_NOINLINE void test_compat_infra_auth_token_flags(void) {
  char err[256];
  femu_config_t cfg;
  /* Defaults: true unless productionExact=true; explicit overrides win and mark explicit_keys. */
  CHECK(femu_config_parse(
      femu_slice_from_cstr("{\"schemaVersion\":1,\"profile\":\"strict\",\"productionExact\":true,"
                           "\"auth\":{\"allowUnsignedCustomTokens\":true,\"allowUnsignedIdTokens\":false}}"),
      false, "mem.json", &cfg, NULL, NULL, err, sizeof(err)));
  CHECK(cfg.profile.auth_allow_unsigned_custom_tokens);
  CHECK(!cfg.profile.auth_allow_unsigned_id_tokens);
  CHECK((cfg.profile.explicit_keys & (1U << (unsigned)FEMU_DEVDEF_AUTH_ALLOW_UNSIGNED_CUSTOM_TOKENS)) != 0U);
  CHECK((cfg.profile.explicit_keys & (1U << (unsigned)FEMU_DEVDEF_AUTH_ALLOW_UNSIGNED_ID_TOKENS)) != 0U);
  femu_config_destroy(&cfg);

  /* Invalid types are refused with exact messages. */
  const char *bad_custom[] = {
      "{\"schemaVersion\":1,\"auth\":{\"allowUnsignedCustomTokens\":null}}",
      "{\"schemaVersion\":1,\"auth\":{\"allowUnsignedCustomTokens\":\"false\"}}",
      "{\"schemaVersion\":1,\"auth\":{\"allowUnsignedCustomTokens\":0}}",
      "{\"schemaVersion\":1,\"auth\":{\"allowUnsignedCustomTokens\":[]}}",
      "{\"schemaVersion\":1,\"auth\":{\"allowUnsignedCustomTokens\":{}}}",
  };
  for (size_t i = 0U; i < sizeof(bad_custom) / sizeof(bad_custom[0]); i++) {
    err[0] = '\0';
    CHECK(!femu_config_parse(femu_slice_from_cstr(bad_custom[i]), false, "mem.json", &cfg, NULL, NULL, err, sizeof(err)));
    CHECK(strcmp(err, "auth.allowUnsignedCustomTokens must be a boolean") == 0);
  }
  const char *bad_id[] = {
      "{\"schemaVersion\":1,\"auth\":{\"allowUnsignedIdTokens\":null}}",
      "{\"schemaVersion\":1,\"auth\":{\"allowUnsignedIdTokens\":\"false\"}}",
      "{\"schemaVersion\":1,\"auth\":{\"allowUnsignedIdTokens\":0}}",
      "{\"schemaVersion\":1,\"auth\":{\"allowUnsignedIdTokens\":[]}}",
      "{\"schemaVersion\":1,\"auth\":{\"allowUnsignedIdTokens\":{}}}",
  };
  for (size_t i = 0U; i < sizeof(bad_id) / sizeof(bad_id[0]); i++) {
    err[0] = '\0';
    CHECK(!femu_config_parse(femu_slice_from_cstr(bad_id[i]), false, "mem.json", &cfg, NULL, NULL, err, sizeof(err)));
    CHECK(strcmp(err, "auth.allowUnsignedIdTokens must be a boolean") == 0);
  }
}
