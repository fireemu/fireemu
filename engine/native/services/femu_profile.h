#ifndef FEMU_PROFILE_H
#define FEMU_PROFILE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_arena.h"
#include "femu_clock.h"
#include "femu_profile_labels.h"
#include "femu_slice.h"
#include "femu_version.h"

/* The compatibility profile (reference `config.rs` `CompatibilityProfile`): `emulator` reproduces the pinned official
 * emulators, `strict` behaves like production Firebase where they do not. The reference's default is `strict`; this
 * build's default stays `emulator` until every product implements its strict differences (see README). */
typedef enum { FEMU_PROFILE_EMULATOR = 0, FEMU_PROFILE_STRICT = 1 } femu_profile_kind_t;

/* `firestore.missingIndexes` (`MissingIndexes`). */
typedef enum { FEMU_MISSING_INDEXES_REPORT = 0, FEMU_MISSING_INDEXES_REFUSE = 1 } femu_missing_indexes_t;

/* `storage.undeclaredBuckets` (`storage::UndeclaredBuckets`). */
typedef enum {
  FEMU_UNDECLARED_BUCKETS_CREATE = 0,
  FEMU_UNDECLARED_BUCKETS_WARN = 1,
  FEMU_UNDECLARED_BUCKETS_REFUSE = 2
} femu_undeclared_buckets_t;

/* How Security Rules treat a lone surrogate (`ast::LoneSurrogates`). */
typedef enum { FEMU_LONE_SURROGATES_OFFICIAL = 0, FEMU_LONE_SURROGATES_PRODUCTION = 1 } femu_lone_surrogates_t;

/* How a caller's ID token is taken on the Security Rules surfaces (`jwt::TokenAcceptance`). */
typedef enum { FEMU_TOKEN_ACCEPTANCE_EMULATOR_MOCK = 0, FEMU_TOKEN_ACCEPTANCE_VERIFIED = 1 } femu_token_acceptance_t;

/* `functions.taskNameReuse` (`TaskNameReuse`). */
typedef enum {
  FEMU_TASK_NAME_REUSE_RETAINED = 0,
  FEMU_TASK_NAME_REUSE_IMMEDIATE = 1,
  FEMU_TASK_NAME_REUSE_PRODUCTION = 2
} femu_task_name_reuse_t;

/* `appCheck.debugTokens` (`AppCheckDebugTokens`). */
typedef enum { FEMU_APPCHECK_DEBUG_TOKENS_REGISTERED = 0, FEMU_APPCHECK_DEBUG_TOKENS_ANY = 1 } femu_appcheck_debug_tokens_t;

/* A setting that is either unset or a boolean (`Option<bool>`). */
typedef enum { FEMU_TRISTATE_UNSET = 0, FEMU_TRISTATE_FALSE = 1, FEMU_TRISTATE_TRUE = 2 } femu_tristate_t;

/* The state of the seeded multi-factor configuration (`effective_auth_mfa`); `UNSET` seeds none. */
typedef enum {
  FEMU_MFA_STATE_UNSET = 0,
  FEMU_MFA_STATE_DISABLED = 1,
  FEMU_MFA_STATE_ENABLED = 2,
  FEMU_MFA_STATE_MANDATORY = 3
} femu_mfa_state_t;

/* The development defaults `productionExact` switches (`docs/compatibility-contract.md`, "Development defaults"), in
 * the order `record_development_defaults` reports them. Each bit of `femu_profile_t.explicit_keys` marks one the
 * configuration wrote itself. */
typedef enum {
  FEMU_DEVDEF_AUTH_ALLOW_UNSIGNED_CUSTOM_TOKENS = 0,
  FEMU_DEVDEF_AUTH_ALLOW_UNSIGNED_ID_TOKENS,
  FEMU_DEVDEF_AUTH_IDP_ASSERTIONS,
  FEMU_DEVDEF_EVENTARC_AUTHENTICATION,
  FEMU_DEVDEF_FIRESTORE_LISTEN_STREAM_LIFETIME,
  FEMU_DEVDEF_AUTH_TENANT_ID_FORMAT,
  FEMU_DEVDEF_AUTH_MULTI_TENANT_ALLOW_TENANTS,
  FEMU_DEVDEF_AUTH_MFA_STATE,
  FEMU_DEVDEF_PUBSUB_DEAD_LETTER_AUTHORIZATION,
  FEMU_DEVDEF_APPCHECK_DEBUG_TOKENS,
  FEMU_DEVDEF_DATABASE_DEFAULT_ACCESS,
  FEMU_DEVDEF_FUNCTIONS_AUTH_BLOCKING_TOKEN,
  FEMU_DEVDEF_FUNCTIONS_ISOLATION,
  FEMU_DEVDEF_HOSTING_CACHE_CONTROL,
  FEMU_DEVDEF_HOSTING_CLIENT_COUNTRY,
  FEMU_DEVDEF_STORAGE_UNDECLARED_BUCKETS,
  FEMU_DEVDEF_FUNCTIONS_TASK_NAME_REUSE,
  FEMU_DEVDEF_FUNCTIONS_TASK_DISPATCH_DEADLINE_SECONDS,
  FEMU_DEVDEF_FUNCTIONS_TASK_RETRY_DEFAULTS,
  FEMU_DEVDEF_FUNCTIONS_TASK_RETRY_BACKOFF,
  FEMU_DEVDEF_AUTH_TOTP_REVEAL_CODES,
  FEMU_DEVDEF_DAEMON_CALLER_TIMES,
  FEMU_DEVDEF_COUNT
} femu_devdef_key_t;
extern const char *const femu_devdef_names[FEMU_DEVDEF_COUNT];

/* One entry of `daemon.authProjectNumbers` (`auth_project_numbers`): the number production gives a project. */
typedef struct {
  femu_slice_t project;
  uint64_t number;
} femu_profile_project_number_t;

/* One public key of `auth.customTokenSigners` (`CustomTokenTrust`): the service account it signs for, its `kid`
 * (empty when the JWK names none) and its big-endian RS256 modulus and exponent. */
typedef struct {
  femu_slice_t service_account;
  femu_slice_t kid;
  femu_slice_t n_be;
  femu_slice_t e_be;
} femu_profile_signer_key_t;

/* One public key of `auth.idpSigners` (`IdpSignerTrust`, idp_signers.rs): the OIDC issuer it signs for, its
 * non-empty `kid` (unique within the issuer) and its big-endian RS256 modulus and exponent. */
typedef struct {
  femu_slice_t issuer;
  femu_slice_t kid;
  femu_slice_t n_be;
  femu_slice_t e_be;
} femu_profile_idp_key_t;

/* One issuer of `auth.idpSigners`: what its discovery document would say, given at startup (never fetched). An
 * empty `authorization_endpoint` means none; `scopes` is `scopes_supported` (`has_scopes` false: none listed). */
typedef struct {
  femu_slice_t issuer;
  femu_slice_t authorization_endpoint;
  const femu_slice_t *scopes;
  size_t scope_count;
  bool has_scopes;
} femu_profile_idp_issuer_t;

typedef struct {
  char phone[20];
  femu_slice_t code;
} femu_auth_test_phone_t;

typedef struct {
  bool enforce;
  bool force_upgrade;
  uint32_t min_length;
  bool has_max_length;
  uint32_t max_length;
  bool require_upper;
  bool require_lower;
  bool require_numeric;
  bool require_non_alnum;
} femu_auth_pw_policy_t;

typedef struct {
  femu_slice_t project_id;
  femu_slice_t tenant_id;
  bool has_client_permissions;
  bool disabled_user_signup;
  bool disabled_user_deletion;
  bool has_improved_email_privacy;
  bool improved_email_privacy;
} femu_auth_config_override_t;

typedef struct {
  femu_slice_t project_id;
  femu_slice_t tenant_id;
  femu_auth_pw_policy_t policy;
} femu_auth_pw_override_t;

/* Every value the profile and `productionExact` decide, in one place, so each product reads its own switches from
 * `femu_services_t.profile` (reference `RuntimeConfig` fields written by `set_profile` and `set_production_exact`).
 * Settings of products this build does not have (Eventarc, Pub/Sub, Realtime Database, Hosting, Cloud Tasks) are
 * kept too, so the capability manifest lists the same development defaults as the reference. */
typedef struct {
  femu_slice_t id;
  femu_slice_t body_json;
  femu_slice_t raw_doc_json;
} femu_auth_tenant_seed_t;

typedef struct {
  femu_slice_t id;
  femu_slice_t body_json;
  femu_slice_t show_json;
} femu_auth_provider_seed_t;

typedef struct {
  uint8_t digest[32];
  bool has_cloud_platform;
} femu_eventarc_oauth_cred_t;

typedef struct {
  femu_profile_kind_t kind;
  bool production_exact;

  /* `set_profile` (`config.rs` `CompatibilityProfile` methods). */
  bool firestore_enterprise;                /* Configured gateway edition, independent of Admin catalog rows. */
  bool enforce_limits;                       /* Firestore: a Standard limit refuses rather than reports */
  femu_slice_t firestore_location;           /* `firestore.location` (default `"nam5"`, strict v2 CloudEvents) */
  bool firestore_assertion_port;
  femu_missing_indexes_t missing_indexes;    /* Firestore: a missing composite index */
  femu_undeclared_buckets_t undeclared_buckets; /* Storage */
  bool storage_cors_unlisted_none;           /* Storage: no CORS for an unlisted bucket (productionExact) */
  femu_lone_surrogates_t lone_surrogates;    /* Rules (CEL) */
  femu_token_acceptance_t token_acceptance;  /* Firestore and Storage Rules, Auth */
  bool implicit_database_creation;           /* Firestore: serve a database nothing created */
  bool refuse_without_ruleset;               /* Firestore and Storage: refuse end users while no ruleset is loaded */
  bool end_user_transactions;                /* Firestore: an end user may open a read-write transaction */
  bool official_query_answers;               /* Firestore Rules: answer shapes production has not been recorded on */
  femu_task_name_reuse_t functions_task_name_reuse;
  char remote_update_user[3][2049]; /* Email, name and image URL, each at most 512 Unicode scalars. */
  femu_appcheck_debug_tokens_t appcheck_debug_tokens;
  bool auth_improved_email_privacy;
  bool auth_require_client_api_key;
  femu_tristate_t auth_duplicate_emails_configured;
  femu_tristate_t auth_signin_email_enabled;
  femu_tristate_t auth_signin_password_required;
  femu_tristate_t auth_signin_anonymous_enabled;
  femu_tristate_t auth_signin_phone_enabled;
  bool auth_signin_test_phones_present;
  uint8_t auth_signin_test_phone_count;
  femu_auth_test_phone_t auth_signin_test_phones[10];
  bool auth_authorized_domains_present;
  const femu_slice_t *auth_authorized_domains;
  size_t auth_authorized_domain_count;
  bool auth_password_policy_present;
  bool auth_password_policy_enforce;
  bool auth_password_policy_force_upgrade;
  uint32_t auth_password_policy_min_length;
  bool auth_password_policy_has_max_length;
  uint32_t auth_password_policy_max_length;
  bool auth_password_policy_require_upper;
  bool auth_password_policy_require_lower;
  bool auth_password_policy_require_numeric;
  bool auth_password_policy_require_non_alnum;
  bool auth_client_permissions_explicit;
  bool auth_disable_user_signup;
  bool auth_disable_user_deletion;

  /* `set_production_exact`. */
  bool auth_allow_unsigned_custom_tokens;
  bool auth_allow_unsigned_id_tokens;
  bool auth_allow_cross_project_id_tokens;
  bool auth_totp_reveal_codes;
  bool auth_totp_configured;
  uint32_t auth_totp_period_seconds;
  uint8_t auth_totp_digits;
  uint8_t auth_totp_window_steps;
  int64_t auth_totp_enrollment_session_ttl_seconds;
  /* `auth.quota` (`signUpQuotaConfig`) and `auth.quotaSimulation`. */
  bool auth_signup_quota_explicit;
  bool auth_signup_quota_present;
  femu_slice_t auth_signup_quota_value;
  uint64_t auth_signup_quota_num;
  femu_i128_t auth_signup_quota_start;
  femu_i128_t auth_signup_quota_duration;
  bool auth_quota_sim_explicit;
  uint8_t auth_quota_sim_mode; /* 0 = off, 1 = observe, 2 = enforce */
  uint64_t auth_quota_sim_default_per_hour;
  uint64_t auth_quota_sim_max_buckets;
  /* `auth.forwardInboundCredentials` and `auth.blockingFunctions`. */
  bool auth_forward_inbound_credentials;
  const femu_auth_config_override_t *auth_config_overrides;
  size_t auth_config_override_count;
  const femu_auth_pw_override_t *auth_pw_overrides;
  size_t auth_pw_override_count;
  const femu_auth_tenant_seed_t *auth_tenant_seeds;
  size_t auth_tenant_seed_count;
  bool auth_provider_oidc_present;
  const femu_auth_provider_seed_t *auth_provider_oidc_seeds;
  size_t auth_provider_oidc_count;
  bool auth_provider_saml_present;
  const femu_auth_provider_seed_t *auth_provider_saml_seeds;
  size_t auth_provider_saml_count;
  bool auth_log_action_codes;
  bool rules_denial_log;
  bool auth_blocking_functions_configured;
  bool auth_blocking_triggers_present;
  bool auth_blocking_before_create_present;
  femu_slice_t auth_blocking_before_create_function;
  femu_slice_t auth_blocking_before_create_region;
  bool auth_blocking_before_sign_in_present;
  femu_slice_t auth_blocking_before_sign_in_function;
  femu_slice_t auth_blocking_before_sign_in_region;
  bool auth_blocking_forward_present;
  bool auth_blocking_forward_id_token;
  bool auth_blocking_forward_access_token;
  bool auth_blocking_forward_refresh_token;
  bool caller_times_clock;           /* `daemon.callerTimes`: `clock` (true) or `clockOrWall` */
  bool auth_idp_assertions_signed;   /* `auth.idpAssertions`: `signed` (true) or `fixture` */
  bool eventarc_authentication_production;
  bool eventarc_from_credentials;
  bool eventarc_oauth_configured;
  const femu_eventarc_oauth_cred_t *eventarc_oauth_creds;
  size_t eventarc_oauth_count;
  bool listen_stream_lifetime_one_hour; /* `firestore.listenStreamLifetime`: `oneHour` (true) or `unlimited` */
  bool auth_tenant_id_format_generated; /* `auth.tenantIdFormat`: `generated` (true) or `readable` */
  bool pubsub_dead_letter_iam;
  bool pubsub_rest_negative_cache;
  bool database_default_access_locked;
  bool functions_auth_blocking_token_production;
  uint32_t functions_task_dispatch_deadline_seconds;
  bool functions_report_unserved;
  bool functions_task_retry_defaults_production;
  bool functions_task_retry_backoff_production;
  bool functions_isolation_function;  /* `functions.isolation`: `function` (true) or `codebase` */
  bool functions_allow_localhost_origins;
  char functions_passthrough_env[4096];
  char functions_inspector[24]; /* Node option for the current CLI run, empty when disabled. */
  bool hosting_cache_control_production;
  bool hosting_client_country_ignored;
  femu_tristate_t auth_allow_tenants_configured; /* `auth.multiTenant.allowTenants` as configured */
  femu_mfa_state_t auth_mfa_configured;          /* `auth.mfa.state` as configured */
  bool auth_mfa_seed_from_file;
  bool auth_mfa_phone_sms;
  bool auth_mfa_has_totp;
  uint8_t auth_mfa_totp_state;
  uint8_t auth_mfa_totp_window;

  /* `projects.unknownProjects` is `refuse`: under the strict profile only the daemon's own project exists, and a
   * Firestore request naming another is production's PERMISSION_DENIED (reference `daemon.rs` scope decision C11).
   * Not derived from the profile; the configuration sets it. */
  bool refuse_unknown_projects;

  /* The logical per-object upload limit. Zero denotes an omitted setting. */
  uint64_t storage_max_object_bytes;
  uint64_t storage_buffered_body_budget_bytes;
  uint64_t storage_spill_object_bytes;

  /* `storage.maxStoredBytes` (reference `RuntimeConfig::storage_max_stored_bytes`): the object data the Storage store
   * may retain, across every bucket; `0` bounds nothing (the key is unset; the configuration refuses `0`). The same
   * in both profiles. Not derived from the profile; the configuration sets it. */
  uint64_t storage_max_stored_bytes;

  /* Auth settings of the configuration (reference `RuntimeConfig`). The arrays belong to the `femu_config_t` that
   * read them (or to a test) and outlive the services that copy this structure. */
  const femu_profile_project_number_t *auth_project_numbers; /* `daemon.authProjectNumbers` */
  size_t auth_project_number_count;
  const femu_slice_t *auth_api_keys; /* `auth.apiKeys`: none declared accepts any key */
  size_t auth_api_key_count;
  bool id_token_signing_session_rsa; /* `auth.idTokenSigning`: `session-rsa` (true) or `unsigned-emulator` */
  /* The control API's session registry (`femu_session_registry_t`, native/io), set by the server once it exists;
   * Auth serves a registered project from its own store and takes its API keys (`femu_auth_project.c`). */
  const void *auth_sessions;
  const femu_profile_signer_key_t *auth_custom_token_signers; /* `auth.customTokenSigners` */
  size_t auth_custom_token_signer_count;
  /* `auth.idpSigners`: the issuers whose signed OIDC ID tokens a strict sign-in with signed assertions verifies,
   * and their keys (none: every such sign-in is refused as an unreachable issuer). */
  const femu_profile_idp_issuer_t *auth_idp_issuers;
  size_t auth_idp_issuer_count;
  const femu_profile_idp_key_t *auth_idp_keys;
  size_t auth_idp_key_count;
  /* `auth.idpSigners` was given under the strict profile without `auth.idpAssertions`: signed assertions are
   * derived from it (reference `parse_idp_assertions`). */
  bool auth_idp_assertions_from_signers;

  /* What the configuration wrote itself (`FEMU_DEVDEF_*` bits), and whether it declared an `appCheck` block. */
  uint32_t explicit_keys;
  bool auth_improved_email_privacy_explicit;
  bool appcheck_block;
  /* A non-empty `pubsub.projectNumbers` under the strict profile asked for `iam` (reference `parse_pubsub`). */
  bool pubsub_dead_letter_from_project_numbers;
} femu_profile_t;

/* The emulator profile without `productionExact`: what every product did before the profile existed. */
void femu_profile_init(femu_profile_t *p);

/* `set_profile`: selects the profile and rewrites every value it derives (an explicit key applied afterwards
 * overwrites one). */
void femu_profile_set(femu_profile_t *p, femu_profile_kind_t kind);

/* `set_production_exact`: the development defaults, or production's values. The caller refuses `true` under the
 * emulator profile first (`productionExact requires the strict profile`). */
void femu_profile_set_production_exact(femu_profile_t *p, bool exact);

/* `parse_config` / `as_str`. */
bool femu_profile_parse(femu_slice_t text, femu_profile_kind_t *out);

/* `effective_allow_tenants` / `effective_auth_mfa`: the configured value, else the strict profile's development
 * default (allowed, SMS and TOTP enabled) unless `productionExact`. */
femu_tristate_t femu_profile_effective_allow_tenants(const femu_profile_t *p);
femu_mfa_state_t femu_profile_effective_mfa_state(const femu_profile_t *p);

/* The profile's name and the startup banner's line (`main.rs`, without a newline) are femu_profile_name and
 * femu_profile_banner_line in femu_profile_labels.h. */

/* Text and source label for a valid development-default key. */
const char *femu_profile_development_default_value(const femu_profile_t *p, femu_devdef_key_t key, char scratch[16]);
const char *femu_profile_development_default_source(const femu_profile_t *p, femu_devdef_key_t key);

/* The `developmentDefaults` array of the capability manifest (`record_development_defaults`): one
 * `{"key","source","value"}` object per `femu_devdef_key_t`, members in name order as the reference prints them. */
bool femu_profile_development_defaults_json(const femu_profile_t *p, femu_arena_t *arena, femu_slice_t *out);

/* The body of `GET /v1/capabilities`: the reference's `version`, `profile`, `productionExact` and
 * `developmentDefaults`, beside this build's own feature flags, members in name order. */
bool femu_profile_capabilities_json(const femu_profile_t *p, uint16_t assertion_port, femu_arena_t *arena, femu_slice_t *out);

#endif
