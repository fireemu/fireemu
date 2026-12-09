#ifndef FEMU_AUTH_INTERNAL_H
#define FEMU_AUTH_INTERNAL_H

/* What the Auth service's source files share: the stored account record, the reply and JSON helpers of
 * `femu_auth.c`, and the extra-route table `femu_auth_dispatch_http1` consults before its own routes.
 *
 * A new Auth route lives in its own file (`femu_auth_public.c`, `femu_auth_providers.c`, `femu_auth_config.c`)
 * as one `femu_auth_route_fn_t`: it returns `false` without touching the reply when the request is not its own,
 * and otherwise answers it fully (status, reason, content type and body) and returns `true`. */

#include "femu_services_internal.h"

/* --- An Extra Route --- */

/* The parameters are those of `femu_auth_dispatch_http1`. */
typedef bool (*femu_auth_route_fn_t)(femu_services_t *svc,
                                     const femu_http1_req_t *req,
                                     const femu_rest_path_t *rp,
                                     const femu_qparams_t *qp,
                                     femu_slice_t default_project_id,
                                     bool admin_bypass,
                                     femu_i128_t now,
                                     femu_arena_t *arena,
                                     uint16_t *out_status,
                                     const char **out_reason,
                                     const char **out_content_type,
                                     femu_slice_t *out_body);

/* The table's entries, one per file (each defined in the file it names). */
bool femu_auth_public_route(femu_services_t *svc,
                            const femu_http1_req_t *req,
                            const femu_rest_path_t *rp,
                            const femu_qparams_t *qp,
                            femu_slice_t default_project_id,
                            bool admin_bypass,
                            femu_i128_t now,
                            femu_arena_t *arena,
                            uint16_t *out_status,
                            const char **out_reason,
                            const char **out_content_type,
                            femu_slice_t *out_body);
bool femu_auth_providers_route(femu_services_t *svc,
                               const femu_http1_req_t *req,
                               const femu_rest_path_t *rp,
                               const femu_qparams_t *qp,
                               femu_slice_t default_project_id,
                               bool admin_bypass,
                               femu_i128_t now,
                               femu_arena_t *arena,
                               uint16_t *out_status,
                               const char **out_reason,
                               const char **out_content_type,
                               femu_slice_t *out_body);
bool femu_auth_config_route(femu_services_t *svc,
                            const femu_http1_req_t *req,
                            const femu_rest_path_t *rp,
                            const femu_qparams_t *qp,
                            femu_slice_t default_project_id,
                            bool admin_bypass,
                            femu_i128_t now,
                            femu_arena_t *arena,
                            uint16_t *out_status,
                            const char **out_reason,
                            const char **out_content_type,
                            femu_slice_t *out_body);

/* The table as `femu_auth_dispatch_http1` walks it, in order (`NULL` past the end). */
size_t femu_auth_extra_route_count(void);
femu_auth_route_fn_t femu_auth_extra_route_at(size_t index);

/* --- The Stored Account --- */

typedef struct {
  femu_slice_t provider_id;
  femu_slice_t raw_id;
  femu_slice_t email;
  femu_slice_t display_name;
  femu_slice_t photo_url;
} auth_idp_info_t;

#define FEMU_AUTH_MAX_PROVIDERS 16U

typedef struct {
  femu_slice_t uid;
  femu_slice_t email;
  bool email_verified;
  femu_slice_t phone_number;
  femu_slice_t display_name;
  femu_slice_t photo_url;
  femu_slice_t password_hash;
  bool disabled;
  uint64_t token_version;
  /* What the account's refresh tokens are bound to: the `token_version` it was created with, so a token outlives
   * credential changes and ends with the account (`store.rs`, `stateless_refresh_session`). Zero until stored. */
  uint64_t refresh_epoch;
  /* The emulator profile's own `validSince` (`store.rs`, `UserRecord::emulator_valid_since`), in Unix seconds: an
   * ID token whose `iat` is before it is revoked on Identity Toolkit. Set by a password set through the API, an
   * address change, the administrator's `validSince` and an identity provider's takeover; absent otherwise. */
  bool has_emulator_valid_since;
  int64_t emulator_valid_since_sec;
  const femu_json_val_t *custom_claims;
  auth_idp_info_t providers[FEMU_AUTH_MAX_PROVIDERS];
  size_t provider_count;
  /* Millisecond epochs. An account an admin created, or one imported without them, has no sign-in and no
   * token issuance; a record stored before these existed has no creation time either. */
  bool has_created_at;
  int64_t created_at_ms;
  bool has_last_login_at;
  int64_t last_login_at_ms;
  bool has_last_refresh_at;
  int64_t last_refresh_at_ms;
  /* When the password was last set through the API; kept after the password is removed
   * (`store.rs`, `password_fields`: `removed_password_updated_at`). */
  bool has_password_updated_at;
  int64_t password_updated_at_ms;
  /* `validSince` in whole seconds: the creation second, moved forward by a password or address change
   * (`store.rs`, `tokens_valid_after`). A record stored before this existed has none. */
  bool has_valid_since;
  int64_t valid_since_sec;
  /* Set by any custom-token sign-in (`identity_toolkit.rs`, `sign_in_with_custom_token`). */
  bool custom_auth;
  /* Strict only: the account was created or imported by an administrator (`UserRecord::admin_created`), and its
   * sessions were revoked at least once (`UserRecord::tokens_revoked`). Either makes an account's `validSince`
   * part of its answers, and the first its `disabled` (`user_json`). */
  bool admin_created;
  bool tokens_revoked;
  /* Enrolled second factors as stored: an array of `{mfaEnrollmentId, displayName?, enrolledAt, phoneInfo}`
   * (a phone factor) or `{..., totpSecret}` (a TOTP factor; the secret never leaves the store). */
  const femu_json_val_t *mfa_factors;
  /* When set (`ptr != NULL`), the JSON array text written instead of `mfa_factors`; empty for no factor. */
  femu_slice_t mfa_factors_json;
  /* Unfinished second-factor sign-ins (`mfa.rs`, `PendingSignIn`): an array of `{key, at, provider}`, the
   * key of the pending credential, its start in milliseconds and the first factor's provider. They live in
   * the account's own record, so they end with it. */
  const femu_json_val_t *mfa_pending;
  /* When set (`ptr != NULL`), the JSON array text written instead of `mfa_pending`; empty for none. */
  femu_slice_t mfa_pending_json;
  /* Open TOTP enrollment sessions `[{session, secret, at}]` (`pending_enrollments`), and their override text. */
  const femu_json_val_t *mfa_totp_enroll;
  femu_slice_t mfa_totp_enroll_json;
} auth_user_rec_t;

/* The reply out-parameters every handler passes on. */
#define AUTH_OUT out_status, out_reason, out_content_type, out_body

/* --- Store Keys --- */

/* `uid/<uid>`, `email/<lower-cased address>`, `phone/<number>`; `{NULL, 0}` when the arena is exhausted. */
femu_slice_t auth_uid_key(femu_arena_t *arena, femu_slice_t uid);
femu_slice_t auth_email_key(femu_arena_t *arena, femu_slice_t email);
femu_slice_t auth_phone_key(femu_arena_t *arena, femu_slice_t phone);

/* --- Accounts --- */

/* Reads a stored record (`parse_stored_user`) and writes one (`serialize_stored_user`). */
void parse_stored_user(const femu_json_val_t *ju, auth_user_rec_t *out);
bool serialize_stored_user(const auth_user_rec_t *u, femu_arena_t *arena, femu_slice_t *out_json);
/* Loads the account `uid` of `tree`; `*out_found` says whether it exists, `out_raw_copy` (may be NULL) its stored
 * text. `false` only when the arena is exhausted. */
bool load_user_by_uid(const femu_cow_btree_t *tree,
                      femu_slice_t uid,
                      femu_arena_t *arena,
                      bool *out_found,
                      auth_user_rec_t *out_rec,
                      femu_slice_t *out_raw_copy);
/* Stores the account with its email and phone indexes; `false` when the store refuses it. */
bool auth_store_user(femu_services_t *svc, const auth_user_rec_t *u, femu_arena_t *arena);

/* --- Replies --- */

/* Identity Toolkit's error envelope of `status` with `message` (`identity_invalid`). */
bool auth_reply_identity_error(femu_arena_t *arena,
                               uint16_t status,
                               const char *reason,
                               const char *message,
                               uint16_t *out_status,
                               const char **out_reason,
                               const char **out_content_type,
                               femu_slice_t *out_body);
/* Identity Toolkit's 400 `BadRequestError` with `message`. */
bool auth_reply_invalid(femu_arena_t *arena,
                        const char *message,
                        uint16_t *out_status,
                        const char **out_reason,
                        const char **out_content_type,
                        femu_slice_t *out_body);
/* Production's 404 page for an unknown method. */
bool auth_reply_not_found(uint16_t *out_status,
                          const char **out_reason,
                          const char **out_content_type,
                          femu_slice_t *out_body);
/* The service's out-of-memory answer. */
bool auth_reply_oom(femu_arena_t *arena,
                    uint16_t *out_status,
                    const char **out_reason,
                    const char **out_content_type,
                    femu_slice_t *out_body);
/* 200 with the JSON text built in `b`. */
bool auth_reply_json_ok(femu_sbuf_t *b,
                        femu_arena_t *arena,
                        uint16_t *out_status,
                        const char **out_reason,
                        const char **out_content_type,
                        femu_slice_t *out_body);
/* Production's 500 `backendError`. */
bool auth_reply_backend_error(uint16_t *out_status,
                              const char **out_reason,
                              const char **out_content_type,
                              femu_slice_t *out_body);

/* --- The Project's Configuration (`femu_auth_config.c`) --- */

/* The two switches the emulator's own config (`/emulator/v1/projects/{p}/config`) shares with the Admin config.
 * `improved_email_privacy` is the profile's default (`auth.improvedEmailPrivacy`: on under strict) until a PATCH
 * writes it. */
typedef struct {
  bool allow_duplicate_emails;
  bool improved_email_privacy;
} auth_project_config_t;

auth_project_config_t auth_load_project_config(const femu_services_t *svc);

/* The project's multi-factor configuration (`MfaProjectConfig`, `project_mfa.rs`). */
typedef enum { AUTH_MFA_DISABLED = 0, AUTH_MFA_ENABLED = 1, AUTH_MFA_MANDATORY = 2 } auth_mfa_state_t;

/* `mfa.state`, whether `enabledProviders` holds `PHONE_SMS`, and the TOTP entry of `providerConfigs` (its state and
 * `adjacentIntervals`, 0 through 10) when there is one. The default (all off, no entry) is a new project's. */
typedef struct {
  auth_mfa_state_t state;
  bool phone_sms;
  bool has_totp;
  auth_mfa_state_t totp_state;
  uint8_t adjacent_intervals;
} auth_mfa_config_t;

#define FEMU_AUTH_TOTP_PERIOD_SECONDS 30
#define FEMU_AUTH_TOTP_DIGITS 6U
#define FEMU_AUTH_TOTP_DEFAULT_WINDOW 1U
#define FEMU_AUTH_MAX_ADJACENT_INTERVALS 10
/* `adjacent_intervals` of a seeded TOTP entry that names no window (`None`): the store's default applies. */
#define FEMU_AUTH_ADJACENT_UNSET 0xFFU

auth_mfa_config_t auth_load_mfa_config(const femu_services_t *svc);
const char *auth_config_password_policy_refusal(const femu_services_t *svc,
                                                femu_slice_t password,
                                                bool sign_in,
                                                femu_arena_t *arena);

/* The sign-in providers and client permissions (`SignInConfig`, `ProjectAuthConfig`) as the sign-in routes read
 * them; a new project has every provider on and both permissions off. */
typedef struct {
  bool email_enabled;
  bool password_required;
  bool anonymous_enabled;
  bool phone_enabled;
  bool disabled_user_signup;
  bool disabled_user_deletion;
} auth_sign_in_switches_t;

auth_sign_in_switches_t auth_load_sign_in_switches(const femu_services_t *svc, femu_arena_t *arena);

/* The fixed code of a configured test phone number (`signIn.phoneNumber.testPhoneNumbers`); `false` when `phone` is
 * none (or the arena is exhausted). */
bool auth_test_phone_code(const femu_services_t *svc, femu_slice_t phone, femu_arena_t *arena, femu_slice_t *out_code);

/* Whether `host` is one of the project's `authorizedDomains` (the written list, else `localhost` and the project's
 * two hosting domains), ignoring ASCII case (`unauthorized_continue_url`). */
bool auth_config_authorizes_domain(const femu_services_t *svc, femu_slice_t project, femu_slice_t host, femu_arena_t *arena);

/* Whether `multiTenant.allowTenants` is on (written, or seeded by the profile). */
bool auth_config_allows_tenants(const femu_services_t *svc, femu_arena_t *arena);

/* `[identitytoolkit.googleapis.com/][admin/]v2/projects/{p}/config`; the project is written to `*out_project`. */
bool auth_is_admin_project_config(const femu_rest_path_t *rp, femu_slice_t *out_project);

/* The store keys of the configuration, which an account wipe keeps (`AuthStore::clear` leaves the config). */
size_t auth_config_store_key_count(void);
const char *auth_config_store_key_at(size_t index);

/* --- Session Tokens (`femu_auth_session.c`) --- */

/* Draws the session's RSA key when the configuration signs tokens and none is drawn yet; `false` when it cannot be
 * drawn. `femu_auth_dispatch_http1` calls it before any route. */
bool auth_session_key_ensure(femu_services_t *svc);
/* A token of `payload_json`: RS256 under the session key when the configuration signs tokens, else unsigned. `typed`
 * adds `typ: JWT` to the header (ID tokens); session cookies and legacy tokens have none. */
bool auth_encode_session_jwt(const femu_services_t *svc,
                             bool typed,
                             femu_slice_t payload_json,
                             femu_arena_t *arena,
                             femu_slice_t *out);
/* The claims of a token this session could have written: under signing, RS256 with the session `kid` and a valid
 * signature; otherwise unsigned. Anything else is refused. */
bool auth_decode_session_jwt(const femu_services_t *svc,
                             femu_slice_t tok,
                             femu_arena_t *arena,
                             femu_json_val_t *out_claims);
/* A custom token signed by a trusted service account of `project` (`auth.customTokenSigners`; reference
 * `custom_token.rs`, `CustomTokenTrust::verify`): its claims, and `NULL`; or production's refusal message. */
const char *auth_verify_signed_custom_token(const femu_services_t *svc,
                                            femu_slice_t token,
                                            femu_slice_t project,
                                            femu_arena_t *arena,
                                            femu_json_val_t *out_claims);

/* --- Request Bodies --- */

/* A member as a string (`{NULL, 0}` when absent or not a string). */
femu_slice_t auth_json_str_member(const femu_json_val_t *obj, const char *name);
femu_slice_t auth_str_field(const femu_json_val_t *obj, const char *name);
/* A member as an integer; `false` when absent or not an integer. */
bool auth_json_int_member(const femu_json_val_t *obj, const char *name, int64_t *out);
/* The length of an array member (0 when absent or not an array). */
size_t auth_json_array_count(const femu_json_val_t *obj, const char *name);
/* `obj.outer.inner`, or NULL. */
const femu_json_val_t *auth_json_path2(const femu_json_val_t *obj, const char *outer, const char *inner);
/* Whether every member of `obj` is one of `names`. */
bool auth_json_only_members(const femu_json_val_t *obj, const char *const *names, size_t count);
/* Whether `v` is present and not JSON null. */
bool auth_json_has_non_null(const femu_json_val_t *v);

#endif /* FEMU_AUTH_INTERNAL_H */
