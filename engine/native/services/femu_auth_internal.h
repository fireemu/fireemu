#ifndef FEMU_AUTH_INTERNAL_H
#define FEMU_AUTH_INTERNAL_H

/* What the Auth service's source files share: the stored account record, the reply and JSON helpers of
 * `femu_auth.c`, and the extra-route table `femu_auth_dispatch_http1` consults before its own routes.
 *
 * A new Auth route lives in its own file (`femu_auth_public.c`, `femu_auth_providers.c`, `femu_auth_config.c`)
 * as one `femu_auth_route_fn_t`: it returns `false` without touching the reply when the request is not its own,
 * and otherwise answers it fully (status, reason, content type and body) and returns `true`. */

#include "femu_pwhash.h"
#include "femu_services_internal.h"
#include "femu_auth_scan.h"
#include "femu_auth_byte_scan.h"
#include "femu_auth_oidc_scan.h"
#include "femu_auth_token_scan.h"
#include "femu_auth_text_scan.h"
#include "femu_auth_name_scan.h"
#include "femu_auth_route_scan.h"

/* Whether the slice `s` is one of the names of the array `table` (see femu_auth_name_find). */
#define FEMU_AUTH_NAMED(s, table) \
  (femu_auth_name_find((const uint8_t *)(table), sizeof(table) - 1U, (s).ptr, (s).len) < sizeof(table) - 1U)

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
bool auth_oidc_and_didp_config_drop(femu_cow_btree_t *staged);
bool auth_oidc_and_didp_config_copy(const femu_cow_btree_t *source, femu_cow_btree_t *staged);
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

/* Shared by the provider configuration collections (`femu_auth_providers.c`, `femu_auth_default_idps.c`). */
typedef enum { AUTH_IDP_OIDC, AUTH_IDP_DEFAULT, AUTH_IDP_SAML } auth_idp_collection_t;
/* `{"error":{"code":<c>,"message":<m>,"status":<s>}}` (404 NOT_FOUND, 409 ALREADY_EXISTS, else INVALID_ARGUMENT). */
bool auth_idp_reply_v2(femu_arena_t *arena,
                       uint16_t code,
                       const char *message,
                       uint16_t *out_status,
                       const char **out_reason,
                       const char **out_content_type,
                       femu_slice_t *out_body);
bool auth_idp_reply_error(const femu_services_t *svc, femu_arena_t *arena,
                       uint16_t code,
                       const char *message,
                       uint16_t *out_status,
                       const char **out_reason,
                       const char **out_content_type,
                       femu_slice_t *out_body);
/* `"name":"projects/{number or ID}/[tenants/{t}/]<collection>/{id}"`. */
void auth_idp_put_name(const femu_services_t *svc, femu_sbuf_t *b, femu_slice_t project, auth_idp_collection_t collection, femu_slice_t id);
/* `pageSize`: a whole number (else 20), within 1 to 1000. */
size_t auth_idp_page_size(const femu_qparams_t *qp);
/* Whether a member is one this build keeps: `femu_auth_plain_text_ok` with AUTH_IDP_MAX_TEXT. */
#define AUTH_IDP_MAX_TEXT 4096U
bool auth_default_idp_check(const femu_services_t *svc, femu_slice_t id, femu_arena_t *arena, bool *disabled);
const femu_cow_btree_t *auth_project_config_store(const femu_services_t *svc);

/* `defaultSupportedIdpConfigs` (`femu_auth_default_idps.c`): the route's project and ID are parsed by
 * `femu_auth_providers_route`, which has checked the owner's credential. */
bool auth_default_idp_handle(femu_services_t *svc,
                             const femu_http1_req_t *req,
                             femu_slice_t project,
                             bool has_id,
                             femu_slice_t id,
                             const femu_qparams_t *qp,
                             femu_arena_t *arena,
                             uint16_t *out_status,
                             const char **out_reason,
                             const char **out_content_type,
                             femu_slice_t *out_body);
/* The shared provider router has checked the owner credential. */
/* Looks up the registered SAML provider in the installed scope. */
bool cfg_format_rfc3339_millis(femu_i128_t instant, char out[48], size_t *out_len);
bool auth_saml_config_get_enabled(const femu_services_t *svc, femu_slice_t id, femu_arena_t *arena,
                                  bool *found, bool *enabled, femu_json_val_t *out_doc);
bool auth_saml_config_handle(femu_services_t *svc, const femu_http1_req_t *req, femu_slice_t project, bool has_id,
                             femu_slice_t id, femu_arena_t *arena, uint16_t *out_status,
                             const char **out_reason, const char **out_content_type, femu_slice_t *out_body);
/* Copy the provider rows and creation sequence from a separate view into a staged Auth tree. */
bool auth_saml_config_copy(const femu_cow_btree_t *source, femu_cow_btree_t *staged);
/* Remove the provider rows and sequence from a staged Auth tree. */
bool auth_saml_config_drop(femu_cow_btree_t *staged);
#define FEMU_AUTH_TENANT_ID_MAX 128U
/* A flattened tenant key prefix, including the slash that precedes the requested local key. */
#define FEMU_AUTH_TENANT_DATA_PREFIX_MAX (FEMU_AUTH_TENANT_ID_MAX + sizeof("tn/"))
bool auth_provider_transfer_prefixed(const femu_cow_btree_t *source, femu_cow_btree_t *staged,
                                         femu_slice_t prefix, bool remove);
bool auth_tenant_drop_providers(femu_cow_btree_t *staged);
bool auth_tenant_restore_providers(const femu_cow_btree_t *live, femu_cow_btree_t *staged);
/* URL grammar shared by provider configuration payloads. */
/* `admin/v2/defaultSupportedIdps`: production's list of the identity providers a default configuration may name. */
bool auth_default_idp_reply_supported(femu_arena_t *arena,
                                      uint16_t *out_status,
                                      const char **out_reason,
                                      const char **out_content_type,
                                      femu_slice_t *out_body);

/* The table as `femu_auth_dispatch_http1` walks it, in order (`NULL` past the end). */
size_t femu_auth_extra_route_count(void);
femu_auth_route_fn_t femu_auth_extra_route_at(size_t index);

/* --- Strict OIDC sign-in (`femu_auth_oidc.c`) --- */

/* An OIDC provider configuration of the store's scope (`femu_auth_providers.c`). */
typedef struct {
  bool enabled;
  femu_slice_t client_id;
  femu_slice_t issuer;
  bool id_token;
  bool code;
} auth_oidc_config_t;
/* The configuration `id` (exact) of the store's scope; `false` when out of memory. */
bool auth_oidc_config_get(const femu_services_t *svc, femu_slice_t id, femu_arena_t *arena, bool *out_found,
                          auth_oidc_config_t *out);

typedef enum { AUTH_OIDC_JWS_OK = 0, AUTH_OIDC_JWS_UNPARSABLE } auth_oidc_jws_t;
/* A compact JWS of at most 65536 bytes split at its two dots into header, payload and signature (`jws_kid`'s
 * first check); any other shape is unparsable. The parts point into `token`. */
auth_oidc_jws_t auth_oidc_split_jws(femu_slice_t token, femu_slice_t out_parts[3]);

/* Whether an IdP callback URI starts with an absolute URI scheme. */

/* What a verified ID token says: the provider and token of the request, the claims (an object), whose identity it
 * is, its nonce and expiry, the configuration that verified it, and the key of the nonce-bearing credential. */
typedef struct {
  femu_slice_t provider_id;
  femu_slice_t id_token;
  femu_json_val_t claims;
  femu_slice_t subject;
  femu_slice_t saml_config;
  bool unverified_assertion;
  bool has_nonce;
  femu_slice_t nonce;
  int64_t expires;
  femu_slice_t issuer;
  femu_slice_t client_id;
  bool has_credential;
  bool daemon_namespace;
  uint8_t namespace_digest[32];
  uint8_t credential[32];
} auth_oidc_verified_t;

typedef enum { AUTH_OIDC_NOT_MINE = 0, AUTH_OIDC_VERIFIED, AUTH_OIDC_REFUSED, AUTH_OIDC_OOM } auth_oidc_outcome_t;

/* A strict OIDC refresh capability names a deleted tenant only after authenticating its exact scope. */
auth_oidc_outcome_t auth_oidc_refresh_deleted_tenant(const femu_services_t *svc, femu_slice_t project, femu_slice_t tenant,
                                                     uint64_t incarnation, femu_slice_t inner, femu_arena_t *arena);

/* The strict check of a `signInWithIdp` body with signed assertions, before anything changes: production's
 * refusal (`out_message`, 400) or the verified token. `AUTH_OIDC_NOT_MINE` leaves a body without an absolute
 * `requestUri` to the credential parser. `project` is the request's; the tenant is the one entered. */
auth_oidc_outcome_t auth_oidc_strict_check(femu_services_t *svc,
                                           femu_slice_t project,
                                           const femu_json_val_t *body,
                                           bool resuming,
                                           femu_i128_t now,
                                           femu_arena_t *arena,
                                           auth_oidc_verified_t *out,
                                           femu_slice_t *out_message);
/* Rechecks the verified credential's scope and provider after a blocking hook, before issuing tokens. */
auth_oidc_outcome_t auth_oidc_recheck_provider(const femu_services_t *svc, const auth_oidc_verified_t *verified,
                                              femu_arena_t *arena);
/* Reserves the verified nonce-bearing credential (a sign-in checked while this one runs a blocking function sees
 * it): `AUTH_OIDC_REFUSED` with the duplicate's message when another sign-in took it meanwhile. */
auth_oidc_outcome_t auth_oidc_reserve(femu_services_t *svc, const auth_oidc_verified_t *v, femu_i128_t now,
                                      femu_arena_t *arena, femu_slice_t *out_message, uint64_t *out_ticket);
/* Identity Toolkit's 400 with `message` (which may hold any byte: it is JSON-escaped). */
bool auth_oidc_reply_refusal(femu_arena_t *arena, femu_slice_t message, uint16_t *out_status, const char **out_reason,
                             const char **out_content_type, femu_slice_t *out_body);
/* Strict with fixture assertions skips the signature but not the configuration checks production makes first
 * (`strict_fixture_provider_configuration`): an `oidc.`/`saml.` provider that is mixed-case or unconfigured is
 * NOT_FOUND, a disabled one DISABLED (REFUSED with the message); anything else is NOT_MINE. */
typedef struct {
  femu_slice_t provider;
  femu_slice_t credential;
  femu_slice_t id_token;
  femu_slice_t access_token;
  femu_slice_t expires_in;
  femu_slice_t refresh_token;
  femu_slice_t saml_response;
} auth_idp_fixture_t;

auth_oidc_outcome_t auth_oidc_fixture_check(femu_services_t *svc, const femu_json_val_t *body, femu_arena_t *arena,
                                            auth_idp_fixture_t *out, femu_slice_t *out_message);
/* What the fake identity provider reads of a verified token (`fake_fetch_user_info`): `sub`, the lowercased `email`,
 * a boolean `email_verified` (else false), `name` and `picture`. */
bool auth_oidc_user_info(const auth_oidc_verified_t *v, femu_arena_t *arena, femu_slice_t *out_sub, femu_slice_t *out_email,
                         bool *out_email_verified, femu_slice_t *out_name, femu_slice_t *out_picture);
/* Projects the verified object's nonstandard members, borrowing their keys and values from the assertion.
 * The result stays empty if the projection has no members or an allocation fails. */
bool auth_oidc_sign_in_attributes(const auth_oidc_verified_t *verified, femu_arena_t *arena, femu_json_val_t *out);
/* The members every strict OIDC answer starts with (`idp_response_base` after `strict_oidc_answer`), without
 * braces: kind, provider, `<provider>/<sub>` as the federated ID, the ID token, the name (as `displayName` and
 * `fullName`), `screenName`, the lowercased email, `emailVerified` (always), `photoUrl` and the claims as
 * `rawUserInfo`. */
bool auth_oidc_put_answer_base(const auth_oidc_verified_t *v, bool email_verified, femu_arena_t *arena, femu_sbuf_t *b);
/* Strict `createAuthUri` with a `providerId` (`create_auth_uri`, `strict_oidc_auth_uri`): NOT_FOUND for a provider
 * without a configuration, then the continue URI's refusals, DISABLED (REFUSED with the message); the authorization
 * endpoint's URI of the ID-token flow (VERIFIED, the answer in `out_answer`) for an issuer of `auth.idpSigners` with
 * one, or an unsigned SAML AuthnRequest for a SAML provider. */
auth_oidc_outcome_t auth_oidc_create_auth_uri(femu_services_t *svc, femu_i128_t now, const femu_json_val_t *body, femu_arena_t *arena,
                                              femu_slice_t *out_answer, femu_slice_t *out_message);
/* Clears used credentials, pending handles and in-flight continuations of the installed Auth scope. */
void auth_oidc_forget_scope(femu_services_t *svc, femu_slice_t project);
/* The issuer `issuer` of `auth.idpSigners`, or `NULL`. */
const femu_profile_idp_issuer_t *auth_oidc_issuer(const femu_services_t *svc, femu_slice_t issuer);

/* --- `pendingToken` continuations (strict: `IdpContinuationPolicy::LocalBounded`) --- */

/* FEMU_OIDC_AUTHORITY_SIGNED, FEMU_OIDC_AUTHORITY_FIXTURE and `oidc_authority_len` are in femu_auth_oidc_scan.h. */
#define FEMU_OIDC_PENDING_TOKEN_MAX 256U

/* One `signInWithIdp` request's continuation and reserved credential, kept by `femu_auth_dispatch_http1` around the
 * dispatch: the credential is released unless the answer is 200, and a continuation is remembered for the answers
 * the reference gives one to. */
typedef struct auth_oidc_request {
  struct auth_oidc_request *outer;
  uint64_t reservation;
  bool continuation;         /* strict `signInWithIdp`: the answer may carry a `pendingToken` */
  bool invalidated;          /* The addressed namespace was wiped while this request was active. */
  uint8_t authority;         /* FEMU_OIDC_AUTHORITY_SIGNED or FEMU_OIDC_AUTHORITY_FIXTURE */
  uint8_t ns[32];
  bool daemon;
  uint64_t generation;       /* the daemon's reset generation when the request began */
  femu_slice_t project;
  femu_slice_t tenant;
  uint64_t tenant_incarnation;
  femu_slice_t request_json; /* `{"postBody":...,"requestUri":...}` of the (resumed) request */
  femu_slice_t incoming;     /* the continuation resumed, answered again as is */
} auth_oidc_request_t;

/* Begins a strict `signInWithIdp`: names its namespace and, when the body carries a `pendingToken`, replaces `body`
 * with the request it continues (`resume_idp_body`): the original `postBody`, no `pendingToken`. REFUSED with
 * production's message for a handle that is malformed, unknown, expired, of another namespace or authority, beside a
 * `postBody` or `pendingIdToken`, or (INVALID_REQUEST_URI) under another `requestUri`; VERIFIED when resumed;
 * NOT_MINE otherwise. */
auth_oidc_outcome_t auth_oidc_continuation_begin(femu_services_t *svc, femu_slice_t project, uint8_t authority,
                                                 femu_json_val_t *body, femu_i128_t now, femu_arena_t *arena,
                                                 auth_oidc_request_t *ctx, femu_slice_t *out_message);
/* Adds a `pendingToken` to a 200 answer that names its provider and carries an ID token, a pending second factor, a
 * confirmation request or a link refusal (`EMAIL_EXISTS`, `FEDERATED_USER_ID_ALREADY_LINKED`,
 * `PROVIDER_ALREADY_LINKED`): the handle resumed, else a new one. An obsolete namespace returns false and leaves the
 * response unchanged. Out of memory or at the cache bounds, the sign-in stands without a continuation. */
bool auth_oidc_continuation_finish(femu_services_t *svc, const auth_oidc_request_t *ctx, femu_i128_t now, femu_arena_t *arena,
                                   femu_slice_t *body);

/* The used credentials (`IdpSignerTrust::used`): each until its token's `exp`, at most 10000 in a daemon. */
typedef struct femu_oidc_used femu_oidc_used_t;
typedef enum { FEMU_OIDC_USED_RESERVED = 0, FEMU_OIDC_USED_TAKEN, FEMU_OIDC_USED_OOM } femu_oidc_used_reserve_t;
bool femu_oidc_used_contains(femu_oidc_used_t *u, const uint8_t ns[32], const uint8_t key[32], int64_t now);
/* Checks and reserves in one step; creates the set on first use. */
femu_oidc_used_reserve_t femu_oidc_used_reserve(femu_oidc_used_t **slot, const uint8_t ns[32], const uint8_t key[32],
                                                bool daemon, int64_t expires, int64_t now, uint64_t *out_ticket);
/* A zero or obsolete ticket releases nothing. */
void femu_oidc_used_release(femu_oidc_used_t *u, uint64_t ticket);
void femu_oidc_used_forget_namespace(femu_oidc_used_t *u, const uint8_t ns[32]);
void femu_oidc_used_forget_daemon(femu_oidc_used_t *u);
size_t femu_oidc_used_count(const femu_oidc_used_t *u);
void femu_oidc_used_destroy(femu_oidc_used_t *u);
/* The SAML requests a service awaits answers to (femu_auth_saml_verify.c). Accepts NULL. */
struct femu_saml_requests;
void femu_saml_requests_free(struct femu_saml_requests *table);
typedef enum { FEMU_OIDC_PENDING_REMEMBERED = 0, FEMU_OIDC_PENDING_FULL, FEMU_OIDC_PENDING_OOM } femu_oidc_pending_t;
/* Remembers `request` under a new opaque handle for 300 seconds (`remember_idp_sign_in`); FULL past the bounds
 * (256 handles or 1 MiB a namespace, 64 KiB an entry) or without randomness. */
femu_oidc_pending_t femu_oidc_pending_remember(femu_oidc_used_t **slot, const uint8_t ns[32], bool daemon, uint8_t authority,
                                               femu_slice_t request, int64_t now, char out_token[FEMU_OIDC_PENDING_TOKEN_MAX + 1U],
                                               size_t *out_token_len);
/* The request remembered under `token` in namespace `ns` for `authority`, while it lives (`pending_idp_sign_in`). */
bool femu_oidc_pending_get(const femu_oidc_used_t *u, femu_slice_t token, const uint8_t ns[32], uint8_t authority, int64_t now,
                           femu_slice_t *out_request);
size_t femu_oidc_pending_count(const femu_oidc_used_t *u);

/* --- The Stored Account --- */

typedef struct {
  femu_slice_t provider_id;
  femu_slice_t raw_id;
  femu_slice_t email;
  femu_slice_t display_name;
  femu_slice_t photo_url;
  bool display_name_empty;
  bool photo_url_empty;
} auth_idp_info_t;

#define FEMU_AUTH_MAX_PROVIDERS 16U

typedef struct {
  femu_slice_t uid;
  femu_slice_t email;
  bool email_verified;
  bool email_link_signin;
  bool email_link_created;
  femu_slice_t completed_totp_session;
  femu_slice_t initial_email;
  bool email_verified_recorded; /* imported by a strict batchCreate: `emailVerified` is reported without an address */
  femu_slice_t phone_number;
  femu_slice_t display_name;
  femu_slice_t photo_url;
  /* Strict: the member was set to the empty string, which production reports as one (`user_json`: `Some("")`). */
  bool display_name_empty;
  bool photo_url_empty;
  femu_slice_t password_hash;
  /* Never stored: what a strict download reports as the account's hash and salt (`auth_download_hash_material`). */
  femu_slice_t download_hash;
  femu_slice_t download_salt;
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
  femu_slice_t custom_attributes_text; /* strict: the `customAttributes` text the claims were set from (NULL: none) */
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
  uint32_t last_refresh_sub_ms_ns;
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
  /* Created by a strict `oidc.` sign-in (`UserRecord::provider` is `Federated("oidc.…")`): its `validSince` is part
   * of its answers (`user_json`, record-oidc 39209e). */
  bool federated_created;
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
bool auth_reply_malformed_json(const femu_http1_req_t *req,
                               femu_arena_t *arena,
                               uint16_t *out_status,
                               const char **out_reason,
                               const char **out_content_type,
                               femu_slice_t *out_body);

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

typedef struct {
  uint8_t mode; /* 0 = off, 1 = observe, 2 = enforce */
  uint64_t default_quota_per_hour;
  uint64_t max_tracked_buckets;
  uint64_t generation;
  bool has_temporary;
  uint64_t temp_quota;
  femu_i128_t temp_start;
  femu_i128_t temp_duration;
} auth_signup_quota_cfg_t;

bool auth_config_load_signup_quota(const femu_services_t *svc, femu_arena_t *arena, auth_signup_quota_cfg_t *out);

femu_slice_t auth_project_number_or_id(const femu_services_t *svc, femu_slice_t project, femu_arena_t *arena);
auth_project_config_t auth_load_project_config(const femu_services_t *svc);
/* These keys are preserved separately from the account list by the project artifact adapter. */
bool auth_artifact_is_project_config_key(femu_slice_t key);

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
const femu_json_val_t *cfg_load_doc(const femu_services_t *svc, femu_arena_t *arena);
const char *auth_config_password_policy_refusal(const femu_services_t *svc,
                                                femu_slice_t password,
                                                bool sign_in,
                                                femu_slice_t *notifications,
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
/* Codes of a path's first eight segments and custom method for the route kernels of femu_auth_route_scan.h. */
void auth_route_codes(const femu_rest_path_t *rp, uint8_t codes[8], uint8_t *method);
bool auth_config_reply_invalid_project(femu_arena_t *arena, femu_slice_t project, bool v2, uint16_t *out_status,
                                       const char **out_reason, const char **out_content_type, femu_slice_t *out_body);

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

/* --- Imported password hashes (femu_auth_import.c) --- */

/* Whether an account's stored `passwordHash` is an imported foreign hash rather than this emulator's digest. */
bool auth_password_hash_is_imported(femu_slice_t stored);

/* The stored text of an imported hash: `spec` (NULL: the unspecified spec, which no password matches) with the
 * row's hash and salt. `false` when out of memory. */
bool auth_imported_hash_encode(const femu_pwhash_spec_t *spec,
                               femu_slice_t hash,
                               femu_slice_t salt,
                               femu_arena_t *arena,
                               femu_slice_t *out_stored);

typedef enum {
  AUTH_IMPORTED_NO_MATCH = 0,
  AUTH_IMPORTED_MATCH,
  AUTH_IMPORTED_FAILURE, /* the spec cannot be evaluated: the sign-in fails internally */
  AUTH_IMPORTED_OOM
} auth_imported_verdict_t;

/* Checks `password` against a stored imported hash (`ImportedHashes::verify`). A spec outside the work bounds is
 * never derived: `strict` fails the sign-in, the emulator profile answers no match. */
auth_imported_verdict_t auth_imported_hash_check(bool strict, femu_slice_t stored, femu_slice_t password, femu_arena_t *arena);
femu_slice_t auth_str_field(const femu_json_val_t *obj, const char *name);
/* A member as an integer; `false` when absent or not an integer. */
bool auth_json_int_member(const femu_json_val_t *obj, const char *name, int64_t *out);
/* The length of an array member (0 when absent or not an array). */
size_t auth_json_array_count(const femu_json_val_t *obj, const char *name);
/* `obj.outer.inner`, or NULL. */
const femu_json_val_t *auth_json_path2(const femu_json_val_t *obj, const char *outer, const char *inner);
/* Whether every member of `obj` is one of `names`. */
bool auth_header_present(const femu_http1_req_t *req, const char *lower_name);
bool auth_json_only_members(const femu_json_val_t *obj, const char *const *names, size_t count);
/* Whether `v` is present and not JSON null. */
bool auth_json_has_non_null(const femu_json_val_t *v);

/* --- Tenants (`femu_auth_tenant.c`, the document in `femu_auth_config.c`) --- */

/* The tenant management routes `[identitytoolkit.googleapis.com/][admin/]v2/projects/{p}/tenants[/{t}]`. */
bool femu_auth_tenant_route(femu_services_t *svc,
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

/* A request running in a tenant: `femu_auth_dispatch_http1` enters it before the routes and leaves it after. While
 * entered, `svc->auth_store` is the tenant's own store and `rp` the route without its `tenants/{t}` segments. */
typedef struct {
  bool active;
  femu_slice_t id;
  uint64_t incarnation;
  femu_cow_btree_t project_store;
  /* The tenant store's version as installed: a request changed it when the version differs. */
  uint64_t installed_version;
  femu_rest_path_t rp;
} auth_tenant_scope_t;

/* Picks the tenant a request is for (`strict_named_tenant`, `select_store`) and enters it. `true` when the request
 * was answered (a refusal); otherwise `scope->active` says whether it runs in a tenant. */
bool auth_tenant_saml_method_unmatched(const femu_rest_path_t *rp, femu_slice_t method);
/* Whether a v2 project config or tenant path has a method that names no RPC. */
bool auth_admin_v2_no_rpc(const femu_rest_path_t *rp, femu_slice_t method);
/* Strict SAML reports malformed selectors before testing the declared key. */
bool auth_tenant_saml_selector_refusal(const femu_http1_req_t *req, const femu_rest_path_t *rp, femu_arena_t *arena,
                                      uint16_t *out_status, const char **out_reason, const char **out_content_type,
                                      femu_slice_t *out_body);
bool auth_tenant_enter(femu_services_t *svc,
                       const femu_http1_req_t *req,
                       const femu_rest_path_t *rp,
                       const femu_qparams_t *qp,
                       femu_slice_t default_project_id,
                       bool admin_bypass,
                       bool has_key,
                       bool key_refused,
                       femu_i128_t now,
                       femu_arena_t *arena,
                       auth_tenant_scope_t *scope,
                       uint16_t *out_status,
                       const char **out_reason,
                       const char **out_content_type,
                       femu_slice_t *out_body);
/* Writes what the request changed in the tenant back to the project's store and leaves the tenant; `false` when
 * out of memory (nothing written). */
bool auth_tenant_leave(femu_services_t *svc, auth_tenant_scope_t *scope, femu_arena_t *arena);

typedef struct {
  bool suspended;
  bool saml_tenant_from_query;
  auth_tenant_scope_t *scope;
  femu_slice_t id;
  uint64_t incarnation;
} auth_tenant_suspend_t;

/* Suspends any active tenant scope before a reentrant blocking hook so nested Auth/Bearer calls see the
 * canonical project store, then re-opens the tenant from the latest project store when the hook returns. */
bool auth_tenant_suspend_for_blocking(femu_services_t *svc, femu_arena_t *arena, auth_tenant_suspend_t *saved);
bool auth_tenant_resume_after_blocking(femu_services_t *svc, femu_arena_t *arena, auth_tenant_suspend_t *saved,
                                       bool *out_gone);

/* Another project a session of the control API registered (`femu_auth_project.c`): the request runs in its store. */
typedef struct {
  bool active;
  bool prev_named_project_active;
  femu_slice_t prev_active_project;
  femu_slice_t project;
  femu_cow_btree_t daemon_store;
  uint64_t installed_version;
} auth_project_scope_t;
bool auth_resolve_api_key(const femu_services_t *svc,
                          const femu_http1_req_t *req,
                          const femu_qparams_t *qp,
                          femu_arena_t *arena,
                          femu_slice_t *out_key);
femu_slice_t auth_project_resolve_target(const femu_services_t *svc,
                                         const femu_http1_req_t *req,
                                         const femu_rest_path_t *rp,
                                         const femu_qparams_t *qp,
                                         femu_slice_t default_project_id,
                                         femu_arena_t *arena);
/* Selects and installs the request's project; `false` when out of memory (nothing installed). */
bool auth_project_enter(femu_services_t *svc,
                        const femu_http1_req_t *req,
                        const femu_rest_path_t *rp,
                        const femu_qparams_t *qp,
                        femu_slice_t default_project_id,
                        femu_arena_t *arena,
                        femu_slice_t target,
                        auth_project_scope_t *scope);
bool auth_project_leave(femu_services_t *svc, auth_project_scope_t *scope, femu_arena_t *arena);
/* A fork view of the store the named session serving `project` owns (`femu_sessions_auth_store`), with the daemon's
 * configuration added when the store is still empty, in `*out`: it allocates no node unless it adds that
 * configuration, so its cost does not grow with the session. `false` when no named session serves `project` or out
 * of memory (`*out` is then empty). The caller destroys or adopts `*out`. */
bool auth_project_build_store(const femu_services_t *svc, femu_slice_t project, femu_arena_t *arena, femu_cow_btree_t *out);
/* Whether a registered session declared API key `key`. */
bool auth_project_api_key_registered(const femu_services_t *svc, femu_slice_t key);
/* Whether at least one named session (besides `default`) is registered. */
bool auth_project_has_named_sessions(const femu_services_t *svc);
/* Whether the request path explicitly scopes a project (`.../projects/{p}...`). */
bool auth_project_path_has_project(const femu_rest_path_t *rp);
/* The tenant the running request is in (`{NULL, 0}` outside one) and its incarnation. */
femu_slice_t auth_tenant_current(void);
femu_slice_t auth_tenant_saml_path_id(void);
uint64_t auth_tenant_current_incarnation(void);
bool auth_tenant_live_matches(const femu_cow_btree_t *project_store, femu_slice_t tenant, uint64_t incarnation);
/* Copies the tenants' keys of the project's store `from` into `to` (the project's account wipe keeps them). */
bool auth_tenant_copy_registry(const femu_cow_btree_t *from, femu_cow_btree_t *to, femu_arena_t *arena);
/* Called by `femu_services_reset_all` and `femu_services_restore` once the project's store is replaced, with a view
 * of the replaced store (destroyed here): keeps the tenant creation sequence, the deletions of this run and the IDs
 * of the tenants that disappeared, so that no tenant ID is ever handed out twice. `false` when out of memory. */
bool femu_auth_tenant_keep_history(femu_services_t *svc, femu_cow_btree_t *before);
/* The store that replaces the project's at a reset (`checkpoint` NULL) or a restore, with that history in it, built
 * before anything is replaced; `false` leaves the service as it was. Published with `femu_btree_adopt_fork`. */
bool femu_auth_tenant_stage_replacement(femu_services_t *svc, const femu_slice_t *checkpoint, femu_cow_btree_t *out_next);
/* The refresh token without its tenant prefix: `true` with `*out` the inner token when the prefix names the running
 * tenant, or when there is neither prefix nor tenant; `false` otherwise. */
bool auth_tenant_strip_refresh_prefix(femu_slice_t token, femu_arena_t *arena, femu_slice_t *out);

/* Whether an ID token's `firebase.tenant` claim may stand for Firestore and Storage Rules (jwt.rs
 * `validate_token_claims` with `TenantRule::Store`, `verify_firestore_rules_token_of_removed_tenant`): no claim or an
 * empty one, or a tenant of this project that exists or left in this run (deleted, or taken away by a reset or a
 * restore). A tenant never made, or a claim that is not a string, is refused. */
bool femu_auth_token_tenant_admitted(const femu_services_t *svc, const femu_json_val_t *claims, femu_arena_t *arena);

/* A tenant's stored document written by a create (`current` NULL) or an update: `true` when the request was answered
 * (a refusal), else `*out_doc` is the new document. */
bool auth_config_tenant_write(const femu_json_val_t *current,
                              const femu_http1_req_t *req,
                              const femu_qparams_t *qp,
                              bool create,
                              bool strict,
                              femu_i128_t now,
                              femu_arena_t *arena,
                              const femu_json_val_t **out_doc,
                              uint16_t *out_status,
                              const char **out_reason,
                              const char **out_content_type,
                              femu_slice_t *out_body);
/* The tenant document production answers, `name` first; `hash_label` (`{NULL, 0}` for none) adds `hashConfig`. */
bool auth_config_tenant_answer(femu_arena_t *arena,
                               const femu_json_val_t *doc,
                               femu_slice_t name,
                               femu_slice_t hash_label,
                               bool emulator,
                               femu_slice_t *out_text);
/* The stored document's text and back. */
const femu_json_val_t *auth_config_parse_stored(femu_arena_t *arena, femu_slice_t text);
femu_slice_t auth_config_stored_text(femu_arena_t *arena, const femu_json_val_t *doc);
/* Applies startup `auth.configOverrides` and `auth.passwordPolicyOverrides` for `(project, tenant_id)` to a newly
 * created tenant document when the creation body did not set those fields. */
const femu_json_val_t *auth_config_apply_tenant_overrides(const femu_services_t *svc, const femu_cow_btree_t *store,
                                                          femu_slice_t project, femu_slice_t tenant_id,
                                                          const femu_json_val_t *doc, femu_arena_t *arena);
/* Writes the tenant's configuration keys into its own store. */
bool auth_config_install_tenant(const femu_services_t *svc, femu_cow_btree_t *tree, const femu_json_val_t *doc, femu_arena_t *arena);
bool auth_config_known_writable_tenant_path(femu_slice_t path);
/* Production's v2 refusal: 400 `INVALID_ARGUMENT` or 404 `NOT_FOUND` with `message`. */
bool auth_config_reply_v2(femu_arena_t *arena,
                          uint16_t code,
                          const char *message,
                          uint16_t *out_status,
                          const char **out_reason,
                          const char **out_content_type,
                          femu_slice_t *out_body);
/* The administrator routes' refusal of a caller without the owner credential, and their origin check. */
bool auth_config_reply_admin_refusal(const femu_http1_req_t *req,
                                     const femu_qparams_t *qp,
                                     femu_arena_t *arena,
                                     uint16_t *out_status,
                                     const char **out_reason,
                                     const char **out_content_type,
                                     femu_slice_t *out_body);
bool auth_config_origin_is_local(const femu_http1_req_t *req);

#endif /* FEMU_AUTH_INTERNAL_H */
