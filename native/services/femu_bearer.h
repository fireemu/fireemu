#ifndef FEMU_BEARER_H
#define FEMU_BEARER_H

/* The ID tokens of a session that signs them (`auth.idTokenSigning: session-rsa`), as the surfaces outside Auth read
 * them: Firestore and Cloud Storage verify the token Auth issued against the session key, and the key's public half
 * is published as a JWKS.
 *
 * Reference: `crates/fireemu-core-auth/src/jwt.rs` (`decode_token` 726-778, `validate_token_claims` 1380-1470,
 * `check_auth_time` 1474-1492, `mock_fallback` 1117-1149: a store with a signer admits no unsigned token) and
 * `crates/fireemu-adapter-http/src/identity_toolkit.rs` (`JWKS_PATHS` 1884-1887, `Handler::Jwks` 5603-5619). */

#include "femu_services.h"

/* Why a token was refused, in the order the reference checks (`JwtError`). */
typedef enum {
  FEMU_BEARER_OK = 0,
  FEMU_BEARER_MALFORMED, /* not three segments of base64url JSON objects, or a claim missing or of the wrong kind */
  FEMU_BEARER_ALGORITHM, /* `alg` is not the session's (`none`, `HS256`, ...) */
  FEMU_BEARER_KEY_ID,    /* `kid` does not name the session key */
  FEMU_BEARER_SIGNATURE, /* an empty signature, or one the session key did not make */
  FEMU_BEARER_ISSUER,
  FEMU_BEARER_AUDIENCE,
  FEMU_BEARER_TENANT, /* `firebase.tenant` names no tenant of this project */
  FEMU_BEARER_EXPIRED,
  FEMU_BEARER_UNKNOWN_USER, /* `femu_bearer_check_account`: the subject is no account of the project or tenant */
  FEMU_BEARER_USER_DISABLED,
  FEMU_BEARER_SESSION_EPOCH, /* the token names another session epoch (before a reset or a restore), or none */
  FEMU_BEARER_TENANT_PROJECT, /* Cloud Storage: a tenant's token whose audience is another project */
  FEMU_BEARER_NO_STORE        /* Cloud Storage: the bucket's project has no Auth store here (`actual` names it) */
} femu_bearer_verdict_t;

/* What the request's surface expects of the claims. */
typedef struct {
  femu_slice_t project;       /* the project the issuer and the audience must name */
  int64_t now_secs;           /* the virtual clock, in whole seconds */
  int64_t expiry_leeway_secs; /* how long past `exp` the token still stands (Firestore: 30) */
  /* The strict profile (`FutureClaims::Refuse`): `exp`, `iat` and `auth_time` are whole numbers, and the last two are
   * not in the future. Otherwise only a numeric `exp` is read. */
  bool strict_times;
} femu_bearer_policy_t;

typedef struct {
  femu_bearer_verdict_t verdict;
  bool decoded;           /* the signature held and `claims` is the payload */
  femu_json_val_t claims; /* an object, in the arena */
  femu_slice_t actual;    /* the refused `alg`, `iss`, `aud` or tenant, for the surface's message (may be empty) */
  femu_slice_t expected;  /* the issuer or audience that was expected */
  bool tenant_named;      /* `actual` is a tenant the token named as a string (possibly the empty one) */
} femu_bearer_result_t;

/* Whether the session signs its tokens: then only a token it signed names a caller, on every surface. */
bool femu_bearer_session_signs(const femu_services_t *svc);

/* The header and the signature: RS256, the session `kid`, a non-empty signature the session key made, and a payload
 * that is a JSON object. A session whose key is not drawn yet has issued no token and takes none. */
femu_bearer_verdict_t femu_bearer_decode(const femu_services_t *svc,
                                         femu_slice_t token,
                                         femu_arena_t *arena,
                                         femu_bearer_result_t *out);

/* `femu_bearer_decode` for a session that does not sign (`decode_token` without a signer): `alg` is `none` and the
 * signature segment is empty. Any other algorithm is `FEMU_BEARER_ALGORITHM`. */
femu_bearer_verdict_t femu_bearer_decode_unsigned(femu_slice_t token, femu_arena_t *arena, femu_bearer_result_t *out);

/* Whether `token` has the exact shape of the SDK's mock token (`is_sdk_mock_token`): three segments, a header that
 * decodes to exactly `{"alg":"none","type":"JWT"}`, and an empty signature. The token this build issues unsigned
 * carries `typ` and is not that shape. */
bool femu_bearer_is_sdk_mock_token(femu_slice_t token, femu_arena_t *arena);

/* The claims of a decoded token (`validate_token_claims`): issuer, audience, tenant
 * (`femu_auth_view_tenant_claim_admitted`, which also judges a tenant's session epoch), the project's session epoch
 * for a token of no tenant, expiry, issue and sign-in times, subject. */
femu_bearer_verdict_t femu_bearer_check_claims(const femu_services_t *svc,
                                               const femu_bearer_policy_t *policy,
                                               femu_arena_t *arena,
                                               femu_bearer_result_t *io);

/* `femu_bearer_decode`, then `femu_bearer_check_claims`. */
femu_bearer_verdict_t femu_bearer_verify(const femu_services_t *svc,
                                         femu_slice_t token,
                                         const femu_bearer_policy_t *policy,
                                         femu_arena_t *arena,
                                         femu_bearer_result_t *out);

/* Which Auth store Cloud Storage judges a decoded token against (`storage.rs` `principal_or_message`, the routing
 * before the claims are read): a token that names a tenant (any string, the empty one included) must name one that
 * exists now, or it is `FEMU_BEARER_TENANT` (`unknown tenant`); a deleted tenant's token is refused here, where
 * Firestore still honours it. With `foreign_audience` (the emulator profile only; strict answered 403 before) a
 * tenant's token is `FEMU_BEARER_TENANT_PROJECT`. Without `own_project` the bucket belongs to another session's
 * project, whose tenants this build does not keep: every tenant is unknown there. */
femu_bearer_verdict_t femu_bearer_route_storage_tenant(const femu_services_t *svc,
                                                       bool foreign_audience,
                                                       bool own_project,
                                                       femu_arena_t *arena,
                                                       femu_bearer_result_t *io);

/* The account of a token whose claims stood (reference `verify_id_token_account`, which Cloud Storage runs and
 * Firestore does not): the subject must be an account of the store the token is judged against (the project's, or
 * the tenant's it names), and not a disabled one. Revoked refresh tokens do not refuse it (Storage honours such a
 * token). */
femu_bearer_verdict_t femu_bearer_check_account(const femu_services_t *svc, femu_arena_t *arena, femu_bearer_result_t *io);

/* Whether an unsigned strict session refuses `claims` for their tenant or their session epoch (jwt.rs
 * `validate_token_claims`, `WrongTenant` and `WrongSessionEpoch`): a project token must carry the epoch the session
 * is in, which a reset and a restore replace; a tenant's token must name a tenant that exists or was deleted in this
 * run, and that tenant's epoch. Always `false` for the emulator profile and for a session that signs (its key is
 * retired instead). */
bool femu_bearer_unsigned_claims_refused(const femu_services_t *svc, const femu_json_val_t *claims, femu_arena_t *arena);

/* The reference's text for a refusal (`JwtError`'s `Display`), in the arena; a value the token carried is quoted only
 * when it is plain printable ASCII, and a refusal without one is `malformed token`. Never contains the token. */
femu_slice_t femu_bearer_refusal_text(const femu_bearer_result_t *result, femu_arena_t *arena);

/* --- JWKS --- */

/* Whether `path` (without its query) is one of the two places the session's JWKS is served. */
bool femu_bearer_is_jwks_path(femu_slice_t path);

/* Answers a request to a JWKS path: `GET` is `{"keys":[...]}` with the session key's public half (no key for a
 * session that does not sign), any other method 405. `false` when `req` is to another path (nothing written). Only
 * the modulus and the public exponent leave the key. */
bool femu_bearer_serve_jwks(femu_services_t *svc,
                            const femu_http1_req_t *req,
                            femu_arena_t *arena,
                            uint16_t *out_status,
                            const char **out_reason,
                            const char **out_content_type,
                            femu_slice_t *out_body);

#endif
