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
  FEMU_BEARER_UNKNOWN_USER, /* `femu_bearer_check_account`: the subject is no account of the project */
  FEMU_BEARER_USER_DISABLED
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
} femu_bearer_result_t;

/* Whether the session signs its tokens: then only a token it signed names a caller, on every surface. */
bool femu_bearer_session_signs(const femu_services_t *svc);

/* The header and the signature: RS256, the session `kid`, a non-empty signature the session key made, and a payload
 * that is a JSON object. A session whose key is not drawn yet has issued no token and takes none. */
femu_bearer_verdict_t femu_bearer_decode(const femu_services_t *svc,
                                         femu_slice_t token,
                                         femu_arena_t *arena,
                                         femu_bearer_result_t *out);

/* The claims of a decoded token: issuer, audience, tenant (`femu_auth_token_tenant_admitted`), expiry, issue and
 * sign-in times, subject. */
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

/* The account of a token whose claims stood (reference `verify_id_token_account`, which Cloud Storage runs and
 * Firestore does not): the subject must be an account of the project, and not a disabled one. Revoked refresh tokens
 * do not refuse it (Storage honours such a token). A token of a tenant is not judged here: the tenant's accounts are
 * reachable only inside an Auth request. */
femu_bearer_verdict_t femu_bearer_check_account(const femu_services_t *svc, femu_arena_t *arena, femu_bearer_result_t *io);

/* Whether an unsigned strict session refuses `claims` for their session epoch (jwt.rs `validate_token_claims`,
 * `WrongSessionEpoch`): a project token must carry the epoch the session is in, which a reset and a restore replace.
 * Always `false` for the emulator profile, for a session that signs (its key is retired instead) and for a token of
 * a tenant (the tenant's epoch is Auth's to judge). */
bool femu_bearer_unsigned_epoch_refused(const femu_services_t *svc, const femu_json_val_t *claims);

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
