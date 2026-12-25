#include "femu_bearer.h"
#include "femu_auth_keys.h"

#include "femu_auth_view.h"
#include "femu_services_internal.h"
#include "femu_session_scope.h"
#include "femu_auth_token_scan.h"
#include "femu_bearer_scan.h"
#include "femu_authcfg_bearer_rules.h"
#include "femu_authcfg_bearer_result.h"

_Static_assert(FEMU_BEARER_OK == 0 && FEMU_BEARER_MALFORMED == 1 && FEMU_BEARER_TENANT == 7 && FEMU_BEARER_EXPIRED == 8 &&
                   FEMU_BEARER_UNKNOWN_USER == 9 && FEMU_BEARER_USER_DISABLED == 10 && FEMU_BEARER_TENANT_PROJECT == 11,
               "the verdicts femu_bearer_scan.h returns");
_Static_assert(FEMU_AUTH_VIEW_ACCOUNT_UNREADABLE == 0 && FEMU_AUTH_VIEW_ACCOUNT_UNKNOWN == 1 && FEMU_AUTH_VIEW_ACCOUNT_DISABLED == 2 &&
                   FEMU_AUTH_VIEW_ACCOUNT_ACTIVE == 3,
               "the account views femu_bearer_account_verdict reads");

_Static_assert(FEMU_BEARER_ALGORITHM == 2 && FEMU_BEARER_KEY_ID == 3 && FEMU_BEARER_SIGNATURE == 4 &&
                   FEMU_BEARER_SESSION_EPOCH == 13, "the bearer header and refusal codes");

/* See `femu_bearer.h`. The private half of the session key is read here only through
 * `femu_rsa2048_public_modulus`; nothing in this file logs, formats or answers a token or key material. Auth's state
 * (tenants and accounts) is read through `femu_auth_view.h` alone. */

/* A token longer than this names nobody (Cloud Storage's existing bound on a credential). */
#define FEMU_BEARER_MAX_TOKEN_BYTES 8192U

static const char kBearerIssuerPrefix[] = "https://securetoken.google.com/";

bool femu_bearer_session_signs(const femu_services_t *svc) {
  return svc->profile.id_token_signing_session_rsa;
}

/* A base64url segment that decodes to a JSON object. */
static bool bearer_json_segment(femu_slice_t b64, femu_arena_t *arena, femu_json_val_t *out) {
  femu_slice_t raw = {0};
  return femu_base64url_decode_ex(b64, false, arena, &raw) == FEMU_CRYPTO_OK &&
         femu_json_parse(raw, arena, out) == FEMU_JSON_OK && out->kind == FEMU_JSON_OBJECT;
}

/* A string member of `obj` (`NULL` when absent or not a string). */
static const femu_json_val_t *bearer_string(const femu_json_val_t *obj, const char *name) {
  const femu_json_val_t *v = femu_json_object_get(obj, femu_slice_from_cstr(name));
  return v != NULL && v->kind == FEMU_JSON_STRING ? v : NULL;
}

/* The three segments of a token and its header's `alg`. */
typedef struct {
  femu_slice_t header_b64;
  femu_slice_t payload_b64;
  femu_slice_t signature_b64;
  femu_slice_t signing_input; /* the first two segments and the dot between them */
  femu_json_val_t header;
  femu_slice_t alg;
} bearer_parts_t;

/* Splits `token` and reads its header (`decode_token` up to the algorithm): exactly three segments, a header that is
 * base64url of a JSON object, and a string `alg`. */
static bool bearer_split(femu_slice_t token, femu_arena_t *arena, bearer_parts_t *out) {
  if (token.len > FEMU_BEARER_MAX_TOKEN_BYTES) return false;
  size_t d1, d2;
  if (!femu_auth_jwt_dots(token.ptr, token.len, &d1, &d2)) return false;
  out->header_b64 = femu_slice_from_bytes(token.ptr, d1);
  out->payload_b64 = femu_slice_from_bytes(token.ptr + d1 + 1U, d2 - d1 - 1U);
  out->signature_b64 = femu_slice_from_bytes(token.ptr + d2 + 1U, token.len - d2 - 1U);
  out->signing_input = femu_slice_from_bytes(token.ptr, d2);
  if (!bearer_json_segment(out->header_b64, arena, &out->header)) return false;
  const femu_json_val_t *alg = bearer_string(&out->header, "alg");
  if (alg == NULL) return false;
  out->alg = alg->u.str_val;
  return true;
}

femu_bearer_verdict_t femu_bearer_decode(const femu_services_t *svc,
                                         femu_slice_t token,
                                         femu_arena_t *arena,
                                         femu_bearer_result_t *out) {
  memset(out, 0, sizeof(*out));
  bearer_parts_t parts;
  if (!bearer_split(token, arena, &parts)) return bearer_refuse(&out->verdict, FEMU_BEARER_MALFORMED);
  if (!femu_auth_text_is(parts.alg.ptr, parts.alg.len, (const uint8_t *)"RS256", 5U)) {
    out->actual = parts.alg;
    return bearer_refuse(&out->verdict, FEMU_BEARER_ALGORITHM);
  }
  const femu_json_val_t *kid = bearer_string(&parts.header, "kid");
  if (!svc->auth_session_key_ready || kid == NULL ||
      !femu_auth_text_is(kid->u.str_val.ptr, kid->u.str_val.len, (const uint8_t *)svc->auth_session_kid,
                         strlen(svc->auth_session_kid))) {
    return bearer_refuse(&out->verdict, FEMU_BEARER_KEY_ID);
  }
  femu_slice_t signature;
  if (femu_base64url_decode_ex(parts.signature_b64, false, arena, &signature) != FEMU_CRYPTO_OK) {
    return bearer_refuse(&out->verdict, FEMU_BEARER_MALFORMED);
  }
  uint8_t n_be[FEMU_RSA2048_BYTES];
  femu_rsa2048_public_modulus(&svc->auth_session_key, n_be);
  if (signature.len == 0U || !femu_rsa2048_verify_pkcs1_sha256(n_be, parts.signing_input, signature)) {
    return bearer_refuse(&out->verdict, FEMU_BEARER_SIGNATURE);
  }
  return bearer_take_payload(bearer_json_segment(parts.payload_b64, arena, &out->claims), &out->decoded, &out->verdict);
}

femu_bearer_verdict_t femu_bearer_decode_unsigned(femu_slice_t token, femu_arena_t *arena, femu_bearer_result_t *out) {
  memset(out, 0, sizeof(*out));
  bearer_parts_t parts;
  if (!bearer_split(token, arena, &parts)) return bearer_refuse(&out->verdict, FEMU_BEARER_MALFORMED);
  bool none = femu_auth_text_is(parts.alg.ptr, parts.alg.len, (const uint8_t *)"none", 4U);
  uint32_t verdict = femu_bearer_unsigned_header(none, parts.signature_b64.len);
  if (verdict == FEMU_BEARER_ALGORITHM) out->actual = parts.alg;
  if (verdict != FEMU_BEARER_OK) return bearer_refuse(&out->verdict, (femu_bearer_verdict_t)verdict);
  return bearer_take_payload(bearer_json_segment(parts.payload_b64, arena, &out->claims), &out->decoded, &out->verdict);
}

bool femu_bearer_is_sdk_mock_token(femu_slice_t token, femu_arena_t *arena) {
  static const char kSdkMockHeader[] = "{\"alg\":\"none\",\"type\":\"JWT\"}";
  bearer_parts_t parts;
  femu_slice_t raw;
  return bearer_split(token, arena, &parts) && parts.signature_b64.len == 0U &&
         femu_base64url_decode_ex(parts.header_b64, false, arena, &raw) == FEMU_CRYPTO_OK &&
         femu_auth_text_is(raw.ptr, raw.len, (const uint8_t *)kSdkMockHeader, sizeof(kSdkMockHeader) - 1U);
}

bool femu_bearer_names_other_project(const femu_services_t *svc, femu_slice_t token, femu_slice_t project, femu_arena_t *arena) {
  femu_bearer_result_t decoded;
  femu_bearer_verdict_t verdict = femu_bearer_session_signs(svc) ? femu_bearer_decode(svc, token, arena, &decoded)
                                                                 : femu_bearer_decode_unsigned(token, arena, &decoded);
  if (verdict != FEMU_BEARER_OK) return false;
  const femu_json_val_t *aud = bearer_string(&decoded.claims, "aud");
  return aud != NULL && aud->u.str_val.len > 0U &&
         !femu_auth_text_is(aud->u.str_val.ptr, aud->u.str_val.len, project.ptr, project.len);
}

/* The `firebase.tenant` claim when it is a string (`NULL` when absent or of another kind). */
static const femu_json_val_t *bearer_tenant_claim(const femu_json_val_t *claims) {
  const femu_json_val_t *fb = femu_json_object_get(claims, femu_slice_from_cstr("firebase"));
  /* femu_json_object_get rejects a missing or non-object parent. */
  return bearer_string(fb, "tenant");
}

/* `exp`, `iat` and `auth_time`. The strict profile needs all three as whole numbers, the last two not in the
 * future. Otherwise an absent `exp` never expires and a numeric one is compared; an `exp` of another kind is
 * refused here (the reference reads it through JavaScript's `Number`, which this build does not reproduce). */
static femu_bearer_verdict_t bearer_check_expiry(const femu_json_val_t *claims, const femu_bearer_policy_t *policy) {
  const femu_json_val_t *v = femu_json_object_get(claims, femu_slice_from_cstr("exp"));
  bool is_int = v != NULL && v->kind == FEMU_JSON_INT64;
  bool is_double = v != NULL && v->kind == FEMU_JSON_DOUBLE;
  bool expired = is_int ? femu_bearer_expired_at(v->u.int64_val, policy->expiry_leeway_secs, policy->now_secs)
                        : is_double && (double)policy->now_secs >= v->u.double_val + (double)policy->expiry_leeway_secs;
  return (femu_bearer_verdict_t)femu_bearer_expiry_verdict(policy->strict_times, v != NULL, is_int, is_double, expired);
}

/* A whole-number time claim that is not in the future. */
static bool bearer_past_time(const femu_json_val_t *claims, const char *name, int64_t now) {
  const femu_json_val_t *v = femu_json_object_get(claims, femu_slice_from_cstr(name));
  bool whole = v != NULL && v->kind == FEMU_JSON_INT64;
  return femu_bearer_time_valid(whole, whole ? v->u.int64_val : 0, now);
}

femu_bearer_verdict_t femu_bearer_check_claims(const femu_services_t *svc,
                                               const femu_bearer_policy_t *policy,
                                               femu_arena_t *arena,
                                               femu_bearer_result_t *io) {
  if (!io->decoded) return bearer_refuse(&io->verdict, FEMU_BEARER_MALFORMED);
  const femu_json_val_t *claims = &io->claims;
  size_t prefix_len = sizeof(kBearerIssuerPrefix) - 1U;
  const femu_json_val_t *iss = bearer_string(claims, "iss");
  if (iss == NULL) return bearer_refuse(&io->verdict, FEMU_BEARER_MALFORMED);
  femu_slice_t issuer = iss->u.str_val;
  if (!femu_bearer_issuer_ok(issuer.ptr, issuer.len, (const uint8_t *)kBearerIssuerPrefix, prefix_len, policy->project.ptr,
                             policy->project.len)) {
    io->actual = issuer;
    io->expected = policy->project;
    return bearer_refuse(&io->verdict, FEMU_BEARER_ISSUER);
  }
  const femu_json_val_t *aud = bearer_string(claims, "aud");
  if (aud == NULL) return bearer_refuse(&io->verdict, FEMU_BEARER_MALFORMED);
  if (!femu_auth_text_is(aud->u.str_val.ptr, aud->u.str_val.len, policy->project.ptr, policy->project.len)) {
    io->actual = aud->u.str_val;
    io->expected = policy->project;
    return bearer_refuse(&io->verdict, FEMU_BEARER_AUDIENCE);
  }
  const femu_json_val_t *tenant = bearer_tenant_claim(claims);
  if (!femu_auth_view_tenant_claim_admitted(svc, claims, arena)) {
    if (tenant != NULL) io->actual = tenant->u.str_val;
    return bearer_refuse(&io->verdict, FEMU_BEARER_TENANT);
  }
  /* A named session's current lifecycle epoch, after the tenant and before the expiry (jwt.rs 1418-1430). */
  if (!femu_session_epoch_admits(svc, policy->project, claims)) return bearer_refuse(&io->verdict, FEMU_BEARER_SESSION_EPOCH);
  femu_bearer_verdict_t expiry = bearer_check_expiry(claims, policy);
  if (expiry != FEMU_BEARER_OK) return bearer_refuse(&io->verdict, expiry);
  if (policy->strict_times && !bearer_past_time(claims, "iat", policy->now_secs)) {
    return bearer_refuse(&io->verdict, FEMU_BEARER_MALFORMED);
  }
  if (bearer_string(claims, "sub") == NULL) return bearer_refuse(&io->verdict, FEMU_BEARER_MALFORMED);
  if (policy->strict_times && !bearer_past_time(claims, "auth_time", policy->now_secs)) {
    return bearer_refuse(&io->verdict, FEMU_BEARER_MALFORMED);
  }
  io->verdict = FEMU_BEARER_OK;
  return FEMU_BEARER_OK;
}

femu_bearer_verdict_t femu_bearer_verify(const femu_services_t *svc,
                                         femu_slice_t token,
                                         const femu_bearer_policy_t *policy,
                                         femu_arena_t *arena,
                                         femu_bearer_result_t *out) {
  if (femu_bearer_decode(svc, token, arena, out) != FEMU_BEARER_OK) return out->verdict;
  return femu_bearer_check_claims(svc, policy, arena, out);
}

femu_bearer_verdict_t femu_bearer_route_storage_tenant(const femu_services_t *svc,
                                                       bool foreign_audience,
                                                       bool owner_has_store,
                                                       femu_arena_t *arena,
                                                       femu_bearer_result_t *io) {
  if (!io->decoded) return bearer_refuse(&io->verdict, FEMU_BEARER_MALFORMED);
  const femu_json_val_t *tenant = bearer_tenant_claim(&io->claims);
  /* The tenant is looked up only where the answer depends on it. */
  bool live = tenant != NULL && !foreign_audience && owner_has_store &&
              femu_auth_view_tenant(svc, tenant->u.str_val, arena) == FEMU_AUTH_VIEW_TENANT_LIVE;
  uint32_t verdict = femu_bearer_tenant_route(tenant != NULL, foreign_audience, owner_has_store, live);
  if (verdict == FEMU_BEARER_TENANT) {
    io->actual = tenant->u.str_val;
    io->tenant_named = true;
  }
  if (verdict != FEMU_BEARER_OK) return bearer_refuse(&io->verdict, (femu_bearer_verdict_t)verdict);
  return FEMU_BEARER_OK;
}

femu_bearer_verdict_t femu_bearer_check_account(const femu_services_t *svc, femu_arena_t *arena, femu_bearer_result_t *io) {
  if (!io->decoded) return bearer_refuse(&io->verdict, FEMU_BEARER_MALFORMED);
  if (io->verdict != FEMU_BEARER_OK) return io->verdict;
  const femu_json_val_t *tenant = bearer_tenant_claim(&io->claims);
  const femu_json_val_t *sub = bearer_string(&io->claims, "sub");
  if (sub == NULL) return bearer_refuse(&io->verdict, FEMU_BEARER_MALFORMED);
  femu_slice_t of_tenant = tenant != NULL ? tenant->u.str_val : femu_slice_from_bytes(NULL, 0U);
  const int64_t *auth_time = NULL;
  if (io->cross_project) {
    const femu_json_val_t *time = femu_json_object_get(&io->claims, femu_slice_from_cstr("auth_time"));
    if (!sub->u.str_val.len || !time || time->kind != FEMU_JSON_INT64) return bearer_refuse(&io->verdict, FEMU_BEARER_MALFORMED);
    auth_time = &time->u.int64_val;
  }
  uint32_t verdict = femu_bearer_account_verdict((uint32_t)femu_auth_view_account(svc, of_tenant, sub->u.str_val, auth_time, arena));
  if (verdict != FEMU_BEARER_OK) return bearer_refuse(&io->verdict, (femu_bearer_verdict_t)verdict);
  return FEMU_BEARER_OK;
}

bool femu_bearer_unsigned_claims_refused(const femu_services_t *svc, femu_slice_t project, const femu_json_val_t *claims,
                                         femu_arena_t *arena) {
  bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  bool signs = strict && femu_bearer_session_signs(svc);
  if (!femu_bearer_scope_required(strict, signs, claims != NULL)) return false;
  if (claims->kind != FEMU_JSON_OBJECT) return false;
  return !femu_auth_view_tenant_claim_admitted(svc, claims, arena) || !femu_session_epoch_admits(svc, project, claims);
}

/* `head`, `a`, `mid`, `b` and `tail` joined in the arena. */
static femu_slice_t bearer_join(femu_arena_t *arena, const char *head, femu_slice_t a, const char *mid, femu_slice_t b,
                                const char *tail) {
  femu_sbuf_t sb;
  size_t cap = femu_bearer_message_capacity(a.len, b.len, SIZE_MAX);
  if (cap == 0U) return femu_slice_from_cstr("malformed token");
  femu_sbuf_init(&sb, arena, cap);
  (void)femu_sbuf_puts(&sb, head);
  (void)femu_sbuf_put(&sb, a.ptr, a.len);
  (void)femu_sbuf_puts(&sb, mid);
  (void)femu_sbuf_put(&sb, b.ptr, b.len);
  (void)femu_sbuf_puts(&sb, tail);
  femu_slice_t out = {0};
  if (!femu_sbuf_finish_arena(&sb, &out)) return femu_slice_from_cstr("malformed token");
  return out;
}

femu_slice_t femu_bearer_refusal_text(const femu_bearer_result_t *result, femu_arena_t *arena) {
  const char *fixed = femu_bearer_fixed_refusal((uint32_t)result->verdict);
  if (fixed != NULL) return femu_slice_from_cstr(fixed);
  femu_slice_t none = femu_slice_from_cstr("");
  femu_slice_t issuer_prefix = femu_slice_from_cstr(kBearerIssuerPrefix);
  switch (result->verdict) {
    case FEMU_BEARER_ALGORITHM:
      if (femu_bearer_plain(result->actual.ptr, result->actual.len)) return bearer_join(arena, "unsupported token algorithm ", result->actual, "", none, "");
      break;
    case FEMU_BEARER_ISSUER:
      if (femu_bearer_plain(result->actual.ptr, result->actual.len) && femu_bearer_plain(result->expected.ptr, result->expected.len)) {
        femu_slice_t expected = bearer_join(arena, "", issuer_prefix, "", result->expected, "");
        return bearer_join(arena, "issuer ", result->actual, " != ", expected, "");
      }
      break;
    case FEMU_BEARER_AUDIENCE:
      if (femu_bearer_plain(result->actual.ptr, result->actual.len) && femu_bearer_plain(result->expected.ptr, result->expected.len)) {
        return bearer_join(arena, "audience ", result->actual, " != ", result->expected, "");
      }
      break;
    case FEMU_BEARER_TENANT:
      if (femu_bearer_plain(result->actual.ptr, result->actual.len) || (result->tenant_named && result->actual.len == 0U)) {
        return bearer_join(arena, "unknown tenant \"", result->actual, "\"", none, "");
      }
      break;
    case FEMU_BEARER_NO_STORE:
      if (femu_bearer_plain(result->actual.ptr, result->actual.len)) return bearer_join(arena, "no Auth store for project \"", result->actual, "\"", none, "");
      break;
    case FEMU_BEARER_OK:
    case FEMU_BEARER_MALFORMED:
    default: break;
  }
  return femu_slice_from_cstr("malformed token");
}

/* --- JWKS --- */

bool femu_bearer_is_jwks_path(femu_slice_t path) {
  static const char kJwks[] = "/.well-known/jwks.json";
  static const char kGoogle[] = "/www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";
  return femu_auth_text_is(path.ptr, path.len, (const uint8_t *)kJwks, sizeof(kJwks) - 1U) ||
         femu_auth_text_is(path.ptr, path.len, (const uint8_t *)kGoogle, sizeof(kGoogle) - 1U);
}

bool femu_bearer_serve_jwks(femu_services_t *svc,
                            const femu_http1_req_t *req,
                            femu_arena_t *arena,
                            uint16_t *out_status,
                            const char **out_reason,
                            const char **out_content_type,
                            femu_slice_t *out_body) {
  bool cert = femu_slice_eq(req->path_raw, femu_slice_from_cstr(FEMU_AUTH_CERT_PATH)) ||
              (femu_bearer_session_signs(svc) && femu_slice_eq(req->path_raw, femu_slice_from_cstr(FEMU_AUTH_SESSION_CERT_PATH)));
  bool shared = femu_slice_eq(req->path_raw, femu_slice_from_cstr("/v1/jwks"));
  if (!cert && !shared && !femu_bearer_is_jwks_path(req->path_raw)) return false;
  if (!femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"GET", 3U)) {
    return femu_auth_view_reply_identity_error(arena, 405U, "Method Not Allowed", "METHOD_NOT_ALLOWED", out_status, out_reason,
                                     out_content_type, out_body);
  }
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  if (!femu_bearer_session_signs(svc)) {
    /* An unsigned session has no key (reference: `store.signer()` is `None`). */
    *out_body = femu_slice_from_cstr(cert ? "{}" : "{\"keys\":[]}");
    return true;
  }
  /* The key is drawn on first use; a client may ask for it before any token exists. */
  uint8_t n_be[FEMU_RSA2048_BYTES];
  femu_slice_t n_b64;
  if (!femu_auth_view_session_key_ensure(svc)) {
    return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
  }
  femu_rsa2048_public_modulus(&svc->auth_session_key, n_be);
  if (cert) {
    /* Fixed-width DER for a 2048-bit modulus (positive INTEGER with a leading zero).
     * Use the same certificate across virtual clock changes, from 1950 through 9999. */
#define AUTH_SHA256_RSA "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x05\x00"
#define AUTH_NAME "\x30\x12\x31\x10\x30\x0e\x06\x03\x55\x04\x03\x0c\x07" "fireemu"
    static const uint8_t prefix[] =
        "\x30\x82\x02\x9f" /* Certificate */
        "\x30\x82\x01\x87\xa0\x03\x02\x01\x02\x02\x01\x01" /* TBSCertificate, v3, serial 1 */
        AUTH_SHA256_RSA AUTH_NAME
        "\x30\x20\x17\x0d" "500101000000Z" "\x18\x0f" "99991231235959Z"
        AUTH_NAME
        "\x30\x82\x01\x22\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00"
        "\x03\x82\x01\x0f\x00\x30\x82\x01\x0a\x02\x82\x01\x01\x00";
    static const uint8_t exponent[] = {2, 3, 1, 0, 1};
    static const uint8_t algorithm[] = AUTH_SHA256_RSA "\x03\x82\x01\x01\x00";
#undef AUTH_SHA256_RSA
#undef AUTH_NAME
    enum { modulus = sizeof(prefix)-1, exp_at = modulus + FEMU_RSA2048_BYTES,
           tbs_end = exp_at + sizeof(exponent), sig_at = tbs_end + sizeof(algorithm)-1 };
    uint8_t der[sig_at + FEMU_RSA2048_BYTES];
    _Static_assert(tbs_end == 8 + 0x187 && sizeof(der) == 4 + 0x29f, "DER sequence lengths");
    memcpy(der, prefix, modulus);
    memcpy(der + modulus, n_be, sizeof(n_be));
    memcpy(der + exp_at, exponent, sizeof(exponent));
    memcpy(der + tbs_end, algorithm, sizeof(algorithm)-1);
    femu_slice_t pem;
    if (!femu_rsa2048_sign_pkcs1_sha256(&svc->auth_session_key, femu_slice_from_bytes(der + 4, tbs_end - 4), der + sig_at) ||
        femu_base64_std_encode(femu_slice_from_bytes(der, sizeof(der)), arena, &pem) != FEMU_CRYPTO_OK)
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    femu_sbuf_t map;
    femu_sbuf_init(&map, arena, pem.len + 192U);
    femu_sbuf_puts(&map, "{\"");
    femu_sbuf_puts(&map, svc->auth_session_kid);
    femu_sbuf_puts(&map, "\":\"-----BEGIN CERTIFICATE-----\\n");
    for (size_t i = 0; i < pem.len; i += 64U) {
      femu_sbuf_put(&map, pem.ptr + i, femu_auth_pem_line(pem.len - i));
      femu_sbuf_puts(&map, "\\n");
    }
    femu_sbuf_puts(&map, "-----END CERTIFICATE-----\\n\"}");
    if (!femu_sbuf_finish_arena(&map, out_body))
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    return true;
  }
  if (femu_base64url_encode(femu_slice_from_bytes(n_be, sizeof(n_be)), arena, &n_b64) != FEMU_CRYPTO_OK) {
    return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
  }
  /* `serde_json` writes the members in key order; the exponent is always 65537 (`AQAB`). */
  femu_sbuf_t sb;
  femu_sbuf_init(&sb, arena, 128U + n_b64.len);
  (void)femu_sbuf_puts(&sb, "{\"keys\":[{\"alg\":\"RS256\",\"e\":\"AQAB\",\"kid\":\"");
  (void)femu_sbuf_puts(&sb, svc->auth_session_kid);
  (void)femu_sbuf_puts(&sb, "\",\"kty\":\"RSA\",\"n\":\"");
  (void)femu_sbuf_put(&sb, n_b64.ptr, n_b64.len);
  (void)femu_sbuf_puts(&sb, "\",\"use\":\"sig\"}]}");
  if (!femu_sbuf_finish_arena(&sb, out_body)) {
    return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
  }
  return true;
}
