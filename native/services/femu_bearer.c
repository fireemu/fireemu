#include "femu_bearer.h"

#include "femu_auth_internal.h"

/* See `femu_bearer.h`. The private half of the session key is read here only through
 * `femu_rsa2048_public_modulus`; nothing in this file logs, formats or answers a token or key material. */

/* A token longer than this names nobody (Cloud Storage's existing bound on a credential). */
#define FEMU_BEARER_MAX_TOKEN_BYTES 8192U

static const char kBearerIssuerPrefix[] = "https://securetoken.google.com/";

bool femu_bearer_session_signs(const femu_services_t *svc) {
  return svc->profile.id_token_signing_session_rsa;
}

/* A base64url segment that decodes to a JSON object. */
static bool bearer_json_segment(femu_slice_t b64, femu_arena_t *arena, femu_json_val_t *out) {
  femu_slice_t raw;
  return femu_base64url_decode_ex(b64, false, arena, &raw) == FEMU_CRYPTO_OK &&
         femu_json_parse(raw, arena, out) == FEMU_JSON_OK && out->kind == FEMU_JSON_OBJECT;
}

/* A string member of `obj` (`NULL` when absent or not a string). */
static const femu_json_val_t *bearer_string(const femu_json_val_t *obj, const char *name) {
  const femu_json_val_t *v = femu_json_object_get(obj, femu_slice_from_cstr(name));
  return v != NULL && v->kind == FEMU_JSON_STRING ? v : NULL;
}

static femu_bearer_verdict_t bearer_refuse(femu_bearer_result_t *out, femu_bearer_verdict_t verdict) {
  out->verdict = verdict;
  return verdict;
}

femu_bearer_verdict_t femu_bearer_decode(const femu_services_t *svc,
                                         femu_slice_t token,
                                         femu_arena_t *arena,
                                         femu_bearer_result_t *out) {
  memset(out, 0, sizeof(*out));
  if (token.len > FEMU_BEARER_MAX_TOKEN_BYTES) return bearer_refuse(out, FEMU_BEARER_MALFORMED);
  size_t dot[2] = {0U, 0U}, dots = 0U;
  for (size_t i = 0U; i < token.len; i++) {
    if (token.ptr[i] != '.') continue;
    if (dots < 2U) dot[dots] = i;
    dots++;
  }
  if (dots != 2U) return bearer_refuse(out, FEMU_BEARER_MALFORMED);
  femu_json_val_t header;
  if (!bearer_json_segment(femu_slice_from_bytes(token.ptr, dot[0]), arena, &header)) {
    return bearer_refuse(out, FEMU_BEARER_MALFORMED);
  }
  const femu_json_val_t *alg = bearer_string(&header, "alg");
  if (alg == NULL) return bearer_refuse(out, FEMU_BEARER_MALFORMED);
  if (!femu_slice_eq(alg->u.str_val, femu_slice_from_cstr("RS256"))) {
    out->actual = alg->u.str_val;
    return bearer_refuse(out, FEMU_BEARER_ALGORITHM);
  }
  const femu_json_val_t *kid = bearer_string(&header, "kid");
  if (!svc->auth_session_key_ready || kid == NULL ||
      !femu_slice_eq(kid->u.str_val, femu_slice_from_cstr(svc->auth_session_kid))) {
    return bearer_refuse(out, FEMU_BEARER_KEY_ID);
  }
  femu_slice_t signature;
  if (femu_base64url_decode_ex(femu_slice_from_bytes(token.ptr + dot[1] + 1U, token.len - dot[1] - 1U), false, arena,
                               &signature) != FEMU_CRYPTO_OK) {
    return bearer_refuse(out, FEMU_BEARER_MALFORMED);
  }
  uint8_t n_be[FEMU_RSA2048_BYTES];
  femu_rsa2048_public_modulus(&svc->auth_session_key, n_be);
  if (signature.len == 0U ||
      !femu_rsa2048_verify_pkcs1_sha256(n_be, femu_slice_from_bytes(token.ptr, dot[1]), signature)) {
    return bearer_refuse(out, FEMU_BEARER_SIGNATURE);
  }
  if (!bearer_json_segment(femu_slice_from_bytes(token.ptr + dot[0] + 1U, dot[1] - dot[0] - 1U), arena, &out->claims)) {
    return bearer_refuse(out, FEMU_BEARER_MALFORMED);
  }
  out->decoded = true;
  return FEMU_BEARER_OK;
}

/* A whole-number claim (`JsonValue::as_i64`). */
static bool bearer_claim_i64(const femu_json_val_t *claims, const char *name, int64_t *out) {
  const femu_json_val_t *v = femu_json_object_get(claims, femu_slice_from_cstr(name));
  if (v == NULL || v->kind != FEMU_JSON_INT64) return false;
  *out = v->u.int64_val;
  return true;
}

/* Whether `now` has reached `exp + leeway` (saturating, as the reference adds). */
static bool bearer_expired_at(int64_t exp, int64_t leeway, int64_t now) {
  int64_t limit = exp > INT64_MAX - leeway ? INT64_MAX : exp + leeway;
  return now >= limit;
}

/* `exp`, `iat` and `auth_time`. The strict profile needs all three as whole numbers, the last two not in the
 * future. Otherwise an absent `exp` never expires and a numeric one is compared; an `exp` of another kind is
 * refused here (the reference reads it through JavaScript's `Number`, which this build does not reproduce). */
static femu_bearer_verdict_t bearer_check_expiry(const femu_json_val_t *claims, const femu_bearer_policy_t *policy) {
  int64_t exp = 0;
  if (policy->strict_times) {
    if (!bearer_claim_i64(claims, "exp", &exp)) return FEMU_BEARER_MALFORMED;
    return bearer_expired_at(exp, policy->expiry_leeway_secs, policy->now_secs) ? FEMU_BEARER_EXPIRED : FEMU_BEARER_OK;
  }
  const femu_json_val_t *v = femu_json_object_get(claims, femu_slice_from_cstr("exp"));
  if (v == NULL) return FEMU_BEARER_OK;
  if (v->kind == FEMU_JSON_INT64) {
    return bearer_expired_at(v->u.int64_val, policy->expiry_leeway_secs, policy->now_secs) ? FEMU_BEARER_EXPIRED
                                                                                           : FEMU_BEARER_OK;
  }
  if (v->kind != FEMU_JSON_DOUBLE) return FEMU_BEARER_MALFORMED;
  return (double)policy->now_secs >= v->u.double_val + (double)policy->expiry_leeway_secs ? FEMU_BEARER_EXPIRED
                                                                                          : FEMU_BEARER_OK;
}

/* A whole-number time claim that is not in the future. */
static bool bearer_past_time(const femu_json_val_t *claims, const char *name, int64_t now) {
  int64_t at = 0;
  return bearer_claim_i64(claims, name, &at) && at <= now;
}

femu_bearer_verdict_t femu_bearer_check_claims(const femu_services_t *svc,
                                               const femu_bearer_policy_t *policy,
                                               femu_arena_t *arena,
                                               femu_bearer_result_t *io) {
  if (!io->decoded) return bearer_refuse(io, FEMU_BEARER_MALFORMED);
  const femu_json_val_t *claims = &io->claims;
  size_t prefix_len = sizeof(kBearerIssuerPrefix) - 1U;
  const femu_json_val_t *iss = bearer_string(claims, "iss");
  if (iss == NULL) return bearer_refuse(io, FEMU_BEARER_MALFORMED);
  femu_slice_t issuer = iss->u.str_val;
  if (policy->project.len == 0U || issuer.len != prefix_len + policy->project.len ||
      memcmp(issuer.ptr, kBearerIssuerPrefix, prefix_len) != 0 ||
      memcmp(issuer.ptr + prefix_len, policy->project.ptr, policy->project.len) != 0) {
    io->actual = issuer;
    io->expected = policy->project;
    return bearer_refuse(io, FEMU_BEARER_ISSUER);
  }
  const femu_json_val_t *aud = bearer_string(claims, "aud");
  if (aud == NULL) return bearer_refuse(io, FEMU_BEARER_MALFORMED);
  if (!femu_slice_eq(aud->u.str_val, policy->project)) {
    io->actual = aud->u.str_val;
    io->expected = policy->project;
    return bearer_refuse(io, FEMU_BEARER_AUDIENCE);
  }
  if (!femu_auth_token_tenant_admitted(svc, claims, arena)) {
    const femu_json_val_t *fb = femu_json_object_get(claims, femu_slice_from_cstr("firebase"));
    const femu_json_val_t *tenant = fb != NULL && fb->kind == FEMU_JSON_OBJECT ? bearer_string(fb, "tenant") : NULL;
    if (tenant != NULL) io->actual = tenant->u.str_val;
    return bearer_refuse(io, FEMU_BEARER_TENANT);
  }
  femu_bearer_verdict_t expiry = bearer_check_expiry(claims, policy);
  if (expiry != FEMU_BEARER_OK) return bearer_refuse(io, expiry);
  if (policy->strict_times && !bearer_past_time(claims, "iat", policy->now_secs)) {
    return bearer_refuse(io, FEMU_BEARER_MALFORMED);
  }
  if (bearer_string(claims, "sub") == NULL) return bearer_refuse(io, FEMU_BEARER_MALFORMED);
  if (policy->strict_times && !bearer_past_time(claims, "auth_time", policy->now_secs)) {
    return bearer_refuse(io, FEMU_BEARER_MALFORMED);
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

femu_bearer_verdict_t femu_bearer_check_account(const femu_services_t *svc, femu_arena_t *arena, femu_bearer_result_t *io) {
  if (!io->decoded) return bearer_refuse(io, FEMU_BEARER_MALFORMED);
  if (io->verdict != FEMU_BEARER_OK) return io->verdict;
  const femu_json_val_t *fb = femu_json_object_get(&io->claims, femu_slice_from_cstr("firebase"));
  const femu_json_val_t *tenant = fb != NULL && fb->kind == FEMU_JSON_OBJECT ? bearer_string(fb, "tenant") : NULL;
  if (tenant != NULL && tenant->u.str_val.len > 0U) return FEMU_BEARER_OK;
  const femu_json_val_t *sub = bearer_string(&io->claims, "sub");
  bool found = false;
  auth_user_rec_t account;
  memset(&account, 0, sizeof(account));
  if (sub == NULL || !load_user_by_uid(&svc->auth_store, sub->u.str_val, arena, &found, &account, NULL)) {
    return bearer_refuse(io, FEMU_BEARER_MALFORMED);
  }
  if (!found) return bearer_refuse(io, FEMU_BEARER_UNKNOWN_USER);
  if (account.disabled) return bearer_refuse(io, FEMU_BEARER_USER_DISABLED);
  return FEMU_BEARER_OK;
}

bool femu_bearer_unsigned_epoch_refused(const femu_services_t *svc, const femu_json_val_t *claims) {
  if (svc->profile.kind != FEMU_PROFILE_STRICT || femu_bearer_session_signs(svc)) return false;
  if (claims == NULL || claims->kind != FEMU_JSON_OBJECT) return false;
  const femu_json_val_t *fb = femu_json_object_get(claims, femu_slice_from_cstr("firebase"));
  const femu_json_val_t *tenant = fb != NULL && fb->kind == FEMU_JSON_OBJECT ? bearer_string(fb, "tenant") : NULL;
  if (tenant != NULL && tenant->u.str_val.len > 0U) return false;
  return !auth_session_epoch_holds(svc, claims);
}

/* Whether a value the token carried may be quoted in a message: short, printable ASCII, no quote or backslash. */
static bool bearer_plain(femu_slice_t s) {
  if (s.len == 0U || s.len > 256U) return false;
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t ch = s.ptr[i];
    if (ch < 0x20U || ch > 0x7EU || ch == '"' || ch == '\\') return false;
  }
  return true;
}

/* `head`, `a`, `mid`, `b` and `tail` joined in the arena. */
static femu_slice_t bearer_join(femu_arena_t *arena, const char *head, femu_slice_t a, const char *mid, femu_slice_t b,
                                const char *tail) {
  femu_sbuf_t sb;
  femu_sbuf_init(&sb, arena, 64U + a.len + b.len);
  (void)femu_sbuf_puts(&sb, head);
  (void)femu_sbuf_put(&sb, a.ptr, a.len);
  (void)femu_sbuf_puts(&sb, mid);
  (void)femu_sbuf_put(&sb, b.ptr, b.len);
  (void)femu_sbuf_puts(&sb, tail);
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&sb, &out)) return femu_slice_from_cstr("malformed token");
  return out;
}

femu_slice_t femu_bearer_refusal_text(const femu_bearer_result_t *result, femu_arena_t *arena) {
  femu_slice_t none = femu_slice_from_cstr("");
  femu_slice_t issuer_prefix = femu_slice_from_cstr(kBearerIssuerPrefix);
  switch (result->verdict) {
    case FEMU_BEARER_ALGORITHM:
      if (bearer_plain(result->actual)) return bearer_join(arena, "unsupported token algorithm ", result->actual, "", none, "");
      break;
    case FEMU_BEARER_KEY_ID: return femu_slice_from_cstr("token kid does not name the session key");
    case FEMU_BEARER_SIGNATURE: return femu_slice_from_cstr("token signature does not verify");
    case FEMU_BEARER_ISSUER:
      if (bearer_plain(result->actual) && bearer_plain(result->expected)) {
        femu_slice_t expected = bearer_join(arena, "", issuer_prefix, "", result->expected, "");
        return bearer_join(arena, "issuer ", result->actual, " != ", expected, "");
      }
      break;
    case FEMU_BEARER_AUDIENCE:
      if (bearer_plain(result->actual) && bearer_plain(result->expected)) {
        return bearer_join(arena, "audience ", result->actual, " != ", result->expected, "");
      }
      break;
    case FEMU_BEARER_TENANT:
      if (bearer_plain(result->actual)) return bearer_join(arena, "unknown tenant \"", result->actual, "\"", none, "");
      break;
    case FEMU_BEARER_EXPIRED: return femu_slice_from_cstr("token expired");
    case FEMU_BEARER_UNKNOWN_USER: return femu_slice_from_cstr("token subject is not a known user");
    case FEMU_BEARER_USER_DISABLED: return femu_slice_from_cstr("user is disabled");
    case FEMU_BEARER_OK:
    case FEMU_BEARER_MALFORMED:
    default: break;
  }
  return femu_slice_from_cstr("malformed token");
}

/* --- JWKS --- */

bool femu_bearer_is_jwks_path(femu_slice_t path) {
  return femu_slice_eq(path, femu_slice_from_cstr("/.well-known/jwks.json")) ||
         femu_slice_eq(path, femu_slice_from_cstr("/www.googleapis.com/service_accounts/v1/jwk/"
                                                  "securetoken@system.gserviceaccount.com"));
}

bool femu_bearer_serve_jwks(femu_services_t *svc,
                            const femu_http1_req_t *req,
                            femu_arena_t *arena,
                            uint16_t *out_status,
                            const char **out_reason,
                            const char **out_content_type,
                            femu_slice_t *out_body) {
  if (!femu_bearer_is_jwks_path(req->path_raw)) return false;
  if (!femu_slice_eq(req->method, femu_slice_from_cstr("GET"))) {
    return auth_reply_identity_error(arena, 405U, "Method Not Allowed", "METHOD_NOT_ALLOWED", out_status, out_reason,
                                     out_content_type, out_body);
  }
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  if (!femu_bearer_session_signs(svc)) {
    /* An unsigned session has no key (reference: `store.signer()` is `None`). */
    *out_body = femu_slice_from_cstr("{\"keys\":[]}");
    return true;
  }
  /* The key is drawn on first use; a client may ask for it before any token exists. */
  uint8_t n_be[FEMU_RSA2048_BYTES];
  femu_slice_t n_b64;
  if (!auth_session_key_ensure(svc)) {
    return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
  }
  femu_rsa2048_public_modulus(&svc->auth_session_key, n_be);
  if (femu_base64url_encode(femu_slice_from_bytes(n_be, sizeof(n_be)), arena, &n_b64) != FEMU_CRYPTO_OK) {
    return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
  }
  /* `serde_json` writes the members in key order; the exponent is always 65537 (`AQAB`). */
  *out_body = bearer_join(arena, "{\"keys\":[{\"alg\":\"RS256\",\"e\":\"AQAB\",\"kid\":\"",
                          femu_slice_from_cstr(svc->auth_session_kid), "\",\"kty\":\"RSA\",\"n\":\"", n_b64,
                          "\",\"use\":\"sig\"}]}");
  if (out_body->len < n_b64.len) {
    return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
  }
  return true;
}
