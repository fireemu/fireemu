#include "femu_auth_internal.h"
#include "femu_session_scope.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The strict profile's verification of a signed OIDC ID token in `accounts:signInWithIdp` (AUTH-FEDERATION owner
 * decision O4): the issuers' public keys are given at startup (`auth.idpSigners`) and none is ever fetched.
 *
 * Reference: adapter-http identity_toolkit.rs `strict_idp_trust` 15397-15459, `jws_kid` 15519-15538,
 * `used_credential_key` 15555-15578, `normalized_idp_params` 16135-16149, `uri_is_absolute` 16116-16130, the
 * dispatch 4914-5110 (the check runs before any account or transient state changes, and a nonce-bearing credential
 * is reserved under the same step); oidc.rs `LocalOidcTrust::check` 70-105, `verify` 107-167, `verified_claims`
 * 170-238, `verify_signature` 241-262 and its refusals 30-44 (production's, record-oidc 39209e);
 * idp_signers.rs `IdpSignerTrust` (the used credentials 133-155, `Expiring` 186-256). */

static const char kSignature[] = "INVALID_IDP_RESPONSE : Unable to verify the ID Token signature.";
static const char kUnparsable[] = "INVALID_IDP_RESPONSE : Unable to parse the ID Token.";
static const char kNotFound[] = "OPERATION_NOT_ALLOWED : The identity provider configuration is not found.";
static const char kDisabled[] = "OPERATION_NOT_ALLOWED : The identity provider configuration is disabled.";
static const char kUnreachable[] = "INVALID_IDP_RESPONSE : Error connecting to the given credential's issuer.";
static const char kNonceMissing[] = "MISSING_OR_INVALID_NONCE : Nonce is missing in the request.";
static const char kDuplicate[] =
    "MISSING_OR_INVALID_NONCE : Duplicate credential received. Please try again with a new credential.";
/* A refusal whose production message is unobserved. */
static const char kUnobserved[] = "INVALID_IDP_RESPONSE";

/* The verifier's bound on a token, applied before anything is decoded. */
#define OIDC_MAX_TOKEN_BYTES 65536U

/* --- The used nonce-bearing credentials --- */

/* The most credentials remembered in a daemon (an emulator bound, not production's): past it, the one expiring first
 * is forgotten (`USED_CREDENTIALS_CAPACITY`). */
#define OIDC_USED_CAPACITY 10000U

typedef struct {
  uint8_t ns[32];   /* the namespace: project, tenant (and its incarnation), the named session's epoch */
  uint8_t key[32];  /* the credential: issuer, client, subject, nonce */
  int64_t expires;  /* the token's `exp`: remembered while `expires > now` */
  bool daemon;      /* in the daemon's own project (a named session has an epoch instead) */
} oidc_used_entry_t;

struct femu_oidc_used {
  oidc_used_entry_t *entries;
  size_t count;
  size_t cap;
};

/* Drops what expired at `now`. */
static void oidc_used_sweep(femu_oidc_used_t *u, int64_t now) {
  size_t w = 0U;
  for (size_t r = 0U; r < u->count; r++) {
    if (u->entries[r].expires > now) u->entries[w++] = u->entries[r];
  }
  u->count = w;
}

static size_t oidc_used_find(const femu_oidc_used_t *u, const uint8_t ns[32], const uint8_t key[32]) {
  for (size_t i = 0U; i < u->count; i++) {
    if (memcmp(u->entries[i].ns, ns, 32U) == 0 && memcmp(u->entries[i].key, key, 32U) == 0) return i;
  }
  return SIZE_MAX;
}

bool femu_oidc_used_contains(femu_oidc_used_t *u, const uint8_t ns[32], const uint8_t key[32], int64_t now) {
  if (u == NULL) return false;
  oidc_used_sweep(u, now);
  return oidc_used_find(u, ns, key) != SIZE_MAX;
}

femu_oidc_used_reserve_t femu_oidc_used_reserve(femu_oidc_used_t **slot, const uint8_t ns[32], const uint8_t key[32],
                                                bool daemon, int64_t expires, int64_t now) {
  if (*slot == NULL) {
    femu_oidc_used_t *u = (femu_oidc_used_t *)calloc(1U, sizeof(*u));
    if (u == NULL) return FEMU_OIDC_USED_OOM;
    *slot = u;
  }
  femu_oidc_used_t *u = *slot;
  oidc_used_sweep(u, now);
  if (oidc_used_find(u, ns, key) != SIZE_MAX) return FEMU_OIDC_USED_TAKEN;
  /* One already expired is never remembered: there is nothing to reserve. */
  if (expires <= now) return FEMU_OIDC_USED_RESERVED;
  if (u->count == OIDC_USED_CAPACITY) {
    size_t first = 0U;
    for (size_t i = 1U; i < u->count; i++) {
      if (u->entries[i].expires < u->entries[first].expires) first = i;
    }
    u->entries[first] = u->entries[u->count - 1U];
    u->count--;
  }
  if (u->count == u->cap) {
    size_t cap = u->cap == 0U ? 16U : u->cap * 2U;
    if (cap > OIDC_USED_CAPACITY) cap = OIDC_USED_CAPACITY;
    oidc_used_entry_t *grown = (oidc_used_entry_t *)realloc(u->entries, cap * sizeof(*grown));
    if (grown == NULL) return FEMU_OIDC_USED_OOM;
    u->entries = grown;
    u->cap = cap;
  }
  oidc_used_entry_t *e = &u->entries[u->count++];
  memcpy(e->ns, ns, 32U);
  memcpy(e->key, key, 32U);
  e->expires = expires;
  e->daemon = daemon;
  return FEMU_OIDC_USED_RESERVED;
}

void femu_oidc_used_release(femu_oidc_used_t *u, const uint8_t ns[32], const uint8_t key[32]) {
  if (u == NULL) return;
  size_t i = oidc_used_find(u, ns, key);
  if (i == SIZE_MAX) return;
  u->entries[i] = u->entries[u->count - 1U];
  u->count--;
}

void femu_oidc_used_forget_namespace(femu_oidc_used_t *u, const uint8_t ns[32]) {
  if (u == NULL) return;
  size_t w = 0U;
  for (size_t r = 0U; r < u->count; r++) {
    if (memcmp(u->entries[r].ns, ns, 32U) != 0) u->entries[w++] = u->entries[r];
  }
  u->count = w;
}

void femu_oidc_used_forget_daemon(femu_oidc_used_t *u) {
  if (u == NULL) return;
  size_t w = 0U;
  for (size_t r = 0U; r < u->count; r++) {
    if (!u->entries[r].daemon) u->entries[w++] = u->entries[r];
  }
  u->count = w;
}

size_t femu_oidc_used_count(const femu_oidc_used_t *u) {
  return u == NULL ? 0U : u->count;
}

void femu_oidc_used_destroy(femu_oidc_used_t *u) {
  if (u == NULL) return;
  free(u->entries);
  free(u);
}

/* SHA-256 over each part with its length before it, so no two lists of parts share a digest. */
static void oidc_digest(const femu_slice_t *parts, size_t count, uint8_t out[32]) {
  femu_sha256_ctx_t ctx;
  femu_sha256_init(&ctx);
  for (size_t i = 0U; i < count; i++) {
    uint8_t len[8];
    uint64_t n = (uint64_t)parts[i].len;
    for (size_t b = 0U; b < 8U; b++) len[b] = (uint8_t)(n >> (8U * (7U - b)));
    femu_sha256_update(&ctx, len, sizeof(len));
    if (parts[i].len > 0U) femu_sha256_update(&ctx, parts[i].ptr, parts[i].len);
  }
  femu_sha256_final(&ctx, out);
}

/* The namespace of the request's store (`used_credential_key`: the project, the tenant and the store's reset
 * generation). A named session's epoch moves on at its reset and restore; the daemon's project forgets its
 * credentials when it is reset or restored (`femu_oidc_used_forget_daemon`) and wiped (`..._forget_namespace`). */
bool auth_oidc_namespace(const femu_services_t *svc, femu_slice_t project, uint8_t out_ns[32], bool *out_daemon) {
  femu_slice_t tenant = auth_tenant_current();
  char incarnation[24];
  int n = snprintf(incarnation, sizeof(incarnation), "%" PRIu64, (uint64_t)auth_tenant_current_incarnation());
  char epoch[FEMU_SESSION_EPOCH_HEX + 1U];
  bool named = femu_session_epoch(svc, project, tenant, epoch);
  femu_slice_t parts[4] = {project, tenant, femu_slice_from_bytes((const uint8_t *)incarnation, (size_t)n),
                           named ? femu_slice_from_bytes((const uint8_t *)epoch, FEMU_SESSION_EPOCH_HEX)
                                 : femu_slice_from_bytes(NULL, 0U)};
  oidc_digest(parts, 4U, out_ns);
  *out_daemon = !named;
  return true;
}

/* --- The request's parameters --- */

/* `normalized_idp_params`: the request URI's query, then the post body, then the URI's fragment, a later value
 * (an empty one included) replacing an earlier one. */
typedef struct {
  femu_qparams_t layers[3];
} oidc_params_t;

static void oidc_params(femu_slice_t request_uri, femu_slice_t post_body, femu_arena_t *arena, oidc_params_t *out) {
  memset(out, 0, sizeof(*out));
  size_t hash = request_uri.len;
  for (size_t i = 0U; i < request_uri.len; i++) {
    if (request_uri.ptr[i] == '#') {
      hash = i;
      break;
    }
  }
  size_t qmark = hash;
  for (size_t i = 0U; i < hash; i++) {
    if (request_uri.ptr[i] == '?') {
      qmark = i;
      break;
    }
  }
  if (qmark < hash) {
    femu_svc_parse_qparams(femu_slice_from_bytes(request_uri.ptr + qmark + 1U, hash - qmark - 1U), arena, &out->layers[0]);
  }
  femu_svc_parse_qparams(post_body, arena, &out->layers[1]);
  if (hash < request_uri.len) {
    femu_svc_parse_qparams(femu_slice_from_bytes(request_uri.ptr + hash + 1U, request_uri.len - hash - 1U), arena,
                           &out->layers[2]);
  }
}

static bool oidc_param(const oidc_params_t *p, const char *name, femu_slice_t *out) {
  bool found = false;
  for (size_t l = 0U; l < 3U; l++) {
    for (size_t i = 0U; i < p->layers[l].count; i++) {
      if (femu_slice_eq(p->layers[l].keys[i], femu_slice_from_cstr(name))) {
        *out = p->layers[l].vals[i];
        found = true;
      }
    }
  }
  return found;
}

/* `uri_is_absolute`: a scheme of a letter and then letters, digits, `+`, `-` and `.`, before a `:`. */
static bool oidc_uri_is_absolute(femu_slice_t uri) {
  size_t colon = uri.len;
  for (size_t i = 0U; i < uri.len; i++) {
    if (uri.ptr[i] == ':') {
      colon = i;
      break;
    }
  }
  if (colon == 0U || colon == uri.len) return false;
  uint8_t c0 = uri.ptr[0];
  if (!((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z'))) return false;
  for (size_t i = 1U; i < colon; i++) {
    uint8_t c = uri.ptr[i];
    bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.';
    if (!ok) return false;
  }
  return true;
}

/* --- The compact JWS --- */

auth_oidc_jws_t auth_oidc_split_jws(femu_slice_t token, femu_slice_t out_parts[3]) {
  if (token.len > OIDC_MAX_TOKEN_BYTES) return AUTH_OIDC_JWS_UNPARSABLE;
  size_t dots[2];
  size_t found = 0U;
  for (size_t i = 0U; i < token.len; i++) {
    if (token.ptr[i] != '.') continue;
    if (found == 2U) return AUTH_OIDC_JWS_UNPARSABLE;
    dots[found++] = i;
  }
  if (found != 2U) return AUTH_OIDC_JWS_UNPARSABLE;
  out_parts[0] = femu_slice_from_bytes(token.ptr, dots[0]);
  out_parts[1] = femu_slice_from_bytes(token.ptr + dots[0] + 1U, dots[1] - dots[0] - 1U);
  out_parts[2] = femu_slice_from_bytes(token.ptr + dots[1] + 1U, token.len - dots[1] - 1U);
  return AUTH_OIDC_JWS_OK;
}

/* A base64url segment read as JSON (any value). */
static bool oidc_decode_json(femu_slice_t b64, femu_arena_t *arena, femu_json_val_t *out) {
  femu_slice_t raw;
  return femu_base64url_decode_ex(b64, false, arena, &raw) == FEMU_CRYPTO_OK &&
         femu_json_parse(raw, arena, out) == FEMU_JSON_OK;
}

/* The string member `name` of `v` (`NULL` slice pointer when absent or not a string, or `v` not an object). */
static femu_slice_t oidc_text(const femu_json_val_t *v, const char *name) {
  if (v->kind != FEMU_JSON_OBJECT) return femu_slice_from_bytes(NULL, 0U);
  const femu_json_val_t *m = femu_json_object_get(v, femu_slice_from_cstr(name));
  if (m == NULL || m->kind != FEMU_JSON_STRING) return femu_slice_from_bytes(NULL, 0U);
  return m->u.str_val.ptr != NULL ? m->u.str_val : femu_slice_from_bytes((const uint8_t *)"", 0U);
}

/* --- The configuration --- */

static const femu_profile_idp_issuer_t *oidc_issuer(const femu_profile_t *p, femu_slice_t issuer) {
  for (size_t i = 0U; i < p->auth_idp_issuer_count; i++) {
    if (femu_slice_eq(p->auth_idp_issuers[i].issuer, issuer)) return &p->auth_idp_issuers[i];
  }
  return NULL;
}

static const femu_profile_idp_key_t *oidc_key(const femu_profile_t *p, femu_slice_t issuer, femu_slice_t kid) {
  for (size_t i = 0U; i < p->auth_idp_key_count; i++) {
    if (femu_slice_eq(p->auth_idp_keys[i].issuer, issuer) && femu_slice_eq(p->auth_idp_keys[i].kid, kid)) {
      return &p->auth_idp_keys[i];
    }
  }
  return NULL;
}

const femu_profile_idp_issuer_t *auth_oidc_issuer(const femu_services_t *svc, femu_slice_t issuer) {
  return oidc_issuer(&svc->profile, issuer);
}

/* --- Messages --- */

/* The refusal made of each slice in turn, in the arena. */
static auth_oidc_outcome_t oidc_refuse_parts(femu_arena_t *arena, const femu_slice_t *parts, size_t count, femu_slice_t *out) {
  size_t total = 0U;
  for (size_t i = 0U; i < count; i++) total += parts[i].len;
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, total + 1U);
  for (size_t i = 0U; i < count; i++) {
    if (parts[i].len > 0U) (void)femu_sbuf_put(&b, parts[i].ptr, parts[i].len);
  }
  return femu_sbuf_finish_arena(&b, out) ? AUTH_OIDC_REFUSED : AUTH_OIDC_OOM;
}

static auth_oidc_outcome_t oidc_refuse(femu_arena_t *arena, const char *message, femu_slice_t *out) {
  femu_slice_t part = femu_slice_from_cstr(message);
  return oidc_refuse_parts(arena, &part, 1U, out);
}

bool auth_oidc_reply_refusal(femu_arena_t *arena, femu_slice_t message, uint16_t *out_status, const char **out_reason,
                             const char **out_content_type, femu_slice_t *out_body) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 2U * message.len + 128U);
  (void)femu_sbuf_puts(&b, "{\"error\":{\"code\":400,\"message\":");
  (void)femu_sbuf_put_json_str(&b, message);
  (void)femu_sbuf_puts(&b, ",\"errors\":[{\"message\":");
  (void)femu_sbuf_put_json_str(&b, message);
  (void)femu_sbuf_puts(&b, ",\"domain\":\"global\",\"reason\":\"invalid\"}]}}");
  if (!femu_sbuf_finish_arena(&b, out_body)) {
    return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
  }
  *out_status = 400U;
  *out_reason = "Bad Request";
  *out_content_type = "application/json";
  return true;
}

#define OIDC_S(text) femu_slice_from_cstr(text)

/* --- The claims of a verified token (`verified_claims`) --- */

static auth_oidc_outcome_t oidc_claims(const femu_json_val_t *claims, femu_slice_t issuer, femu_slice_t client_id,
                                       femu_i128_t now, femu_arena_t *arena, auth_oidc_verified_t *out,
                                       femu_slice_t *out_message) {
  femu_slice_t iss = oidc_text(claims, "iss");
  if (iss.ptr == NULL) iss = OIDC_S("");
  if (!femu_slice_eq(iss, issuer)) {
    femu_slice_t parts[5] = {OIDC_S("INVALID_IDP_RESPONSE : The issuer in ID Token "), iss,
                             OIDC_S(" does not match the expected one in config: "), issuer, OIDC_S(".")};
    return oidc_refuse_parts(arena, parts, 5U, out_message);
  }
  /* Several audiences that include the client are accepted, with or without `azp` (record-oidc 39209e). */
  const femu_json_val_t *aud = femu_json_object_get(claims, OIDC_S("aud"));
  femu_sbuf_t listed;
  femu_sbuf_init(&listed, arena, 64U);
  bool has_client = false;
  size_t shown = 0U;
  const femu_json_val_t *items = NULL;
  size_t item_count = 0U;
  if (aud != NULL && aud->kind == FEMU_JSON_STRING) {
    items = aud;
    item_count = 1U;
  } else if (aud != NULL && aud->kind == FEMU_JSON_ARRAY) {
    items = aud->u.array_val.items;
    item_count = aud->u.array_val.count;
  }
  for (size_t i = 0U; i < item_count; i++) {
    if (items[i].kind != FEMU_JSON_STRING) continue;
    femu_slice_t a = items[i].u.str_val;
    has_client = has_client || femu_slice_eq(a, client_id);
    if (shown++ > 0U) (void)femu_sbuf_puts(&listed, ", ");
    if (a.len > 0U) (void)femu_sbuf_put(&listed, a.ptr, a.len);
  }
  femu_slice_t audiences;
  if (!femu_sbuf_finish_arena(&listed, &audiences)) return AUTH_OIDC_OOM;
  if (!has_client) {
    femu_slice_t parts[5] = {OIDC_S("INVALID_IDP_RESPONSE : The audience in ID Token ["), audiences,
                             OIDC_S("] does not match the expected audience "), client_id, OIDC_S(".")};
    return oidc_refuse_parts(arena, parts, 5U, out_message);
  }
  femu_slice_t sub = oidc_text(claims, "sub");
  if (sub.ptr == NULL || sub.len == 0U) {
    /* Production quotes the claims, their members in order. */
    femu_slice_t quoted;
    if (femu_json_write(claims, arena, &quoted) != FEMU_JSON_OK) return AUTH_OIDC_OOM;
    femu_slice_t parts[2] = {OIDC_S("INVALID_IDP_RESPONSE : ID Token does not contain user's identity in 'sub' claim: "),
                             quoted};
    return oidc_refuse_parts(arena, parts, 2U, out_message);
  }
  const femu_json_val_t *iat = femu_json_object_get(claims, OIDC_S("iat"));
  const femu_json_val_t *exp = femu_json_object_get(claims, OIDC_S("exp"));
  if (iat == NULL || iat->kind != FEMU_JSON_INT64 || exp == NULL || exp->kind != FEMU_JSON_INT64) {
    return oidc_refuse(arena, kUnobserved, out_message);
  }
  /* Whole seconds against the instant: `iat > now` is `iat > floor(now)`, `exp <= now` is `exp <= floor(now)`. */
  int64_t now_s = femu_services_i128_to_ts(now).seconds;
  int64_t issued = iat->u.int64_val, expires = exp->u.int64_val;
  if (issued > now_s || expires <= now_s || expires <= issued) {
    char text[96];
    int n = snprintf(text, sizeof(text), "INVALID_IDP_RESPONSE : ID Token issued at %" PRId64 " is stale to sign-in.", issued);
    return oidc_refuse_parts(arena, (femu_slice_t[]){femu_slice_from_bytes((const uint8_t *)text, (size_t)n)}, 1U,
                             out_message);
  }
  /* `nbf` is not checked: production signs in with a token not yet valid (39209e). */
  const femu_json_val_t *nonce = femu_json_object_get(claims, OIDC_S("nonce"));
  if (nonce != NULL && nonce->kind != FEMU_JSON_STRING) return oidc_refuse(arena, kUnobserved, out_message);
  out->subject = sub;
  out->has_nonce = nonce != NULL;
  out->nonce = nonce != NULL ? nonce->u.str_val : femu_slice_from_bytes(NULL, 0U);
  out->expires = expires;
  return AUTH_OIDC_VERIFIED;
}

/* The lowercase hexadecimal SHA-256 of `raw`. */
static void oidc_sha256_hex(femu_slice_t raw, char out[65]) {
  uint8_t digest[32];
  femu_sha256(raw, digest);
  static const char kHex[] = "0123456789abcdef";
  for (size_t i = 0U; i < 32U; i++) {
    out[2U * i] = kHex[digest[i] >> 4U];
    out[2U * i + 1U] = kHex[digest[i] & 0x0FU];
  }
  out[64] = '\0';
}

auth_oidc_outcome_t auth_oidc_strict_check(femu_services_t *svc,
                                           femu_slice_t project,
                                           const femu_json_val_t *body,
                                           femu_i128_t now,
                                           femu_arena_t *arena,
                                           auth_oidc_verified_t *out,
                                           femu_slice_t *out_message) {
  memset(out, 0, sizeof(*out));
  const femu_json_val_t *ru = femu_json_object_get(body, OIDC_S("requestUri"));
  if (ru == NULL || ru->kind != FEMU_JSON_STRING || !oidc_uri_is_absolute(ru->u.str_val)) return AUTH_OIDC_NOT_MINE;
  femu_slice_t request_uri = ru->u.str_val;
  const femu_json_val_t *pb = femu_json_object_get(body, OIDC_S("postBody"));
  femu_slice_t post_body = pb != NULL && pb->kind == FEMU_JSON_STRING ? pb->u.str_val : femu_slice_from_bytes(NULL, 0U);
  oidc_params_t params;
  oidc_params(request_uri, post_body, arena, &params);
  femu_slice_t provider_id;
  if (!oidc_param(&params, "providerId", &provider_id) || provider_id.len == 0U) {
    /* `resolve_idp_credential`'s refusal of a credential without a provider. */
    femu_slice_t parts[2] = {OIDC_S("INVALID_CREDENTIAL_OR_PROVIDER_ID : Invalid IdP response/credential: "), request_uri};
    return oidc_refuse_parts(arena, parts, 2U, out_message);
  }
  /* The credential parser lowercases the provider; the verified one must be the recorded one. */
  for (size_t i = 0U; i < provider_id.len; i++) {
    if (provider_id.ptr[i] >= 'A' && provider_id.ptr[i] <= 'Z') return oidc_refuse(arena, kNotFound, out_message);
  }
  femu_slice_t id_token;
  bool has_token = oidc_param(&params, "id_token", &id_token);
  auth_oidc_config_t config;
  bool found = false;
  if (!auth_oidc_config_get(svc, provider_id, arena, &found, &config)) return AUTH_OIDC_OOM;
  if (!found) {
    /* A built-in provider with a configuration strict cannot verify without a network fetch: a Google ID token that
     * does not parse is quoted (record-saml 7789f0); the rest is unobserved. */
    femu_slice_t didp = femu_slice_from_bytes(NULL, 0U);
    bool configured = false;
    size_t plen = sizeof("didp/") - 1U;
    uint8_t *k = (uint8_t *)femu_arena_alloc(arena, plen + provider_id.len);
    if (k == NULL) return AUTH_OIDC_OOM;
    memcpy(k, "didp/", plen);
    memcpy(k + plen, provider_id.ptr, provider_id.len);
    configured = femu_btree_get(&svc->auth_store, femu_slice_from_bytes(k, plen + provider_id.len), &didp);
    if (configured && femu_slice_eq(provider_id, OIDC_S("google.com")) && has_token) {
      femu_slice_t parts3[3];
      femu_json_val_t header;
      bool parses = auth_oidc_split_jws(id_token, parts3) == AUTH_OIDC_JWS_OK && oidc_decode_json(parts3[0], arena, &header);
      if (!parses) {
        femu_slice_t parts[2] = {OIDC_S("INVALID_IDP_RESPONSE : Unable to parse Google id_token: "), id_token};
        return oidc_refuse_parts(arena, parts, 2U, out_message);
      }
    }
    return oidc_refuse(arena, configured ? kUnobserved : kNotFound, out_message);
  }
  if (!config.enabled) return oidc_refuse(arena, kDisabled, out_message);
  if (oidc_issuer(&svc->profile, config.issuer) == NULL) return oidc_refuse(arena, kUnreachable, out_message);
  if (!has_token) {
    femu_slice_t parts[4] = {OIDC_S("INVALID_CREDENTIAL_OR_PROVIDER_ID : Invalid IdP response/credential: "), request_uri,
                             OIDC_S("?"), post_body};
    return oidc_refuse_parts(arena, parts, 4U, out_message);
  }
  /* `jws_kid`: the key the header names, read before any verification only to select it. */
  femu_slice_t segments[3];
  femu_json_val_t header;
  if (auth_oidc_split_jws(id_token, segments) != AUTH_OIDC_JWS_OK || !oidc_decode_json(segments[0], arena, &header)) {
    return oidc_refuse(arena, kUnparsable, out_message);
  }
  femu_slice_t kid = oidc_text(&header, "kid");
  if (kid.ptr == NULL) return oidc_refuse(arena, kSignature, out_message);
  const femu_profile_idp_key_t *key = oidc_key(&svc->profile, config.issuer, kid);
  if (key == NULL) return oidc_refuse(arena, kSignature, out_message);
  /* `LocalOidcTrust::check`. */
  if (config.client_id.len == 0U) return oidc_refuse(arena, kUnobserved, out_message);
  static const char *const kOtherCredentials[2] = {"access_token", "refresh_token"};
  for (size_t i = 0U; i < 2U; i++) {
    femu_slice_t other;
    if (oidc_param(&params, kOtherCredentials[i], &other) && other.len > 0U) return oidc_refuse(arena, kUnobserved, out_message);
  }
  /* `verify`: a compact RS256 JWS under the selected key. */
  femu_slice_t alg = oidc_text(&header, "alg");
  if (!femu_slice_eq(alg, OIDC_S("RS256")) || femu_json_object_get(&header, OIDC_S("crit")) != NULL ||
      femu_json_object_get(&header, OIDC_S("b64")) != NULL) {
    return oidc_refuse(arena, kSignature, out_message);
  }
  femu_slice_t signature;
  if (femu_base64url_decode_ex(segments[2], false, arena, &signature) != FEMU_CRYPTO_OK ||
      !femu_rsa2048_verify_pkcs1_sha256(key->n_be, femu_slice_from_bytes(id_token.ptr, segments[2].ptr - id_token.ptr - 1U),
                                        signature)) {
    return oidc_refuse(arena, kSignature, out_message);
  }
  femu_json_val_t claims;
  if (!oidc_decode_json(segments[1], arena, &claims) || claims.kind != FEMU_JSON_OBJECT) {
    return oidc_refuse(arena, kUnparsable, out_message);
  }
  auth_oidc_outcome_t verdict = oidc_claims(&claims, config.issuer, config.client_id, now, arena, out, out_message);
  if (verdict != AUTH_OIDC_VERIFIED) return verdict;
  out->provider_id = provider_id;
  out->id_token = id_token;
  out->claims = claims;
  out->issuer = config.issuer;
  out->client_id = config.client_id;
  /* A request nonce without one in the token is accepted (39209e). With one in the token: missing in the request,
   * then a credential already used, then a mismatch. */
  if (!out->has_nonce) return AUTH_OIDC_VERIFIED;
  femu_slice_t raw;
  if (!oidc_param(&params, "nonce", &raw) || raw.len == 0U) return oidc_refuse(arena, kNonceMissing, out_message);
  bool daemon = false;
  (void)auth_oidc_namespace(svc, project, out->namespace_digest, &daemon);
  out->daemon_namespace = daemon;
  femu_slice_t cred[4] = {config.issuer, config.client_id, out->subject, out->nonce};
  oidc_digest(cred, 4U, out->credential);
  out->has_credential = true;
  int64_t now_s = femu_services_i128_to_ts(now).seconds;
  if (femu_oidc_used_contains(svc->oidc_used, out->namespace_digest, out->credential, now_s)) {
    return oidc_refuse(arena, kDuplicate, out_message);
  }
  char hashed[65];
  oidc_sha256_hex(raw, hashed);
  if (!femu_slice_eq(out->nonce, femu_slice_from_bytes((const uint8_t *)hashed, 64U))) {
    femu_slice_t parts[5] = {OIDC_S("MISSING_OR_INVALID_NONCE : The nonce in ID Token \""), out->nonce,
                             OIDC_S("\" does not match the SHA256 hash of the raw nonce \""), raw,
                             OIDC_S("\" in the request.")};
    return oidc_refuse_parts(arena, parts, 5U, out_message);
  }
  return AUTH_OIDC_VERIFIED;
}

auth_oidc_outcome_t auth_oidc_fixture_check(femu_services_t *svc, const femu_json_val_t *body, femu_arena_t *arena,
                                            femu_slice_t *out_message) {
  const femu_json_val_t *ru = femu_json_object_get(body, OIDC_S("requestUri"));
  if (ru == NULL || ru->kind != FEMU_JSON_STRING || !oidc_uri_is_absolute(ru->u.str_val)) return AUTH_OIDC_NOT_MINE;
  const femu_json_val_t *pb = femu_json_object_get(body, OIDC_S("postBody"));
  femu_slice_t post_body = pb != NULL && pb->kind == FEMU_JSON_STRING ? pb->u.str_val : femu_slice_from_bytes(NULL, 0U);
  oidc_params_t params;
  oidc_params(ru->u.str_val, post_body, arena, &params);
  femu_slice_t provider_id;
  if (!oidc_param(&params, "providerId", &provider_id) || provider_id.len == 0U) return AUTH_OIDC_NOT_MINE;
  /* Only `oidc.` and `saml.` providers (in any case) are checked; a mixed-case one names no configuration. */
  static const char kOidc[] = "oidc.";
  static const char kSaml[] = "saml.";
  bool oidc = provider_id.len >= 5U, saml = provider_id.len >= 5U, lower = true;
  for (size_t i = 0U; i < provider_id.len; i++) {
    uint8_t ch = provider_id.ptr[i];
    if (ch >= 'A' && ch <= 'Z') {
      lower = false;
      ch = (uint8_t)(ch + 32U);
    }
    if (i < 5U) {
      oidc = oidc && ch == (uint8_t)kOidc[i];
      saml = saml && ch == (uint8_t)kSaml[i];
    }
  }
  if (!oidc && !saml) return AUTH_OIDC_NOT_MINE;
  /* This build keeps no SAML configuration, so a SAML provider is never found. */
  if (!lower || saml) return oidc_refuse(arena, kNotFound, out_message);
  auth_oidc_config_t config;
  bool found = false;
  if (!auth_oidc_config_get(svc, provider_id, arena, &found, &config)) return AUTH_OIDC_OOM;
  if (!found) return oidc_refuse(arena, kNotFound, out_message);
  if (!config.enabled) return oidc_refuse(arena, kDisabled, out_message);
  return AUTH_OIDC_NOT_MINE;
}

auth_oidc_outcome_t auth_oidc_reserve(femu_services_t *svc, const auth_oidc_verified_t *v, femu_i128_t now,
                                      femu_arena_t *arena, femu_slice_t *out_message) {
  if (!v->has_credential) return AUTH_OIDC_VERIFIED;
  int64_t now_s = femu_services_i128_to_ts(now).seconds;
  femu_oidc_used_reserve_t r =
      femu_oidc_used_reserve(&svc->oidc_used, v->namespace_digest, v->credential, v->daemon_namespace, v->expires, now_s);
  if (r == FEMU_OIDC_USED_OOM) return AUTH_OIDC_OOM;
  if (r == FEMU_OIDC_USED_TAKEN) return oidc_refuse(arena, kDuplicate, out_message);
  return AUTH_OIDC_VERIFIED;
}

void auth_oidc_release(femu_services_t *svc, const auth_oidc_verified_t *v) {
  if (v->has_credential) femu_oidc_used_release(svc->oidc_used, v->namespace_digest, v->credential);
}

bool auth_oidc_user_info(const auth_oidc_verified_t *v, femu_arena_t *arena, femu_slice_t *out_sub, femu_slice_t *out_email,
                         bool *out_email_verified, femu_slice_t *out_name, femu_slice_t *out_picture) {
  *out_sub = v->subject;
  femu_slice_t email = oidc_text(&v->claims, "email");
  *out_email = femu_slice_from_cstr("");
  if (email.ptr != NULL && email.len > 0U) {
    /* `canonicalize_email`: lowercased (ASCII here; the reference lowercases every letter). */
    uint8_t *lower = (uint8_t *)femu_arena_alloc(arena, email.len);
    if (lower == NULL) return false;
    for (size_t i = 0U; i < email.len; i++) {
      uint8_t ch = email.ptr[i];
      lower[i] = (ch >= 'A' && ch <= 'Z') ? (uint8_t)(ch + 32U) : ch;
    }
    *out_email = femu_slice_from_bytes(lower, email.len);
  }
  const femu_json_val_t *ev = femu_json_object_get(&v->claims, OIDC_S("email_verified"));
  *out_email_verified = ev != NULL && ev->kind == FEMU_JSON_BOOL && ev->u.bool_val;
  femu_slice_t name = oidc_text(&v->claims, "name");
  femu_slice_t picture = oidc_text(&v->claims, "picture");
  *out_name = name.ptr != NULL ? name : femu_slice_from_cstr("");
  *out_picture = picture.ptr != NULL ? picture : femu_slice_from_cstr("");
  return true;
}
