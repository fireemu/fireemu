#include "femu_auth_internal.h"
#include "femu_control_sessions.h"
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
  uint64_t ticket;  /* the reservation that alone may release this entry */
  bool daemon;      /* in the daemon's own project (a named session has an epoch instead) */
} oidc_used_entry_t;

/* A `pendingToken` continuation (federation.rs `PendingIdpCache`): the original request's `requestUri` and `postBody`
 * as JSON, resumable by its handle in its namespace and under its authority until it expires. */
typedef struct {
  uint8_t ns[32];
  bool daemon;
  uintptr_t registry_id;
  uint64_t named_serial;
  uint8_t authority;
  char token[FEMU_OIDC_PENDING_TOKEN_MAX + 1U];
  size_t token_len;
  uint8_t *request;
  size_t request_len;
  int64_t issued;
  int64_t expires;
} oidc_pending_entry_t;

struct femu_oidc_used {
  oidc_used_entry_t *entries;
  size_t count;
  size_t cap;
  oidc_pending_entry_t *pending;
  size_t pending_count;
  size_t pending_cap;
  size_t pending_named_count;
  uint64_t last_ticket;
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
                                                bool daemon, int64_t expires, int64_t now, uint64_t *out_ticket) {
  if (out_ticket != NULL) *out_ticket = 0U;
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
  if (u->last_ticket == UINT64_MAX) return FEMU_OIDC_USED_OOM;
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
  e->ticket = ++u->last_ticket;
  if (out_ticket != NULL) *out_ticket = e->ticket;
  return FEMU_OIDC_USED_RESERVED;
}

void femu_oidc_used_release(femu_oidc_used_t *u, uint64_t ticket) {
  if (u == NULL || ticket == 0U) return;
  for (size_t i = 0U; i < u->count; i++) {
    if (u->entries[i].ticket == ticket) {
      u->entries[i] = u->entries[u->count - 1U];
      u->count--;
      return;
    }
  }
}

/* Keeps the continuations `keep` says to keep, freeing the rest. */
static void oidc_pending_filter(femu_oidc_used_t *u, bool (*keep)(const oidc_pending_entry_t *, const void *),
                                const void *ctx) {
  size_t w = 0U;
  for (size_t r = 0U; r < u->pending_count; r++) {
    if (keep(&u->pending[r], ctx)) {
      u->pending[w++] = u->pending[r];
    } else {
      if (!u->pending[r].daemon) u->pending_named_count--;
      free(u->pending[r].request);
    }
  }
  u->pending_count = w;
}

static bool oidc_pending_other_ns(const oidc_pending_entry_t *e, const void *ns) {
  return memcmp(e->ns, ns, 32U) != 0;
}

static bool oidc_pending_not_daemon(const oidc_pending_entry_t *e, const void *ctx) {
  (void)ctx;
  return !e->daemon;
}

static bool oidc_pending_live(const oidc_pending_entry_t *e, const void *now) {
  return *(const int64_t *)now < e->expires;
}

void femu_oidc_used_forget_namespace(femu_oidc_used_t *u, const uint8_t ns[32]) {
  if (u == NULL) return;
  size_t w = 0U;
  for (size_t r = 0U; r < u->count; r++) {
    if (memcmp(u->entries[r].ns, ns, 32U) != 0) u->entries[w++] = u->entries[r];
  }
  u->count = w;
  oidc_pending_filter(u, oidc_pending_other_ns, ns);
}

void femu_oidc_used_forget_daemon(femu_oidc_used_t *u) {
  if (u == NULL) return;
  size_t w = 0U;
  for (size_t r = 0U; r < u->count; r++) {
    if (!u->entries[r].daemon) u->entries[w++] = u->entries[r];
  }
  u->count = w;
  oidc_pending_filter(u, oidc_pending_not_daemon, NULL);
}

size_t femu_oidc_used_count(const femu_oidc_used_t *u) {
  return u == NULL ? 0U : u->count;
}

void femu_oidc_used_destroy(femu_oidc_used_t *u) {
  if (u == NULL) return;
  for (size_t i = 0U; i < u->pending_count; i++) free(u->pending[i].request);
  free(u->pending);
  free(u->entries);
  free(u);
}

/* --- `pendingToken` continuations (federation.rs) --- */

/* What one namespace's continuations may hold (`MAX_PENDING_IDP_TOKENS`, `MAX_PENDING_IDP_ENTRY_BYTES`,
 * `MAX_PENDING_IDP_BYTES`), how long each lives (`PENDING_IDP_TTL_SECONDS`), and this daemon's bound on all of them
 * together (an emulator bound: the reference keeps them in each store). */
#define OIDC_PENDING_PER_NAMESPACE 256U
#define OIDC_PENDING_ENTRY_BYTES 65536U
#define OIDC_PENDING_NAMESPACE_BYTES 1048576U
#define OIDC_PENDING_TTL_SECONDS 300
#define OIDC_PENDING_TOTAL 16384U

/* The authority's name (`idp_continuation_authority`), whose length counts toward the bounds. */
static size_t oidc_authority_len(uint8_t authority) {
  return authority == FEMU_OIDC_AUTHORITY_SIGNED ? sizeof("strict-signed-oidc-v1") - 1U : sizeof("fixture-idp-v1") - 1U;
}

/* `PendingIdpCache::bytes` of one entry. */
static size_t oidc_pending_bytes(const oidc_pending_entry_t *e) {
  return e->token_len + e->request_len + oidc_authority_len(e->authority) + 256U;
}

femu_oidc_pending_t femu_oidc_pending_remember(femu_oidc_used_t **slot, const uint8_t ns[32], bool daemon, uint8_t authority,
                                               femu_slice_t request, int64_t now, char out_token[FEMU_OIDC_PENDING_TOKEN_MAX + 1U],
                                               size_t *out_token_len) {
  if (*slot == NULL) {
    femu_oidc_used_t *fresh = (femu_oidc_used_t *)calloc(1U, sizeof(*fresh));
    if (fresh == NULL) return FEMU_OIDC_PENDING_OOM;
    *slot = fresh;
  }
  femu_oidc_used_t *u = *slot;
  oidc_pending_filter(u, oidc_pending_live, &now);
  /* `can_insert`: a request, within the entry bound, the namespace's count and bytes, and a representable expiry. */
  size_t authority_len = oidc_authority_len(authority);
  if (request.len == 0U || request.len > OIDC_PENDING_ENTRY_BYTES - authority_len || now > INT64_MAX - OIDC_PENDING_TTL_SECONDS) {
    return FEMU_OIDC_PENDING_FULL;
  }
  size_t in_ns = 0U, bytes = 0U;
  for (size_t i = 0U; i < u->pending_count; i++) {
    if (memcmp(u->pending[i].ns, ns, 32U) != 0) continue;
    in_ns++;
    bytes += oidc_pending_bytes(&u->pending[i]);
  }
  if (in_ns >= OIDC_PENDING_PER_NAMESPACE || bytes + request.len + authority_len + 512U > OIDC_PENDING_NAMESPACE_BYTES ||
      u->pending_count >= OIDC_PENDING_TOTAL) {
    return FEMU_OIDC_PENDING_FULL;
  }
  /* An opaque bearer handle: 32 bytes of the system's CSPRNG (the reference draws from the store's credential
   * entropy, which the daemon installs from the same source). */
  uint8_t random[32];
  if (!femu_crypto_random_bytes(random, sizeof(random))) return FEMU_OIDC_PENDING_FULL;
  static const char k_b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  static const char k_prefix[] = "pidp1-";
  size_t n = sizeof(k_prefix) - 1U;
  memcpy(out_token, k_prefix, n);
  uint32_t acc = 0U;
  unsigned bits = 0U;
  for (size_t i = 0U; i < sizeof(random); i++) {
    acc = (acc << 8U) | random[i];
    bits += 8U;
    while (bits >= 6U) {
      bits -= 6U;
      out_token[n++] = k_b64[(acc >> bits) & 0x3FU];
    }
  }
  if (bits > 0U) out_token[n++] = k_b64[(acc << (6U - bits)) & 0x3FU];
  out_token[n] = '\0';
  *out_token_len = n;
  if (u->pending_count == u->pending_cap) {
    size_t cap = u->pending_cap == 0U ? 8U : u->pending_cap * 2U;
    if (cap > OIDC_PENDING_TOTAL) cap = OIDC_PENDING_TOTAL;
    oidc_pending_entry_t *grown = (oidc_pending_entry_t *)realloc(u->pending, cap * sizeof(*grown));
    if (grown == NULL) return FEMU_OIDC_PENDING_OOM;
    u->pending = grown;
    u->pending_cap = cap;
  }
  uint8_t *copy = (uint8_t *)malloc(request.len);
  if (copy == NULL) return FEMU_OIDC_PENDING_OOM;
  memcpy(copy, request.ptr, request.len);
  oidc_pending_entry_t *e = &u->pending[u->pending_count++];
  memset(e, 0, sizeof(*e));
  memcpy(e->ns, ns, 32U);
  e->daemon = daemon;
  if (!daemon) u->pending_named_count++;
  e->authority = authority;
  memcpy(e->token, out_token, n + 1U);
  e->token_len = n;
  e->request = copy;
  e->request_len = request.len;
  e->issued = now;
  e->expires = now + OIDC_PENDING_TTL_SECONDS;
  return FEMU_OIDC_PENDING_REMEMBERED;
}

typedef struct {
  uintptr_t registry_id;
  size_t count;
  uint64_t serials[FEMU_SESSIONS_MAX];
} oidc_live_sessions_t;

static int oidc_compare_session_serial(const void *a, const void *b) {
  uint64_t left = *(const uint64_t *)a, right = *(const uint64_t *)b;
  return (left > right) - (left < right);
}

static bool oidc_pending_session_live(const oidc_pending_entry_t *entry, const void *ctx) {
  const oidc_live_sessions_t *live = ctx;
  return entry->daemon ||
         (entry->registry_id == live->registry_id &&
          bsearch(&entry->named_serial, live->serials, live->count, sizeof(live->serials[0]), oidc_compare_session_serial) != NULL);
}

/* A named reset, restore or removal retires its registry serial. Sweep before enforcing the shared quota. */
static void oidc_pending_prune_sessions(femu_oidc_used_t *u, const femu_session_registry_t *registry) {
  if (u == NULL || u->pending_named_count == 0U) return;
  oidc_live_sessions_t live = {.registry_id = (uintptr_t)registry};
  size_t projects = registry != NULL ? femu_sessions_count(registry) : 0U;
  for (size_t i = 0U; i < projects; i++) {
    femu_slice_t project = femu_slice_from_cstr(femu_sessions_project_at(registry, i));
    uint64_t serial;
    if (femu_sessions_named_serial(registry, project, &serial)) live.serials[live.count++] = serial;
  }
  qsort(live.serials, live.count, sizeof(live.serials[0]), oidc_compare_session_serial);
  oidc_pending_filter(u, oidc_pending_session_live, &live);
}

static femu_oidc_pending_t oidc_pending_remember_for_scope(femu_services_t *svc, const auth_oidc_request_t *ctx,
                                                           int64_t now, char token[FEMU_OIDC_PENDING_TOKEN_MAX + 1U],
                                                           size_t *token_len) {
  const femu_session_registry_t *registry = svc->profile.auth_sessions;
  uint64_t serial = 0U;
  if (!ctx->daemon && (registry == NULL || !femu_sessions_named_serial(registry, ctx->project, &serial))) {
    return FEMU_OIDC_PENDING_FULL;
  }
  oidc_pending_prune_sessions(svc->oidc_used, registry);
  femu_oidc_pending_t kept = femu_oidc_pending_remember(&svc->oidc_used, ctx->ns, ctx->daemon, ctx->authority,
                                                       ctx->request_json, now, token, token_len);
  if (kept == FEMU_OIDC_PENDING_REMEMBERED && !ctx->daemon) {
    femu_oidc_used_t *u = svc->oidc_used;
    oidc_pending_entry_t *entry = &u->pending[u->pending_count - 1U];
    entry->registry_id = (uintptr_t)registry;
    entry->named_serial = serial;
  }
  return kept;
}

bool femu_oidc_pending_get(const femu_oidc_used_t *u, femu_slice_t token, const uint8_t ns[32], uint8_t authority, int64_t now,
                           femu_slice_t *out_request) {
  if (u == NULL) return false;
  for (size_t i = 0U; i < u->pending_count; i++) {
    const oidc_pending_entry_t *e = &u->pending[i];
    if (e->token_len != token.len || memcmp(e->token, token.ptr, token.len) != 0) continue;
    /* `get`: the same authority, issued at or before now and not yet expired; and (here) the same namespace, which
     * the reference has by keeping each namespace's continuations in its own store. */
    if (memcmp(e->ns, ns, 32U) != 0 || e->authority != authority || e->issued > now || now >= e->expires) return false;
    *out_request = femu_slice_from_bytes(e->request, e->request_len);
    return true;
  }
  return false;
}

size_t femu_oidc_pending_count(const femu_oidc_used_t *u) {
  return u == NULL ? 0U : u->pending_count;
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
static void oidc_namespace(const femu_services_t *svc, femu_slice_t project, femu_slice_t tenant, uint64_t tenant_incarnation,
                           uint8_t out_ns[32], bool *out_daemon) {
  char incarnation[24];
  int n = snprintf(incarnation, sizeof(incarnation), "%" PRIu64, tenant_incarnation);
  char epoch[FEMU_SESSION_EPOCH_HEX + 1U];
  bool named = femu_session_epoch(svc, project, tenant, epoch);
  femu_slice_t parts[4] = {project, tenant, femu_slice_from_bytes((const uint8_t *)incarnation, (size_t)n),
                           named ? femu_slice_from_bytes((const uint8_t *)epoch, FEMU_SESSION_EPOCH_HEX)
                                 : femu_slice_from_bytes(NULL, 0U)};
  oidc_digest(parts, 4U, out_ns);
  *out_daemon = !named;
}

void auth_oidc_forget_scope(femu_services_t *svc, femu_slice_t project) {
  uint8_t ns[32];
  bool daemon;
  oidc_namespace(svc, project, auth_tenant_current(), auth_tenant_current_incarnation(), ns, &daemon);
  femu_oidc_used_forget_namespace(svc->oidc_used, ns);
  for (auth_oidc_request_t *ctx = svc->oidc_request; ctx != NULL; ctx = ctx->outer) {
    if (ctx->continuation && memcmp(ctx->ns, ns, sizeof(ns)) == 0) ctx->invalidated = true;
  }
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
bool auth_idp_uri_is_absolute(femu_slice_t uri) {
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
                                           bool resuming,
                                           femu_i128_t now,
                                           femu_arena_t *arena,
                                           auth_oidc_verified_t *out,
                                           femu_slice_t *out_message) {
  memset(out, 0, sizeof(*out));
  const femu_json_val_t *ru = femu_json_object_get(body, OIDC_S("requestUri"));
  if (ru == NULL || ru->kind != FEMU_JSON_STRING || !auth_idp_uri_is_absolute(ru->u.str_val)) return AUTH_OIDC_NOT_MINE;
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
    if (provider_id.len >= 5U && memcmp(provider_id.ptr, "saml.", 5U) == 0) {
      bool enabled;
      if (!auth_saml_config_get_enabled(svc, provider_id, arena, &found, &enabled)) return AUTH_OIDC_OOM;
      if (!found) return oidc_refuse(arena, kNotFound, out_message);
      return oidc_refuse(arena, enabled ? kUnobserved : kDisabled, out_message);
    }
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
      !femu_rsa_verify_pkcs1_sha256(key->n_be, key->e_be, femu_slice_from_bytes(id_token.ptr, segments[2].ptr - id_token.ptr - 1U),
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
  oidc_namespace(svc, project, auth_tenant_current(), auth_tenant_current_incarnation(), out->namespace_digest, &daemon);
  out->daemon_namespace = daemon;
  femu_slice_t cred[4] = {config.issuer, config.client_id, out->subject, out->nonce};
  oidc_digest(cred, 4U, out->credential);
  /* A resumed continuation carries the credential the request that issued it consumed: it neither checks nor
   * reserves the used set, and is verified again in every other way. */
  out->has_credential = !resuming;
  int64_t now_s = femu_services_i128_to_ts(now).seconds;
  if (!resuming && femu_oidc_used_contains(svc->oidc_used, out->namespace_digest, out->credential, now_s)) {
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
                                            auth_idp_fixture_t *out, femu_slice_t *out_message) {
  *out = (auth_idp_fixture_t){0};
  const femu_json_val_t *ru = femu_json_object_get(body, OIDC_S("requestUri"));
  if (ru == NULL || ru->kind != FEMU_JSON_STRING || !auth_idp_uri_is_absolute(ru->u.str_val)) return AUTH_OIDC_NOT_MINE;
  const femu_json_val_t *pb = femu_json_object_get(body, OIDC_S("postBody"));
  femu_slice_t post_body = pb != NULL && pb->kind == FEMU_JSON_STRING ? pb->u.str_val : femu_slice_from_bytes(NULL, 0U);
  oidc_params_t params;
  oidc_params(ru->u.str_val, post_body, arena, &params);
  if (arena->allocation_failed) return AUTH_OIDC_OOM;
  femu_slice_t provider_id;
  if (!oidc_param(&params, "providerId", &provider_id) || provider_id.len == 0U) {
    femu_slice_t parts[2] = {OIDC_S("INVALID_CREDENTIAL_OR_PROVIDER_ID : Invalid IdP response/credential: "), ru->u.str_val};
    return oidc_refuse_parts(arena, parts, 2U, out_message);
  }
  out->provider = provider_id;
  (void)oidc_param(&params, "id_token", &out->id_token);
  (void)oidc_param(&params, "access_token", &out->access_token);
  (void)oidc_param(&params, "refresh_token", &out->refresh_token);
  out->credential = out->id_token.len > 0U ? out->id_token : out->access_token;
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
  if (!lower) return oidc_refuse(arena, kNotFound, out_message);
  bool found;
  bool enabled;
  if (saml) {
    if (!auth_saml_config_get_enabled(svc, provider_id, arena, &found, &enabled)) return AUTH_OIDC_OOM;
  } else {
    auth_oidc_config_t config;
    if (!auth_oidc_config_get(svc, provider_id, arena, &found, &config)) return AUTH_OIDC_OOM;
    enabled = config.enabled;
  }
  if (!found) return oidc_refuse(arena, kNotFound, out_message);
  if (!enabled) return oidc_refuse(arena, kDisabled, out_message);
  return AUTH_OIDC_NOT_MINE;
}

auth_oidc_outcome_t auth_oidc_reserve(femu_services_t *svc, const auth_oidc_verified_t *v, femu_i128_t now,
                                      femu_arena_t *arena, femu_slice_t *out_message, uint64_t *out_ticket) {
  *out_ticket = 0U;
  if (!v->has_credential) return AUTH_OIDC_VERIFIED;
  int64_t now_s = femu_services_i128_to_ts(now).seconds;
  femu_oidc_used_reserve_t r =
      femu_oidc_used_reserve(&svc->oidc_used, v->namespace_digest, v->credential, v->daemon_namespace, v->expires, now_s, out_ticket);
  if (r == FEMU_OIDC_USED_OOM) return AUTH_OIDC_OOM;
  if (r == FEMU_OIDC_USED_TAKEN) return oidc_refuse(arena, kDuplicate, out_message);
  return AUTH_OIDC_VERIFIED;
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

/* Standard top-level OIDC claims are excluded from sign-in attributes (Rust OIDC_STANDARD_CLAIMS). */
static bool oidc_is_standard_claim(femu_slice_t name) {
#define OIDC_CLAIM(name) {(const uint8_t *)(name), sizeof(name) - 1U}
  static const femu_slice_t standard[] = {
      OIDC_CLAIM("iss"), OIDC_CLAIM("sub"), OIDC_CLAIM("aud"), OIDC_CLAIM("exp"),
      OIDC_CLAIM("iat"), OIDC_CLAIM("auth_time"), OIDC_CLAIM("nonce"), OIDC_CLAIM("acr"),
      OIDC_CLAIM("amr"), OIDC_CLAIM("azp"), OIDC_CLAIM("at_hash"), OIDC_CLAIM("c_hash"),
      OIDC_CLAIM("nbf"), OIDC_CLAIM("jti"), OIDC_CLAIM("sid"), OIDC_CLAIM("name"),
      OIDC_CLAIM("given_name"), OIDC_CLAIM("family_name"), OIDC_CLAIM("middle_name"), OIDC_CLAIM("nickname"),
      OIDC_CLAIM("preferred_username"), OIDC_CLAIM("profile"), OIDC_CLAIM("picture"), OIDC_CLAIM("website"),
      OIDC_CLAIM("email"), OIDC_CLAIM("email_verified"), OIDC_CLAIM("gender"), OIDC_CLAIM("birthdate"),
      OIDC_CLAIM("zoneinfo"), OIDC_CLAIM("locale"), OIDC_CLAIM("phone_number"), OIDC_CLAIM("phone_number_verified"),
      OIDC_CLAIM("address"), OIDC_CLAIM("updated_at"),
  };
#undef OIDC_CLAIM
  for (size_t i = 0U; i < sizeof(standard) / sizeof(standard[0]); i++) {
    if (femu_slice_eq(name, standard[i])) return true;
  }
  return false;
}

bool auth_oidc_sign_in_attributes(const auth_oidc_verified_t *verified, femu_arena_t *arena, femu_json_val_t *out) {
  *out = (femu_json_val_t){.kind = FEMU_JSON_OBJECT};
  const femu_json_member_t *source = verified->claims.u.object_val.members;
  size_t count = verified->claims.u.object_val.count;
  femu_json_member_t *members = NULL;
  size_t used = 0U;
  for (size_t i = 0U; i < count; i++) {
    if (oidc_is_standard_claim(source[i].key)) continue;
    if (members == NULL) {
      members = femu_arena_calloc(arena, count, sizeof(*members));
      if (members == NULL) return false;
    }
    members[used++] = source[i];
  }
  out->u.object_val.members = members;
  out->u.object_val.count = used;
  return true;
}

bool auth_oidc_put_answer_base(const auth_oidc_verified_t *v, bool email_verified, femu_arena_t *arena, femu_sbuf_t *b) {
  femu_slice_t sub, email, name, picture;
  bool claimed_verified = false;
  if (!auth_oidc_user_info(v, arena, &sub, &email, &claimed_verified, &name, &picture)) return false;
  femu_slice_t raw_user_info;
  if (femu_json_write(&v->claims, arena, &raw_user_info) != FEMU_JSON_OK) return false;
  (void)femu_sbuf_puts(b, "\"kind\":\"identitytoolkit#VerifyAssertionResponse\",\"providerId\":");
  (void)femu_sbuf_put_json_str(b, v->provider_id);
  /* `strict_oidc_answer`: the federated ID names the provider; no context, raw ID or access token. */
  uint8_t *federated = (uint8_t *)femu_arena_alloc(arena, v->provider_id.len + 1U + sub.len);
  if (federated == NULL) return false;
  memcpy(federated, v->provider_id.ptr, v->provider_id.len);
  federated[v->provider_id.len] = '/';
  if (sub.len > 0U) memcpy(federated + v->provider_id.len + 1U, sub.ptr, sub.len);
  (void)femu_sbuf_puts(b, ",\"federatedId\":");
  (void)femu_sbuf_put_json_str(b, femu_slice_from_bytes(federated, v->provider_id.len + 1U + sub.len));
  (void)femu_sbuf_puts(b, ",\"oauthIdToken\":");
  (void)femu_sbuf_put_json_str(b, v->id_token);
  /* `idp_response_base`: the name twice, the screen name, the address and its verification, the picture, and the
   * claims as the raw user information. */
  if (name.len > 0U || oidc_text(&v->claims, "name").ptr != NULL) {
    (void)femu_sbuf_puts(b, ",\"displayName\":");
    (void)femu_sbuf_put_json_str(b, name);
    (void)femu_sbuf_puts(b, ",\"fullName\":");
    (void)femu_sbuf_put_json_str(b, name);
  }
  femu_slice_t screen = oidc_text(&v->claims, "screen_name");
  if (screen.ptr != NULL) {
    (void)femu_sbuf_puts(b, ",\"screenName\":");
    (void)femu_sbuf_put_json_str(b, screen);
  }
  if (oidc_text(&v->claims, "email").ptr != NULL) {
    (void)femu_sbuf_puts(b, ",\"email\":");
    (void)femu_sbuf_put_json_str(b, email);
  }
  (void)femu_sbuf_puts(b, email_verified ? ",\"emailVerified\":true" : ",\"emailVerified\":false");
  if (oidc_text(&v->claims, "picture").ptr != NULL) {
    (void)femu_sbuf_puts(b, ",\"photoUrl\":");
    (void)femu_sbuf_put_json_str(b, picture);
  }
  (void)femu_sbuf_puts(b, ",\"rawUserInfo\":");
  (void)femu_sbuf_put_json_str(b, raw_user_info);
  return true;
}

/* --- `createAuthUri` for an OIDC provider: identity_toolkit.rs `create_auth_uri` 16157-16190, `strict_oidc_auth_uri`
 * 15943-15996. --- */

/* An opaque value (`next_opaque_value`): 24 bytes of the system's CSPRNG as 32 base64url characters. */
static bool oidc_opaque(femu_arena_t *arena, femu_slice_t *out) {
  uint8_t random[24];
  if (!femu_crypto_random_bytes(random, sizeof(random))) return false;
  return femu_base64url_encode(femu_slice_from_bytes(random, sizeof(random)), arena, out) == FEMU_CRYPTO_OK;
}

static bool oidc_scope_listed(const femu_profile_idp_issuer_t *issuer, const char *scope) {
  for (size_t i = 0U; issuer->has_scopes && i < issuer->scope_count; i++) {
    if (femu_slice_eq(issuer->scopes[i], femu_slice_from_cstr(scope))) return true;
  }
  return false;
}

auth_oidc_outcome_t auth_oidc_create_auth_uri(femu_services_t *svc, const femu_json_val_t *body, femu_arena_t *arena,
                                              femu_slice_t *out_answer, femu_slice_t *out_message) {
  femu_slice_t provider_id = oidc_text(body, "providerId");
  bool saml = provider_id.len >= 5U && memcmp(provider_id.ptr, "saml.", 5U) == 0;
  auth_oidc_config_t config = {0};
  bool enabled;
  bool found;
  if (saml) {
    if (!auth_saml_config_get_enabled(svc, provider_id, arena, &found, &enabled)) return AUTH_OIDC_OOM;
  } else {
    if (!auth_oidc_config_get(svc, provider_id, arena, &found, &config)) return AUTH_OIDC_OOM;
    enabled = config.enabled;
  }
  if (!found) return oidc_refuse(arena, kNotFound, out_message);
  femu_slice_t continue_uri = oidc_text(body, "continueUri");
  if (continue_uri.ptr == NULL || continue_uri.len == 0U) return oidc_refuse(arena, "MISSING_CONTINUE_URI", out_message);
  if (!auth_idp_uri_is_absolute(continue_uri)) return oidc_refuse(arena, "INVALID_CONTINUE_URI", out_message);
  if (!enabled) return oidc_refuse(arena, kDisabled, out_message);
  if (saml) return AUTH_OIDC_NOT_MINE;
  /* Only an issuer with a configured authorization endpoint (no discovery document is fetched), and the ID-token
   * flow; anything else is not implemented. */
  const femu_profile_idp_issuer_t *issuer = svc->profile.auth_idp_assertions_signed ? oidc_issuer(&svc->profile, config.issuer) : NULL;
  if (issuer == NULL || issuer->authorization_endpoint.len == 0U || !config.id_token) return AUTH_OIDC_NOT_MINE;
  femu_slice_t state, raw_nonce, session_id;
  if (!oidc_opaque(arena, &state) || !oidc_opaque(arena, &raw_nonce) || !oidc_opaque(arena, &session_id)) return AUTH_OIDC_OOM;
  char nonce[65];
  oidc_sha256_hex(raw_nonce, nonce);
  /* `openid`, then `email` and `profile` when the issuer lists them, in that order. */
  femu_sbuf_t uri;
  femu_sbuf_init(&uri, arena, issuer->authorization_endpoint.len + config.client_id.len + continue_uri.len + 256U);
  (void)femu_sbuf_put(&uri, issuer->authorization_endpoint.ptr, issuer->authorization_endpoint.len);
  (void)femu_sbuf_puts(&uri, "?response_type=id_token&client_id=");
  (void)femu_sbuf_put(&uri, config.client_id.ptr, config.client_id.len);
  (void)femu_sbuf_puts(&uri, "&redirect_uri=");
  (void)femu_sbuf_put(&uri, continue_uri.ptr, continue_uri.len);
  (void)femu_sbuf_puts(&uri, "&state=");
  (void)femu_sbuf_put(&uri, state.ptr, state.len);
  (void)femu_sbuf_puts(&uri, "&scope=openid");
  if (oidc_scope_listed(issuer, "email")) (void)femu_sbuf_puts(&uri, "+email");
  if (oidc_scope_listed(issuer, "profile")) (void)femu_sbuf_puts(&uri, "+profile");
  (void)femu_sbuf_puts(&uri, "&nonce=");
  (void)femu_sbuf_put(&uri, nonce, 64U);
  femu_slice_t auth_uri;
  if (!femu_sbuf_finish_arena(&uri, &auth_uri)) return AUTH_OIDC_OOM;
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, auth_uri.len + provider_id.len + 160U);
  (void)femu_sbuf_puts(&b, "{\"kind\":\"identitytoolkit#CreateAuthUriResponse\",\"authUri\":");
  (void)femu_sbuf_put_json_str(&b, auth_uri);
  (void)femu_sbuf_puts(&b, ",\"providerId\":");
  (void)femu_sbuf_put_json_str(&b, provider_id);
  (void)femu_sbuf_puts(&b, ",\"sessionId\":");
  (void)femu_sbuf_put_json_str(&b, session_id);
  (void)femu_sbuf_put_byte(&b, '}');
  return femu_sbuf_finish_arena(&b, out_answer) ? AUTH_OIDC_VERIFIED : AUTH_OIDC_OOM;
}

/* --- `pendingToken` continuations: identity_toolkit.rs `resume_idp_body` 15573-15612, the dispatch's issuance
 * 5360-5410, `idp_continuation_authority` 15359-15388; federation.rs. --- */

static const char kInvalidPendingToken[] = "INVALID_PENDING_TOKEN";

static bool oidc_is_null(const femu_json_val_t *v) {
  return v == NULL || v->kind == FEMU_JSON_NULL;
}

static const femu_json_val_t kOidcNull = {FEMU_JSON_NULL, {false}};

/* `{"postBody":<postBody or null>,"requestUri":<requestUri or null>}` of `body` (`json!` of the two, sorted). */
static bool oidc_request_json(const femu_json_val_t *body, femu_arena_t *arena, femu_slice_t *out) {
  const femu_json_val_t *pb = femu_json_object_get(body, OIDC_S("postBody"));
  const femu_json_val_t *ru = femu_json_object_get(body, OIDC_S("requestUri"));
  femu_json_member_t *members = (femu_json_member_t *)femu_arena_alloc(arena, 2U * sizeof(*members));
  if (members == NULL) return false;
  members[0] = (femu_json_member_t){OIDC_S("postBody"), pb != NULL ? pb : &kOidcNull};
  members[1] = (femu_json_member_t){OIDC_S("requestUri"), ru != NULL ? ru : &kOidcNull};
  femu_json_val_t obj;
  memset(&obj, 0, sizeof(obj));
  obj.kind = FEMU_JSON_OBJECT;
  obj.u.object_val.members = members;
  obj.u.object_val.count = 2U;
  return femu_json_write(&obj, arena, out) == FEMU_JSON_OK;
}

/* `body` without `pendingToken` and with `postBody` = `post_body`, its members still sorted. */
static bool oidc_resumed_body(const femu_json_val_t *body, const femu_json_val_t *post_body, femu_arena_t *arena,
                              femu_json_val_t *out) {
  size_t n = body->u.object_val.count;
  femu_json_member_t *members = (femu_json_member_t *)femu_arena_alloc(arena, (n + 1U) * sizeof(*members));
  if (members == NULL) return false;
  size_t w = 0U;
  bool placed = false;
  femu_slice_t pb_key = OIDC_S("postBody");
  for (size_t i = 0U; i < n; i++) {
    const femu_json_member_t *m = &body->u.object_val.members[i];
    if (femu_slice_eq(m->key, OIDC_S("pendingToken")) || femu_slice_eq(m->key, pb_key)) continue;
    if (!placed && femu_slice_cmp(pb_key, m->key) < 0) {
      members[w++] = (femu_json_member_t){pb_key, post_body};
      placed = true;
    }
    members[w++] = *m;
  }
  if (!placed) members[w++] = (femu_json_member_t){pb_key, post_body};
  memset(out, 0, sizeof(*out));
  out->kind = FEMU_JSON_OBJECT;
  out->u.object_val.members = members;
  out->u.object_val.count = w;
  return true;
}

auth_oidc_outcome_t auth_oidc_continuation_begin(femu_services_t *svc, femu_slice_t project, uint8_t authority,
                                                 femu_json_val_t *body, femu_i128_t now, femu_arena_t *arena,
                                                 auth_oidc_request_t *ctx, femu_slice_t *out_message) {
  ctx->continuation = true;
  ctx->authority = authority;
  ctx->project = project;
  femu_slice_t tenant = auth_tenant_current();
  if (tenant.len != 0U) {
    ctx->tenant = femu_svc_arena_dup(arena, tenant);
    if (ctx->tenant.ptr == NULL) return AUTH_OIDC_OOM;
  }
  ctx->tenant_incarnation = auth_tenant_current_incarnation();
  oidc_namespace(svc, project, ctx->tenant, ctx->tenant_incarnation, ctx->ns, &ctx->daemon);
  ctx->generation = svc->oidc_daemon_generation;
  auth_oidc_outcome_t verdict = AUTH_OIDC_NOT_MINE;
  const femu_json_val_t *pt = femu_json_object_get(body, OIDC_S("pendingToken"));
  if (!oidc_is_null(pt)) {
    if (pt->kind != FEMU_JSON_STRING || pt->u.str_val.len == 0U || pt->u.str_val.len > FEMU_OIDC_PENDING_TOKEN_MAX ||
        !oidc_is_null(femu_json_object_get(body, OIDC_S("postBody"))) ||
        !oidc_is_null(femu_json_object_get(body, OIDC_S("pendingIdToken")))) {
      return oidc_refuse(arena, kInvalidPendingToken, out_message);
    }
    femu_slice_t remembered;
    int64_t now_s = femu_services_i128_to_ts(now).seconds;
    if (!femu_oidc_pending_get(svc->oidc_used, pt->u.str_val, ctx->ns, authority, now_s, &remembered)) {
      return oidc_refuse(arena, kInvalidPendingToken, out_message);
    }
    /* The arena's copy: a blocking function run by this request may serve another that forgets the original. */
    femu_slice_t raw = femu_svc_arena_dup(arena, remembered);
    femu_json_val_t original;
    if (raw.ptr == NULL) return AUTH_OIDC_OOM;
    if (femu_json_parse(raw, arena, &original) != FEMU_JSON_OK || original.kind != FEMU_JSON_OBJECT) {
      return oidc_refuse(arena, kInvalidPendingToken, out_message);
    }
    femu_slice_t uri = oidc_text(&original, "requestUri");
    if (uri.ptr == NULL) return oidc_refuse(arena, kInvalidPendingToken, out_message);
    femu_slice_t asked = oidc_text(body, "requestUri");
    if (asked.ptr == NULL || !femu_slice_eq(asked, uri)) return oidc_refuse(arena, "INVALID_REQUEST_URI", out_message);
    const femu_json_val_t *pb = femu_json_object_get(&original, OIDC_S("postBody"));
    femu_json_val_t resumed;
    if (!oidc_resumed_body(body, pb != NULL ? pb : &kOidcNull, arena, &resumed)) return AUTH_OIDC_OOM;
    ctx->incoming = femu_svc_arena_dup(arena, pt->u.str_val);
    if (ctx->incoming.ptr == NULL) return AUTH_OIDC_OOM;
    *body = resumed;
    verdict = AUTH_OIDC_VERIFIED;
  }
  if (!oidc_request_json(body, arena, &ctx->request_json)) return AUTH_OIDC_OOM;
  return verdict;
}

static bool oidc_scope_generation_matches(const femu_services_t *svc, const auth_oidc_request_t *ctx) {
  if (ctx->invalidated || (ctx->daemon && svc->oidc_daemon_generation != ctx->generation)) return false;
  uint8_t current[32];
  bool daemon;
  oidc_namespace(svc, ctx->project, ctx->tenant, ctx->tenant_incarnation, current, &daemon);
  return daemon == ctx->daemon && memcmp(current, ctx->ns, sizeof(current)) == 0;
}

auth_oidc_outcome_t auth_oidc_recheck_provider(const femu_services_t *svc, const auth_oidc_verified_t *verified,
                                              femu_arena_t *arena) {
  const auth_oidc_request_t *ctx = svc->oidc_request;
  if (ctx == NULL || !oidc_scope_generation_matches(svc, ctx) ||
      !femu_slice_eq(ctx->tenant, auth_tenant_current()) ||
      ctx->tenant_incarnation != auth_tenant_current_incarnation()) {
    return AUTH_OIDC_REFUSED;
  }
  auth_oidc_config_t current;
  bool found;
  if (!auth_oidc_config_get(svc, verified->provider_id, arena, &found, &current) || arena->allocation_failed) {
    return AUTH_OIDC_OOM;
  }
  bool matches = found && current.enabled && femu_slice_eq(current.issuer, verified->issuer) &&
                 femu_slice_eq(current.client_id, verified->client_id);
  return matches ? AUTH_OIDC_VERIFIED : AUTH_OIDC_REFUSED;
}

/* Resolve the exact scope again after the request's project and tenant staging scopes have been left. */
static bool oidc_current_scope(const femu_services_t *svc, const auth_oidc_request_t *ctx) {
  if (!oidc_scope_generation_matches(svc, ctx)) return false;
  if (ctx->tenant.len == 0U) return true;
  femu_session_registry_t *reg = (femu_session_registry_t *)(uintptr_t)svc->profile.auth_sessions;
  const femu_cow_btree_t *project_store = ctx->daemon ? &svc->auth_store : femu_sessions_auth_store(reg, ctx->project);
  return auth_tenant_live_matches(project_store, ctx->tenant, ctx->tenant_incarnation);
}

bool auth_oidc_continuation_finish(femu_services_t *svc, const auth_oidc_request_t *ctx, femu_i128_t now, femu_arena_t *arena,
                                   femu_slice_t *body) {
  if (!oidc_current_scope(svc, ctx)) return false;
  femu_json_val_t answer;
  if (femu_json_parse(*body, arena, &answer) != FEMU_JSON_OK || answer.kind != FEMU_JSON_OBJECT) return true;
  if (oidc_text(&answer, "providerId").ptr == NULL) return true;
  const femu_json_val_t *confirm = femu_json_object_get(&answer, OIDC_S("needConfirmation"));
  femu_slice_t refusal = oidc_text(&answer, "errorMessage");
  bool continued = oidc_text(&answer, "idToken").ptr != NULL || oidc_text(&answer, "mfaPendingCredential").ptr != NULL ||
                   (confirm != NULL && confirm->kind == FEMU_JSON_BOOL && confirm->u.bool_val) ||
                   femu_slice_eq(refusal, OIDC_S("EMAIL_EXISTS")) ||
                   femu_slice_eq(refusal, OIDC_S("FEDERATED_USER_ID_ALREADY_LINKED")) ||
                   femu_slice_eq(refusal, OIDC_S("PROVIDER_ALREADY_LINKED"));
  if (!continued) return true;
  char minted[FEMU_OIDC_PENDING_TOKEN_MAX + 1U];
  femu_slice_t token = ctx->incoming;
  if (token.len == 0U) {
    size_t minted_len = 0U;
    femu_oidc_pending_t kept = oidc_pending_remember_for_scope(svc, ctx, femu_services_i128_to_ts(now).seconds, minted,
                                                             &minted_len);
    /* As `remember_idp_sign_in` answering `None`: the sign-in stands, without a continuation. */
    if (kept != FEMU_OIDC_PENDING_REMEMBERED) return true;
    token = femu_slice_from_bytes((const uint8_t *)minted, minted_len);
  }
  /* The answer is a JSON object written by this service: its last byte is its closing brace. */
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, body->len + token.len + 32U);
  (void)femu_sbuf_put(&b, body->ptr, body->len - 1U);
  (void)femu_sbuf_puts(&b, ",\"pendingToken\":");
  (void)femu_sbuf_put_json_str(&b, token);
  (void)femu_sbuf_put_byte(&b, '}');
  femu_slice_t continued_body;
  if (femu_sbuf_finish_arena(&b, &continued_body)) *body = continued_body;
  return true;
}
