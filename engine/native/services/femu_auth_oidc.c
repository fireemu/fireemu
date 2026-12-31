#include "femu_auth_internal.h"
#include "femu_auth_extra_scan.h"
#include "femu_auth_oidc_cache.h"
#include "femu_auth_oidc_encode.h"
#include "femu_auth_oidc_text.h"
#include "femu_auth_oidc_policy.h"
#include "femu_auth_oidc_resume.h"
#include "femu_auth_oidc_indices.h"
#include "femu_auth_oidc_requests.h"
#include "femu_auth_management_reply.h"
#include "femu_auth_tenant_numbers.h"
#include "femu_auth_provider_scan.h"
#include "femu_auth_provider_records.h"
#include "femu_tx_pal.h"
#include "femu_appcheck_text_out.h"
#include "femu_auth_time_scan.h"
#include "femu_control_sessions.h"
#include "femu_session_scope.h"

#include "femu_auth_outbound_uri.h"
#include <limits.h>
#include "femu_auth_saml_verify_rules.h"
#include <stdlib.h>
#include <string.h>

extern bool femu_saml_remember(struct femu_saml_requests **table, const uint8_t scope[32], uint64_t generation, femu_slice_t session, femu_slice_t request, int64_t now);
extern size_t femu_saml_verify(struct femu_saml_requests *table, const uint8_t scope[32], uint64_t generation, femu_slice_t session, const femu_json_val_t *config,
                               femu_slice_t payload, int64_t seconds, uint32_t nanos, uint8_t *output, size_t capacity);

/* The claims an ID token carries of its own; every other one goes to the raw user info. */
static const char kOidcStandardClaims[] =
    "iss\0" "sub\0" "aud\0" "exp\0" "iat\0" "auth_time\0" "nonce\0" "acr\0" "amr\0" "azp\0" "at_hash\0" "c_hash\0"
    "nbf\0" "jti\0" "sid\0" "name\0" "given_name\0" "family_name\0" "middle_name\0" "nickname\0"
    "preferred_username\0" "profile\0" "picture\0" "website\0" "email\0" "email_verified\0" "gender\0" "birthdate\0"
    "zoneinfo\0" "locale\0" "phone_number\0" "phone_number_verified\0" "address\0" "updated_at\0";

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

/* Compact expired credentials or remove one scope, preserving the order of retained entries. */
static void oidc_used_sweep(femu_oidc_used_t *u, uint32_t mode, int64_t now, const uint8_t *ns) {
  size_t w = 0U;
  for (size_t r = 0U; r < u->count; r++) {
    const oidc_used_entry_t *entry = &u->entries[r];
    bool same = mode == FEMU_OIDC_SWEEP_NAMESPACE && memcmp(entry->ns, ns, 32U) == 0;
    bool keep = femu_oidc_keep(mode, entry->expires, now, same, entry->daemon, false, false);
    size_t destination;
    w = femu_oidc_compact(w, r, u->count, keep, &destination);
    if (destination < u->count) u->entries[destination] = *entry;
  }
  u->count = w;
}

bool femu_oidc_used_contains(femu_oidc_used_t *u, const uint8_t ns[32], const uint8_t key[32], int64_t now) {
  if (u == NULL) return false;
  oidc_used_sweep(u, FEMU_OIDC_SWEEP_TIME, now, NULL);
  for (size_t i = 0U; i < u->count; i++) {
    if (femu_oidc_same_entry(u->entries[i].ns, u->entries[i].key, ns, key)) return true;
  }
  return false;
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
  bool present = femu_oidc_used_contains(u, ns, key, now);
  uint64_t ticket;
  uint32_t action = femu_oidc_reservation(present, expires, now, u->last_ticket, u->count, &ticket);
  if (action == FEMU_OIDC_RESERVE_DUPLICATE) return FEMU_OIDC_USED_TAKEN;
  if (action == FEMU_OIDC_RESERVE_EXPIRED) return FEMU_OIDC_USED_RESERVED;
  if (action == FEMU_OIDC_RESERVE_OVERFLOW) return FEMU_OIDC_USED_OOM;
  if (action == FEMU_OIDC_RESERVE_EVICT) {
    size_t first = 0U;
    for (size_t i = 1U; i < u->count; i++) {
      first = femu_oidc_eviction_index(first, u->entries[first].expires, i, u->entries[i].expires);
    }
    u->entries[first] = u->entries[u->count - 1U];
    u->count--;
  }
  if (u->count == u->cap) {
    size_t cap = femu_oidc_grow(u->cap, 16U, OIDC_USED_CAPACITY, SIZE_MAX / sizeof(oidc_used_entry_t));
    if (cap == 0U) return FEMU_OIDC_USED_OOM;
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
  u->last_ticket = ticket;
  e->ticket = ticket;
  if (out_ticket != NULL) *out_ticket = e->ticket;
  return FEMU_OIDC_USED_RESERVED;
}

void femu_oidc_used_release(femu_oidc_used_t *u, uint64_t ticket) {
  if (u == NULL || ticket == 0U) return;
  for (size_t i = 0U; i < u->count; i++) {
    size_t last;
    if (femu_oidc_release_at(i, u->count, u->entries[i].ticket, ticket, &last)) {
      u->entries[i] = u->entries[last];
      u->count = last;
      return;
    }
  }
}

typedef struct {
  uintptr_t registry_id;
  size_t count;
  uint64_t serials[FEMU_SESSIONS_MAX];
} oidc_live_sessions_t;

/* A session snapshot is needed only when the caller asks to retire stale named sessions. */
static void oidc_pending_filter(femu_oidc_used_t *u, uint32_t mode, int64_t now, const uint8_t *ns, const oidc_live_sessions_t *live) {
  size_t w = 0U, named = 0U;
  for (size_t r = 0U; r < u->pending_count; r++) {
    const oidc_pending_entry_t *entry = &u->pending[r];
    bool same = mode == FEMU_OIDC_SWEEP_NAMESPACE && memcmp(entry->ns, ns, 32U) == 0;
    bool registry = mode == FEMU_OIDC_SWEEP_SESSIONS && !entry->daemon && entry->registry_id == live->registry_id;
    bool listed = registry && femu_oidc_serial_listed(live->serials, live->count, entry->named_serial);
    bool keep = femu_oidc_keep(mode, entry->expires, now, same, entry->daemon, registry, listed);
    size_t destination;
    w = femu_oidc_compact(w, r, u->pending_count, keep, &destination);
    if (keep) {
      if (!entry->daemon) named++;
      if (destination < u->pending_count) u->pending[destination] = *entry;
    } else {
      free(entry->request);
    }
  }
  u->pending_count = w;
  u->pending_named_count = named;
}

void femu_oidc_used_forget_namespace(femu_oidc_used_t *u, const uint8_t ns[32]) {
  if (u == NULL) return;
  oidc_used_sweep(u, FEMU_OIDC_SWEEP_NAMESPACE, 0, ns);
  oidc_pending_filter(u, FEMU_OIDC_SWEEP_NAMESPACE, 0, ns, NULL);
}

void femu_oidc_used_forget_daemon(femu_oidc_used_t *u) {
  if (u == NULL) return;
  oidc_used_sweep(u, FEMU_OIDC_SWEEP_DAEMON, 0, NULL);
  oidc_pending_filter(u, FEMU_OIDC_SWEEP_DAEMON, 0, NULL, NULL);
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

/* Entry, namespace, lifetime and daemon bounds are shared with the admission contracts in femu_auth_oidc_cache.h. */
femu_oidc_pending_t femu_oidc_pending_remember(femu_oidc_used_t **slot, const uint8_t ns[32], bool daemon, uint8_t authority,
                                               femu_slice_t request, int64_t now, char out_token[FEMU_OIDC_PENDING_TOKEN_MAX + 1U],
                                               size_t *out_token_len) {
  if (*slot == NULL) {
    femu_oidc_used_t *fresh = (femu_oidc_used_t *)calloc(1U, sizeof(*fresh));
    if (fresh == NULL) return FEMU_OIDC_PENDING_OOM;
    *slot = fresh;
  }
  femu_oidc_used_t *u = *slot;
  oidc_pending_filter(u, FEMU_OIDC_SWEEP_TIME, now, NULL, NULL);
  /* `can_insert`: a request, within the entry bound, the namespace's count and bytes, and a representable expiry. */
  size_t authority_len = oidc_authority_len(authority);
  int64_t expires;
  if (!femu_oidc_pending_expiry(request.len, authority_len, now, &expires)) return FEMU_OIDC_PENDING_FULL;
  size_t in_ns = 0U;
  uint64_t bytes = 0U;
  for (size_t i = 0U; i < u->pending_count; i++) {
    if (memcmp(u->pending[i].ns, ns, 32U) != 0) continue;
    in_ns++;
    size_t entry = femu_oidc_pending_size(u->pending[i].token_len, u->pending[i].request_len, oidc_authority_len(u->pending[i].authority));
    uint64_t charged;
    if (!femu_oidc_charge(bytes, entry, &charged)) return FEMU_OIDC_PENDING_FULL;
    bytes = charged;
  }
  if (!femu_oidc_pending_room(in_ns, bytes, request.len, authority_len, u->pending_count)) return FEMU_OIDC_PENDING_FULL;
  /* An opaque bearer handle: 32 bytes of the system's CSPRNG (the reference draws from the store's credential
   * entropy, which the daemon installs from the same source). */
  uint8_t random[32];
  if (!femu_crypto_random_bytes(random, sizeof(random))) return FEMU_OIDC_PENDING_FULL;
  _Static_assert(FEMU_OIDC_PENDING_TOKEN_MAX >= FEMU_OIDC_HANDLE_BYTES, "The pending token includes every encoded byte");
  femu_oidc_handle(random, (uint8_t *)out_token);
  size_t n = FEMU_OIDC_HANDLE_BYTES;
  *out_token_len = n;
  if (u->pending_count == u->pending_cap) {
    size_t cap = femu_oidc_grow(u->pending_cap, 8U, OIDC_PENDING_TOTAL, SIZE_MAX / sizeof(oidc_pending_entry_t));
    if (cap == 0U) return FEMU_OIDC_PENDING_OOM;
    oidc_pending_entry_t *grown = (oidc_pending_entry_t *)realloc(u->pending, cap * sizeof(*grown));
    if (grown == NULL) return FEMU_OIDC_PENDING_OOM;
    u->pending = grown;
    u->pending_cap = cap;
  }
  size_t live, named;
  if (!femu_oidc_append_pending(u->pending_count, u->pending_named_count, u->pending_cap, daemon, &live, &named)) {
    return FEMU_OIDC_PENDING_FULL;
  }
  uint8_t *copy = (uint8_t *)malloc(request.len);
  if (copy == NULL) return FEMU_OIDC_PENDING_OOM;
  memcpy(copy, request.ptr, request.len);
  oidc_pending_entry_t *e = &u->pending[u->pending_count];
  memset(e, 0, sizeof(*e));
  memcpy(e->ns, ns, 32U);
  e->daemon = daemon;
  u->pending_count = live;
  u->pending_named_count = named;
  e->authority = authority;
  memcpy(e->token, out_token, n + 1U);
  e->token_len = n;
  e->request = copy;
  e->request_len = request.len;
  e->issued = now;
  e->expires = expires;
  return FEMU_OIDC_PENDING_REMEMBERED;
}

static int oidc_compare_session_serial(const void *a, const void *b) {
  uint64_t left = *(const uint64_t *)a, right = *(const uint64_t *)b;
  return femu_auth_serial_order(left, right);
}

/* A named reset, restore or removal retires its registry serial. Sweep before enforcing the shared quota. */
static void oidc_pending_prune_sessions(femu_oidc_used_t *u, const femu_session_registry_t *registry) {
  if (u == NULL || u->pending_named_count == 0U) return;
  oidc_live_sessions_t live = {.registry_id = (uintptr_t)registry};
  size_t projects = registry != NULL ? femu_sessions_count(registry) : 0U;
  for (size_t i = 0U; i < projects; i++) {
    femu_slice_t project = femu_slice_from_cstr(femu_sessions_project_at(registry, i));
    uint64_t serial;
    if (femu_sessions_named_serial(registry, project, &serial, NULL) &&
        !femu_oidc_snapshot_serial(live.serials, FEMU_SESSIONS_MAX, serial, &live.count)) return;
  }
  qsort(live.serials, live.count, sizeof(live.serials[0]), oidc_compare_session_serial);
  oidc_pending_filter(u, FEMU_OIDC_SWEEP_SESSIONS, 0, NULL, &live);
}

static femu_oidc_pending_t oidc_pending_remember_for_scope(femu_services_t *svc, const auth_oidc_request_t *ctx,
                                                           int64_t now, char token[FEMU_OIDC_PENDING_TOKEN_MAX + 1U],
                                                           size_t *token_len) {
  const femu_session_registry_t *registry = svc->profile.auth_sessions;
  uint64_t serial = 0U;
  bool known = !ctx->daemon && registry != NULL && femu_sessions_named_serial(registry, ctx->project, &serial, NULL);
  if (!femu_oidc_scope_known(ctx->daemon, registry != NULL, known)) {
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
    if (!femu_oidc_pending_admitted(memcmp(e->ns, ns, 32U) == 0, e->authority, authority, e->issued, e->expires, now)) return false;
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
    femu_tx_pack_u64_be(len, (uint64_t)parts[i].len);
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
  uint8_t incarnation[20];
  size_t start = femu_tn_decimal(tenant_incarnation, false, incarnation);
  char epoch[FEMU_SESSION_EPOCH_HEX + 1U];
  bool named = femu_session_epoch(svc, project, tenant, false, epoch);
  femu_slice_t parts[4] = {project, tenant, femu_slice_from_bytes(incarnation + start, sizeof(incarnation) - start),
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
    ctx->invalidated = femu_oidc_invalidate(ctx->invalidated, ctx->continuation, ctx->ns, ns);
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
  const uint8_t *uri = request_uri.len > 0U ? request_uri.ptr : (const uint8_t *)"";
  size_t qmark, hash;
  femu_oidc_uri_delimiters(uri, request_uri.len, &qmark, &hash);
  size_t start, length;
  if (femu_oidc_part(qmark, hash, &start, &length)) {
    femu_svc_parse_qparams(femu_slice_from_bytes(uri + start, length), arena, &out->layers[0]);
  }
  femu_svc_parse_qparams(post_body, arena, &out->layers[1]);
  if (femu_oidc_part(hash, request_uri.len, &start, &length)) {
    femu_svc_parse_qparams(femu_slice_from_bytes(uri + start, length), arena, &out->layers[2]);
  }
}

static bool oidc_param(const oidc_params_t *p, const char *name, femu_slice_t *out) {
  _Static_assert(sizeof(p->layers[0].keys) / sizeof(p->layers[0].keys[0]) == 32U, "The parameter cursor covers a complete layer");
  femu_slice_t wanted = femu_slice_from_cstr(name);
  size_t offset = 0U, layer, index;
  while (femu_oidc_previous_param(p->layers[0].count, p->layers[1].count, p->layers[2].count, offset, &layer, &index)) {
    if (femu_slice_eq(p->layers[layer].keys[index], wanted)) {
      *out = p->layers[layer].vals[index];
      return true;
    }
    offset++;
  }
  return false;
}

/* --- The compact JWS --- */

auth_oidc_jws_t auth_oidc_split_jws(femu_slice_t token, femu_slice_t out_parts[3]) {
  if (token.len > OIDC_MAX_TOKEN_BYTES) return AUTH_OIDC_JWS_UNPARSABLE;
  size_t dots[2];
  if (token.len < 2U || !femu_auth_jwt_dots(token.ptr, token.len, &dots[0], &dots[1])) return AUTH_OIDC_JWS_UNPARSABLE;
  size_t payload, payload_len, signature, signature_len;
  if (!femu_oidc_part(dots[0], dots[1], &payload, &payload_len) ||
      !femu_oidc_part(dots[1], token.len, &signature, &signature_len)) return AUTH_OIDC_JWS_UNPARSABLE;
  out_parts[0] = femu_slice_from_bytes(token.ptr, dots[0]);
  out_parts[1] = femu_slice_from_bytes(token.ptr + payload, payload_len);
  out_parts[2] = femu_slice_from_bytes(token.ptr + signature, signature_len);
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
  bool object = v->kind == FEMU_JSON_OBJECT;
  const femu_json_val_t *m = object ? femu_json_object_get(v, femu_slice_from_cstr(name)) : NULL;
  bool text = m != NULL && m->kind == FEMU_JSON_STRING;
  uint32_t kind = femu_oidc_string_kind(object, text, text && m->u.str_val.ptr != NULL);
  if (kind == FEMU_OIDC_STRING_ABSENT) return femu_slice_from_bytes(NULL, 0U);
  return kind == FEMU_OIDC_STRING_VALUE ? m->u.str_val : femu_slice_from_bytes((const uint8_t *)"", 0U);
}

/* --- The configuration --- */

const femu_profile_idp_issuer_t *auth_oidc_issuer(const femu_services_t *svc, femu_slice_t issuer) {
  const femu_profile_t *p = &svc->profile;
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

/* --- Messages --- */

/* The refusal made of each slice in turn, in the arena. */
static auth_oidc_outcome_t oidc_refuse_parts(femu_arena_t *arena, const femu_slice_t *parts, size_t count, femu_slice_t *out) {
  size_t total = 1U;
  for (size_t i = 0U; i < count; i++) {
    total = femu_idp_key_space(total, parts[i].len, SIZE_MAX);
    if (total == 0U) return AUTH_OIDC_OOM;
  }
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, total);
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
  size_t capacity = femu_oidc_error_space(message.len, SIZE_MAX);
  if (capacity == 0U) return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
  femu_sbuf_init(&b, arena, capacity);
  (void)femu_sbuf_puts(&b, "{\"error\":{\"code\":400,\"message\":");
  (void)femu_sbuf_put_json_str(&b, message);
  (void)femu_sbuf_puts(&b, ",\"errors\":[{\"message\":");
  (void)femu_sbuf_put_json_str(&b, message);
  (void)femu_sbuf_puts(&b, ",\"domain\":\"global\",\"reason\":\"invalid\"}]}}");
  if (!femu_sbuf_finish_arena(&b, out_body)) {
    return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
  }
  return femu_auth_management_bad_request(out_status, out_reason, out_content_type);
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
  bool shown = false;
  bool array = aud != NULL && aud->kind == FEMU_JSON_ARRAY;
  size_t item_count;
  uint32_t kind = femu_oidc_audiences(aud != NULL && aud->kind == FEMU_JSON_STRING, array,
                                        array ? aud->u.array_val.count : 0U, &item_count);
  const femu_json_val_t *items = kind == FEMU_OIDC_AUDIENCE_LIST ? aud->u.array_val.items : aud;
  for (size_t i = 0U; i < item_count; i++) {
    bool text = items[i].kind == FEMU_JSON_STRING;
    bool equal = text && !has_client && femu_slice_eq(items[i].u.str_val, client_id);
    uint32_t action = femu_oidc_audience_step(text, equal, shown, &has_client);
    if (action == FEMU_OIDC_AUD_SKIP) continue;
    femu_slice_t a = items[i].u.str_val;
    if (action == FEMU_OIDC_AUD_MORE) (void)femu_sbuf_puts(&listed, ", ");
    shown = true;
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
  bool has_issue = iat != NULL && iat->kind == FEMU_JSON_INT64;
  bool has_expiry = exp != NULL && exp->kind == FEMU_JSON_INT64;
  int64_t issued = has_issue ? iat->u.int64_val : 0;
  int64_t expires = has_expiry ? exp->u.int64_val : 0;
  int64_t now_s = has_issue && has_expiry ? femu_services_i128_to_ts(now).seconds : 0;
  uint32_t timing = femu_oidc_claim_time(has_issue, has_expiry, issued, expires, now_s);
  if (timing == FEMU_OIDC_TIME_MALFORMED) return oidc_refuse(arena, kUnobserved, out_message);
  if (timing == FEMU_OIDC_TIME_STALE) {
    bool negative;
    uint64_t magnitude = femu_oidc_signed_seconds(issued, &negative);
    uint8_t text[20];
    size_t first = femu_tn_decimal(magnitude, false, text);
    femu_slice_t parts[4] = {OIDC_S("INVALID_IDP_RESPONSE : ID Token issued at "), OIDC_S(negative ? "-" : ""),
                             femu_slice_from_bytes(text + first, sizeof(text) - first), OIDC_S(" is stale to sign-in.")};
    return oidc_refuse_parts(arena, parts, 4U, out_message);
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
  if (ru == NULL || ru->kind != FEMU_JSON_STRING || !femu_auth_uri_absolute(ru->u.str_val.ptr, ru->u.str_val.len)) return AUTH_OIDC_NOT_MINE;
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
  /* The credential parser lowercases the provider. The verified ID must match its recorded spelling. */
  bool saml = femu_svc_prefix(provider_id.ptr, provider_id.len, (const uint8_t *)"saml.", 5U);
  uint32_t provider = femu_oidc_provider_mode(true, false, saml, femu_oidc_upper(provider_id.ptr, provider_id.len));
  if (provider == FEMU_OIDC_BAD_CASE) return oidc_refuse(arena, kNotFound, out_message);
  femu_slice_t id_token;
  bool has_token = oidc_param(&params, "id_token", &id_token);
  auth_oidc_config_t config;
  bool found = false;
  if (!auth_oidc_config_get(svc, provider_id, arena, &found, &config)) return AUTH_OIDC_OOM;
  if (!found) {
    if (provider == FEMU_OIDC_SAML) {
      bool enabled;
      femu_json_val_t doc;
      if (!auth_saml_config_get_enabled(svc, provider_id, arena, &found, &enabled, &doc)) return AUTH_OIDC_OOM;
      if (!found) return oidc_refuse(arena, kNotFound, out_message);
      if (!enabled) return oidc_refuse(arena, kDisabled, out_message);
      femu_slice_t payload;
      if (!oidc_param(&params, "SAMLResponse", &payload)) return oidc_refuse(arena, kUnobserved, out_message);
      if (femu_json_write(&doc, arena, &out->saml_config) != FEMU_JSON_OK) return AUTH_OIDC_OOM;
      bool daemon;
      oidc_namespace(svc, project, auth_tenant_current(), auth_tenant_current_incarnation(), out->namespace_digest, &daemon);
      femu_slice_t session = resuming ? (femu_slice_t){0} : oidc_text(body, "sessionId");
      femu_timestamp_t at = femu_services_i128_to_ts(now);
      const size_t capacity = 1024U * 1024U;
      uint8_t *result = femu_arena_alloc(arena, capacity);
      if (!result) return AUTH_OIDC_OOM;
      size_t len = femu_saml_verify(svc->saml_requests, out->namespace_digest, daemon ? svc->oidc_daemon_generation : 0U, session,
                                    &doc, payload, at.seconds, at.nanos, result, capacity);
      if (!len || len > capacity || femu_json_parse(femu_slice_from_bytes(result, len), arena, &out->claims) != FEMU_JSON_OK)
        return AUTH_OIDC_OOM;
      femu_slice_t error = oidc_text(&out->claims, "error");
      if (error.ptr) return oidc_refuse_parts(arena, &error, 1U, out_message);
      out->subject = oidc_text(&out->claims, "sub");
      out->provider_id = provider_id;
      if (out->subject.len) return AUTH_OIDC_VERIFIED;
      return oidc_refuse(arena, kUnobserved, out_message);
    }
    /* A built-in provider with a configuration strict cannot verify without a network fetch: a Google ID token that
     * does not parse is quoted (record-saml 7789f0); the rest is unobserved. */
    femu_slice_t didp = femu_slice_from_bytes(NULL, 0U);
    bool configured = false;
    size_t plen = sizeof("didp/") - 1U;
    size_t key_len = femu_idp_key_space(plen, provider_id.len, SIZE_MAX);
    if (key_len == 0U) return AUTH_OIDC_OOM;
    uint8_t *k = (uint8_t *)femu_arena_alloc(arena, key_len);
    if (k == NULL) return AUTH_OIDC_OOM;
    femu_auth_key_text((const uint8_t *)"didp/", plen, provider_id.ptr, provider_id.len, k, key_len);
    configured = femu_btree_get(&svc->auth_store, femu_slice_from_bytes(k, key_len), &didp);
    uint32_t action = femu_oidc_default_action(configured, femu_slice_eq(provider_id, OIDC_S("google.com")), has_token);
    /* didp_put writes enabled first. Inspect the stored flag without allocating in the request arena. */
    size_t start, bytes;
    bool enabled = configured && femu_idp_document_range(didp.len, false, &start, &bytes) &&
                   femu_svc_prefix(didp.ptr + start, bytes, (const uint8_t *)"{\"enabled\":true", sizeof("{\"enabled\":true") - 1U);
    bool fixture = !configured && femu_slice_eq(provider_id, OIDC_S("google.com")) && has_token && id_token.len && id_token.ptr[0] == '{';
    out->unverified_assertion = fixture || (enabled && has_token);
    if (action == FEMU_OIDC_DEFAULT_PARSE) {
      femu_slice_t parts3[3];
      femu_json_val_t header;
      bool parses = auth_oidc_split_jws(id_token, parts3) == AUTH_OIDC_JWS_OK && oidc_decode_json(parts3[0], arena, &header);
      if (!parses) {
        femu_slice_t parts[2] = {OIDC_S("INVALID_IDP_RESPONSE : Unable to parse Google id_token: "), id_token};
        return oidc_refuse_parts(arena, parts, 2U, out_message);
      }
    }
    return oidc_refuse(arena, action == FEMU_OIDC_DEFAULT_UNKNOWN ? kNotFound : kUnobserved, out_message);
  }
  bool reachable = config.enabled && auth_oidc_issuer(svc, config.issuer) != NULL;
  uint32_t issuer_state = femu_oidc_issuer_state(config.enabled, reachable, has_token);
  if (issuer_state == FEMU_OIDC_DISABLED) return oidc_refuse(arena, kDisabled, out_message);
  out->unverified_assertion = has_token;
  if (issuer_state == FEMU_OIDC_UNREACHABLE) return oidc_refuse(arena, kUnreachable, out_message);
  if (issuer_state == FEMU_OIDC_NO_TOKEN) {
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
  out->unverified_assertion = false;
  /* `LocalOidcTrust::check`. */
  femu_slice_t access = {0}, refresh = {0};
  (void)oidc_param(&params, "access_token", &access);
  (void)oidc_param(&params, "refresh_token", &refresh);
  if (!femu_oidc_id_token_only(config.client_id.len, access.len, refresh.len)) return oidc_refuse(arena, kUnobserved, out_message);
  out->unverified_assertion = true;
  /* `verify`: a compact RS256 JWS under the selected key. */
  femu_slice_t alg = oidc_text(&header, "alg");
  if (!femu_oidc_header_ok(femu_slice_eq(alg, OIDC_S("RS256")), femu_json_object_get(&header, OIDC_S("crit")) != NULL,
                           femu_json_object_get(&header, OIDC_S("b64")) != NULL)) {
    return oidc_refuse(arena, kSignature, out_message);
  }
  femu_slice_t signature;
  size_t signed_length;
  if (!femu_oidc_signed_prefix(id_token.len, segments[0].len, segments[1].len, segments[2].len, &signed_length) ||
      femu_base64url_decode_ex(segments[2], false, arena, &signature) != FEMU_CRYPTO_OK ||
      !femu_rsa_verify_pkcs1_sha256(key->n_be, key->e_be, femu_slice_from_bytes(id_token.ptr, signed_length), signature)) {
    return oidc_refuse(arena, kSignature, out_message);
  }
  out->unverified_assertion = false;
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
  femu_slice_t raw = {0};
  bool supplied = out->has_nonce && oidc_param(&params, "nonce", &raw);
  uint32_t nonce = femu_oidc_nonce_action(out->has_nonce, supplied, raw.len, resuming);
  if (nonce == FEMU_OIDC_NONCE_NONE) return AUTH_OIDC_VERIFIED;
  if (nonce == FEMU_OIDC_NONCE_MISSING) return oidc_refuse(arena, kNonceMissing, out_message);
  bool daemon = false;
  oidc_namespace(svc, project, auth_tenant_current(), auth_tenant_current_incarnation(), out->namespace_digest, &daemon);
  out->daemon_namespace = daemon;
  femu_slice_t cred[4] = {config.issuer, config.client_id, out->subject, out->nonce};
  oidc_digest(cred, 4U, out->credential);
  /* A resumed continuation carries the credential the request that issued it consumed: it neither checks nor
   * reserves the used set, and is verified again in every other way. */
  out->has_credential = nonce == FEMU_OIDC_NONCE_CHECK;
  int64_t now_s = femu_services_i128_to_ts(now).seconds;
  if (out->has_credential && femu_oidc_used_contains(svc->oidc_used, out->namespace_digest, out->credential, now_s)) {
    return oidc_refuse(arena, kDuplicate, out_message);
  }
  char hashed[65];
  uint8_t hashed_digest[32];
  femu_sha256(raw, hashed_digest);
  femu_appcheck_hex(hashed_digest, 32U, (uint8_t *)hashed, sizeof(hashed));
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
  if (ru == NULL || ru->kind != FEMU_JSON_STRING || !femu_auth_uri_absolute(ru->u.str_val.ptr, ru->u.str_val.len)) return AUTH_OIDC_NOT_MINE;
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
  (void)oidc_param(&params, "expires_in", &out->expires_in);
  (void)oidc_param(&params, "refresh_token", &out->refresh_token);
  (void)oidc_param(&params, "SAMLResponse", &out->saml_response);
  out->credential = out->id_token.len > 0U ? out->id_token : out->access_token;
  /* Only `oidc.` and `saml.` providers (in any case) are checked; a mixed-case one names no configuration. */
  bool oidc = provider_id.len >= 5U && femu_svc_ieq(provider_id.ptr, 5U, (const uint8_t *)"oidc.", 5U);
  bool saml = provider_id.len >= 5U && femu_svc_ieq(provider_id.ptr, 5U, (const uint8_t *)"saml.", 5U);
  uint32_t provider = femu_oidc_provider_mode(false, oidc, saml, femu_oidc_upper(provider_id.ptr, provider_id.len));
  if (provider == FEMU_OIDC_IGNORE) return AUTH_OIDC_NOT_MINE;
  if (provider == FEMU_OIDC_BAD_CASE) return oidc_refuse(arena, kNotFound, out_message);
  bool found;
  bool enabled;
  if (provider == FEMU_OIDC_SAML) {
    if (!auth_saml_config_get_enabled(svc, provider_id, arena, &found, &enabled, NULL)) return AUTH_OIDC_OOM;
  } else {
    auth_oidc_config_t config;
    if (!auth_oidc_config_get(svc, provider_id, arena, &found, &config)) return AUTH_OIDC_OOM;
    enabled = config.enabled;
  }
  uint32_t local = femu_oidc_local_config(found, found && enabled);
  if (local == FEMU_OIDC_LOCAL_NOT_FOUND) return oidc_refuse(arena, kNotFound, out_message);
  if (local == FEMU_OIDC_LOCAL_DISABLED) return oidc_refuse(arena, kDisabled, out_message);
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
  *out_email = email;
  if (email.ptr != NULL && email.len > 0U) {
    /* `canonicalize_email`: lowercased (ASCII here; the reference lowercases every letter). */
    uint8_t *lower = (uint8_t *)femu_arena_alloc(arena, email.len);
    if (lower == NULL) return false;
    femu_oidc_email_copy(email.ptr, email.len, lower);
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

bool auth_oidc_sign_in_attributes(const auth_oidc_verified_t *verified, femu_arena_t *arena, femu_json_val_t *out) {
  *out = (femu_json_val_t){.kind = FEMU_JSON_OBJECT};
  if (verified->saml_config.ptr) {
    const femu_json_val_t *attributes = femu_json_object_get(&verified->claims, OIDC_S("attributes"));
    if (!attributes || attributes->kind != FEMU_JSON_OBJECT) return false;
    *out = *attributes;
    return true;
  }
  const femu_json_member_t *source = verified->claims.u.object_val.members;
  size_t count = verified->claims.u.object_val.count;
  femu_json_member_t *members = NULL;
  size_t used = 0U;
  for (size_t i = 0U; i < count; i++) {
    uint32_t action = femu_oidc_attribute(FEMU_AUTH_NAMED(source[i].key, kOidcStandardClaims), used, i, count);
    if (action == FEMU_OIDC_ATTRIBUTE_SKIP) continue;
    if (action == FEMU_OIDC_ATTRIBUTE_ALLOCATE) {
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
  const femu_json_val_t *raw = v->saml_config.ptr ? femu_json_object_get(&v->claims, OIDC_S("attributes")) : &v->claims;
  if (!raw || femu_json_write(raw, arena, &raw_user_info) != FEMU_JSON_OK) return false;
  (void)femu_sbuf_puts(b, "\"kind\":\"identitytoolkit#VerifyAssertionResponse\",\"providerId\":");
  (void)femu_sbuf_put_json_str(b, v->provider_id);
  /* `strict_oidc_answer`: the federated ID names the provider; no context, raw ID or access token. */
  size_t federated_len = femu_oidc_response_space(v->provider_id.len, sub.len, 1U, SIZE_MAX);
  if (federated_len == 0U) return false;
  uint8_t *federated = (uint8_t *)femu_arena_alloc(arena, federated_len);
  if (federated == NULL) return false;
  femu_auth_key_text(v->provider_id.ptr, v->provider_id.len, (const uint8_t *)"", 0U, federated, federated_len);
  femu_auth_scope_tail(federated + v->provider_id.len, sub.len > 0U ? sub.ptr : (const uint8_t *)"", sub.len);
  (void)femu_sbuf_puts(b, ",\"federatedId\":");
  (void)femu_sbuf_put_json_str(b, femu_slice_from_bytes(federated, federated_len));
  if (v->saml_config.ptr) {
    (void)femu_sbuf_puts(b, ",\"context\":\"\"");
  } else {
    (void)femu_sbuf_puts(b, ",\"oauthIdToken\":");
    (void)femu_sbuf_put_json_str(b, v->id_token);
  }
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
  if (v->saml_config.ptr && !raw->u.object_val.count) return true;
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

auth_oidc_outcome_t auth_oidc_create_auth_uri(femu_services_t *svc, femu_i128_t now, const femu_json_val_t *body, femu_arena_t *arena,
                                              femu_slice_t *out_answer, femu_slice_t *out_message) {
  femu_slice_t provider_id = oidc_text(body, "providerId");
  bool saml = provider_id.len >= 5U && femu_svc_prefix(provider_id.ptr, provider_id.len, (const uint8_t *)"saml.", 5U);
  auth_oidc_config_t config = {0};
  bool enabled;
  bool found;
  femu_json_val_t saml_doc = {0};
  if (saml) {
    if (!auth_saml_config_get_enabled(svc, provider_id, arena, &found, &enabled, &saml_doc)) return AUTH_OIDC_OOM;
  } else {
    if (!auth_oidc_config_get(svc, provider_id, arena, &found, &config)) return AUTH_OIDC_OOM;
    enabled = config.enabled;
  }
  femu_slice_t continue_uri = found ? oidc_text(body, "continueUri") : femu_slice_from_bytes(NULL, 0U);
  bool absolute = continue_uri.ptr != NULL && continue_uri.len > 0U && femu_auth_uri_absolute(continue_uri.ptr, continue_uri.len);
  uint32_t issue = femu_oidc_uri_check(found, continue_uri.ptr != NULL, continue_uri.len, absolute, found && enabled, saml);
  if (issue == FEMU_OIDC_URI_UNKNOWN) return oidc_refuse(arena, kNotFound, out_message);
  if (issue == FEMU_OIDC_URI_MISSING) return oidc_refuse(arena, "MISSING_CONTINUE_URI", out_message);
  if (issue == FEMU_OIDC_URI_INVALID) return oidc_refuse(arena, "INVALID_CONTINUE_URI", out_message);
  if (issue == FEMU_OIDC_URI_DISABLED) return oidc_refuse(arena, kDisabled, out_message);
  femu_slice_t state, raw_nonce, session_id;
  if (!oidc_opaque(arena, &state) || !oidc_opaque(arena, &raw_nonce) || !oidc_opaque(arena, &session_id)) return AUTH_OIDC_OOM;
  char nonce[65];
  uint8_t nonce_digest[32];
  femu_sha256(raw_nonce, nonce_digest);
  femu_appcheck_hex(nonce_digest, 32U, (uint8_t *)nonce, sizeof(nonce));
  femu_sbuf_t uri;
  if (issue == FEMU_OIDC_URI_SAML) {
    const femu_json_val_t *idp = femu_json_object_get(&saml_doc, OIDC_S("idpConfig"));
    const femu_json_val_t *sp = femu_json_object_get(&saml_doc, OIDC_S("spConfig"));
    const femu_json_val_t *sign = femu_json_object_get(idp, OIDC_S("signRequest"));
    if (sign && sign->kind == FEMU_JSON_BOOL && sign->u.bool_val) return AUTH_OIDC_NOT_MINE;
    femu_slice_t endpoint = oidc_text(idp, "ssoUrl");
    femu_slice_t fields[] = {continue_uri, endpoint, oidc_text(sp, "spEntityId")};
    char instant[48];
    if (!cfg_format_rfc3339_millis(now, instant, NULL)) return AUTH_OIDC_OOM;
    femu_sbuf_t xml;
    femu_sbuf_init(&xml, arena, 512U);
    (void)femu_sbuf_puts(&xml, "<?xml version=\"1.0\" encoding=\"UTF-8\"?><saml2p:AuthnRequest xmlns:saml2p=\"urn:oasis:names:tc:SAML:2.0:protocol\" AssertionConsumerServiceURL=\"");
    for (size_t f = 0; f < 3U; ++f) {
      for (size_t i = 0; i < fields[f].len; ++i) {
        switch (fields[f].ptr[i]) {
          case '&': (void)femu_sbuf_puts(&xml, "&amp;"); break;
          case '<': (void)femu_sbuf_puts(&xml, "&lt;"); break;
          case '>': (void)femu_sbuf_puts(&xml, "&gt;"); break;
          case '"': (void)femu_sbuf_puts(&xml, "&quot;"); break;
          default: (void)femu_sbuf_put_byte(&xml, fields[f].ptr[i]); break;
        }
      }
      if (f == 0U) (void)femu_sbuf_puts(&xml, "\" Destination=\"");
      if (f == 1U) {
        (void)femu_sbuf_puts(&xml, "\" ID=\"_");
        (void)femu_sbuf_put(&xml, nonce, 32U);
        (void)femu_sbuf_puts(&xml, "\" IssueInstant=\"");
        (void)femu_sbuf_puts(&xml, instant);
        (void)femu_sbuf_puts(&xml, "\" ProtocolBinding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" Version=\"2.0\"><saml2:Issuer xmlns:saml2=\"urn:oasis:names:tc:SAML:2.0:assertion\">");
      }
    }
    (void)femu_sbuf_puts(&xml, "</saml2:Issuer></saml2p:AuthnRequest>");
    femu_slice_t request, encoded;
    if (!femu_sbuf_finish_arena(&xml, &request) || request.len > UINT_MAX) return AUTH_OIDC_OOM;
    /* RFC 1951の非圧縮ブロック。長さとその補数をリトルエンディアンで書く。 */
    femu_sbuf_t blocks;
    femu_sbuf_init(&blocks, arena, 1024U);
    size_t offset = 0;
    do {
      size_t chunk = saml_block_size(request.len - offset);
      uint16_t inverse = (uint16_t)(65535U - chunk);
      uint8_t header[5] = {offset + chunk == request.len, (uint8_t)chunk, (uint8_t)(chunk >> 8),
                           (uint8_t)inverse, (uint8_t)(inverse >> 8)};
      if (!femu_sbuf_put(&blocks, header, sizeof header) ||
          !femu_sbuf_put(&blocks, request.ptr + offset, chunk)) return AUTH_OIDC_OOM;
      offset += chunk;
    } while (offset < request.len);
    femu_slice_t compressed;
    if (!femu_sbuf_finish_arena(&blocks, &compressed) ||
        femu_base64_std_encode(compressed, arena, &encoded) != FEMU_CRYPTO_OK) return AUTH_OIDC_OOM;
    femu_sbuf_init(&uri, arena, 1024U);
    (void)femu_sbuf_put(&uri, endpoint.ptr, endpoint.len);
    (void)femu_sbuf_puts(&uri, "?SAMLRequest=");
    for (size_t i = 0; i < encoded.len; ++i) {
      uint8_t escaped[3];
      size_t count = femu_auth_oob_uri_byte(encoded.ptr[i], escaped);
      (void)femu_sbuf_put(&uri, escaped, count);
    }
    (void)femu_sbuf_puts(&uri, "&RelayState=");
    (void)femu_sbuf_put(&uri, state.ptr, state.len);
    uint8_t scope[32];
    bool daemon;
    femu_slice_t project = svc->auth_active_project.len ? svc->auth_active_project : svc->project_id;
    oidc_namespace(svc, project, auth_tenant_current(), auth_tenant_current_incarnation(), scope, &daemon);
    if (!femu_saml_remember(&svc->saml_requests, scope, daemon ? svc->oidc_daemon_generation : 0U, session_id,
                            femu_slice_from_bytes((const uint8_t *)nonce, 32U), femu_services_i128_to_ts(now).seconds))
      return AUTH_OIDC_OOM;
  } else {
    /* Only an issuer with a configured authorization endpoint (no discovery document is fetched), and the ID-token
     * flow; anything else is not implemented. */
    const femu_profile_idp_issuer_t *issuer = svc->profile.auth_idp_assertions_signed ? auth_oidc_issuer(svc, config.issuer) : NULL;
    if (!femu_oidc_endpoint(issuer != NULL, issuer != NULL ? issuer->authorization_endpoint.len : 0U, config.id_token)) return AUTH_OIDC_NOT_MINE;
    /* `openid`, then `email` and `profile` when the issuer lists them, in that order. */
    size_t uri_space = femu_idp_document_space(issuer->authorization_endpoint.len, config.client_id.len, continue_uri.len, 0U, SIZE_MAX);
    if (uri_space == 0U) return AUTH_OIDC_OOM;
    femu_sbuf_init(&uri, arena, uri_space);
    (void)femu_sbuf_put(&uri, issuer->authorization_endpoint.ptr, issuer->authorization_endpoint.len);
    (void)femu_sbuf_puts(&uri, "?response_type=id_token&client_id=");
    (void)femu_sbuf_put(&uri, config.client_id.ptr, config.client_id.len);
    (void)femu_sbuf_puts(&uri, "&redirect_uri=");
    (void)femu_sbuf_put(&uri, continue_uri.ptr, continue_uri.len);
    (void)femu_sbuf_puts(&uri, "&state=");
    (void)femu_sbuf_put(&uri, state.ptr, state.len);
    (void)femu_sbuf_puts(&uri, "&scope=openid");
    bool email = false, profile = false;
    for (size_t i = 0U; issuer->has_scopes && i < issuer->scope_count && !(email && profile); i++) {
      femu_slice_t scope = issuer->scopes[i];
      femu_oidc_scope_step(scope.len == 0U ? (const uint8_t *)"" : scope.ptr, scope.len, &email, &profile);
    }
    if (email) (void)femu_sbuf_puts(&uri, "+email");
    if (profile) (void)femu_sbuf_puts(&uri, "+profile");
    (void)femu_sbuf_puts(&uri, "&nonce=");
    (void)femu_sbuf_put(&uri, nonce, 64U);
  }
  femu_slice_t auth_uri;
  if (!femu_sbuf_finish_arena(&uri, &auth_uri)) return AUTH_OIDC_OOM;
  femu_sbuf_t b;
  size_t reply_space = femu_oidc_response_space(auth_uri.len, provider_id.len, 160U, SIZE_MAX);
  if (reply_space == 0U) return AUTH_OIDC_OOM;
  femu_sbuf_init(&b, arena, reply_space);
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
  size_t slots = femu_oidc_resume_slots(n, SIZE_MAX / sizeof(femu_json_member_t));
  if (slots == 0U) return false;
  femu_json_member_t *members = (femu_json_member_t *)femu_arena_alloc(arena, slots * sizeof(*members));
  if (members == NULL) return false;
  size_t w = 0U;
  bool placed = false;
  femu_slice_t pb_key = OIDC_S("postBody");
  for (size_t i = 0U; i < n; i++) {
    const femu_json_member_t *m = &body->u.object_val.members[i];
    uint32_t action = femu_oidc_resume_member(femu_slice_eq(m->key, OIDC_S("pendingToken")), femu_slice_eq(m->key, pb_key),
                                                placed, !placed && femu_slice_cmp(pb_key, m->key) < 0);
    if (action == FEMU_OIDC_MEMBER_SKIP) continue;
    size_t copy, next;
    bool insert = action == FEMU_OIDC_MEMBER_INSERT;
    if (!femu_oidc_member_slots(w, slots, insert, true, &copy, &next)) return false;
    if (insert) {
      members[w] = (femu_json_member_t){pb_key, post_body};
      placed = true;
    }
    members[copy] = *m;
    w = next;
  }
  if (!placed) {
    size_t copy, next;
    if (!femu_oidc_member_slots(w, slots, true, false, &copy, &next)) return false;
    members[w] = (femu_json_member_t){pb_key, post_body};
    w = next;
  }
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
  _Static_assert(FEMU_OIDC_PENDING_TOKEN_MAX == 256U, "The continuation policy must match the wire limit");
  bool absent = pt == NULL || pt->kind == FEMU_JSON_NULL;
  bool text = !absent && pt->kind == FEMU_JSON_STRING;
  const femu_json_val_t *post = text ? femu_json_object_get(body, OIDC_S("postBody")) : NULL;
  const femu_json_val_t *pending_id = text ? femu_json_object_get(body, OIDC_S("pendingIdToken")) : NULL;
  uint32_t resume = femu_oidc_resume_shape(absent, text, text ? pt->u.str_val.len : 0U, post == NULL || post->kind == FEMU_JSON_NULL,
                                            pending_id == NULL || pending_id->kind == FEMU_JSON_NULL);
  if (resume == FEMU_OIDC_REJECT_RESUME) return oidc_refuse(arena, kInvalidPendingToken, out_message);
  if (resume == FEMU_OIDC_READ_RESUME) {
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
    femu_slice_t asked = oidc_text(body, "requestUri");
    uint32_t issue = femu_oidc_resume_uri(uri.ptr != NULL, asked.ptr != NULL, femu_slice_eq(asked, uri));
    if (issue == FEMU_OIDC_RESUME_ORIGINAL) return oidc_refuse(arena, kInvalidPendingToken, out_message);
    if (issue == FEMU_OIDC_RESUME_MISMATCH) return oidc_refuse(arena, "INVALID_REQUEST_URI", out_message);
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
  if (!femu_oidc_scope_active(ctx->invalidated, ctx->daemon, ctx->generation, svc->oidc_daemon_generation)) return false;
  uint8_t current[32];
  bool daemon;
  oidc_namespace(svc, ctx->project, ctx->tenant, ctx->tenant_incarnation, current, &daemon);
  return daemon == ctx->daemon && memcmp(current, ctx->ns, sizeof(current)) == 0;
}

auth_oidc_outcome_t auth_oidc_recheck_provider(const femu_services_t *svc, const auth_oidc_verified_t *verified,
                                              femu_arena_t *arena) {
  const auth_oidc_request_t *ctx = svc->oidc_request;
  if (ctx == NULL || !femu_oidc_scope_matches(oidc_scope_generation_matches(svc, ctx), femu_slice_eq(ctx->tenant, auth_tenant_current()),
                                               ctx->tenant_incarnation, auth_tenant_current_incarnation())) {
    return AUTH_OIDC_REFUSED;
  }
  /* Bind the verified assertion to the exact configuration used before the hook unlocked Auth. */
  if (verified->saml_config.ptr) {
    bool found, enabled;
    femu_json_val_t doc;
    femu_slice_t current;
    if (!auth_saml_config_get_enabled(svc, verified->provider_id, arena, &found, &enabled, &doc)) return AUTH_OIDC_OOM;
    if (!found || !enabled) return AUTH_OIDC_REFUSED;
    if (femu_json_write(&doc, arena, &current) != FEMU_JSON_OK) return AUTH_OIDC_OOM;
    return femu_slice_eq(current, verified->saml_config) ? AUTH_OIDC_VERIFIED : AUTH_OIDC_REFUSED;
  }
  auth_oidc_config_t current;
  bool found;
  if (!auth_oidc_config_get(svc, verified->provider_id, arena, &found, &current) || arena->allocation_failed) {
    return AUTH_OIDC_OOM;
  }
  bool matches = femu_oidc_provider_unchanged(found, current.enabled, femu_slice_eq(current.issuer, verified->issuer),
                                                femu_slice_eq(current.client_id, verified->client_id));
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
  bool provider = oidc_text(&answer, "providerId").ptr != NULL;
  const femu_json_val_t *confirm = femu_json_object_get(&answer, OIDC_S("needConfirmation"));
  femu_slice_t refusal = oidc_text(&answer, "errorMessage");
  femu_slice_t token = ctx->incoming;
  uint32_t action = femu_oidc_response_action(provider, oidc_text(&answer, "idToken").ptr != NULL,
      oidc_text(&answer, "mfaPendingCredential").ptr != NULL, confirm != NULL && confirm->kind == FEMU_JSON_BOOL && confirm->u.bool_val,
      femu_slice_eq(refusal, OIDC_S("EMAIL_EXISTS")), femu_slice_eq(refusal, OIDC_S("FEDERATED_USER_ID_ALREADY_LINKED")),
      femu_slice_eq(refusal, OIDC_S("PROVIDER_ALREADY_LINKED")), token.len);
  if (action == FEMU_OIDC_RESPONSE_LEAVE) return true;
  char minted[FEMU_OIDC_PENDING_TOKEN_MAX + 1U];
  if (action == FEMU_OIDC_RESPONSE_MINT) {
    size_t minted_len = 0U;
    femu_oidc_pending_t kept = oidc_pending_remember_for_scope(svc, ctx, femu_services_i128_to_ts(now).seconds, minted,
                                                             &minted_len);
    /* As `remember_idp_sign_in` answering `None`: the sign-in stands, without a continuation. */
    if (kept != FEMU_OIDC_PENDING_REMEMBERED) return true;
    token = femu_slice_from_bytes((const uint8_t *)minted, minted_len);
  }
  /* The answer is a JSON object written by this service: its last byte is its closing brace. */
  femu_sbuf_t b;
  size_t capacity = femu_oidc_response_space(body->len, token.len, 32U, SIZE_MAX);
  if (capacity == 0U || body->len == 0U) return true;
  femu_sbuf_init(&b, arena, capacity);
  (void)femu_sbuf_put(&b, body->ptr, body->len - 1U);
  (void)femu_sbuf_puts(&b, ",\"pendingToken\":");
  (void)femu_sbuf_put_json_str(&b, token);
  (void)femu_sbuf_put_byte(&b, '}');
  femu_slice_t continued_body;
  if (femu_sbuf_finish_arena(&b, &continued_body)) *body = continued_body;
  return true;
}
