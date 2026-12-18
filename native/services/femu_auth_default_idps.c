#include "femu_auth_internal.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

/* Default identity provider configurations of Identity Platform (Admin v2, `defaultSupportedIdpConfigs`) (reference identity_toolkit.rs `default_idp_config_management` 8107-8170, `valid_idp_id` 8224,
 * `parse_default_idp` 8232, `apple_sign_in_config` 8242, `patch_default_idp` 8250, `default_idp_json` 8270,
 * `supported_idps` 4175; production's answers in AUTH-FEDERATION record-oidc `provider-config/default-supported`):
 *
 *   POST   [admin/]v2/projects/{p}[/tenants/{t}]/defaultSupportedIdpConfigs?idpId={id}   create
 *   GET    [admin/]v2/projects/{p}[/tenants/{t}]/defaultSupportedIdpConfigs              list, in creation order
 *   GET    [admin/]v2/projects/{p}[/tenants/{t}]/defaultSupportedIdpConfigs/{id}         read
 *   PATCH  [admin/]v2/projects/{p}[/tenants/{t}]/defaultSupportedIdpConfigs/{id}         update the masked members
 *   DELETE [admin/]v2/projects/{p}[/tenants/{t}]/defaultSupportedIdpConfigs/{id}         delete
 *   GET    admin/v2/defaultSupportedIdps                                                  the IdPs one may name
 *
 * `femu_auth_providers_route` recognizes the paths and checks the owner's credential; a tenant's path runs in the
 * tenant's store. A configuration is the store's key `didp/<id>` with the value `<20-digit creation number>
 * <document>`; `didpseq` numbers them. Which identity provider IDs production accepts is unobserved: as the reference,
 * any ID of provider-ID characters. This build's own bounds: at most AUTH_DIDP_MAX_CONFIGS per scope, string members
 * of at most 4096 bytes without control characters, and an `appleSignInConfig` of at most 4096 bytes as written. */

#define AUTH_DIDP_MAX_CONFIGS 1000U
#define AUTH_DIDP_ID_MAX 128U
#define AUTH_DIDP_APPLE_MAX 4096U

static const char kDidpPrefix[] = "didp/";
static const char kDidpEnd[] = "didp0";
static const char kDidpSeqKey[] = "didpseq";

typedef struct {
  femu_slice_t id;
  bool enabled;
  bool has_client_id;
  femu_slice_t client_id;
  bool has_client_secret;
  femu_slice_t client_secret;
  femu_slice_t apple; /* the object as written, or empty for none */
} didp_t;


static bool didp_ok_reply(femu_sbuf_t *b,
                          femu_arena_t *arena,
                          uint16_t *out_status,
                          const char **out_reason,
                          const char **out_content_type,
                          femu_slice_t *out_body) {
  if (!femu_sbuf_finish_arena(b, out_body)) return auth_reply_oom(arena, AUTH_OUT);
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  return true;
}


/* `optional_bool`: absent is false; anything but a boolean is refused. */
static bool didp_bool(const femu_json_val_t *body, const char *name, bool *out) {
  const femu_json_val_t *v = femu_json_object_get(body, femu_slice_from_cstr(name));
  *out = false;
  if (v == NULL) return true;
  if (v->kind != FEMU_JSON_BOOL) return false;
  *out = v->u.bool_val;
  return true;
}

/* `optional_string`: absent or null is none; a kept string; anything else is refused. */
static bool didp_string(const femu_json_val_t *body, const char *name, bool *out_has, femu_slice_t *out) {
  const femu_json_val_t *v = femu_json_object_get(body, femu_slice_from_cstr(name));
  *out_has = false;
  *out = femu_slice_from_bytes(NULL, 0U);
  if (v == NULL || v->kind == FEMU_JSON_NULL) return true;
  if (v->kind != FEMU_JSON_STRING || !femu_auth_plain_text_ok(v->u.str_val.ptr, v->u.str_val.len, AUTH_IDP_MAX_TEXT)) return false;
  *out_has = true;
  *out = v->u.str_val;
  return true;
}

/* `apple_sign_in_config`: absent or null is none; an object is kept as written; anything else is refused. */
static bool didp_apple(const femu_json_val_t *body, femu_arena_t *arena, femu_slice_t *out) {
  const femu_json_val_t *v = femu_json_object_get(body, femu_slice_from_cstr("appleSignInConfig"));
  *out = femu_slice_from_bytes(NULL, 0U);
  if (v == NULL || v->kind == FEMU_JSON_NULL) return true;
  if (v->kind != FEMU_JSON_OBJECT) return false;
  femu_slice_t text;
  if (femu_json_write(v, arena, &text) != FEMU_JSON_OK || text.len > AUTH_DIDP_APPLE_MAX) return false;
  *out = text;
  return true;
}

/* The document: stored with `withSeq` (`<seq> {...}` with `enabled` always), answered as production answers it (a
 * false `enabled` left out). */
static void didp_put(femu_sbuf_t *b, const didp_t *c, bool stored) {
  (void)femu_sbuf_puts(b, c->enabled ? "\"enabled\":true" : stored ? "\"enabled\":false" : "");
  bool first = !c->enabled && !stored;
  if (c->has_client_id) {
    (void)femu_sbuf_puts(b, first ? "\"clientId\":" : ",\"clientId\":");
    (void)femu_sbuf_put_json_str(b, c->client_id);
    first = false;
  }
  if (c->has_client_secret) {
    (void)femu_sbuf_puts(b, first ? "\"clientSecret\":" : ",\"clientSecret\":");
    (void)femu_sbuf_put_json_str(b, c->client_secret);
    first = false;
  }
  if (c->apple.len > 0U) {
    (void)femu_sbuf_puts(b, first ? "\"appleSignInConfig\":" : ",\"appleSignInConfig\":");
    (void)femu_sbuf_put(b, c->apple.ptr, c->apple.len);
  }
}

static void didp_put_answer(const femu_services_t *svc, femu_sbuf_t *b, femu_slice_t project, const didp_t *c) {
  (void)femu_sbuf_put_byte(b, '{');
  auth_idp_put_name(svc, b, project, AUTH_IDP_DEFAULT, c->id);
  bool emulator = svc->profile.kind == FEMU_PROFILE_EMULATOR;
  bool any = emulator || c->enabled || c->has_client_id || c->has_client_secret || c->apple.len > 0U;
  if (any) (void)femu_sbuf_put_byte(b, ',');
  didp_put(b, c, emulator);
  (void)femu_sbuf_put_byte(b, '}');
}

static bool didp_reply(const femu_services_t *svc,
                       femu_slice_t project,
                       const didp_t *c,
                       femu_arena_t *arena,
                       uint16_t *out_status,
                       const char **out_reason,
                       const char **out_content_type,
                       femu_slice_t *out_body) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 256U + c->client_id.len + c->client_secret.len + c->apple.len);
  didp_put_answer(svc, &b, project, c);
  return didp_ok_reply(&b, arena, AUTH_OUT);
}

/* Reads a stored value back; `false` when it is not one this file wrote. */
static bool didp_read(femu_slice_t id, femu_slice_t value, femu_arena_t *arena, uint64_t *out_seq, didp_t *out) {
  memset(out, 0, sizeof(*out));
  if (value.len < 22U || value.ptr[20] != (uint8_t)' ') return false;
  uint64_t seq = 0U;
  for (size_t i = 0U; i < 20U; i++) {
    if (value.ptr[i] < '0' || value.ptr[i] > '9') return false;
    seq = seq * 10U + (uint64_t)(value.ptr[i] - '0');
  }
  femu_json_val_t doc;
  if (femu_json_parse(femu_slice_from_bytes(value.ptr + 21U, value.len - 21U), arena, &doc) != FEMU_JSON_OK || doc.kind != FEMU_JSON_OBJECT) {
    return false;
  }
  out->id = id;
  *out_seq = seq;
  return didp_bool(&doc, "enabled", &out->enabled) && didp_string(&doc, "clientId", &out->has_client_id, &out->client_id) &&
         didp_string(&doc, "clientSecret", &out->has_client_secret, &out->client_secret) && didp_apple(&doc, arena, &out->apple);
}

static femu_slice_t didp_key(femu_arena_t *arena, femu_slice_t id) {
  size_t p = sizeof(kDidpPrefix) - 1U;
  uint8_t *k = (uint8_t *)femu_arena_alloc(arena, p + id.len);
  if (k == NULL) return femu_slice_from_bytes(NULL, 0U);
  memcpy(k, kDidpPrefix, p);
  if (id.len > 0U) memcpy(k + p, id.ptr, id.len);
  return femu_slice_from_bytes(k, p + id.len);
}

static bool didp_load(const femu_services_t *svc, femu_slice_t id, femu_arena_t *arena, bool *out_found, uint64_t *out_seq, didp_t *out) {
  *out_found = false;
  femu_slice_t key = didp_key(arena, id);
  if (key.ptr == NULL) return false;
  femu_slice_t raw;
  if (!femu_btree_get(&svc->auth_store, key, &raw)) return true;
  femu_slice_t copy = femu_svc_arena_dup(arena, raw);
  if (copy.ptr == NULL) return false;
  *out_found = didp_read(id, copy, arena, out_seq, out);
  return true;
}

/* Writes configuration `c` (and the next creation number when `bump` is set) in one fork of the store. */
static bool didp_store(femu_services_t *svc, const didp_t *c, uint64_t seq, bool bump, femu_arena_t *arena) {
  femu_slice_t key = didp_key(arena, c->id);
  if (key.ptr == NULL) return false;
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 256U + c->client_id.len + c->client_secret.len + c->apple.len);
  char head[32];
  int n = snprintf(head, sizeof(head), "%020" PRIu64 " {", seq);
  (void)femu_sbuf_put(&b, head, (size_t)n);
  didp_put(&b, c, true);
  (void)femu_sbuf_put_byte(&b, '}');
  femu_slice_t value;
  if (!femu_sbuf_finish_arena(&b, &value)) return false;
  femu_cow_btree_t staged;
  femu_btree_fork_view(&svc->auth_store, &staged);
  bool ok = femu_btree_upsert(&staged, key, value, NULL) == FEMU_STORE_OK;
  if (ok && bump) {
    char text[24];
    int tn = snprintf(text, sizeof(text), "%" PRIu64, seq + 1U);
    femu_slice_t sv = femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)text, (size_t)tn));
    ok = sv.ptr != NULL && femu_btree_upsert(&staged, femu_slice_from_cstr(kDidpSeqKey), sv, NULL) == FEMU_STORE_OK;
  }
  if (!ok) {
    femu_btree_destroy(&staged);
    return false;
  }
  femu_btree_adopt_fork(&svc->auth_store, &staged);
  return true;
}

static uint64_t didp_next_seq(const femu_services_t *svc) {
  femu_slice_t v;
  if (!femu_btree_get(&svc->auth_store, femu_slice_from_cstr(kDidpSeqKey), &v) || v.len == 0U || v.len > 19U) return 1U;
  uint64_t n = 0U;
  for (size_t i = 0U; i < v.len; i++) {
    if (v.ptr[i] < '0' || v.ptr[i] > '9') return 1U;
    n = n * 10U + (uint64_t)(v.ptr[i] - '0');
  }
  return n;
}

/* Every configuration of the running scope, in creation order. */
typedef struct {
  femu_arena_t *arena;
  didp_t *items;
  uint64_t *seqs;
  size_t count;
  size_t cap;
  bool failed;
} didp_list_t;

static bool didp_list_cb(femu_slice_t key, femu_slice_t val, void *ctx) {
  didp_list_t *l = (didp_list_t *)ctx;
  if (l->count == l->cap) {
    size_t cap = l->cap == 0U ? 16U : l->cap * 2U;
    didp_t *items = (didp_t *)femu_arena_alloc(l->arena, cap * sizeof(didp_t));
    uint64_t *seqs = (uint64_t *)femu_arena_alloc(l->arena, cap * sizeof(uint64_t));
    if (items == NULL || seqs == NULL) {
      l->failed = true;
      return false;
    }
    if (l->count > 0U) {
      memcpy(items, l->items, l->count * sizeof(didp_t));
      memcpy(seqs, l->seqs, l->count * sizeof(uint64_t));
    }
    l->items = items;
    l->seqs = seqs;
    l->cap = cap;
  }
  size_t p = sizeof(kDidpPrefix) - 1U;
  femu_slice_t id = femu_svc_arena_dup(l->arena, femu_slice_from_bytes(key.ptr + p, key.len - p));
  femu_slice_t copy = femu_svc_arena_dup(l->arena, val);
  if (id.ptr == NULL || copy.ptr == NULL) {
    l->failed = true;
    return false;
  }
  if (didp_read(id, copy, l->arena, &l->seqs[l->count], &l->items[l->count])) l->count++;
  return true;
}

static bool didp_list_all(const femu_services_t *svc, femu_arena_t *arena, didp_list_t *out) {
  memset(out, 0, sizeof(*out));
  out->arena = arena;
  femu_range_bound_t from = {FEMU_BOUND_INCLUDED, femu_slice_from_cstr(kDidpPrefix)};
  femu_range_bound_t to = {FEMU_BOUND_EXCLUDED, femu_slice_from_cstr(kDidpEnd)};
  (void)femu_btree_range_scan(&svc->auth_store, from, to, false, 0U, 0U, didp_list_cb, out);
  if (out->failed) return false;
  for (size_t i = 1U; i < out->count; i++) {
    for (size_t j = i; j > 0U && out->seqs[j - 1U] > out->seqs[j]; j--) {
      uint64_t s = out->seqs[j];
      out->seqs[j] = out->seqs[j - 1U];
      out->seqs[j - 1U] = s;
      didp_t c = out->items[j];
      out->items[j] = out->items[j - 1U];
      out->items[j - 1U] = c;
    }
  }
  return true;
}

/* `paged_provider_list`: an empty list is `{}` (production), a page token names the last one of the page before. */
static bool didp_list(const femu_services_t *svc,
                      femu_slice_t project,
                      const femu_qparams_t *qp,
                      femu_arena_t *arena,
                      uint16_t *out_status,
                      const char **out_reason,
                      const char **out_content_type,
                      femu_slice_t *out_body) {
  didp_list_t l;
  if (!didp_list_all(svc, arena, &l)) return auth_reply_oom(arena, AUTH_OUT);
  size_t start = 0U;
  femu_slice_t token;
  if (femu_svc_get_qparam(qp, "pageToken", &token)) {
    size_t at = l.count;
    for (size_t i = 0U; i < l.count && at == l.count; i++) {
      if (femu_slice_eq(l.items[i].id, token)) at = i;
    }
    if (at == l.count) return auth_idp_reply_error(svc, arena, 400U, "INVALID_ARGUMENT", AUTH_OUT);
    start = at + 1U;
  }
  size_t page = auth_idp_page_size(qp);
  size_t remaining = l.count - start;
  size_t shown = remaining > page ? page : remaining;
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 256U + shown * 256U);
  (void)femu_sbuf_put_byte(&b, '{');
  if (shown > 0U || svc->profile.kind == FEMU_PROFILE_EMULATOR) {
    (void)femu_sbuf_puts(&b, "\"defaultSupportedIdpConfigs\":[");
    for (size_t i = 0U; i < shown; i++) {
      if (i > 0U) (void)femu_sbuf_put_byte(&b, ',');
      didp_put_answer(svc, &b, project, &l.items[start + i]);
    }
    (void)femu_sbuf_put_byte(&b, ']');
  }
  if (remaining > page) {
    (void)femu_sbuf_puts(&b, ",\"nextPageToken\":");
    (void)femu_sbuf_put_json_str(&b, l.items[start + page - 1U].id);
  }
  (void)femu_sbuf_put_byte(&b, '}');
  return didp_ok_reply(&b, arena, AUTH_OUT);
}

/* `patch_default_idp`: each path of `updateMask` replaces its member; an unknown path is refused. */
static bool didp_patch(const femu_json_val_t *body, femu_slice_t mask, femu_arena_t *arena, didp_t *c) {
  size_t i = 0U;
  while (i < mask.len) {
    size_t j = i;
    while (j < mask.len && mask.ptr[j] != (uint8_t)',') j++;
    femu_slice_t f = femu_slice_from_bytes(mask.ptr + i, j - i);
    static const char kApple[] = "appleSignInConfig";
    size_t al = sizeof(kApple) - 1U;
    bool apple = f.len >= al && memcmp(f.ptr, kApple, al) == 0 && (f.len == al || f.ptr[al] == (uint8_t)'.');
    bool ok;
    if (femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"enabled", sizeof("enabled") - 1U)) {
      ok = didp_bool(body, "enabled", &c->enabled);
    } else if (femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"clientId", sizeof("clientId") - 1U)) {
      ok = didp_string(body, "clientId", &c->has_client_id, &c->client_id);
    } else if (femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"clientSecret", sizeof("clientSecret") - 1U)) {
      ok = didp_string(body, "clientSecret", &c->has_client_secret, &c->client_secret);
    } else if (apple) {
      ok = didp_apple(body, arena, &c->apple);
    } else {
      ok = femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"name", sizeof("name") - 1U);
    }
    if (!ok) return false;
    i = j + 1U;
  }
  return true;
}

static bool didp_create(femu_services_t *svc,
                        femu_slice_t project,
                        const femu_http1_req_t *req,
                        const femu_qparams_t *qp,
                        femu_arena_t *arena,
                        uint16_t *out_status,
                        const char **out_reason,
                        const char **out_content_type,
                        femu_slice_t *out_body) {
  femu_slice_t id;
  if (!femu_svc_get_qparam(qp, "idpId", &id) || !femu_auth_prefixed_id_ok(id.ptr, id.len, (const uint8_t *)"", 0U, AUTH_DIDP_ID_MAX)) return auth_idp_reply_error(svc, arena, 400U, "INVALID_ARGUMENT", AUTH_OUT);
  femu_json_val_t body;
  if (femu_json_parse(req->body, arena, &body) != FEMU_JSON_OK || body.kind != FEMU_JSON_OBJECT) {
    return auth_idp_reply_error(svc, arena, 400U, "INVALID_ARGUMENT", AUTH_OUT);
  }
  didp_t c;
  memset(&c, 0, sizeof(c));
  c.id = id;
  if (!didp_bool(&body, "enabled", &c.enabled) || !didp_string(&body, "clientId", &c.has_client_id, &c.client_id) ||
      !didp_string(&body, "clientSecret", &c.has_client_secret, &c.client_secret) || !didp_apple(&body, arena, &c.apple)) {
    return auth_idp_reply_error(svc, arena, 400U, "INVALID_ARGUMENT", AUTH_OUT);
  }
  didp_t existing;
  bool found = false;
  uint64_t seq = 0U;
  if (!didp_load(svc, id, arena, &found, &seq, &existing)) return auth_reply_oom(arena, AUTH_OUT);
  if (found) return auth_idp_reply_error(svc, arena, 409U, "ALREADY_EXISTS", AUTH_OUT);
  didp_list_t l;
  if (!didp_list_all(svc, arena, &l)) return auth_reply_oom(arena, AUTH_OUT);
  if (l.count >= AUTH_DIDP_MAX_CONFIGS) return auth_idp_reply_error(svc, arena, 400U, "QUOTA_EXCEEDED : too many provider configurations", AUTH_OUT);
  if (!didp_store(svc, &c, didp_next_seq(svc), true, arena)) return auth_reply_oom(arena, AUTH_OUT);
  return didp_reply(svc, project, &c, arena, AUTH_OUT);
}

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
                             femu_slice_t *out_body) {
  if (!has_id) {
    return femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"POST", sizeof("POST") - 1U) ? didp_create(svc, project, req, qp, arena, AUTH_OUT) : didp_list(svc, project, qp, arena, AUTH_OUT);
  }
  if (!femu_auth_prefixed_id_ok(id.ptr, id.len, (const uint8_t *)"", 0U, AUTH_DIDP_ID_MAX)) return auth_idp_reply_error(svc, arena, 400U, "INVALID_ARGUMENT", AUTH_OUT);
  didp_t c;
  bool found = false;
  uint64_t seq = 0U;
  if (!didp_load(svc, id, arena, &found, &seq, &c)) return auth_reply_oom(arena, AUTH_OUT);
  if (!found) return auth_idp_reply_error(svc, arena, 404U, "CONFIGURATION_NOT_FOUND", AUTH_OUT);
  if (femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"GET", sizeof("GET") - 1U)) return didp_reply(svc, project, &c, arena, AUTH_OUT);
  if (femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"DELETE", sizeof("DELETE") - 1U)) {
    femu_slice_t key = didp_key(arena, id);
    if (key.ptr == NULL) return auth_reply_oom(arena, AUTH_OUT);
    femu_cow_btree_t staged;
    femu_btree_fork_view(&svc->auth_store, &staged);
    if (femu_btree_remove(&staged, key, NULL) != FEMU_STORE_OK) {
      femu_btree_destroy(&staged);
      return auth_reply_oom(arena, AUTH_OUT);
    }
    femu_btree_adopt_fork(&svc->auth_store, &staged);
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    *out_body = femu_slice_from_cstr("{}");
    return true;
  }
  femu_json_val_t body;
  if (femu_json_parse(req->body, arena, &body) != FEMU_JSON_OK || body.kind != FEMU_JSON_OBJECT) {
    return auth_idp_reply_error(svc, arena, 400U, "INVALID_ARGUMENT", AUTH_OUT);
  }
  femu_slice_t mask = femu_slice_from_bytes(NULL, 0U);
  (void)femu_svc_get_qparam(qp, "updateMask", &mask);
  if (!didp_patch(&body, mask, arena, &c)) return auth_idp_reply_error(svc, arena, 400U, "INVALID_ARGUMENT", AUTH_OUT);
  if (!didp_store(svc, &c, seq, false, arena)) return auth_reply_oom(arena, AUTH_OUT);
  return didp_reply(svc, project, &c, arena, AUTH_OUT);
}

bool auth_default_idp_reply_supported(femu_arena_t *arena,
                                      uint16_t *out_status,
                                      const char **out_reason,
                                      const char **out_content_type,
                                      femu_slice_t *out_body) {
  (void)arena;
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  *out_body = femu_slice_from_cstr(
      "{\"defaultSupportedIdps\":[{\"idpId\":\"apple.com\"},{\"idpId\":\"facebook.com\"},{\"idpId\":\"gc.apple.com\"},"
      "{\"idpId\":\"github.com\"},{\"idpId\":\"google.com\"},{\"idpId\":\"linkedin.com\"},{\"idpId\":\"microsoft.com\"},"
      "{\"idpId\":\"playgames.google.com\"},{\"idpId\":\"twitter.com\"},{\"idpId\":\"yahoo.com\"}]}");
  return true;
}
