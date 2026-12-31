#include "femu_arena.h"
#include "femu_slice.h"
#include "femu_auth_management_reply.h"

/* The byte string is the complete supported-provider response for the strict listing route. */
#define FEMU_DEFAULT_SUPPORTED_IDPS \
      "{\"defaultSupportedIdps\":[{\"idpId\":\"apple.com\"},{\"idpId\":\"facebook.com\"},{\"idpId\":\"gc.apple.com\"}," \
      "{\"idpId\":\"github.com\"},{\"idpId\":\"google.com\"},{\"idpId\":\"linkedin.com\"},{\"idpId\":\"microsoft.com\"}," \
      "{\"idpId\":\"playgames.google.com\"},{\"idpId\":\"twitter.com\"},{\"idpId\":\"yahoo.com\"}]}"

bool auth_default_idp_reply_supported(femu_arena_t *arena,
                                      _out uint16_t *out_status,
                                      _out const char **out_reason,
                                      _out const char **out_content_type,
                                      _out femu_slice_t *out_body)
  _ensures(return && *out_status == 200 && out_body->len == 274)
  _ensures(*out_reason == (const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (79y :: 75y :: 0y :: [])))
  _ensures(*out_content_type == (const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (97y :: 112y :: 112y :: 108y :: 105y :: 99y :: 97y :: 116y :: 105y :: 111y :: 110y :: 47y :: 106y :: 115y :: 111y :: 110y :: 0y :: [])))
  _ensures(out_body->ptr == (const uint8_t *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (123y :: 34y :: 100y :: 101y :: 102y :: 97y :: 117y :: 108y :: 116y :: 83y :: 117y :: 112y :: 112y :: 111y :: 114y :: 116y :: 101y :: 100y :: 73y :: 100y :: 112y :: 115y :: 34y :: 58y :: 91y :: 123y :: 34y :: 105y :: 100y :: 112y :: 73y :: 100y :: 34y :: 58y :: 34y :: 97y :: 112y :: 112y :: 108y :: 101y :: 46y :: 99y :: 111y :: 109y :: 34y :: 125y :: 44y :: 123y :: 34y :: 105y :: 100y :: 112y :: 73y :: 100y :: 34y :: 58y :: 34y :: 102y :: 97y :: 99y :: 101y :: 98y :: 111y :: 111y :: 107y :: 46y :: 99y :: 111y :: 109y :: 34y :: 125y :: 44y :: 123y :: 34y :: 105y :: 100y :: 112y :: 73y :: 100y :: 34y :: 58y :: 34y :: 103y :: 99y :: 46y :: 97y :: 112y :: 112y :: 108y :: 101y :: 46y :: 99y :: 111y :: 109y :: 34y :: 125y :: 44y :: 123y :: 34y :: 105y :: 100y :: 112y :: 73y :: 100y :: 34y :: 58y :: 34y :: 103y :: 105y :: 116y :: 104y :: 117y :: 98y :: 46y :: 99y :: 111y :: 109y :: 34y :: 125y :: 44y :: 123y :: 34y :: 105y :: 100y :: 112y :: 73y :: 100y :: 34y :: 58y :: 34y :: 103y :: 111y :: 111y :: 103y :: 108y :: 101y :: 46y :: 99y :: 111y :: 109y :: 34y :: 125y :: 44y :: 123y :: 34y :: 105y :: 100y :: 112y :: 73y :: 100y :: 34y :: 58y :: 34y :: 108y :: 105y :: 110y :: 107y :: 101y :: 100y :: 105y :: 110y :: 46y :: 99y :: 111y :: 109y :: 34y :: 125y :: 44y :: 123y :: 34y :: 105y :: 100y :: 112y :: 73y :: 100y :: 34y :: 58y :: 34y :: 109y :: 105y :: 99y :: 114y :: 111y :: 115y :: 111y :: 102y :: 116y :: 46y :: 99y :: 111y :: 109y :: 34y :: 125y :: 44y :: 123y :: 34y :: 105y :: 100y :: 112y :: 73y :: 100y :: 34y :: 58y :: 34y :: 112y :: 108y :: 97y :: 121y :: 103y :: 97y :: 109y :: 101y :: 115y :: 46y :: 103y :: 111y :: 111y :: 103y :: 108y :: 101y :: 46y :: 99y :: 111y :: 109y :: 34y :: 125y :: 44y :: 123y :: 34y :: 105y :: 100y :: 112y :: 73y :: 100y :: 34y :: 58y :: 34y :: 116y :: 119y :: 105y :: 116y :: 116y :: 101y :: 114y :: 46y :: 99y :: 111y :: 109y :: 34y :: 125y :: 44y :: 123y :: 34y :: 105y :: 100y :: 112y :: 73y :: 100y :: 34y :: 58y :: 34y :: 121y :: 97y :: 104y :: 111y :: 111y :: 46y :: 99y :: 111y :: 109y :: 34y :: 125y :: 93y :: 125y :: 0y :: [])))
{
  (void)arena;
  out_body->ptr = (const uint8_t *)FEMU_DEFAULT_SUPPORTED_IDPS;
  out_body->len = sizeof(FEMU_DEFAULT_SUPPORTED_IDPS) - 1U;
  return femu_auth_management_ok(out_status, out_reason, out_content_type);
}

/* The management routes below need the service store and JSON builder. Their checked decisions live in the provider headers. */
#ifndef C2PULSE
#include "femu_auth_blocking.h"
#include "femu_auth_internal.h"
#include "femu_auth_extra_scan.h"
#include "femu_auth_provider_decimal.h"
#include "femu_auth_provider_scan.h"
#include "femu_auth_provider_actions.h"
#include "femu_auth_provider_records.h"
#include "femu_auth_provider_fields.h"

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
 * <document>`; `didpseq` numbers them. Strict creation requires a supported provider ID. This build's own bounds: at most AUTH_DIDP_MAX_CONFIGS per scope, string members
 * of at most 4096 bytes without control characters, and an `appleSignInConfig` of at most 4096 bytes as written. */

#define AUTH_DIDP_MAX_CONFIGS 1000U
#define AUTH_DIDP_ID_MAX 128U

static const char kDidpPrefix[] = "didp/";
static const char kDidpEnd[] = "didp0";
static const char kDidpSeqKey[] = "didpseq";

typedef struct {
  femu_slice_t id;
  bool enabled_present, enabled;
  bool has_client_id;
  femu_slice_t client_id;
  bool has_client_secret;
  femu_slice_t client_secret;
  femu_slice_t apple; /* the object as written, or empty for none */
} didp_t;

/* `optional_bool`: absent is false; anything but a boolean is refused. */
static bool didp_bool(const femu_json_val_t *body, const char *name, bool *present, bool *out) {
  const femu_json_val_t *v = femu_json_object_get(body, femu_slice_from_cstr(name));
  bool boolean = v != NULL && v->kind == FEMU_JSON_BOOL;
  uint32_t flag = femu_idp_boolean(v != NULL, v != NULL && v->kind == FEMU_JSON_NULL, false, boolean, boolean && v->u.bool_val, false);
  *present = boolean;
  *out = flag == FEMU_IDP_TRUE;
  return flag != FEMU_IDP_INVALID;
}

/* `optional_string`: absent or null is none; a kept string; anything else is refused. */
static bool didp_string(const femu_json_val_t *body, const char *name, bool *out_has, femu_slice_t *out) {
  const femu_json_val_t *v = femu_json_object_get(body, femu_slice_from_cstr(name));
  *out_has = false;
  *out = femu_slice_from_bytes(NULL, 0U);
  bool text = v != NULL && v->kind == FEMU_JSON_STRING;
  bool plain = text && femu_auth_plain_text_ok(v->u.str_val.ptr, v->u.str_val.len, AUTH_IDP_MAX_TEXT);
  uint32_t field = femu_idp_string(v == NULL || v->kind == FEMU_JSON_NULL, true, text, text ? v->u.str_val.len : 0U, plain);
  if (field != FEMU_IDP_VALUE) return field == FEMU_IDP_ABSENT;
  *out_has = true;
  *out = v->u.str_val;
  return true;
}

/* `apple_sign_in_config`: absent or null is none; an object is kept as written; anything else is refused. */
static bool didp_apple(const femu_json_val_t *body, femu_arena_t *arena, femu_slice_t *out) {
  const femu_json_val_t *v = femu_json_object_get(body, femu_slice_from_cstr("appleSignInConfig"));
  *out = femu_slice_from_bytes(NULL, 0U);
  bool object = v != NULL && v->kind == FEMU_JSON_OBJECT;
  femu_slice_t text;
  bool written = object && femu_json_write(v, arena, &text) == FEMU_JSON_OK;
  uint32_t field = femu_idp_apple(v == NULL || v->kind == FEMU_JSON_NULL, object, written, written ? text.len : 0U);
  if (field != FEMU_IDP_VALUE) return field == FEMU_IDP_ABSENT;
  *out = text;
  return true;
}

/* The document: stored with `withSeq` (`<seq> {...}` preserving omitted `enabled`), answered as production answers it (a
 * false `enabled` left out). */
static void didp_put(femu_sbuf_t *b, const didp_t *c, bool stored) {
  uint32_t flag = femu_idp_render_flag(c->enabled, stored);
  (void)femu_sbuf_puts(b, flag == FEMU_IDP_TRUE ? "\"enabled\":true" : flag == FEMU_IDP_FALSE ? "\"enabled\":false" : "");
  bool first = flag == FEMU_IDP_OMIT;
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
  bool any = femu_idp_fields(emulator, c->enabled, c->has_client_id, c->has_client_secret, c->apple.len);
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
  size_t capacity = femu_idp_document_space(c->client_id.len, c->client_secret.len, c->apple.len, 0U, SIZE_MAX);
  if (capacity == 0U) return auth_reply_oom(arena, AUTH_OUT);
  femu_sbuf_init(&b, arena, capacity);
  didp_put_answer(svc, &b, project, c);
  if (!femu_sbuf_finish_arena(&b, out_body)) return auth_reply_oom(arena, AUTH_OUT);
  return femu_auth_management_ok(out_status, out_reason, out_content_type);
}

/* Reads a stored value back; `false` when it is not one this file wrote. */
static bool didp_read(femu_slice_t id, femu_slice_t value, femu_arena_t *arena, uint64_t *out_seq, didp_t *out) {
  memset(out, 0, sizeof(*out));
  uint64_t seq = 0U;
  size_t start, bytes;
  if (!femu_auth_stored_seq(value.ptr, value.len, &seq) || !femu_idp_document_range(value.len, false, &start, &bytes)) return false;
  femu_json_val_t doc;
  if (femu_json_parse(femu_slice_from_bytes(value.ptr + start, bytes), arena, &doc) != FEMU_JSON_OK || doc.kind != FEMU_JSON_OBJECT) {
    return false;
  }
  out->id = id;
  *out_seq = seq;
  return didp_bool(&doc, "enabled", &out->enabled_present, &out->enabled) && didp_string(&doc, "clientId", &out->has_client_id, &out->client_id) &&
         didp_string(&doc, "clientSecret", &out->has_client_secret, &out->client_secret) && didp_apple(&doc, arena, &out->apple);
}

static femu_slice_t didp_key(femu_arena_t *arena, femu_slice_t id) {
  size_t p = sizeof(kDidpPrefix) - 1U;
  size_t n = femu_idp_key_space(p, id.len, SIZE_MAX);
  if (n == 0U) return femu_slice_from_bytes(NULL, 0U);
  uint8_t *k = (uint8_t *)femu_arena_alloc(arena, n);
  if (k == NULL) return femu_slice_from_bytes(NULL, 0U);
  femu_auth_key_text((const uint8_t *)kDidpPrefix, p, id.len > 0U ? id.ptr : (const uint8_t *)"", id.len, k, n);
  return femu_slice_from_bytes(k, n);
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

bool auth_default_idp_check(const femu_services_t *svc, femu_slice_t id, femu_arena_t *arena, bool *disabled) {
  *disabled = false;
  if (!id.len) return true;
  didp_t config = {0};
  uint64_t seq;
  bool found;
  if (!didp_load(svc, id, arena, &found, &seq, &config) || arena->allocation_failed) return false;
  *disabled = femu_auth_default_idp_denied(found, config.enabled_present, config.enabled);
  return true;
}

/* Writes configuration `c` (and the next creation number when `bump` is set) in one fork of the store. */
static bool didp_store(femu_services_t *svc, const didp_t *c, uint64_t seq, bool bump, femu_arena_t *arena) {
  femu_slice_t key = didp_key(arena, c->id);
  if (key.ptr == NULL) return false;
  femu_sbuf_t b;
  size_t capacity = femu_idp_document_space(c->client_id.len, c->client_secret.len, c->apple.len, 0U, SIZE_MAX);
  if (capacity == 0U) return false;
  femu_sbuf_init(&b, arena, capacity);
  char head[32];
  int n = snprintf(head, sizeof(head), "%020" PRIu64 " {", seq);
  size_t head_len = femu_auth_format_length(n, sizeof(head));
  if (head_len == 0U) {
    femu_sbuf_free(&b);
    return false;
  }
  (void)femu_sbuf_put(&b, head, head_len);
  didp_put(&b, c, c->enabled_present);
  (void)femu_sbuf_put_byte(&b, '}');
  femu_slice_t value;
  if (!femu_sbuf_finish_arena(&b, &value)) return false;
  femu_cow_btree_t staged;
  femu_btree_fork_view(&svc->auth_store, &staged);
  bool ok = femu_btree_upsert(&staged, key, value, NULL) == FEMU_STORE_OK;
  if (femu_idp_write_sequence(ok, bump)) {
    char text[24];
    int tn = snprintf(text, sizeof(text), "%" PRIu64, seq + 1U);
    size_t length = femu_auth_format_length(tn, sizeof(text));
    if (length == 0U) {
      femu_btree_destroy(&staged);
      return false;
    }
    femu_slice_t sv = femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)text, length));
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
  if (!femu_btree_get(&svc->auth_store, femu_slice_from_cstr(kDidpSeqKey), &v)) return 1U;
  return femu_idp_sequence(v.len > 0U ? v.ptr : (const uint8_t *)"", v.len);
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
    _Static_assert(sizeof(didp_t) >= sizeof(uint64_t), "The item allocation bounds the sequence allocation");
    size_t cap = femu_idp_grow(l->cap, SIZE_MAX / sizeof(didp_t));
    if (cap == 0U) {
      l->failed = true;
      return false;
    }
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
  size_t id_len, next_count;
  if (!femu_idp_collect_entry(key.len, p, l->count, l->cap, &id_len, &next_count)) {
    l->failed = true;
    return false;
  }
  femu_slice_t id = femu_svc_arena_dup(l->arena, femu_slice_from_bytes(key.ptr + p, id_len));
  femu_slice_t copy = femu_svc_arena_dup(l->arena, val);
  if (id.ptr == NULL || copy.ptr == NULL) {
    l->failed = true;
    return false;
  }
  if (didp_read(id, copy, l->arena, &l->seqs[l->count], &l->items[l->count])) l->count = next_count;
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
    size_t at = femu_idp_insert_at(out->seqs, i);
    size_t target, rows;
    if (!femu_idp_move_rows(at, i, out->count, SIZE_MAX / sizeof(*out->items), &target, &rows)) continue;
    uint64_t seq = out->seqs[i];
    didp_t item = out->items[i];
    memmove(out->seqs + target, out->seqs + at, rows * sizeof(*out->seqs));
    memmove(out->items + target, out->items + at, rows * sizeof(*out->items));
    out->seqs[at] = seq;
    out->items[at] = item;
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
    start = femu_idp_page_start(at, l.count);
    if (start == 0U) return auth_idp_reply_error(svc, arena, 400U, "INVALID_ARGUMENT", AUTH_OUT);
  }
  size_t page = auth_idp_page_size(qp);
  size_t shown;
  uint32_t window = femu_idp_window(l.count, start, page, svc->profile.kind == FEMU_PROFILE_EMULATOR, &shown);
  size_t capacity = femu_idp_page_space(shown, SIZE_MAX);
  if (capacity == 0U) return auth_reply_oom(arena, AUTH_OUT);
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, capacity);
  (void)femu_sbuf_put_byte(&b, '{');
  if (window != FEMU_IDP_PAGE_OMIT) {
    (void)femu_sbuf_puts(&b, "\"defaultSupportedIdpConfigs\":[");
    for (size_t i = 0U; i < shown; i++) {
      if (i > 0U) (void)femu_sbuf_put_byte(&b, ',');
      didp_put_answer(svc, &b, project, &l.items[start + i]);
    }
    (void)femu_sbuf_put_byte(&b, ']');
  }
  size_t cursor;
  if (femu_idp_page_cursor(l.count, start, shown, &cursor)) {
    (void)femu_sbuf_puts(&b, ",\"nextPageToken\":");
    (void)femu_sbuf_put_json_str(&b, l.items[cursor].id);
  }
  (void)femu_sbuf_put_byte(&b, '}');
  if (!femu_sbuf_finish_arena(&b, out_body)) return auth_reply_oom(arena, AUTH_OUT);
  return femu_auth_management_ok(out_status, out_reason, out_content_type);
}

/* `patch_default_idp`: each path of `updateMask` replaces its member; an unknown path is refused. */
static bool didp_patch(const femu_json_val_t *body, femu_slice_t mask, femu_arena_t *arena, didp_t *c) {
  size_t i = 0U;
  while (i < mask.len) {
    size_t width, next;
    (void)femu_idp_mask_part(mask.ptr, mask.len, i, &width, &next);
    femu_slice_t f = femu_slice_from_bytes(mask.ptr + i, width);
    static const char kApple[] = "appleSignInConfig";
    size_t al = sizeof(kApple) - 1U;
    bool apple = femu_auth_path_under(f.ptr, f.len, (const uint8_t *)kApple, al);
    bool ok;
    if (femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"enabled", sizeof("enabled") - 1U)) {
      ok = didp_bool(body, "enabled", &c->enabled_present, &c->enabled);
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
    i = next;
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
  bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  if (!femu_svc_get_qparam(qp, "idpId", &id) || !id.len)
    return auth_idp_reply_error(svc, arena, 400U, "INVALID_ARGUMENT", AUTH_OUT);
  if (!femu_auth_prefixed_id_ok(id.ptr, id.len, (const uint8_t *)"", 0U, AUTH_DIDP_ID_MAX))
    return auth_idp_reply_error(svc, arena, 400U, strict ? "INVALID_PROVIDER_ID : Invalid Idp name" : "INVALID_ARGUMENT", AUTH_OUT);
  femu_json_val_t body;
  if (femu_json_parse(req->body, arena, &body) != FEMU_JSON_OK || body.kind != FEMU_JSON_OBJECT) {
    return auth_idp_reply_error(svc, arena, 400U, "INVALID_ARGUMENT", AUTH_OUT);
  }
  if (strict) {
    static const char *const providers[] = {
        "apple.com", "facebook.com", "gc.apple.com", "github.com", "google.com",
        "linkedin.com", "microsoft.com", "playgames.google.com", "twitter.com", "yahoo.com"};
    bool supported = false;
    for (size_t i = 0; i < sizeof(providers) / sizeof(providers[0]); i++) {
      if (femu_slice_eq(id, femu_slice_from_cstr(providers[i]))) {
        supported = true;
        break;
      }
    }
    if (!supported) return auth_idp_reply_error(svc, arena, 400U, "INVALID_PROVIDER_ID : Invalid Idp name", AUTH_OUT);
    if (!body.u.object_val.count)
      return auth_idp_reply_error(svc, arena, 400U, "MISSING_CONFIG : DefaultSupportedIdpConfig should be set in the request.", AUTH_OUT);
  }
  didp_t c;
  memset(&c, 0, sizeof(c));
  c.id = id;
  if (!didp_bool(&body, "enabled", &c.enabled_present, &c.enabled) || !didp_string(&body, "clientId", &c.has_client_id, &c.client_id) ||
      !didp_string(&body, "clientSecret", &c.has_client_secret, &c.client_secret) || !didp_apple(&body, arena, &c.apple)) {
    return auth_idp_reply_error(svc, arena, 400U, "INVALID_ARGUMENT", AUTH_OUT);
  }
  didp_t existing;
  bool found = false;
  uint64_t seq = 0U;
  if (!didp_load(svc, id, arena, &found, &seq, &existing)) return auth_reply_oom(arena, AUTH_OUT);
  didp_list_t l;
  bool scanned = !found && didp_list_all(svc, arena, &l);
  uint32_t insert = femu_idp_insert_result(found, scanned, scanned ? l.count : 0U, AUTH_DIDP_MAX_CONFIGS);
  if (insert == FEMU_IDP_DUPLICATE) return auth_idp_reply_error(svc, arena, 409U, strict ? "CONFIGURATION_EXISTS" : "ALREADY_EXISTS", AUTH_OUT);
  if (insert == FEMU_IDP_SCAN_FAILED) return auth_reply_oom(arena, AUTH_OUT);
  if (insert == FEMU_IDP_QUOTA) return auth_idp_reply_error(svc, arena, 400U, "QUOTA_EXCEEDED : too many provider configurations", AUTH_OUT);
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
  bool post = !has_id && femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"POST", sizeof("POST") - 1U);
  bool get = has_id && femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"GET", sizeof("GET") - 1U);
  bool del = has_id && femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"DELETE", sizeof("DELETE") - 1U);
  uint32_t operation = femu_idp_operation(has_id, post, get, del);
  if (operation == FEMU_IDP_CREATE) return didp_create(svc, project, req, qp, arena, AUTH_OUT);
  if (operation == FEMU_IDP_LIST) return didp_list(svc, project, qp, arena, AUTH_OUT);
  if (!femu_auth_prefixed_id_ok(id.ptr, id.len, (const uint8_t *)"", 0U, AUTH_DIDP_ID_MAX)) return auth_idp_reply_error(svc, arena, 400U, "INVALID_ARGUMENT", AUTH_OUT);
  didp_t c;
  bool found = false;
  uint64_t seq = 0U;
  if (!didp_load(svc, id, arena, &found, &seq, &c)) return auth_reply_oom(arena, AUTH_OUT);
  if (!found) return auth_idp_reply_error(svc, arena, 404U, "CONFIGURATION_NOT_FOUND", AUTH_OUT);
  if (operation == FEMU_IDP_READ) return didp_reply(svc, project, &c, arena, AUTH_OUT);
  if (operation == FEMU_IDP_DELETE) {
    femu_slice_t key = didp_key(arena, id);
    if (key.ptr == NULL) return auth_reply_oom(arena, AUTH_OUT);
    femu_cow_btree_t staged;
    femu_btree_fork_view(&svc->auth_store, &staged);
    if (femu_btree_remove(&staged, key, NULL) != FEMU_STORE_OK) {
      femu_btree_destroy(&staged);
      return auth_reply_oom(arena, AUTH_OUT);
    }
    femu_btree_adopt_fork(&svc->auth_store, &staged);
    *out_body = femu_slice_from_cstr("{}");
    return femu_auth_management_ok(out_status, out_reason, out_content_type);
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
#endif
