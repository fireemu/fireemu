#include <stddef.h>
#include "pal.h"

/* One record of the history. A test build can make the n-th write from now, and every one after it, fail as
 * allocations fail once memory is out (`femu_auth_tenant_debug_fail_history_write`; 0 switches it off). */
#if defined(FEMU_TEST_ALLOC_COUNTERS) || defined(C2PULSE)
static _Thread_local size_t g_tn_history_fail_in;
void femu_auth_tenant_debug_fail_history_write(size_t nth)
  _ensures(g_tn_history_fail_in == nth)
{
  g_tn_history_fail_in = nth;
}
#endif

#ifndef C2PULSE
#include "femu_auth_internal.h"
#include "femu_auth_artifact_import.h"
#include "femu_auth_management_reply.h"
#include "femu_auth_tenant_scan.h"
#include "femu_auth_tenant_bytes.h"
#include "femu_auth_tenant_numbers.h"
#include "femu_auth_tenant_page.h"
#include "femu_auth_tenant_history.h"
#include "femu_auth_tenant_routes.h"
#include "femu_auth_tenant_policy.h"
#include "femu_auth_tenant_selection.h"
#include "femu_auth_route_match.h"
#include "femu_auth_tenant_state.h"
#include "femu_auth_tenant_access.h"
#include "femu_auth_tenant_selector.h"
#include "femu_authcfg_admin_guard.h"
#include "femu_auth_extra_scan.h"
#include "femu_auth_provider_scan.h"
#include "femu_auth_pair_scan.h"
#include "femu_auth_time_scan.h"
#include "femu_rtdb_rest.h"

#include <string.h>

/* Identity Platform multi-tenancy (reference identity_toolkit.rs `tenant_management` 9121-9440,
 * `strict_named_tenant` 4215-4300, `select_store` 9650-9900, `tenant_policy_denial_with_metadata` 9459-9545; core-auth
 * store.rs `AuthRegistry`, `generated_tenant_id` 6754).
 *
 * The tenants live in the project's Auth store, so a snapshot, a restore or a reset of the store covers them:
 *   - `tenant/<id>`  the tenant: `<incarnation> <document>` (the document of `auth_config_tenant_write`);
 *   - `tgone/<id>`   a tenant deleted in this run: `<incarnation>` (TENANT_DELETED);
 *   - `tseq`         the creation sequence, which numbers incarnations and draws generated IDs;
 *   - `tn/<id>/<k>`  the tenant's own store: key `<k>` of it (accounts, codes, sessions).
 * A request for a tenant runs with `svc->auth_store` swapped for a store built from `tn/<id>/` and the tenant's
 * configuration (`auth_tenant_enter`); what it changed is written back when it leaves (`auth_tenant_leave`). The
 * running tenant is file state: the service is single-threaded and the scope never outlives one request. */

static const char kRegPrefix[] = "tenant/";
static const char kRegEnd[] = "tenant0";
static const char kGonePrefix[] = "tgone/";
static const char kGoneEnd[] = "tgone0";
static const char kSeqKey[] = "tseq";
/* Tenants a reset or a restore removed without a deletion: unknown to requests, and their IDs stay taken. */
static const char kPastPrefix[] = "tpast/";
static const char kPastEnd[] = "tpast0";
static const char kDataPrefix[] = "tn/";
static const char kDataEnd[] = "tn0";

static const char kMismatchIdToken[] = "TENANT_ID_MISMATCH : Specified tenant ID mismatches with the ID token.";

typedef struct {
  bool active;
  bool saml_tenant_from_query;
  uint8_t id[FEMU_AUTH_TENANT_ID_MAX];
  size_t id_len;
  uint64_t incarnation;
} tn_current_t;

static _Thread_local tn_current_t g_tenant;
static _Thread_local auth_tenant_scope_t *g_active_tenant_scope;

/* The running tenant is file state, so a turn of another world must neither see the one a paused request runs in nor
 * leave its own behind. */
_Static_assert(sizeof(tn_current_t) <= sizeof(((femu_auth_tenant_context_t *)0)->current),
               "a saved context holds the running tenant");

void femu_auth_tenant_suspend(femu_auth_tenant_context_t *saved) {
  memcpy(saved->current, &g_tenant, sizeof(g_tenant));
  saved->scope = g_active_tenant_scope;
  memset(&g_tenant, 0, sizeof(g_tenant));
  g_active_tenant_scope = NULL;
}

void femu_auth_tenant_resume(const femu_auth_tenant_context_t *saved) {
  memcpy(&g_tenant, saved->current, sizeof(g_tenant));
  g_active_tenant_scope = (auth_tenant_scope_t *)saved->scope;
}

/* Policy lookup precedes tenant suspension. Invocation follows it. */
const femu_cow_btree_t *auth_project_config_store(const femu_services_t *svc) {
  return g_active_tenant_scope ? &g_active_tenant_scope->project_store : &svc->auth_store;
}

femu_slice_t auth_tenant_current(void) {
  uint64_t incarnation;
  bool visible = femu_tn_current(g_tenant.active, g_tenant.saml_tenant_from_query, false, g_tenant.incarnation, &incarnation);
  return visible ? femu_slice_from_bytes(g_tenant.id, g_tenant.id_len) : femu_slice_from_bytes(NULL, 0U);
}

femu_slice_t auth_tenant_saml_path_id(void) {
  uint64_t incarnation;
  bool visible = femu_tn_current(g_tenant.active, g_tenant.saml_tenant_from_query, true, g_tenant.incarnation, &incarnation);
  return visible ? femu_slice_from_bytes(g_tenant.id, g_tenant.id_len) : femu_slice_from_bytes(NULL, 0U);
}

uint64_t auth_tenant_current_incarnation(void) {
  uint64_t incarnation;
  (void)femu_tn_current(g_tenant.active, g_tenant.saml_tenant_from_query, false, g_tenant.incarnation, &incarnation);
  return incarnation;
}

/* A name a tenant can have: 1 to 128 letters, digits and hyphens (every generated ID is one). Any other name
 * (control characters, a slash, a dot) names no tenant, and never reaches a store key. */
static femu_slice_t tn_key(femu_arena_t *arena, const char *prefix, femu_slice_t id, femu_slice_t rest) {
  size_t p = strlen(prefix);
  size_t space = femu_auth_scope_space(p, id.len, rest.ptr != NULL, rest.len, SIZE_MAX);
  if (space == 0U) return femu_slice_from_bytes(NULL, 0U);
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, space);
  if (buf == NULL) return femu_slice_from_bytes(NULL, 0U);
  femu_auth_key_text((const uint8_t *)prefix, p, id.len > 0U ? id.ptr : (const uint8_t *)"", id.len, buf, space);
  if (rest.ptr != NULL) femu_auth_scope_tail(buf + p + id.len, rest.ptr, rest.len);
  return femu_slice_from_bytes(buf, space - 1U);
}

/* The tenant `id` of the project store: its incarnation and document. `false` when there is none. */
static bool tn_load(const femu_cow_btree_t *store, femu_slice_t id, femu_arena_t *arena, uint64_t *out_inc,
                    const femu_json_val_t **out_doc) {
  if (!femu_auth_tenant_id_ok(id.ptr, id.len)) return false;
  femu_slice_t key = tn_key(arena, kRegPrefix, id, femu_slice_from_bytes(NULL, 0U));
  femu_slice_t stored;
  size_t end = 0U, next = 0U;
  if (key.ptr == NULL || !femu_btree_get(store, key, &stored) ||
      !femu_auth_u64_at(stored.ptr, 0U, stored.len, out_inc, &end, &next)) return false;
  femu_slice_t doc_text = femu_slice_from_bytes(stored.ptr + next, stored.len - next);
  if (out_doc != NULL) {
    *out_doc = auth_config_parse_stored(arena, doc_text);
    if (*out_doc == NULL) return false;
  }
  return true;
}

/* The incarnation of tenant `id` when it was deleted in this run. */
static bool tn_gone(const femu_cow_btree_t *store, femu_slice_t id, femu_arena_t *arena, uint64_t *out_inc) {
  if (!femu_auth_tenant_id_ok(id.ptr, id.len)) return false;
  femu_slice_t key = tn_key(arena, kGonePrefix, id, femu_slice_from_bytes(NULL, 0U));
  femu_slice_t stored;
  size_t end = 0U, next = 0U;
  return key.ptr != NULL && femu_btree_get(store, key, &stored) &&
         femu_auth_u64_at(stored.ptr, 0U, stored.len, out_inc, &end, &next);
}

static bool tn_store_record(femu_cow_btree_t *store, femu_slice_t id, uint64_t inc, const femu_json_val_t *doc, femu_arena_t *arena) {
  femu_slice_t text = auth_config_stored_text(arena, doc);
  femu_slice_t key = tn_key(arena, kRegPrefix, id, femu_slice_from_bytes(NULL, 0U));
  if (text.ptr == NULL || key.ptr == NULL) return false;
  uint8_t head[21];
  size_t start = femu_tn_decimal(inc, false, head);
  head[20] = (uint8_t)' ';
  size_t space = femu_idp_key_space(sizeof(head) - start, text.len, SIZE_MAX);
  if (space == 0U) return false;
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, space);
  if (buf == NULL) return false;
  femu_auth_key_text(head + start, sizeof(head) - start, text.ptr, text.len, buf, space);
  return femu_btree_upsert(store, key, femu_slice_from_bytes(buf, space), NULL) == FEMU_STORE_OK;
}

/* --- Keys of a Range --- */

typedef struct {
  femu_arena_t *arena;
  femu_slice_t *keys;
  femu_slice_t *vals;
  size_t count;
  size_t cap;
  bool oom;
} tn_scan_t;

static bool tn_scan_cb(femu_slice_t key, femu_slice_t val, void *ctx) {
  tn_scan_t *s = (tn_scan_t *)ctx;
  size_t cap, next;
  uint32_t slot = femu_tn_scan_slot(s->count, s->cap, SIZE_MAX / sizeof(femu_slice_t), &cap, &next);
  if (slot == FEMU_TN_SCAN_FAILED) {
    s->oom = true;
    return false;
  }
  if (slot == FEMU_TN_SCAN_GROW) {
    femu_slice_t *keys = (femu_slice_t *)femu_arena_alloc(s->arena, cap * sizeof(femu_slice_t));
    femu_slice_t *vals = (femu_slice_t *)femu_arena_alloc(s->arena, cap * sizeof(femu_slice_t));
    if (keys == NULL || vals == NULL) {
      s->oom = true;
      return false;
    }
    if (s->count > 0U) {
      memcpy(keys, s->keys, s->count * sizeof(femu_slice_t));
      memcpy(vals, s->vals, s->count * sizeof(femu_slice_t));
    }
    s->keys = keys;
    s->vals = vals;
    s->cap = cap;
  }
  s->keys[s->count] = femu_svc_arena_dup(s->arena, key);
  s->vals[s->count] = femu_svc_arena_dup(s->arena, val);
  if (!femu_tn_row_copied(key.len, s->keys[s->count].ptr != NULL, val.len, s->vals[s->count].ptr != NULL)) {
    s->oom = true;
    return false;
  }
  s->count = next;
  return true;
}

/* Every key from `lo` (included) to `hi` (excluded), copied into the arena. */
static bool tn_scan(const femu_cow_btree_t *store, femu_slice_t lo, femu_slice_t hi, femu_arena_t *arena, tn_scan_t *out) {
  memset(out, 0, sizeof(*out));
  out->arena = arena;
  /* A bound without a key is no bound (the whole store). */
  _Static_assert(FEMU_BOUND_UNBOUNDED == 0 && FEMU_BOUND_INCLUDED == 1 && FEMU_BOUND_EXCLUDED == 2, "range bound kinds");
  uint32_t a, b;
  femu_tn_scan_bounds(lo.ptr != NULL, hi.ptr != NULL, &a, &b);
  femu_range_bound_t from = {(femu_range_bound_kind_t)a, lo};
  femu_range_bound_t to = {(femu_range_bound_kind_t)b, hi};
  (void)femu_btree_range_scan(store, from, to, false, 0U, 0U, tn_scan_cb, out);
  return !out->oom;
}

/* The range of tenant `id`'s own keys: `tn/<id>/` to `tn/<id>0`. */
static bool tn_data_range(femu_arena_t *arena, femu_slice_t id, femu_slice_t *lo, femu_slice_t *hi) {
  size_t width = femu_tn_range_width(id.len, SIZE_MAX);
  if (width == 0U) return false;
  uint8_t *pair = (uint8_t *)femu_arena_alloc(arena, width + width);
  if (pair == NULL) return false;
  const uint8_t *name = id.len > 0U ? id.ptr : (const uint8_t *)"";
  femu_tn_data_key(name, id.len, false, pair);
  femu_tn_data_key(name, id.len, true, pair + width);
  *lo = femu_slice_from_bytes(pair, width);
  *hi = femu_slice_from_bytes(pair + width, width);
  return true;
}

bool auth_tenant_copy_registry(const femu_cow_btree_t *from, femu_cow_btree_t *to, femu_arena_t *arena) {
  static const char *const kRanges[][2] = {
      {kRegPrefix, kRegEnd}, {kGonePrefix, kGoneEnd}, {kPastPrefix, kPastEnd}, {kDataPrefix, kDataEnd}};
  for (size_t r = 0U; r < sizeof(kRanges) / sizeof(kRanges[0]); r++) {
    tn_scan_t s;
    if (!tn_scan(from, femu_slice_from_cstr(kRanges[r][0]), femu_slice_from_cstr(kRanges[r][1]), arena, &s)) return false;
    for (size_t i = 0U; i < s.count; i++) {
      if (femu_btree_upsert(to, s.keys[i], s.vals[i], NULL) != FEMU_STORE_OK) return false;
    }
  }
  femu_slice_t seq;
  if (femu_btree_get(from, femu_slice_from_cstr(kSeqKey), &seq)) {
    femu_slice_t copy = femu_svc_arena_dup(arena, seq);
    if (!femu_tn_row_copied(0U, false, seq.len, copy.ptr != NULL) || femu_btree_upsert(to, femu_slice_from_cstr(kSeqKey), copy, NULL) != FEMU_STORE_OK) {
      return false;
    }
  }
  return true;
}

/* --- Tenant IDs (`generated_tenant_id`) --- */

/* A display name of the documented form gives `<name>-<5 of [a-z0-9]>` drawn from the sequence; any other (the
 * emulator profile takes one) gives `fireemu-<sequence, 20 digits>`. */
static femu_slice_t tn_generated_id(femu_arena_t *arena, const femu_json_val_t *display, uint64_t sequence) {
  uint8_t buf[28];
  size_t n = sizeof(buf);
  if (display != NULL && display->kind == FEMU_JSON_STRING && femu_auth_tenant_name_ok(display->u.str_val.ptr, display->u.str_val.len)) {
    uint64_t word = femu_auth_splitmix(sequence ^ 0x74656e616e746964ULL);
    n = femu_tn_named_id(display->u.str_val.ptr, display->u.str_val.len, word, buf);
  } else {
    memcpy(buf, "fireemu-", 8U);
    (void)femu_tn_decimal(sequence, true, buf + 8U);
  }
  return femu_svc_arena_dup(arena, femu_slice_from_bytes(buf, n));
}

/* --- The Management Routes --- */

/* The project as names give it: its number (`daemon.authProjectNumbers`) or its ID. */
static femu_slice_t tn_project_name(const femu_services_t *svc, femu_slice_t project, femu_arena_t *arena) {
  for (size_t i = 0U; i < svc->profile.auth_project_number_count; i++) {
    if (!femu_slice_eq(svc->profile.auth_project_numbers[i].project, project)) continue;
    uint8_t text[20];
    size_t start = femu_tn_decimal(svc->profile.auth_project_numbers[i].number, false, text);
    femu_slice_t out = femu_svc_arena_dup(arena, femu_slice_from_bytes(text + start, sizeof(text) - start));
    return out.ptr != NULL ? out : project;
  }
  return project;
}

static femu_slice_t tn_concat3(femu_arena_t *arena, femu_slice_t a, femu_slice_t b, femu_slice_t c) {
  size_t space = femu_tn_concat_space(a.len, b.len, c.len, SIZE_MAX);
  if (space == 0U) return femu_slice_from_bytes(NULL, 0U);
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, space);
  if (buf == NULL) return femu_slice_from_bytes(NULL, 0U);
  const uint8_t *empty = (const uint8_t *)"";
  femu_tn_concat(a.len > 0U ? a.ptr : empty, a.len, b.len > 0U ? b.ptr : empty, b.len, c.len > 0U ? c.ptr : empty, c.len, buf, space);
  return femu_slice_from_bytes(buf, space - 1U);
}

/* The tenant's document as answered: the written view, or with `read` the hash configuration too. */
static bool tn_answer_text(const femu_services_t *svc, femu_slice_t project, femu_slice_t id, const femu_json_val_t *doc,
                           bool read, femu_arena_t *arena, femu_slice_t *out) {
  femu_slice_t head = tn_concat3(arena, femu_slice_from_cstr("projects/"), tn_project_name(svc, project, arena),
                                 femu_slice_from_cstr("/tenants/"));
  femu_slice_t name = tn_concat3(arena, head, id, femu_slice_from_cstr(""));
  femu_slice_t label = femu_slice_from_bytes(NULL, 0U);
  if (read) label = tn_concat3(arena, project, femu_slice_from_cstr("/tenants/"), id);
  if (!femu_tn_answer_ready(name.ptr != NULL, read, label.ptr != NULL)) return false;
  return auth_config_tenant_answer(arena, doc, name, label, svc->profile.kind == FEMU_PROFILE_EMULATOR, out);
}

static size_t tn_saml_route_base(const femu_rest_path_t *rp) {
  size_t n = rp->segment_count;
  bool host = n > 0U && femu_auth_text_is(rp->segments[0].ptr, rp->segments[0].len, (const uint8_t *)"identitytoolkit.googleapis.com", sizeof("identitytoolkit.googleapis.com") - 1U);
  size_t at = host ? 1U : 0U;
  bool admin = at < n && femu_auth_text_is(rp->segments[at].ptr, rp->segments[at].len, (const uint8_t *)"admin", sizeof("admin") - 1U);
  return femu_tn_route_base(n, host, admin);
}

/* `[identitytoolkit.googleapis.com/][admin/]v2/projects/{p}/tenants[/{t}]`. */
static bool tn_is_management(const femu_rest_path_t *rp, femu_slice_t *out_project, femu_slice_t *out_tenant, bool *out_named) {
  size_t at = tn_saml_route_base(rp);
  if (rp->segment_count < at + 4U) return false;
  uint8_t kind = femu_tn_management(rp->segment_count, at, rp->custom_method.len,
                                    femu_auth_text_is(rp->segments[at].ptr, rp->segments[at].len, (const uint8_t *)"v2", sizeof("v2") - 1U),
                                    femu_auth_text_is(rp->segments[at + 1U].ptr, rp->segments[at + 1U].len, (const uint8_t *)"projects", sizeof("projects") - 1U),
                                    rp->segments[at + 2U].len,
                                    femu_auth_text_is(rp->segments[at + 3U].ptr, rp->segments[at + 3U].len, (const uint8_t *)"tenants", sizeof("tenants") - 1U));
  if (kind == FEMU_TN_NO_RESOURCE) return false;
  *out_project = rp->segments[at + 2U];
  *out_named = kind == FEMU_TN_ITEM;
  *out_tenant = *out_named ? rp->segments[at + 4U] : femu_slice_from_bytes(NULL, 0U);
  return true;
}

static bool tn_list(const femu_services_t *svc, femu_slice_t query, femu_slice_t project, bool strict, femu_arena_t *arena,
                    uint16_t *out_status, const char **out_reason, const char **out_content_type, femu_slice_t *out_body) {
  size_t from = 0U, to = 0U;
  (void)femu_auth_query_last(query.ptr, query.len, (const uint8_t *)"pageSize", sizeof("pageSize") - 1U, &from, &to);
  femu_slice_t size_text = to > from ? femu_slice_from_bytes(query.ptr + from, to - from) : femu_slice_from_cstr("");
  (void)femu_auth_query_last(query.ptr, query.len, (const uint8_t *)"pageToken", sizeof("pageToken") - 1U, &from, &to);
  femu_slice_t token = to > from ? femu_slice_from_bytes(query.ptr + from, to - from) : femu_slice_from_cstr("");
  if (size_text.len != 0U) (void)femu_svc_percent_decode_ex(size_text, true, arena, &size_text);
  if (arena->allocation_failed ||
      (token.len != 0U && !femu_rtdb_percent_decode(token.ptr, token.len, true, arena, &token))) {
    return auth_reply_oom(arena, AUTH_OUT);
  }
  /* Both profiles use a signed decimal page size (TenantList in the Rust adapter). */
  int64_t wanted = 0;
  const bool parsed = femu_rtdb_parse_i64(size_text.ptr, size_text.len, &wanted);
  size_t decoded, capacity;
  const size_t page_size = femu_tn_page_request(parsed, wanted, token.len, &decoded, &capacity);
  femu_slice_t after = femu_slice_from_bytes(NULL, 0U);
  if (token.len > 0U) {
    /* `t<hex of the last id>`; another token lists nothing under strict (manage#list-bad-token) and is the last
     * id listed under the emulator profile (firebase-tools `listTenants`). */
    uint8_t *raw = (uint8_t *)femu_arena_alloc(arena, capacity);
    if (raw == NULL) return auth_reply_oom(arena, AUTH_OUT);
    uint8_t mode = femu_tn_page_mode(femu_tn_page_decode(token.ptr, token.len, raw), strict);
    if (mode == FEMU_TN_LIST_DECODED) {
      after = femu_slice_from_bytes(raw, decoded);
    } else if (mode == FEMU_TN_LIST_RAW) {
      after = token;
    } else {
      *out_body = femu_slice_from_cstr("{}");
      return femu_auth_management_ok(out_status, out_reason, out_content_type);
    }
  }
  tn_scan_t s;
  if (!tn_scan(&svc->auth_store, femu_slice_from_cstr(kRegPrefix), femu_slice_from_cstr(kRegEnd), arena, &s)) {
    return auth_reply_oom(arena, AUTH_OUT);
  }
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 512U);
  (void)femu_sbuf_put_byte(&b, '{');
  size_t listed = 0U;
  femu_slice_t last = femu_slice_from_bytes(NULL, 0U);
  bool more = false;
  const size_t prefix = sizeof(kRegPrefix) - 1U;
  for (size_t i = 0U; i < s.count; i++) {
    size_t len;
    if (!femu_tn_key_suffix(s.keys[i].len, prefix, true, &len)) continue;
    femu_slice_t id = femu_slice_from_bytes(s.keys[i].ptr + prefix, len);
    size_t common;
    bool beyond = after.ptr != NULL && femu_tn_page_after(id.ptr, id.len, after.ptr, after.len, &common);
    uint8_t action = femu_tn_page_cut(after.ptr != NULL, beyond ? 1 : 0, listed, page_size);
    if (action == FEMU_TN_SKIP) continue;
    if (action == FEMU_TN_MORE) {
      more = true;
      break;
    }
    uint64_t inc = 0U;
    size_t end = 0U, next = 0U;
    if (!femu_auth_u64_at(s.vals[i].ptr, 0U, s.vals[i].len, &inc, &end, &next)) continue;
    femu_slice_t doc_text = femu_slice_from_bytes(s.vals[i].ptr + next, s.vals[i].len - next);
    const femu_json_val_t *doc = auth_config_parse_stored(arena, doc_text);
    femu_slice_t text;
    if (doc == NULL || !tn_answer_text(svc, project, id, doc, false, arena, &text)) return auth_reply_oom(arena, AUTH_OUT);
    (void)femu_sbuf_puts(&b, listed == 0U ? "\"tenants\":[" : ",");
    (void)femu_sbuf_put(&b, text.ptr, text.len);
    listed++;
    last = id;
  }
  if (listed > 0U) (void)femu_sbuf_put_byte(&b, ']');
  if (more && last.ptr != NULL) {
    (void)femu_sbuf_puts(&b, listed > 0U ? ",\"nextPageToken\":\"t" : "\"nextPageToken\":\"t");
    for (size_t i = 0U; i < last.len; i++) {
      uint8_t pair[2];
      femu_tn_page_hex(last.ptr[i], pair);
      (void)femu_sbuf_put_byte(&b, pair[0]);
      (void)femu_sbuf_put_byte(&b, pair[1]);
    }
    (void)femu_sbuf_put_byte(&b, '"');
  }
  (void)femu_sbuf_put_byte(&b, '}');
  femu_slice_t text;
  if (!femu_sbuf_finish_arena(&b, &text)) return auth_reply_oom(arena, AUTH_OUT);
  *out_body = text;
  return femu_auth_management_ok(out_status, out_reason, out_content_type);
}

/* --- What Outlives a Reset or a Restore --- */

/* `<prefix><id>` in `buf` (an ID is at most `FEMU_AUTH_TENANT_ID_MAX` bytes, a prefix at most 8). */
static femu_slice_t tn_fixed_key(uint8_t buf[FEMU_AUTH_TENANT_ID_MAX + 8U], const char *prefix, femu_slice_t id) {
  size_t p = strlen(prefix);
  femu_auth_key_text((const uint8_t *)prefix, p, id.ptr, id.len, buf, FEMU_AUTH_TENANT_ID_MAX + 8U);
  return femu_slice_from_bytes(buf, p + id.len);
}

static bool tn_has(const femu_cow_btree_t *store, const char *prefix, femu_slice_t id) {
  uint8_t buf[FEMU_AUTH_TENANT_ID_MAX + 8U];
  femu_slice_t stored;
  return femu_btree_get(store, tn_fixed_key(buf, prefix, id), &stored);
}

typedef struct {
  const femu_cow_btree_t *source;
  femu_cow_btree_t *staged;
  bool remove;
  bool ok;
} tn_provider_transfer_t;

/* Each registered namespace has its own provider range. Account data need not be traversed. */
static bool tn_transfer_providers_scope(femu_slice_t key, femu_slice_t value, void *ctx) {
  (void)value;
  const size_t registry_prefix = sizeof(kRegPrefix) - 1U;
  size_t length;
  if (!femu_tn_key_suffix(key.len, registry_prefix, false, &length)) return true;
  femu_slice_t tenant = femu_slice_from_bytes(key.ptr + registry_prefix, length);
  if (!femu_auth_tenant_id_ok(tenant.ptr, tenant.len)) return true;
  tn_provider_transfer_t *move = ctx;
  bool registered = !move->remove && tn_has(move->staged, kRegPrefix, tenant);
  if (!femu_tn_transfer(move->remove, registered)) return true;
  uint8_t key_buf[FEMU_AUTH_TENANT_ID_MAX + 8U];
  size_t width = femu_tn_range_width(tenant.len, SIZE_MAX);
  if (width == 0U || width > sizeof(key_buf)) {
    move->ok = false;
    return false;
  }
  femu_tn_data_key(tenant.ptr, tenant.len, false, key_buf);
  femu_slice_t prefix = femu_slice_from_bytes(key_buf, width);
  move->ok = auth_provider_transfer_prefixed(move->source, move->staged, prefix, move->remove);
  return move->ok;
}

static bool tn_transfer_providers(const femu_cow_btree_t *source, femu_cow_btree_t *staged, bool remove) {
  femu_range_bound_t from = {FEMU_BOUND_INCLUDED, femu_slice_from_cstr(kRegPrefix)};
  femu_range_bound_t to = {FEMU_BOUND_EXCLUDED, femu_slice_from_cstr(kRegEnd)};
  tn_provider_transfer_t move = {source, staged, remove, true};
  (void)femu_btree_range_scan(source, from, to, false, 0U, 0U, tn_transfer_providers_scope, &move);
  return move.ok;
}

bool auth_tenant_drop_providers(femu_cow_btree_t *staged) {
  femu_cow_btree_t view;
  femu_btree_fork_view(staged, &view);
  bool ok = tn_transfer_providers(&view, staged, true);
  femu_btree_destroy(&view);
  return ok;
}

bool auth_tenant_restore_providers(const femu_cow_btree_t *live, femu_cow_btree_t *staged) {
  return auth_tenant_drop_providers(staged) && tn_transfer_providers(live, staged, false);
}

bool auth_tenant_live_matches(const femu_cow_btree_t *project_store, femu_slice_t tenant, uint64_t incarnation) {
  if (project_store == NULL || !femu_auth_tenant_id_ok(tenant.ptr, tenant.len)) return false;
  uint8_t key[FEMU_AUTH_TENANT_ID_MAX + 8U];
  femu_slice_t stored;
  uint64_t live = 0U;
  size_t end = 0U, next = 0U;
  return femu_btree_get(project_store, tn_fixed_key(key, kRegPrefix, tenant), &stored) &&
         femu_auth_u64_at(stored.ptr, 0U, stored.len, &live, &end, &next) && live == incarnation;
}

/* Whether a reset or a restore removed tenant `id` (its ID is not handed out again). */
static bool tn_past(const femu_cow_btree_t *store, femu_slice_t id) {
  return femu_auth_tenant_id_ok(id.ptr, id.len) && tn_has(store, kPastPrefix, id);
}

static bool tn_history_put(femu_cow_btree_t *to, femu_slice_t key, femu_slice_t val) {
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (!femu_tn_history_next(g_tn_history_fail_in, &g_tn_history_fail_in)) return false;
#endif
  return femu_btree_upsert(to, key, val, NULL) == FEMU_STORE_OK;
}

typedef struct {
  femu_cow_btree_t *to;
  size_t prefix_len;
  bool was_deleted;
  bool failed;
} tn_keep_t;

/* One registry record of the store before: kept unless its tenant lives in the store after, and unless the store
 * after already says the tenant was deleted. */
static bool tn_keep_cb(femu_slice_t key, femu_slice_t val, void *ctx) {
  tn_keep_t *k = (tn_keep_t *)ctx;
  size_t length;
  if (!femu_tn_key_suffix(key.len, k->prefix_len, false, &length)) return true;
  femu_slice_t id = femu_slice_from_bytes(key.ptr + k->prefix_len, length);
  if (!femu_auth_tenant_id_ok(id.ptr, id.len)) return true;
  bool live = tn_has(k->to, kRegPrefix, id);
  bool deleted = !live && tn_has(k->to, kGonePrefix, id);
  uint8_t action = femu_tn_history_record(live, deleted, k->was_deleted);
  if (action == FEMU_TN_HISTORY_SKIP) return true;
  const char *prefix = action == FEMU_TN_HISTORY_DELETED ? kGonePrefix : kPastPrefix;
  uint8_t buf[FEMU_AUTH_TENANT_ID_MAX + 8U];
  uint64_t inc = 0ULL;
  size_t end = 0U, next = 0U;
  (void)femu_auth_u64_at(val.ptr, 0U, val.len, &inc, &end, &next);
  uint8_t text[20];
  size_t start = femu_tn_decimal(inc, false, text);
  if (!tn_history_put(k->to, tn_fixed_key(buf, prefix, id), femu_slice_from_bytes(text + start, sizeof(text) - start))) {
    k->failed = true;
    return false;
  }
  return true;
}

static uint64_t tn_stored_seq(const femu_cow_btree_t *store) {
  uint64_t seq = 0U;
  size_t end = 0U, next = 0U;
  femu_slice_t stored;
  bool parsed = femu_btree_get(store, femu_slice_from_cstr(kSeqKey), &stored) &&
                femu_auth_u64_at(stored.ptr, 0U, stored.len, &seq, &end, &next);
  return femu_tn_stored_sequence(parsed, seq);
}

/* Writes into `to` (the store that replaces `before`) what outlives the replacement: the creation sequence never
 * goes back, a tenant deleted in this run stays deleted, and a tenant that merely disappeared keeps its ID taken. `false` when a record could not be written (`to` is then incomplete
 * and must not be used). The scans themselves allocate nothing; only a write can fail. */
static bool tn_write_history(const femu_cow_btree_t *before, femu_cow_btree_t *to) {
  uint64_t previous = tn_stored_seq(before);
  uint64_t target = tn_stored_seq(to);
  uint64_t seq = femu_tn_history_sequence(previous, target);
  if (seq != target) {
    uint8_t text[20];
    size_t start = femu_tn_decimal(seq, false, text);
    if (!tn_history_put(to, femu_slice_from_cstr(kSeqKey), femu_slice_from_bytes(text + start, sizeof(text) - start))) return false;
  }
  /* Deletions first: a tenant deleted before is recorded as deleted, not as merely gone. */
  static const char *const kKept[][2] = {{kGonePrefix, kGoneEnd}, {kRegPrefix, kRegEnd}, {kPastPrefix, kPastEnd}};
  for (size_t r = 0U; r < sizeof(kKept) / sizeof(kKept[0]); r++) {
    tn_keep_t keep = {to, strlen(kKept[r][0]), r == 0U, false};
    femu_range_bound_t from = {FEMU_BOUND_INCLUDED, femu_slice_from_cstr(kKept[r][0])};
    femu_range_bound_t upto = {FEMU_BOUND_EXCLUDED, femu_slice_from_cstr(kKept[r][1])};
    (void)femu_btree_range_scan(before, from, upto, false, 0U, 0U, tn_keep_cb, &keep);
    if (keep.failed) return false;
  }
  return true;
}

/* After a reset or a restore replaced the project's store (`before` is a view of the replaced one, destroyed
 * here): the history of `tn_write_history` is written to a fork and published at once, so the store either has all
 * of it or is left as it was. The reference keeps `next_tenant_id` and `deleted_tenants` through
 * `apply_default_scope_reset` (store.rs 7460-7560); an ID token names its tenant by ID alone, so an ID handed out
 * twice would admit the earlier tenant's tokens to the later one (verification/tla/TenantLifecycle.tla). `false`
 * when a record could not be written: the caller must not go on with the store. */
bool femu_auth_tenant_keep_history(femu_services_t *svc, femu_cow_btree_t *before) {
  femu_cow_btree_t staged;
  femu_btree_fork_view(&svc->auth_store, &staged);
  bool ok = tn_write_history(before, &staged);
  if (ok) {
    femu_btree_adopt_fork(&svc->auth_store, &staged);
  } else {
    femu_btree_destroy(&staged);
  }
  femu_btree_destroy(before);
  return ok;
}

/* The store that replaces the project's at a reset (`checkpoint` NULL) or at a restore of `*checkpoint`, with the
 * history already in it, built before anything is replaced: `false` (out of memory, or no such checkpoint) leaves
 * the service exactly as it was, so a failed reset or restore neither rewinds the sequence nor loses a deletion.
 * The caller publishes `*out_next` with `femu_btree_adopt_fork` once the store is reset or restored. */
bool femu_auth_tenant_stage_replacement(femu_services_t *svc, const femu_slice_t *checkpoint, femu_cow_btree_t *out_next) {
  femu_cow_btree_t *live = &svc->auth_store;
  femu_cow_btree_t before, back;
  femu_btree_fork_view(live, &before);
  femu_btree_fork_view(live, &back);
  const uint64_t version = live->commit_version;
  const uint64_t epoch = live->epoch;
  /* Looking at the target takes no allocation and is undone below: the live store is back before any write. */
  femu_store_err_t e = checkpoint != NULL ? femu_btree_restore(live, *checkpoint) : femu_btree_reset_state(live);
  femu_btree_fork_view(live, out_next);
  femu_btree_adopt_fork(live, &back);
  live->commit_version = version;
  live->epoch = epoch;
  /* Daemon checkpoints may still hold older provider rows. The live collection wins on restore or reset. */
  bool base = e == FEMU_STORE_OK && tn_write_history(&before, out_next);
  bool providers = base && auth_saml_config_drop(out_next) && auth_saml_config_copy(&before, out_next) &&
                   auth_oidc_and_didp_config_drop(out_next) && auth_oidc_and_didp_config_copy(&before, out_next);
  uint8_t plan = femu_tn_replacement(base, providers, checkpoint != NULL);
  bool ok = plan == FEMU_TN_PUBLISH_FORK || (plan == FEMU_TN_COPY_TENANTS && auth_tenant_restore_providers(&before, out_next));
  femu_btree_destroy(&before);
  if (!ok) femu_btree_destroy(out_next);
  return ok;
}


/* Draws the next sequence number and the ID of a new tenant (a taken or deleted ID moves on to the next one). */
static bool tn_new_id(const femu_cow_btree_t *store, const femu_json_val_t *display, femu_arena_t *arena, femu_slice_t *out_id,
                      uint64_t *out_seq) {
  uint64_t seq = tn_stored_seq(store);
  for (uint32_t tries = 0U; tries < 1000U; tries++, seq = femu_tn_successor(seq)) {
    femu_slice_t id = tn_generated_id(arena, display, seq);
    uint64_t inc;
    if (id.ptr == NULL) return false;
    bool live = tn_load(store, id, arena, &inc, NULL);
    bool deleted = !live && tn_gone(store, id, arena, &inc);
    bool past = !live && !deleted && tn_past(store, id);
    uint8_t action = femu_tn_id_action(tries, live, deleted, past);
    if (action == FEMU_TN_ID_EXHAUSTED) return false;
    if (action == FEMU_TN_ID_RETRY) continue;
    *out_id = id;
    *out_seq = seq;
    return true;
  }
  return false;
}

/* 自動作成ではIDを指定する。成功時には応答を作らず、元のリクエストの処理を続ける。 */
static bool tn_create(femu_services_t *svc, const femu_http1_req_t *req, const femu_qparams_t *qp, femu_slice_t project, bool strict,
                      femu_slice_t id,
                      femu_i128_t now, femu_arena_t *arena, uint16_t *out_status, const char **out_reason,
                      const char **out_content_type, femu_slice_t *out_body) {
  const femu_json_val_t *doc;
  bool implicit = id.ptr != NULL;
  uint64_t seq;
  if (implicit) {
    seq = tn_stored_seq(&svc->auth_store);
    doc = auth_config_parse_stored(arena, femu_slice_from_cstr(
        "{\"allowPasswordSignup\":true,\"disableAuth\":false,\"enableEmailLinkSignin\":true,"
        "\"enableAnonymousUser\":true,\"mfaConfig\":{\"state\":\"ENABLED\",\"enabledProviders\":[\"PHONE_SMS\"]}}"));
    if (!doc || arena->allocation_failed) return auth_reply_oom(arena, AUTH_OUT);
  } else {
    if (auth_config_tenant_write(NULL, req, qp, true, strict, now, arena, &doc, AUTH_OUT)) return true;
    if (!tn_new_id(&svc->auth_store, femu_json_object_get(doc, femu_slice_from_cstr("displayName")), arena, &id, &seq))
      return auth_reply_oom(arena, AUTH_OUT);
  }
  doc = auth_config_apply_tenant_overrides(svc, &svc->auth_store, project, id, doc, arena);
  if (doc == NULL) return auth_reply_oom(arena, AUTH_OUT);
  uint8_t next[20];
  size_t start = femu_tn_decimal(femu_tn_successor(seq), false, next);
  femu_cow_btree_t staged;
  femu_btree_fork_view(&svc->auth_store, &staged);
  if (!tn_store_record(&staged, id, seq, doc, arena) ||
      femu_btree_upsert(&staged, femu_slice_from_cstr(kSeqKey), femu_slice_from_bytes(next + start, sizeof(next) - start), NULL) !=
          FEMU_STORE_OK) {
    femu_btree_destroy(&staged);
    return auth_reply_oom(arena, AUTH_OUT);
  }
  femu_btree_adopt_fork(&svc->auth_store, &staged);
  if (implicit) return false;
  femu_slice_t text;
  if (!tn_answer_text(svc, project, id, doc, false, arena, &text)) return auth_reply_oom(arena, AUTH_OUT);
  *out_body = text;
  return femu_auth_management_ok(out_status, out_reason, out_content_type);
}

/* Removes tenant `id` and its own keys, and remembers it as deleted in this run. */
static bool tn_delete(femu_services_t *svc, femu_slice_t id, uint64_t inc, femu_arena_t *arena) {
  femu_slice_t lo, hi;
  tn_scan_t s;
  if (!tn_data_range(arena, id, &lo, &hi) || !tn_scan(&svc->auth_store, lo, hi, arena, &s)) return false;
  femu_slice_t reg = tn_key(arena, kRegPrefix, id, femu_slice_from_bytes(NULL, 0U));
  femu_slice_t gone = tn_key(arena, kGonePrefix, id, femu_slice_from_bytes(NULL, 0U));
  uint8_t text[20];
  size_t start = femu_tn_decimal(inc, false, text);
  if (reg.ptr == NULL || gone.ptr == NULL) return false;
  femu_cow_btree_t staged;
  femu_btree_fork_view(&svc->auth_store, &staged);
  bool ok = femu_btree_remove(&staged, reg, NULL) == FEMU_STORE_OK &&
            femu_btree_upsert(&staged, gone, femu_slice_from_bytes(text + start, sizeof(text) - start), NULL) == FEMU_STORE_OK;
  for (size_t i = 0U; ok && i < s.count; i++) ok = femu_btree_remove(&staged, s.keys[i], NULL) == FEMU_STORE_OK;
  if (!ok) {
    femu_btree_destroy(&staged);
    return false;
  }
  femu_btree_adopt_fork(&svc->auth_store, &staged);
  return true;
}

bool femu_auth_seed_tenants(const femu_services_t *svc,
                            femu_slice_t project,
                            femu_cow_btree_t *store,
                            femu_i128_t now,
                            femu_arena_t *arena) {
  if (svc == NULL || store == NULL || arena == NULL) return false;
  size_t count = svc->profile.auth_tenant_seed_count;
  if (count == 0U || svc->profile.auth_tenant_seeds == NULL) return true;
  bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  femu_slice_t target_project = project.len > 0U ? project : svc->project_id;
  femu_cow_btree_t staged;
  femu_btree_fork_view(store, &staged);
  for (size_t i = 0U; i < count; i++) {
    const femu_auth_tenant_seed_t *seed = &svc->profile.auth_tenant_seeds[i];
    uint64_t existing_inc = 0ULL;
    bool exists = tn_load(&staged, seed->id, arena, &existing_inc, NULL);
    uint8_t action = femu_tn_seed_action(arena->allocation_failed, exists);
    if (action == FEMU_TN_SEED_ABORT) {
      femu_btree_destroy(&staged);
      return false;
    }
    if (action == FEMU_TN_SEED_KEEP) {
      /* Preserve an existing (e.g. imported) tenant with the same ID. */
      continue;
    }
    femu_http1_req_t fake_req;
    memset(&fake_req, 0, sizeof(fake_req));
    fake_req.method = femu_slice_from_cstr("POST");
    fake_req.body = seed->body_json;
    const femu_json_val_t *doc = NULL;
    uint16_t status = 0U;
    const char *reason = NULL;
    const char *ct = NULL;
    femu_slice_t resp_body = femu_slice_from_bytes(NULL, 0U);
    bool replied = auth_config_tenant_write(NULL, &fake_req, NULL, true, strict, now, arena, &doc, &status, &reason, &ct, &resp_body);
    if (!femu_tn_seed_ready(replied, doc != NULL, arena->allocation_failed)) {
      femu_btree_destroy(&staged);
      return false;
    }
    doc = auth_config_apply_tenant_overrides(svc, &staged, target_project, seed->id, doc, arena);
    if (!femu_tn_seed_ready(false, doc != NULL, arena->allocation_failed)) {
      femu_btree_destroy(&staged);
      return false;
    }
    /* Fixed-ID tenant seeds do not consume `tseq` (`next_tenant_id`, Rust store.rs:9055-9062). */
    uint64_t gone_inc = 0ULL;
    bool gone = tn_gone(&staged, seed->id, arena, &gone_inc);
    uint64_t inc = femu_tn_seed_incarnation(gone, gone_inc);
    if (gone) {
      femu_slice_t gone_key = tn_key(arena, kGonePrefix, seed->id, femu_slice_from_bytes(NULL, 0U));
      if (gone_key.ptr == NULL || femu_btree_remove(&staged, gone_key, NULL) != FEMU_STORE_OK) {
        femu_btree_destroy(&staged);
        return false;
      }
    }
    if (arena->allocation_failed || !tn_store_record(&staged, seed->id, inc, doc, arena) || arena->allocation_failed) {
      femu_btree_destroy(&staged);
      return false;
    }
  }
  femu_btree_adopt_fork(store, &staged);
  return true;
}

typedef enum {
  TN_ROUTE_NONE,
  TN_ROUTE_TENANT_PATH,   /* v1/projects/{p}/tenants/{t}/... (the administrator's) */
  TN_ROUTE_EMULATOR_PATH, /* emulator/v1/projects/{p}/tenants/{t}/{leaf} */
  TN_ROUTE_END_USER,      /* v1/accounts:*, v2/accounts/mfa*, the legacy relying party */
  TN_ROUTE_PROJECT_ADMIN, /* v1/projects/{p}/accounts..., v1/projects/{p}:* */
  TN_ROUTE_SECURE_TOKEN,  /* securetoken v1/token */
  TN_ROUTE_CLIENT_CONFIG, /* v2/passwordPolicy, v2/recaptchaConfig */
  TN_ROUTE_TENANT_IDP,    /* [admin/]v2/projects/{p}/tenants/{t}/{oauthIdpConfigs,defaultSupportedIdpConfigs}[/{id}] */
  TN_ROUTE_SAML           /* [admin/]v2/projects/{p}[/tenants/{t}]/inboundSamlConfigs[/{id}] */
} tn_route_t;

_Static_assert(TN_ROUTE_NONE == 0 && TN_ROUTE_TENANT_PATH == 1 && TN_ROUTE_EMULATOR_PATH == 2 && TN_ROUTE_END_USER == 3 &&
               TN_ROUTE_PROJECT_ADMIN == 4 && TN_ROUTE_SECURE_TOKEN == 5 && TN_ROUTE_CLIENT_CONFIG == 6 &&
               TN_ROUTE_TENANT_IDP == 7 && TN_ROUTE_SAML == 8, "tenant route values");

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
                            femu_slice_t *out_body) {
  femu_slice_t project, tenant;
  bool named;
  if (!tn_is_management(rp, &project, &tenant, &named)) return false;
  /* Only the owner manages tenants (`admin_request_guard`). */
  if (!admin_bypass) return auth_config_reply_admin_refusal(req, qp, arena, AUTH_OUT);
  bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  uint8_t operation = femu_tn_method(named, req->method.ptr, req->method.len);
  if (operation == FEMU_TN_BAD_METHOD) return auth_reply_identity_error(arena, 405U, "Method Not Allowed", "METHOD_NOT_ALLOWED", AUTH_OUT);
  uint8_t project_mode = femu_tn_project(default_project_id.len, femu_slice_eq(project, default_project_id), strict);
  if (project_mode == FEMU_TN_WRONG_PROJECT || (project_mode == FEMU_TN_CHECK_SWITCH && !auth_config_allows_tenants(svc, arena))) {
    return auth_config_reply_v2(arena, 400U, "INVALID_PROJECT_ID", AUTH_OUT);
  }
  if (operation == FEMU_TN_LIST) return tn_list(svc, req->query_raw, project, strict, arena, AUTH_OUT);
  if (operation == FEMU_TN_CREATE) return tn_create(svc, req, qp, project, strict, (femu_slice_t){0}, now, arena, AUTH_OUT);
  uint64_t inc = 0ULL;
  const femu_json_val_t *doc = NULL;
  bool found = tn_load(&svc->auth_store, tenant, arena, &inc, &doc);
  bool valid = !found && operation != FEMU_TN_DELETE && femu_auth_tenant_id_ok(tenant.ptr, tenant.len);
  if (valid && femu_tn_missing(strict, TN_ROUTE_TENANT_PATH, tn_has(&svc->auth_store, kGonePrefix, tenant),
                               valid, admin_bypass, false, false, false) == FEMU_TN_MISSING_CREATE) {
    if (arena->allocation_failed) return auth_reply_oom(arena, AUTH_OUT);
    if (tn_create(svc, req, qp, project, strict, tenant, now, arena, AUTH_OUT)) return true;
    found = tn_load(&svc->auth_store, tenant, arena, &inc, &doc);
    if (!found) return auth_reply_oom(arena, AUTH_OUT);
  }
  const femu_json_val_t *next = NULL;
  bool answered = operation == FEMU_TN_PATCH && auth_config_tenant_write(found ? doc : NULL, req, qp, false, strict, now, arena, &next, AUTH_OUT);
  uint8_t action = femu_tn_item_action(operation, found, answered);
  if (action == FEMU_TN_ITEM_ANSWERED) return true;
  if (action == FEMU_TN_ITEM_MISSING) return auth_config_reply_v2(arena, 404U, "TENANT_NOT_FOUND", AUTH_OUT);
  if (action == FEMU_TN_ITEM_WRITE) {
    femu_cow_btree_t staged;
    femu_btree_fork_view(&svc->auth_store, &staged);
    if (!tn_store_record(&staged, tenant, inc, next, arena)) {
      femu_btree_destroy(&staged);
      return auth_reply_oom(arena, AUTH_OUT);
    }
    femu_btree_adopt_fork(&svc->auth_store, &staged);
    doc = next;
  }
  if (action == FEMU_TN_ITEM_REMOVE) {
    if (!tn_delete(svc, tenant, inc, arena)) return auth_reply_oom(arena, AUTH_OUT);
    *out_body = femu_slice_from_cstr("{}");
    return femu_auth_management_ok(out_status, out_reason, out_content_type);
  }
  femu_slice_t text;
  if (!tn_answer_text(svc, project, tenant, doc, operation == FEMU_TN_READ, arena, &text)) return auth_reply_oom(arena, AUTH_OUT);
  *out_body = text;
  return femu_auth_management_ok(out_status, out_reason, out_content_type);
}

/* --- The Tenant a Request Is For --- */

/* The route class and, for a tenant path, the tenant and the route without its `tenants/{t}` segments. */
static tn_route_t tn_classify(const femu_rest_path_t *rp, femu_slice_t *out_tenant, femu_rest_path_t *out_rp) {
  const femu_slice_t *s = rp->segments;
  size_t n = rp->segment_count;
  *out_rp = *rp;
  if (n == 0U) return TN_ROUTE_NONE;
  bool secure = n == 3U && femu_auth_text_is(s[0].ptr, s[0].len, (const uint8_t *)"securetoken.googleapis.com", sizeof("securetoken.googleapis.com") - 1U);
  size_t version = secure || n == 7U ? 1U : 0U;
  tn_route_t route = (tn_route_t)femu_tn_service_route(
      n, secure, femu_auth_text_is(s[version].ptr, s[version].len, (const uint8_t *)"v1", sizeof("v1") - 1U),
      (n == 2U || secure) && femu_auth_text_is(s[n - 1U].ptr, s[n - 1U].len, (const uint8_t *)"token", sizeof("token") - 1U),
      n == 5U && femu_auth_text_is(s[0].ptr, s[0].len, (const uint8_t *)"www.googleapis.com", sizeof("www.googleapis.com") - 1U),
      n == 5U && femu_auth_text_is(s[1].ptr, s[1].len, (const uint8_t *)"identitytoolkit", sizeof("identitytoolkit") - 1U),
      n == 7U && femu_auth_text_is(s[0].ptr, s[0].len, (const uint8_t *)"emulator", sizeof("emulator") - 1U),
      n == 7U && femu_auth_text_is(s[2].ptr, s[2].len, (const uint8_t *)"projects", sizeof("projects") - 1U),
      n == 7U && femu_auth_text_is(s[4].ptr, s[4].len, (const uint8_t *)"tenants", sizeof("tenants") - 1U));
  if (route == TN_ROUTE_SECURE_TOKEN || route == TN_ROUTE_END_USER) return route;
  size_t marker = route == TN_ROUTE_EMULATOR_PATH ? 4U : n;
  size_t a = femu_auth_text_is(s[0].ptr, s[0].len, (const uint8_t *)"identitytoolkit.googleapis.com", sizeof("identitytoolkit.googleapis.com") - 1U) ? 1U : 0U;
  if (n < a + 2U) return TN_ROUTE_NONE;
  bool v1 = femu_auth_text_is(s[a].ptr, s[a].len, (const uint8_t *)"v1", sizeof("v1") - 1U);
  bool projects = femu_auth_text_is(s[a + 1U].ptr, s[a + 1U].len, (const uint8_t *)"projects", sizeof("projects") - 1U);
  if (route == TN_ROUTE_NONE && v1 && projects && n >= a + 5U && femu_auth_text_is(s[a + 3U].ptr, s[a + 3U].len, (const uint8_t *)"tenants", sizeof("tenants") - 1U)) {
    marker = a + 3U;
    route = TN_ROUTE_TENANT_PATH;
  }
  if (route == TN_ROUTE_NONE) {
    size_t v = femu_tn_route_base(n, a == 1U, femu_auth_text_is(s[a].ptr, s[a].len, (const uint8_t *)"admin", sizeof("admin") - 1U));
    if (n >= v + 4U && n <= v + 7U) {
      bool scoped = n >= v + 6U && femu_auth_text_is(s[v + 3U].ptr, s[v + 3U].len, (const uint8_t *)"tenants", sizeof("tenants") - 1U);
      size_t k = v + (scoped ? 5U : 3U);
      uint32_t collection = femu_idp_collection(
          femu_auth_text_is(s[k].ptr, s[k].len, (const uint8_t *)"oauthIdpConfigs", sizeof("oauthIdpConfigs") - 1U),
          femu_auth_text_is(s[k].ptr, s[k].len, (const uint8_t *)"defaultSupportedIdpConfigs", sizeof("defaultSupportedIdpConfigs") - 1U),
          femu_auth_text_is(s[k].ptr, s[k].len, (const uint8_t *)"inboundSamlConfigs", sizeof("inboundSamlConfigs") - 1U));
      route = (tn_route_t)femu_tn_provider_route(n, v, femu_auth_text_is(s[v].ptr, s[v].len, (const uint8_t *)"v2", sizeof("v2") - 1U),
          femu_auth_text_is(s[v + 1U].ptr, s[v + 1U].len, (const uint8_t *)"projects", sizeof("projects") - 1U), scoped, collection, rp->custom_method.len);
      if (route != TN_ROUTE_NONE && scoped) marker = v + 3U;
    }
  }
  if (route == TN_ROUTE_NONE) {
    return (tn_route_t)femu_tn_user_route(n, a, v1, femu_auth_text_is(s[a].ptr, s[a].len, (const uint8_t *)"v2", sizeof("v2") - 1U),
        femu_auth_text_is(s[a + 1U].ptr, s[a + 1U].len, (const uint8_t *)"accounts", sizeof("accounts") - 1U), projects,
        n == a + 4U && femu_auth_text_is(s[a + 3U].ptr, s[a + 3U].len, (const uint8_t *)"accounts", sizeof("accounts") - 1U),
        femu_auth_text_is(s[a + 1U].ptr, s[a + 1U].len, (const uint8_t *)"passwordPolicy", sizeof("passwordPolicy") - 1U) ||
        femu_auth_text_is(s[a + 1U].ptr, s[a + 1U].len, (const uint8_t *)"recaptchaConfig", sizeof("recaptchaConfig") - 1U), rp->custom_method.len);
  }
  if (marker < n) {
    size_t tenant;
    out_rp->segment_count = femu_tn_normalize(n, marker, &tenant);
    *out_tenant = s[tenant];
    for (size_t i = marker; i < out_rp->segment_count; i++) out_rp->segments[i] = s[i + 2U];
  }
  return route;
}

/* The `firebase.tenant` of an ID token this session wrote (`{NULL, 0}` for none, or a token it did not write). */
static femu_slice_t tn_token_tenant(const femu_services_t *svc, const femu_json_val_t *body, femu_arena_t *arena) {
  femu_slice_t tok = auth_json_str_member(body, "idToken");
  femu_json_val_t claims;
  if (tok.len == 0U || !auth_decode_session_jwt(svc, tok, arena, &claims)) return femu_slice_from_bytes(NULL, 0U);
  const femu_json_val_t *fb = femu_json_object_get(&claims, femu_slice_from_cstr("firebase"));
  const femu_json_val_t *t = fb != NULL && fb->kind == FEMU_JSON_OBJECT ? femu_json_object_get(fb, femu_slice_from_cstr("tenant")) : NULL;
  bool text = t != NULL && t->kind == FEMU_JSON_STRING;
  uint32_t claim = femu_auth_scope_claim(t == NULL || t->kind == FEMU_JSON_NULL, text, text ? t->u.str_val.len : 0U, true);
  return claim == FEMU_AUTH_CLAIM_TENANT ? t->u.str_val : femu_slice_from_bytes(NULL, 0U);
}

/* The refresh token a Secure Token request names (JSON or form body). */
static femu_slice_t tn_refresh_token(const femu_http1_req_t *req, femu_arena_t *arena) {
  femu_json_val_t jb;
  femu_slice_t rtok = femu_slice_from_cstr("");
  bool parsed = femu_json_parse(req->body, arena, &jb) == FEMU_JSON_OK;
  if (femu_auth_record_readable(parsed, parsed && jb.kind == FEMU_JSON_OBJECT)) {
    rtok = auth_json_str_member(&jb, "refresh_token");
    if (rtok.ptr == NULL) rtok = auth_json_str_member(&jb, "refreshToken");
  } else {
    femu_qparams_t form;
    femu_svc_parse_qparams(req->body, arena, &form);
    if (!femu_svc_get_qparam(&form, "refresh_token", &rtok)) (void)femu_svc_get_qparam(&form, "refreshToken", &rtok);
  }
  return rtok.ptr != NULL ? rtok : femu_slice_from_cstr("");
}

/* `t.<base64url tenant>.<incarnation>.<inner>`: the tenant, the incarnation and the inner token. */
static bool tn_split_refresh(femu_slice_t token, femu_arena_t *arena, femu_slice_t *out_tenant, uint64_t *out_inc, femu_slice_t *out_inner) {
  size_t dot = 0U, end = 0U, inner = 0U, encoded, remaining;
  uint64_t inc = 0U;
  if (!femu_auth_tenant_refresh_split(token.ptr, token.len, &dot, &inc, &end, &inner) ||
      !femu_tn_refresh_lengths(token.len, dot, end, inner, &encoded, &remaining) ||
      femu_base64url_decode(femu_slice_from_bytes(token.ptr + 2U, encoded), arena, out_tenant) != FEMU_CRYPTO_OK ||
      !femu_auth_tenant_id_ok(out_tenant->ptr, out_tenant->len)) {
    return false;
  }
  *out_inc = inc;
  *out_inner = femu_slice_from_bytes(token.ptr + inner, remaining);
  return true;
}

bool auth_tenant_strip_refresh_prefix(femu_slice_t token, femu_arena_t *arena, femu_slice_t *out) {
  femu_slice_t tenant, inner;
  uint64_t inc = 0U;
  bool prefixed = tn_split_refresh(token, arena, &tenant, &inc, &inner);
  bool marker = !g_tenant.active && !prefixed && femu_tn_refresh_marker(token.ptr, token.len);
  bool same = g_tenant.active && prefixed && inc == g_tenant.incarnation && femu_slice_eq(tenant, auth_tenant_current());
  uint8_t part = femu_tn_refresh_part(g_tenant.active, prefixed, marker, inc, g_tenant.incarnation, same);
  if (!g_tenant.active) *out = token;
  if (part == FEMU_TN_REFRESH_INNER) *out = inner;
  return part != FEMU_TN_REFRESH_INVALID;
}

/* `tenant_policy_denial_with_metadata`: a tenant's own switches before an end user's route runs. */
static const char *tn_policy_denial(const femu_json_val_t *doc, tn_route_t route, const femu_rest_path_t *rp,
                                    const femu_json_val_t *body, bool strict, bool *out_secure_token) {
  femu_slice_t m = rp->custom_method;
  femu_slice_t leaf = rp->segment_count > 0U ? rp->segments[rp->segment_count - 1U] : femu_slice_from_cstr("");
  uint8_t api = femu_tn_policy_api(route == TN_ROUTE_END_USER, route == TN_ROUTE_SECURE_TOKEN,
                                   femu_auth_text_is(leaf.ptr, leaf.len, (const uint8_t *)"mfaSignIn", sizeof("mfaSignIn") - 1U),
                                   femu_auth_text_is(leaf.ptr, leaf.len, (const uint8_t *)"mfaEnrollment", sizeof("mfaEnrollment") - 1U), femu_auth_text_is(m.ptr, m.len, (const uint8_t *)"finalize", sizeof("finalize") - 1U));
  bool v1 = api == FEMU_TN_ACCOUNT_API;
  bool sign_up = v1 && femu_auth_text_is(m.ptr, m.len, (const uint8_t *)"signUp", sizeof("signUp") - 1U);
  bool password_sign_in = v1 && femu_auth_text_is(m.ptr, m.len, (const uint8_t *)"signInWithPassword", sizeof("signInWithPassword") - 1U);
  bool email_link = v1 && femu_auth_text_is(m.ptr, m.len, (const uint8_t *)"signInWithEmailLink", sizeof("signInWithEmailLink") - 1U);
  bool send_oob = v1 && femu_auth_text_is(m.ptr, m.len, (const uint8_t *)"sendOobCode", sizeof("sendOobCode") - 1U);
  bool reset = v1 && femu_auth_text_is(m.ptr, m.len, (const uint8_t *)"resetPassword", sizeof("resetPassword") - 1U);
  bool lookup = v1 && femu_auth_text_is(m.ptr, m.len, (const uint8_t *)"lookup", sizeof("lookup") - 1U);
  static const char kProviderMethods[] = "signInWithCustomToken\0" "signInWithPhoneNumber\0" "signInWithIdp\0";
  bool authenticates = femu_tn_authenticates(api, sign_up, password_sign_in, email_link, send_oob, reset, lookup,
                                             v1 && FEMU_AUTH_NAMED(m, kProviderMethods));
  const femu_json_val_t *jdisable = femu_json_object_get(doc, femu_slice_from_cstr("disableAuth"));
  const femu_json_val_t *jpassword = femu_json_object_get(doc, femu_slice_from_cstr("allowPasswordSignup"));
  const femu_json_val_t *jlink = femu_json_object_get(doc, femu_slice_from_cstr("enableEmailLinkSignin"));
  const femu_json_val_t *janon = femu_json_object_get(doc, femu_slice_from_cstr("enableAnonymousUser"));
  bool disabled = jdisable != NULL && jdisable->kind == FEMU_JSON_BOOL && jdisable->u.bool_val;
  bool password_on = jpassword != NULL && jpassword->kind == FEMU_JSON_BOOL && jpassword->u.bool_val;
  bool link_on = jlink != NULL && jlink->kind == FEMU_JSON_BOOL && jlink->u.bool_val;
  bool anonymous_on = janon != NULL && janon->kind == FEMU_JSON_BOOL && janon->u.bool_val;
  bool signed_lookup = disabled && strict && lookup && auth_json_has_non_null(femu_json_object_get(body, femu_slice_from_cstr("idToken")));
  uint8_t denial = femu_tn_disabled(disabled, authenticates, strict, lookup, signed_lookup, route == TN_ROUTE_SECURE_TOKEN, out_secure_token);
  if (denial != FEMU_TN_NO_DENIAL) return femu_tn_denial(denial);
  static const char kPhoneMethods[] = "sendVerificationCode\0" "signInWithPhoneNumber\0";
  denial = femu_tn_signin(password_sign_in, password_on, email_link, link_on, strict, v1 && FEMU_AUTH_NAMED(m, kPhoneMethods));
  if (denial != FEMU_TN_NO_DENIAL) return femu_tn_denial(denial);
  if (send_oob || reset) {
    femu_slice_t request = auth_json_str_member(body, "requestType");
    denial = femu_tn_recovery(reset, strict, femu_auth_text_is(request.ptr, request.len, (const uint8_t *)"PASSWORD_RESET", sizeof("PASSWORD_RESET") - 1U),
                              femu_auth_text_is(request.ptr, request.len, (const uint8_t *)"EMAIL_SIGNIN", sizeof("EMAIL_SIGNIN") - 1U), password_on, link_on);
  } else if (sign_up) {
    bool links = auth_json_has_non_null(femu_json_object_get(body, femu_slice_from_cstr("idToken")));
    bool has_password = auth_json_str_member(body, "password").ptr != NULL;
    bool has_email = auth_json_str_member(body, "email").ptr != NULL;
    denial = femu_tn_signup(links, has_password, has_email, password_on, anonymous_on, strict);
  }
  return femu_tn_denial(denial);
}

/* The refusal of a tenant that does not exist: TENANT_DELETED when it was deleted in this run, else
 * INVALID_TENANT_ID (`missing_tenant`); a client policy read answers in the v2 shape (`unknown_tenant_refusal`). */
static bool tn_reply_missing(const femu_services_t *svc, femu_slice_t id, tn_route_t route, bool strict, femu_arena_t *arena,
                             uint16_t *out_status, const char **out_reason, const char **out_content_type, femu_slice_t *out_body) {
  uint64_t inc;
  bool v2;
  const char *message = femu_tn_missing_reason(tn_gone(&svc->auth_store, id, arena, &inc), route == TN_ROUTE_CLIENT_CONFIG, &v2);
  if (v2) return auth_config_reply_v2(arena, 400U, message, AUTH_OUT);
  (void)strict;
  return auth_reply_invalid(arena, message, AUTH_OUT);
}

/* Builds the tenant's store from its keys and its configuration, and makes it the service's. */
static bool tn_install(femu_services_t *svc, femu_slice_t id, uint64_t inc, const femu_json_val_t *doc, femu_arena_t *arena,
                       auth_tenant_scope_t *scope) {
  femu_slice_t lo, hi;
  tn_scan_t s;
  if (!tn_data_range(arena, id, &lo, &hi) || !tn_scan(&svc->auth_store, lo, hi, arena, &s)) return false;
  femu_cow_btree_t tree;
  femu_btree_init(&tree);
  bool ok = true;
  for (size_t i = 0U; ok && i < s.count; i++) {
    size_t len;
    ok = femu_tn_key_suffix(s.keys[i].len, lo.len, true, &len) &&
         femu_btree_upsert(&tree, femu_slice_from_bytes(s.keys[i].ptr + lo.len, len), s.vals[i], NULL) == FEMU_STORE_OK;
  }
  ok = ok && auth_config_install_tenant(svc, &tree, doc, arena);
  _Static_assert(FEMU_AUTH_TENANT_ID_MAX == 128U, "tenant identity buffer capacity");
  ok = ok && femu_tn_install_identity(id.ptr, id.len, inc, g_tenant.id, &g_tenant.id_len, &g_tenant.incarnation);
  if (!ok) {
    femu_btree_destroy(&tree);
    return false;
  }
  scope->project_store = svc->auth_store;
  svc->auth_store = tree;
  scope->installed_version = svc->auth_store.commit_version;
  scope->active = true;
  scope->id = id;
  scope->incarnation = inc;
  g_tenant.saml_tenant_from_query = false;
  g_tenant.active = true;
  g_active_tenant_scope = scope;
  return true;
}

/* The official Admin account operations on the project's path (`official_admin_account_handler`): the create
 * (`POST accounts`), lookup, update, delete, batchCreate, batchDelete, query, sendOobCode and createSessionCookie. */
static bool tn_official_admin_method(const femu_http1_req_t *req, const femu_rest_path_t *rp) {
  static const char kMethods[] =
      "lookup\0" "update\0" "delete\0" "batchCreate\0" "batchDelete\0" "query\0" "sendOobCode\0" "createSessionCookie\0";
  femu_slice_t m = rp->custom_method;
  bool post = m.len == 0U && femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"POST", sizeof("POST") - 1U);
  bool accounts = post && rp->segment_count > 0U &&
                  femu_auth_text_is(rp->segments[rp->segment_count - 1U].ptr, rp->segments[rp->segment_count - 1U].len,
                                    (const uint8_t *)"accounts", sizeof("accounts") - 1U);
  return femu_tn_official_admin(m.len, m.len > 0U && FEMU_AUTH_NAMED(m, kMethods), post, accounts);
}

bool auth_tenant_leave(femu_services_t *svc, auth_tenant_scope_t *scope, femu_arena_t *arena) {
  if (!scope->active) return true;
  femu_cow_btree_t tree = svc->auth_store;
  svc->auth_store = scope->project_store;
  scope->active = false;
  g_tenant.active = false;
  if (g_active_tenant_scope == scope) g_active_tenant_scope = NULL;
  bool ok = true;
  /* Every write (an upsert in place, a remove or an adopted fork) moves the version; a root alone could be a freed
   * node's address reused. */
  if (femu_auth_project_publish(tree.commit_version, scope->installed_version, true)) {
    /* The tenant's keys are replaced by what the request left, its configuration keys excepted. */
    femu_slice_t lo, hi;
    tn_scan_t old_keys, new_keys;
    ok = tn_data_range(arena, scope->id, &lo, &hi) && tn_scan(&svc->auth_store, lo, hi, arena, &old_keys) &&
         tn_scan(&tree, femu_slice_from_bytes(NULL, 0U), femu_slice_from_bytes(NULL, 0U), arena, &new_keys);
    if (ok) {
      femu_cow_btree_t staged;
      femu_btree_fork_view(&svc->auth_store, &staged);
      for (size_t i = 0U; ok && i < old_keys.count; i++) ok = femu_btree_remove(&staged, old_keys.keys[i], NULL) == FEMU_STORE_OK;
      for (size_t i = 0U; ok && i < new_keys.count; i++) {
        femu_slice_t k = new_keys.keys[i];
        bool config = false;
        for (size_t c = 0U; c < auth_config_store_key_count(); c++) {
          config = config || femu_slice_eq(k, femu_slice_from_cstr(auth_config_store_key_at(c)));
        }
        if (config) continue;
        femu_slice_t full = tn_concat3(arena, lo, k, femu_slice_from_cstr(""));
        ok = full.ptr != NULL && femu_btree_upsert(&staged, full, new_keys.vals[i], NULL) == FEMU_STORE_OK;
      }
      if (ok) {
        femu_btree_adopt_fork(&svc->auth_store, &staged);
      } else {
        femu_btree_destroy(&staged);
      }
    }
  }
  femu_btree_destroy(&tree);
  return ok;
}

bool femu_auth_artifact_import_tenant(femu_services_t *svc, femu_slice_t id, femu_slice_t document,
                                      femu_arena_t *arena) {
  uint64_t inc;
  const femu_json_val_t *doc;
  if (!tn_load(&svc->auth_store, id, arena, &inc, &doc)) {
    uint16_t status;
    const char *reason, *content_type;
    femu_slice_t body;
    if (arena->allocation_failed || !femu_auth_tenant_id_ok(id.ptr, id.len) ||
        tn_create(svc, NULL, NULL, svc->project_id, false, id, svc->auth_seed_clock_ns, arena,
                  &status, &reason, &content_type, &body) ||
        !tn_load(&svc->auth_store, id, arena, &inc, &doc)) return false;
  }
  auth_tenant_scope_t scope = {0};
  if (!tn_install(svc, id, inc, doc, arena, &scope)) return false;
  const char *error = femu_auth_artifact_import_accounts_at(svc, document, arena, svc->auth_seed_clock_ns);
  return auth_tenant_leave(svc, &scope, arena) && !error;
}

bool auth_tenant_suspend_for_blocking(femu_services_t *svc, femu_arena_t *arena, auth_tenant_suspend_t *saved) {
  memset(saved, 0, sizeof(*saved));
  auth_tenant_scope_t *scope = g_active_tenant_scope;
  if (scope == NULL || !scope->active) return true;
  saved->suspended = true;
  saved->saml_tenant_from_query = g_tenant.saml_tenant_from_query;
  saved->scope = scope;
  saved->id = scope->id;
  saved->incarnation = scope->incarnation;
  return auth_tenant_leave(svc, scope, arena);
}

bool auth_tenant_resume_after_blocking(femu_services_t *svc, femu_arena_t *arena, auth_tenant_suspend_t *saved,
                                       bool *out_gone) {
  *out_gone = false;
  if (!saved->suspended) return true;
  saved->suspended = false;
  uint64_t inc = 0U;
  const femu_json_val_t *doc = NULL;
  bool loaded = tn_load(&svc->auth_store, saved->id, arena, &inc, &doc);
  if (!(loaded && inc == saved->incarnation)) {
    *out_gone = !arena->allocation_failed;
    return false;
  }
  bool ok = tn_install(svc, saved->id, inc, doc, arena, saved->scope);
  g_tenant.saml_tenant_from_query = saved->saml_tenant_from_query;
  return ok;
}

/* Read the raw query because the general parser accepts an empty or malformed value and keeps only its first 32 pairs. */
static bool tn_saml_query_tenant(femu_slice_t query, femu_arena_t *arena, femu_slice_t *out) {
  *out = femu_slice_from_bytes(NULL, 0U);
  bool has_key = false;
  for (size_t at = 0U; at < query.len;) {
    size_t key_end = at, value_start = at, value_end = at;
    size_t next = femu_auth_query_pair(query.ptr, at, query.len, &key_end, &value_start, &value_end);
    femu_slice_t name = femu_slice_from_bytes(query.ptr + at, key_end - at);
    bool has_value = value_start > key_end;
    femu_slice_t value = femu_slice_from_bytes(query.ptr + value_start, value_end - value_start);
    at = next;
    if (femu_tn_escaped_selector(name.ptr, name.len)) {
      (void)femu_svc_percent_decode_ex(name, true, arena, &name);
    }
    bool is_key = femu_auth_text_is(name.ptr, name.len, (const uint8_t *)"key", sizeof("key") - 1U) || femu_auth_text_is(name.ptr, name.len, (const uint8_t *)"apiKey", sizeof("apiKey") - 1U);
    bool is_tenant = femu_auth_text_is(name.ptr, name.len, (const uint8_t *)"tenantId", sizeof("tenantId") - 1U);
    bool valid = (is_key || is_tenant) && has_value && value.len > 0U && femu_rtdb_escapes_well_formed(value.ptr, value.len);
    uint32_t action = femu_tn_selector_step(is_key, is_tenant, has_value, value.len, valid, has_key, out->ptr != NULL);
    if (action == FEMU_TN_PAIR_IGNORE) continue;
    if (action == FEMU_TN_PAIR_REJECT) return false;
    if (action == FEMU_TN_PAIR_KEY) {
      has_key = true;
    } else if (!femu_rtdb_percent_decode(value.ptr, value.len, true, arena, out)) {
      return false;
    }
  }
  return !arena->allocation_failed;
}

static bool tn_saml_selector_error(femu_arena_t *arena, bool matched, const char *message, uint16_t *out_status,
                                    const char **out_reason, const char **out_content_type, femu_slice_t *out_body) {
  if (matched) return auth_idp_reply_v2(arena, 400U, message, AUTH_OUT);
  return auth_reply_identity_error(arena, 400U, "Bad Request", message, AUTH_OUT);
}

static bool tn_saml_method_matches(const femu_rest_path_t *normalized, femu_slice_t method) {
  return femu_tn_saml_verb(normalized->segment_count, tn_saml_route_base(normalized),
                           method.len > 0U ? method.ptr : (const uint8_t *)"", method.len);
}

bool auth_tenant_saml_method_unmatched(const femu_rest_path_t *rp, femu_slice_t method) {
  femu_rest_path_t normalized;
  femu_slice_t tenant;
  return tn_classify(rp, &tenant, &normalized) == TN_ROUTE_SAML && !tn_saml_method_matches(&normalized, method);
}

bool auth_admin_v2_no_rpc(const femu_rest_path_t *rp, femu_slice_t method) {
  femu_slice_t project, tenant;
  bool named;
  if (tn_is_management(rp, &project, &tenant, &named)) return femu_tn_method(named, method.ptr, method.len) == FEMU_TN_BAD_METHOD;
  return auth_is_admin_project_config(rp, &project) && femu_authcfg_method(method.ptr, method.len) == FEMU_AUTHCFG_METHOD_UNSUPPORTED;
}

bool auth_tenant_saml_selector_refusal(const femu_http1_req_t *req, const femu_rest_path_t *rp, femu_arena_t *arena,
                                      uint16_t *out_status, const char **out_reason, const char **out_content_type,
                                      femu_slice_t *out_body) {
  femu_rest_path_t normalized;
  femu_slice_t unused_tenant;
  if (tn_classify(rp, &unused_tenant, &normalized) != TN_ROUTE_SAML) return false;
  bool parsed = tn_saml_query_tenant(req->query_raw, arena, &unused_tenant);
  uint32_t result = femu_tn_selector_result(parsed, arena->allocation_failed, false);
  if (result == FEMU_TN_QUERY_CONTINUE) return false;
  if (result == FEMU_TN_QUERY_OOM) return auth_reply_oom(arena, AUTH_OUT);
  return tn_saml_selector_error(arena, tn_saml_method_matches(&normalized, req->method), "INVALID_ARGUMENT", AUTH_OUT);
}

/* An explicit query tenant must agree with a verified body token even though the owner authorizes the operation. */
static bool tn_saml_signed_token_conflicts(const femu_services_t *svc, const femu_json_val_t *body,
                                           femu_slice_t requested, femu_arena_t *arena) {
  if (requested.ptr == NULL || !svc->profile.id_token_signing_session_rsa) return false;
  femu_slice_t token = auth_json_str_member(body, "idToken");
  femu_json_val_t claims;
  bool decoded = token.len > 0U && auth_decode_session_jwt(svc, token, arena, &claims);
  bool audience = decoded && auth_json_str_member(&claims, "aud").ptr != NULL;
  const femu_json_val_t *firebase = audience ? femu_json_object_get(&claims, femu_slice_from_cstr("firebase")) : NULL;
  bool matches = audience && femu_slice_eq(auth_json_str_member(firebase, "tenant"), requested);
  return femu_tn_signed_conflict(decoded, audience, matches);
}

static bool tn_saml_enter(femu_services_t *svc, const femu_http1_req_t *req, const femu_rest_path_t *rp,
                           femu_slice_t current_project, femu_slice_t path_tenant, femu_arena_t *arena,
                           auth_tenant_scope_t *scope, uint16_t *out_status, const char **out_reason,
                           const char **out_content_type, femu_slice_t *out_body) {
  size_t v = tn_saml_route_base(rp);
  bool matched = tn_saml_method_matches(&scope->rp, req->method);
  femu_slice_t requested;
  bool parsed = tn_saml_query_tenant(req->query_raw, arena, &requested);
  uint8_t selector = femu_tn_saml_selector(path_tenant.ptr != NULL, requested.ptr != NULL,
                                            path_tenant.ptr != NULL && requested.ptr != NULL && femu_slice_eq(path_tenant, requested));
  uint32_t result = femu_tn_selector_result(parsed, arena->allocation_failed, selector == FEMU_TN_SAML_MISMATCH);
  if (result == FEMU_TN_QUERY_OOM) return auth_reply_oom(arena, AUTH_OUT);
  if (result == FEMU_TN_QUERY_INVALID) return tn_saml_selector_error(arena, matched, "INVALID_ARGUMENT", AUTH_OUT);
  if (result == FEMU_TN_QUERY_MISMATCH) return tn_saml_selector_error(arena, matched, "TENANT_ID_MISMATCH", AUTH_OUT);
  femu_slice_t target = selector == FEMU_TN_SAML_PATH ? path_tenant : requested;
  if (req->body.len > 0U) {
    femu_json_val_t body;
    if (femu_json_parse(req->body, arena, &body) == FEMU_JSON_OK) {
      const femu_json_val_t *tenant = femu_json_object_get(&body, femu_slice_from_cstr("tenantId"));
      bool text = tenant != NULL && tenant->kind == FEMU_JSON_STRING;
      bool matches = text && target.ptr != NULL && femu_slice_eq(tenant->u.str_val, target);
      if (femu_tn_saml_body_conflict(text, target.ptr != NULL, matches) ||
          tn_saml_signed_token_conflicts(svc, &body, requested, arena)) {
        return tn_saml_selector_error(arena, matched, "TENANT_ID_MISMATCH", AUTH_OUT);
      }
    }
    if (arena->allocation_failed) return auth_reply_oom(arena, AUTH_OUT);
  }
  bool project_matches = femu_slice_eq(rp->segments[v + 2U], current_project);
  uint64_t inc = 0U;
  const femu_json_val_t *doc = NULL;
  bool loaded = target.ptr != NULL && project_matches && auth_config_allows_tenants(svc, arena) &&
                tn_load(&svc->auth_store, target, arena, &inc, matched ? &doc : NULL);
  uint8_t resolution = femu_tn_saml_resolution(target.ptr != NULL, project_matches, loaded, arena->allocation_failed, matched);
  if (resolution == FEMU_TN_SAML_OOM) return auth_reply_oom(arena, AUTH_OUT);
  if (resolution == FEMU_TN_SAML_CONFIG_MISSING) return auth_idp_reply_v2(arena, 404U, "CONFIGURATION_NOT_FOUND", AUTH_OUT);
  if (resolution == FEMU_TN_SAML_TENANT_MISSING) return auth_reply_identity_error(arena, 404U, "Not Found", "TENANT_NOT_FOUND", AUTH_OUT);
  if (resolution == FEMU_TN_SAML_BAD_PROJECT) return auth_config_reply_invalid_project(arena, current_project, false, AUTH_OUT);
  if (resolution == FEMU_TN_SAML_BAD_METHOD && svc->profile.kind == FEMU_PROFILE_STRICT) return auth_reply_not_found(AUTH_OUT);
  if (resolution == FEMU_TN_SAML_BAD_METHOD) return auth_reply_identity_error(arena, 405U, "Method Not Allowed", "METHOD_NOT_ALLOWED", AUTH_OUT);
  if (resolution == FEMU_TN_SAML_INSTALL) {
    if (!tn_install(svc, target, inc, doc, arena, scope)) return auth_reply_oom(arena, AUTH_OUT);
    /* A query selector picks the store, but resource names follow the requested path. */
    g_tenant.saml_tenant_from_query = selector == FEMU_TN_SAML_QUERY;
  }
  return false;
}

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
                       femu_slice_t *out_body) {
  memset(scope, 0, sizeof(*scope));
  g_tenant.active = false;
  if (femu_slice_eq(req->method, femu_slice_from_cstr("GET")) &&
      femu_slice_eq(req->path_raw, femu_slice_from_cstr("/emulator/action"))) {
    femu_slice_t tenant;
    if (!femu_svc_get_qparam(qp, "tenantId", &tenant)) return false;
    uint64_t inc;
    const femu_json_val_t *doc;
    if (!tenant.len || !tn_load(&svc->auth_store, tenant, arena, &inc, &doc))
      return auth_reply_invalid(arena, "INVALID_OOB_CODE", AUTH_OUT);
    scope->rp = *rp;
    if (!tn_install(svc, tenant, inc, doc, arena, scope)) return auth_reply_oom(arena, AUTH_OUT);
    return false;
  }
  bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  femu_slice_t path_tenant = femu_slice_from_bytes(NULL, 0U);
  tn_route_t route = tn_classify(rp, &path_tenant, &scope->rp);
  if (route == TN_ROUTE_NONE) return false;
  if (route == TN_ROUTE_SAML || route == TN_ROUTE_TENANT_IDP) {
    bool emulator = svc->profile.kind == FEMU_PROFILE_EMULATOR;
    size_t base = emulator && femu_auth_text_is(rp->segments[0].ptr, rp->segments[0].len, (const uint8_t *)"identitytoolkit.googleapis.com", sizeof("identitytoolkit.googleapis.com") - 1U) ? 1U : 0U;
    bool admin = emulator && femu_auth_text_is(rp->segments[base].ptr, rp->segments[base].len, (const uint8_t *)"admin", sizeof("admin") - 1U);
    uint8_t admission = femu_tn_provider_admission(emulator, strict, route == TN_ROUTE_SAML, path_tenant.ptr != NULL, admin, admin_bypass);
    if (admission == FEMU_TN_DEFER) return false;
    if (admission == FEMU_TN_HIDE_ADMIN) return auth_reply_not_found(AUTH_OUT);
    if (admission == FEMU_TN_REQUIRE_OWNER) return auth_config_reply_admin_refusal(req, qp, arena, AUTH_OUT);
    if (admission == FEMU_TN_SAML_ROUTE) return tn_saml_enter(svc, req, rp, default_project_id, path_tenant, arena, scope, AUTH_OUT);
    uint64_t inc;
    const femu_json_val_t *doc;
    if (!tn_load(&svc->auth_store, path_tenant, arena, &inc, &doc)) {
      if (arena->allocation_failed) return auth_reply_oom(arena, AUTH_OUT);
      if (strict) return auth_config_reply_v2(arena, 404U, "TENANT_NOT_FOUND", AUTH_OUT);
      bool valid = femu_auth_tenant_id_ok(path_tenant.ptr, path_tenant.len);
      uint8_t action = femu_tn_missing(strict, TN_ROUTE_TENANT_PATH, valid && tn_has(&svc->auth_store, kGonePrefix, path_tenant),
                                      valid, admin_bypass, has_key, key_refused, false);
      if (action == FEMU_TN_MISSING_BAD_KEY) return false;
      if (action != FEMU_TN_MISSING_CREATE) return auth_reply_identity_error(arena, 404U, "Not Found", "TENANT_NOT_FOUND", AUTH_OUT);
      if (tn_create(svc, req, qp, default_project_id, strict, path_tenant, now, arena, AUTH_OUT)) return true;
      if (!tn_load(&svc->auth_store, path_tenant, arena, &inc, &doc)) return auth_reply_oom(arena, AUTH_OUT);
    }
    if (!tn_install(svc, path_tenant, inc, doc, arena, scope)) return auth_reply_oom(arena, AUTH_OUT);
    return false;
  }

  femu_slice_t target = femu_slice_from_bytes(NULL, 0U);
  bool download = false;
  femu_json_val_t body;
  memset(&body, 0, sizeof(body));
  body.kind = FEMU_JSON_OBJECT;
  if (route == TN_ROUTE_SECURE_TOKEN) {
    femu_slice_t tenant, inner;
    uint64_t inc, current = 0U, gone = 0U;
    if (!tn_split_refresh(tn_refresh_token(req, arena), arena, &tenant, &inc, &inner)) return false;
    bool live = tn_load(&svc->auth_store, tenant, arena, &current, NULL);
    bool deleted = (!live || current != inc) && tn_gone(&svc->auth_store, tenant, arena, &gone);
    uint8_t state = femu_tn_refresh_scope(inc, live, current, deleted, gone, strict);
    if (state == FEMU_TN_REFRESH_UNKNOWN) return false;
    if (state == FEMU_TN_REFRESH_DELETED) return auth_reply_invalid(arena, "TENANT_DELETED", AUTH_OUT);
    if (state == FEMU_TN_REFRESH_LIVE) {
      target = tenant;
    } else {
      auth_oidc_outcome_t credential = auth_oidc_refresh_deleted_tenant(svc, default_project_id, tenant, inc, inner, arena);
      if (credential == AUTH_OIDC_REFUSED) return false;
      if (credential == AUTH_OIDC_OOM) return auth_reply_oom(arena, AUTH_OUT);
      return auth_config_reply_v2(arena, 400U, "TENANT_DELETED", AUTH_OUT);
    }
  } else if (route == TN_ROUTE_CLIENT_CONFIG) {
    femu_slice_t named;
    if (!femu_svc_get_qparam(qp, "tenantId", &named) || named.len == 0U) return false;
    target = named;
  } else if (route == TN_ROUTE_EMULATOR_PATH) {
    /* Never the project's codes or accounts: an unknown tenant is made empty (emulator) or not found (strict). */
    target = path_tenant;
  } else {
    /* Match the same normalized collection as the handler, even when the project itself is named "accounts". */
    uint8_t codes[8], method;
    size_t project_at;
    auth_route_codes(&scope->rp, codes, &method);
    download = femu_auth_account_endpoint(codes, scope->rp.segment_count, method, &project_at) == 2U &&
               femu_slice_eq(req->method, femu_slice_from_cstr("GET")) && femu_slice_eq(rp->custom_method, femu_slice_from_cstr("batchGet"));
    /* Refuse other callers before reading any tenant selector, so that the answer never tells whether a tenant exists.
     * The caller of this function answers a refused API key. */
    if (download && !admin_bypass) return !key_refused && femu_services_reply_svc_err(FEMU_SVC_ERR_PERMISSION_DENIED, arena, AUTH_OUT);
    /* A body that is no JSON object names no tenant; the route refuses it itself. One that did not fit in the arena may name one. */
    femu_json_err_t parsed = femu_json_parse(req->body, arena, &body);
    if (parsed == FEMU_JSON_ERR_OOM) return auth_reply_oom(arena, AUTH_OUT);
    if (parsed != FEMU_JSON_OK || body.kind != FEMU_JSON_OBJECT) {
      memset(&body, 0, sizeof(body));
      body.kind = FEMU_JSON_OBJECT;
    }
    /* `strict_named_tenant`: a tenantId that is not a string is INVALID_TENANT_ID, an empty one names the project. */
    const femu_json_val_t *jt = femu_json_object_get(&body, femu_slice_from_cstr("tenantId"));
    bool text = jt != NULL && jt->kind == FEMU_JSON_STRING;
    femu_slice_t body_tenant = text ? jt->u.str_val : femu_slice_from_bytes(NULL, 0U);
    uint32_t claim = femu_auth_scope_claim(jt == NULL || jt->kind == FEMU_JSON_NULL, text, body_tenant.len, !strict);
    if (claim == FEMU_AUTH_CLAIM_INVALID) return auth_reply_invalid(arena, "INVALID_TENANT_ID", AUTH_OUT);

    /* The parsed query answers only its first tenantId. Look in the raw query for one before the last. */
    static const uint8_t selector[] = "tenantId";
    static const char *const refusals[] = {[FEMU_TN_DOWNLOAD_INVALID] = "INVALID_ARGUMENT", [FEMU_TN_DOWNLOAD_MISMATCH] = "TENANT_ID_MISMATCH"};
    femu_slice_t query_tenant = {0};
    bool query = download && femu_svc_get_qparam(qp, "tenantId", &query_tenant);
    size_t from, to;
    size_t last = femu_auth_query_last(req->query_raw.ptr, req->query_raw.len, selector, sizeof(selector) - 1U, &from, &to);
    bool repeated = query && femu_auth_query_last(req->query_raw.ptr, last, selector, sizeof(selector) - 1U, &from, &to) < last;
    uint8_t verdict = femu_tn_download_check(download, qp->count, femu_svc_count_qparams(req->query_raw), repeated, query,
                                             text, femu_slice_eq(query_tenant, body_tenant),
                                             path_tenant.ptr != NULL, femu_slice_eq(query_tenant, path_tenant));
    if (verdict > FEMU_TN_DOWNLOAD_READ) return auth_reply_invalid(arena, refusals[verdict], AUTH_OUT);
    femu_slice_t requested = query_tenant.len != 0U ? query_tenant : body_tenant;
    femu_slice_t token_tenant = tn_token_tenant(svc, &body, arena);
    bool explicit_id = requested.len != 0U, from_token = token_tenant.ptr != NULL;
    uint8_t selected = femu_tn_named_target(explicit_id, path_tenant.ptr != NULL, from_token,
                                            explicit_id && from_token && femu_slice_eq(requested, token_tenant),
                                            !explicit_id && path_tenant.ptr != NULL && from_token && femu_slice_eq(path_tenant, token_tenant));
    if (selected == FEMU_TN_TOKEN_MISMATCH) {
      return auth_reply_invalid(arena, kMismatchIdToken, AUTH_OUT);
    }
    if (route == TN_ROUTE_TENANT_PATH) {
      /* Downloads compare all selectors before loading the store. Strict writes check existence first. */
      bool check_live = strict && !download;
      uint64_t inc;
      bool live = check_live && explicit_id && tn_load(&svc->auth_store, requested, arena, &inc, NULL);
      uint8_t check = femu_tn_path_check(check_live, explicit_id, live, femu_slice_eq(requested, path_tenant), rp->custom_method.len == 0U);
      if (check == FEMU_TN_NAMED_MISSING) return tn_reply_missing(svc, requested, route, strict, arena, AUTH_OUT);
      if (check == FEMU_TN_PATH_MISMATCH) return auth_reply_invalid(arena, "TENANT_ID_MISMATCH", AUTH_OUT);
      selected = FEMU_TN_USE_PATH;
    } else if (route == TN_ROUTE_PROJECT_ADMIN) {
      bool importing = femu_slice_eq(rp->custom_method, femu_slice_from_cstr("batchCreate"));
      bool cookie = femu_auth_text_is(rp->custom_method.ptr, rp->custom_method.len, (const uint8_t *)"createSessionCookie", sizeof("createSessionCookie") - 1U);
      uint64_t inc;
      if (strict && !download && explicit_id && !tn_load(&svc->auth_store, requested, arena, &inc, NULL))
        return tn_reply_missing(svc, requested, route, strict, arena, AUTH_OUT);
      selected = femu_tn_admin_target(strict, importing, cookie, download || tn_official_admin_method(req, rp), explicit_id, !download && from_token);
    }
    if (selected == FEMU_TN_USE_BODY) target = requested;
    if (selected == FEMU_TN_USE_TOKEN) target = token_tenant;
    if (selected == FEMU_TN_USE_PATH) target = path_tenant;
  }
  if (target.ptr == NULL) return false;
  uint64_t inc;
  const femu_json_val_t *doc;
  if (!tn_load(&svc->auth_store, target, arena, &inc, &doc)) {
    if (arena->allocation_failed) return auth_reply_oom(arena, AUTH_OUT);
    bool valid = femu_auth_tenant_id_ok(target.ptr, target.len);
    bool deleted = valid && tn_has(&svc->auth_store, kGonePrefix, target);
    bool token = auth_json_has_non_null(femu_json_object_get(&body, femu_slice_from_cstr("idToken")));
    uint8_t action = femu_tn_missing(strict || download, (uint8_t)route, deleted, valid, admin_bypass,
                                    has_key || auth_header_present(req, "authorization"), key_refused, token);
    if (action == FEMU_TN_MISSING_BAD_KEY) return false; /* 呼び出し元のAPIキー拒否へ */
    if (action == FEMU_TN_MISSING_BAD_TOKEN) return auth_reply_invalid(arena, "INVALID_ID_TOKEN", AUTH_OUT);
    if (action == FEMU_TN_MISSING_NOT_FOUND) return auth_reply_identity_error(arena, 404U, "Not Found", "TENANT_NOT_FOUND", AUTH_OUT);
    if (action == FEMU_TN_MISSING_EXPLAIN) return tn_reply_missing(svc, target, route, strict, arena, AUTH_OUT);
    if (tn_create(svc, req, qp, default_project_id, strict, target, now, arena, AUTH_OUT)) return true;
    if (!tn_load(&svc->auth_store, target, arena, &inc, &doc)) return auth_reply_oom(arena, AUTH_OUT);
  }
  if (route == TN_ROUTE_END_USER || route == TN_ROUTE_SECURE_TOKEN) {
    bool secure_token = false;
    const char *denial = tn_policy_denial(doc, route, rp, &body, strict, &secure_token);
    if (denial != NULL) {
      return secure_token && strict ? auth_config_reply_v2(arena, 400U, denial, AUTH_OUT) : auth_reply_invalid(arena, denial, AUTH_OUT);
    }
  }
  /* A disabled tenant refuses its administrators' lookups too (identity_toolkit.rs 4956-4964). Only the
   * administrator is told so: any other caller gets the route's own refusal, which says nothing of the tenant. */
  if (femu_tn_admin_lookup(strict, admin_bypass, (uint8_t)route,
                           femu_auth_text_is(scope->rp.custom_method.ptr, scope->rp.custom_method.len, (const uint8_t *)"lookup", sizeof("lookup") - 1U),
                           scope->rp.segment_count > 0U && femu_auth_text_is(scope->rp.segments[scope->rp.segment_count - 1U].ptr, scope->rp.segments[scope->rp.segment_count - 1U].len, (const uint8_t *)"accounts", sizeof("accounts") - 1U))) {
    const femu_json_val_t *jdisable = femu_json_object_get(doc, femu_slice_from_cstr("disableAuth"));
    if (jdisable != NULL && jdisable->kind == FEMU_JSON_BOOL && jdisable->u.bool_val) return auth_reply_invalid(arena, "TENANT_DISABLED", AUTH_OUT);
  }
  if (!tn_install(svc, target, inc, doc, arena, scope)) return auth_reply_oom(arena, AUTH_OUT);
  return false;
}

/* --- Firestore and Storage --- */

bool femu_auth_token_tenant_admitted(const femu_services_t *svc, const femu_json_val_t *claims, femu_arena_t *arena) {
  const femu_json_val_t *fb = claims != NULL && claims->kind == FEMU_JSON_OBJECT ? femu_json_object_get(claims, femu_slice_from_cstr("firebase")) : NULL;
  const femu_json_val_t *t = fb != NULL && fb->kind == FEMU_JSON_OBJECT ? femu_json_object_get(fb, femu_slice_from_cstr("tenant")) : NULL;
  bool text = t != NULL && t->kind == FEMU_JSON_STRING;
  uint32_t claim = femu_auth_scope_claim(t == NULL || t->kind == FEMU_JSON_NULL, text, text ? t->u.str_val.len : 0U, false);
  _Static_assert(FEMU_AUTH_CLAIM_PROJECT == 0 && FEMU_AUTH_CLAIM_TENANT == 1, "registry claim kinds");
  if (claim != FEMU_AUTH_CLAIM_TENANT) return femu_tn_token_known(claim, false, false, false);
  uint64_t inc;
  /* A tenant that exists, or that left in this run, deleted or taken away by a reset or a restore: Firestore checks
   * the token of a tenant that is not live against the project (rules.rs 960-1016, `removed_tenant`;
   * `verify_firestore_rules_token_of_removed_tenant`, observed 200 after a reset). A name this project never gave
   * out stays refused here, although the reference admits it too (only a forged unsigned token can carry one). The
   * project's store, and so each of its tenants, has no lifecycle epoch (store.rs 7009-7021 gives the default
   * project's store none, and a tenant has one only when its parent does, 8285-8311), so the token names none to
   * compare (`validate_token_claims` 1418-1430 compares only `Some(expected)`). */
  bool live = tn_load(&svc->auth_store, t->u.str_val, arena, &inc, NULL);
  bool deleted = !live && tn_gone(&svc->auth_store, t->u.str_val, arena, &inc);
  return femu_tn_token_known(claim, live, deleted, !live && !deleted && tn_past(&svc->auth_store, t->u.str_val));
}
#endif
