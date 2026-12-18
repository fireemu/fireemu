#include "femu_auth_internal.h"
#include "femu_auth_tenant_scan.h"
#include "femu_rtdb_rest.h"

#include <inttypes.h>
#include <stdio.h>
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

static struct {
  bool active;
  bool saml_tenant_from_query;
  uint8_t id[FEMU_AUTH_TENANT_ID_MAX];
  size_t id_len;
  uint64_t incarnation;
} g_tenant;

femu_slice_t auth_tenant_current(void) {
  return g_tenant.active ? femu_slice_from_bytes(g_tenant.id, g_tenant.id_len) : femu_slice_from_bytes(NULL, 0U);
}

femu_slice_t auth_tenant_saml_path_id(void) {
  if (g_tenant.active && g_tenant.saml_tenant_from_query) return femu_slice_from_bytes(NULL, 0U);
  return auth_tenant_current();
}

uint64_t auth_tenant_current_incarnation(void) {
  return g_tenant.active ? g_tenant.incarnation : 0ULL;
}


/* A name a tenant can have: 1 to 128 letters, digits and hyphens (every generated ID is one). Any other name
 * (control characters, a slash, a dot) names no tenant, and never reaches a store key. */
static femu_slice_t tn_key(femu_arena_t *arena, const char *prefix, femu_slice_t id, femu_slice_t rest) {
  size_t p = strlen(prefix);
  size_t extra = rest.ptr != NULL ? 1U + rest.len : 0U;
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, p + id.len + extra + 1U);
  if (buf == NULL) return femu_slice_from_bytes(NULL, 0U);
  memcpy(buf, prefix, p);
  if (id.len > 0U) memcpy(buf + p, id.ptr, id.len);
  if (rest.ptr != NULL) {
    buf[p + id.len] = (uint8_t)'/';
    if (rest.len > 0U) memcpy(buf + p + id.len + 1U, rest.ptr, rest.len);
  }
  return femu_slice_from_bytes(buf, p + id.len + extra);
}

/* `<decimal>` (no sign, at most 20 digits) at the start of `text`; the rest after one space in `*rest`. */
static bool tn_parse_u64(femu_slice_t text, uint64_t *out, femu_slice_t *rest) {
  uint64_t v = 0ULL;
  size_t i = 0U;
  while (i < text.len && i < 20U && text.ptr[i] >= '0' && text.ptr[i] <= '9') {
    uint64_t d = (uint64_t)(text.ptr[i] - '0');
    if (v > (UINT64_MAX - d) / 10ULL) return false;
    v = v * 10ULL + d;
    i++;
  }
  if (i == 0U) return false;
  *out = v;
  if (rest != NULL) *rest = i < text.len && text.ptr[i] == ' ' ? femu_slice_from_bytes(text.ptr + i + 1U, text.len - i - 1U)
                                                                : femu_slice_from_bytes(text.ptr + i, text.len - i);
  return true;
}

/* The tenant `id` of the project store: its incarnation and document. `false` when there is none. */
static bool tn_load(const femu_cow_btree_t *store, femu_slice_t id, femu_arena_t *arena, uint64_t *out_inc,
                    const femu_json_val_t **out_doc) {
  if (!femu_auth_tenant_id_ok(id.ptr, id.len)) return false;
  femu_slice_t key = tn_key(arena, kRegPrefix, id, femu_slice_from_bytes(NULL, 0U));
  femu_slice_t stored, doc_text;
  if (key.ptr == NULL || !femu_btree_get(store, key, &stored) || !tn_parse_u64(stored, out_inc, &doc_text)) return false;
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
  return key.ptr != NULL && femu_btree_get(store, key, &stored) && tn_parse_u64(stored, out_inc, NULL);
}

static bool tn_store_record(femu_cow_btree_t *store, femu_slice_t id, uint64_t inc, const femu_json_val_t *doc, femu_arena_t *arena) {
  femu_slice_t text = auth_config_stored_text(arena, doc);
  femu_slice_t key = tn_key(arena, kRegPrefix, id, femu_slice_from_bytes(NULL, 0U));
  if (text.ptr == NULL || key.ptr == NULL) return false;
  char head[24];
  int n = snprintf(head, sizeof(head), "%" PRIu64 " ", inc);
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, (size_t)n + text.len);
  if (buf == NULL) return false;
  memcpy(buf, head, (size_t)n);
  memcpy(buf + n, text.ptr, text.len);
  return femu_btree_upsert(store, key, femu_slice_from_bytes(buf, (size_t)n + text.len), NULL) == FEMU_STORE_OK;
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
  if (s->count == s->cap) {
    size_t cap = s->cap == 0U ? 16U : s->cap * 2U;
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
  if ((s->keys[s->count].ptr == NULL && key.len > 0U) || (s->vals[s->count].ptr == NULL && val.len > 0U)) {
    s->oom = true;
    return false;
  }
  s->count++;
  return true;
}

/* Every key from `lo` (included) to `hi` (excluded), copied into the arena. */
static bool tn_scan(const femu_cow_btree_t *store, femu_slice_t lo, femu_slice_t hi, femu_arena_t *arena, tn_scan_t *out) {
  memset(out, 0, sizeof(*out));
  out->arena = arena;
  /* A bound without a key is no bound (the whole store). */
  femu_range_bound_t from = {lo.ptr != NULL ? FEMU_BOUND_INCLUDED : FEMU_BOUND_UNBOUNDED, lo};
  femu_range_bound_t to = {hi.ptr != NULL ? FEMU_BOUND_EXCLUDED : FEMU_BOUND_UNBOUNDED, hi};
  (void)femu_btree_range_scan(store, from, to, false, 0U, 0U, tn_scan_cb, out);
  return !out->oom;
}

/* The range of tenant `id`'s own keys: `tn/<id>/` to `tn/<id>0`. */
static bool tn_data_range(femu_arena_t *arena, femu_slice_t id, femu_slice_t *lo, femu_slice_t *hi) {
  *lo = tn_key(arena, kDataPrefix, id, femu_slice_from_cstr(""));
  *hi = tn_key(arena, kDataPrefix, id, femu_slice_from_bytes(NULL, 0U));
  if (lo->ptr == NULL || hi->ptr == NULL) return false;
  uint8_t *end = (uint8_t *)femu_arena_alloc(arena, hi->len + 1U);
  if (end == NULL) return false;
  memcpy(end, hi->ptr, hi->len);
  end[hi->len] = (uint8_t)'0';
  *hi = femu_slice_from_bytes(end, hi->len + 1U);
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
    if ((copy.ptr == NULL && seq.len > 0U) || femu_btree_upsert(to, femu_slice_from_cstr(kSeqKey), copy, NULL) != FEMU_STORE_OK) {
      return false;
    }
  }
  return true;
}

/* --- Tenant IDs (`generated_tenant_id`) --- */

static uint64_t tn_splitmix64(uint64_t seed) {
  uint64_t z = seed + 0x9E3779B97F4A7C15ULL;
  z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
  z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
  return z ^ (z >> 31);
}

/* A display name of the documented form gives `<name>-<5 of [a-z0-9]>` drawn from the sequence; any other (the
 * emulator profile takes one) gives `fireemu-<sequence, 20 digits>`. */
static femu_slice_t tn_generated_id(femu_arena_t *arena, const femu_json_val_t *display, uint64_t sequence) {
  static const char kAlphabet[] = "abcdefghijklmnopqrstuvwxyz0123456789";
  bool documented = display != NULL && display->kind == FEMU_JSON_STRING && display->u.str_val.len >= 4U &&
                    display->u.str_val.len <= 20U;
  for (size_t i = 0U; documented && i < display->u.str_val.len; i++) {
    uint8_t c = display->u.str_val.ptr[i];
    bool alpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    documented = i == 0U ? alpha : (alpha || (c >= '0' && c <= '9') || c == '-');
  }
  char buf[64];
  int n;
  if (documented) {
    uint64_t word = tn_splitmix64(sequence ^ 0x74656e616e746964ULL);
    char suffix[6];
    for (size_t i = 0U; i < 5U; i++) {
      suffix[i] = kAlphabet[word % 36ULL];
      word /= 36ULL;
    }
    suffix[5] = '\0';
    n = snprintf(buf, sizeof(buf), "%.*s-%s", (int)display->u.str_val.len, (const char *)display->u.str_val.ptr, suffix);
  } else {
    n = snprintf(buf, sizeof(buf), "fireemu-%020" PRIu64, sequence);
  }
  return femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)buf, (size_t)n));
}

/* --- The Management Routes --- */

/* The project as names give it: its number (`daemon.authProjectNumbers`) or its ID. */
static femu_slice_t tn_project_name(const femu_services_t *svc, femu_slice_t project, femu_arena_t *arena) {
  for (size_t i = 0U; i < svc->profile.auth_project_number_count; i++) {
    if (!femu_slice_eq(svc->profile.auth_project_numbers[i].project, project)) continue;
    char text[24];
    int n = snprintf(text, sizeof(text), "%" PRIu64, svc->profile.auth_project_numbers[i].number);
    femu_slice_t out = femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)text, (size_t)n));
    return out.ptr != NULL ? out : project;
  }
  return project;
}

static femu_slice_t tn_concat3(femu_arena_t *arena, femu_slice_t a, femu_slice_t b, femu_slice_t c) {
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, a.len + b.len + c.len + 1U);
  if (buf == NULL) return femu_slice_from_bytes(NULL, 0U);
  if (a.len > 0U) memcpy(buf, a.ptr, a.len);
  if (b.len > 0U) memcpy(buf + a.len, b.ptr, b.len);
  if (c.len > 0U) memcpy(buf + a.len + b.len, c.ptr, c.len);
  return femu_slice_from_bytes(buf, a.len + b.len + c.len);
}

/* The tenant's document as answered: the written view, or with `read` the hash configuration too. */
static bool tn_answer_text(const femu_services_t *svc, femu_slice_t project, femu_slice_t id, const femu_json_val_t *doc,
                           bool read, femu_arena_t *arena, femu_slice_t *out) {
  femu_slice_t head = tn_concat3(arena, femu_slice_from_cstr("projects/"), tn_project_name(svc, project, arena),
                                 femu_slice_from_cstr("/tenants/"));
  femu_slice_t name = tn_concat3(arena, head, id, femu_slice_from_cstr(""));
  femu_slice_t label = femu_slice_from_bytes(NULL, 0U);
  if (read) label = tn_concat3(arena, project, femu_slice_from_cstr("/tenants/"), id);
  if (name.ptr == NULL || (read && label.ptr == NULL)) return false;
  return auth_config_tenant_answer(arena, doc, name, label, out);
}

static bool tn_reply_text(femu_arena_t *arena, femu_slice_t text, uint16_t *out_status, const char **out_reason,
                          const char **out_content_type, femu_slice_t *out_body) {
  (void)arena;
  *out_body = text;
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  return true;
}

/* `[identitytoolkit.googleapis.com/][admin/]v2/projects/{p}/tenants[/{t}]`. */
static bool tn_is_management(const femu_rest_path_t *rp, femu_slice_t *out_project, femu_slice_t *out_tenant, bool *out_named) {
  if (rp->custom_method.len != 0U) return false;
  size_t at = 0U;
  if (at < rp->segment_count && femu_auth_text_is(rp->segments[at].ptr, rp->segments[at].len, (const uint8_t *)"identitytoolkit.googleapis.com", sizeof("identitytoolkit.googleapis.com") - 1U)) at++;
  if (at < rp->segment_count && femu_auth_text_is(rp->segments[at].ptr, rp->segments[at].len, (const uint8_t *)"admin", sizeof("admin") - 1U)) at++;
  size_t n = rp->segment_count - at;
  if ((n != 4U && n != 5U) || !femu_auth_text_is(rp->segments[at].ptr, rp->segments[at].len, (const uint8_t *)"v2", sizeof("v2") - 1U) || !femu_auth_text_is((rp->segments[at + 1U]).ptr, (rp->segments[at + 1U]).len, (const uint8_t *)"projects", sizeof("projects") - 1U) ||
      rp->segments[at + 2U].len == 0U || !femu_auth_text_is((rp->segments[at + 3U]).ptr, (rp->segments[at + 3U]).len, (const uint8_t *)"tenants", sizeof("tenants") - 1U)) {
    return false;
  }
  *out_project = rp->segments[at + 2U];
  *out_named = n == 5U;
  *out_tenant = n == 5U ? rp->segments[at + 4U] : femu_slice_from_bytes(NULL, 0U);
  return true;
}

/* Both profiles use a signed decimal page size (TenantList in the Rust adapter). */
static size_t tn_list_page_size(femu_slice_t text) {
  int64_t wanted;
  if (!femu_rtdb_parse_i64(text.ptr, text.len, &wanted) || wanted <= 0) return 20U;
  return wanted > 1000 ? 1000U : (size_t)wanted;
}

/* Compare the ASCII query name in place, including equivalent percent escapes. */
static bool tn_list_key_is(femu_slice_t key, const char *name) {
  size_t i = 0U;
  for (; *name != '\0'; name++) {
    if (i == key.len) return false;
    uint8_t c = key.ptr[i++];
    if (c == '%') {
      if (key.len - i < 2U) return false;
      int hi = femu_svc_hex_nibble(key.ptr[i]);
      int lo = femu_svc_hex_nibble(key.ptr[i + 1U]);
      if (hi < 0 || lo < 0) return false;
      c = (uint8_t)(hi * 16 + lo);
      i += 2U;
    }
    if (c != (uint8_t)*name) return false;
  }
  return i == key.len;
}

/* The Rust map keeps the last value for each decoded name. Scan the full query before decoding the selected values. */
static void tn_list_select_query(femu_slice_t query, femu_slice_t *size_text, femu_slice_t *token) {
  *size_text = femu_slice_from_cstr("");
  *token = femu_slice_from_cstr("");
  size_t at = 0U;
  while (at < query.len) {
    size_t start = at;
    while (at < query.len && query.ptr[at] != '&' && query.ptr[at] != '=') at++;
    femu_slice_t key = femu_slice_from_bytes(query.ptr + start, at - start);
    if (at < query.len && query.ptr[at] == '=') at++;
    start = at;
    while (at < query.len && query.ptr[at] != '&') at++;
    femu_slice_t value = femu_slice_from_bytes(query.ptr + start, at - start);
    if (tn_list_key_is(key, "pageSize")) *size_text = value;
    else if (tn_list_key_is(key, "pageToken")) *token = value;
    if (at < query.len) at++;
  }
}

static bool tn_list(const femu_services_t *svc, femu_slice_t query, femu_slice_t project, bool strict, femu_arena_t *arena,
                    uint16_t *out_status, const char **out_reason, const char **out_content_type, femu_slice_t *out_body) {
  femu_slice_t size_text, token;
  tn_list_select_query(query, &size_text, &token);
  if (size_text.len != 0U) (void)femu_svc_percent_decode_ex(size_text, true, arena, &size_text);
  if (arena->allocation_failed ||
      (token.len != 0U && !femu_rtdb_percent_decode(token.ptr, token.len, true, arena, &token))) {
    return auth_reply_oom(arena, AUTH_OUT);
  }
  size_t page_size = tn_list_page_size(size_text);
  femu_slice_t after = femu_slice_from_bytes(NULL, 0U);
  if (token.len > 0U) {
    /* `t<hex of the last id>`; another token lists nothing under strict (manage#list-bad-token) and is the last
     * id listed under the emulator profile (firebase-tools `listTenants`). */
    bool ours = token.ptr[0] == (uint8_t)'t' && (token.len - 1U) % 2U == 0U;
    uint8_t *raw = (uint8_t *)femu_arena_alloc(arena, token.len / 2U + 1U);
    if (raw == NULL) return auth_reply_oom(arena, AUTH_OUT);
    for (size_t i = 1U; ours && i < token.len; i += 2U) {
      int byte = femu_rtdb_percent_value(token.ptr[i], token.ptr[i + 1U]);
      ours = byte >= 0;
      if (ours) raw[(i - 1U) / 2U] = (uint8_t)byte;
    }
    if (ours) {
      after = femu_slice_from_bytes(raw, (token.len - 1U) / 2U);
    } else if (!strict) {
      after = token;
    } else {
      *out_body = femu_slice_from_cstr("{}");
      return tn_reply_text(arena, *out_body, AUTH_OUT);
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
    femu_slice_t id = femu_slice_from_bytes(s.keys[i].ptr + prefix, s.keys[i].len - prefix);
    if (after.ptr != NULL && femu_slice_cmp(id, after) <= 0) continue;
    if (listed == page_size) {
      more = true;
      break;
    }
    uint64_t inc;
    femu_slice_t doc_text;
    if (!tn_parse_u64(s.vals[i], &inc, &doc_text)) continue;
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
    static const char kHex[] = "0123456789abcdef";
    (void)femu_sbuf_puts(&b, listed > 0U ? ",\"nextPageToken\":\"t" : "\"nextPageToken\":\"t");
    for (size_t i = 0U; i < last.len; i++) {
      (void)femu_sbuf_put_byte(&b, (uint8_t)kHex[last.ptr[i] >> 4]);
      (void)femu_sbuf_put_byte(&b, (uint8_t)kHex[last.ptr[i] & 15U]);
    }
    (void)femu_sbuf_put_byte(&b, '"');
  }
  (void)femu_sbuf_put_byte(&b, '}');
  femu_slice_t text;
  if (!femu_sbuf_finish_arena(&b, &text)) return auth_reply_oom(arena, AUTH_OUT);
  return tn_reply_text(arena, text, AUTH_OUT);
}

/* --- What Outlives a Reset or a Restore --- */

/* `<prefix><id>` in `buf` (an ID is at most `FEMU_AUTH_TENANT_ID_MAX` bytes, a prefix at most 8). */
static femu_slice_t tn_fixed_key(uint8_t buf[FEMU_AUTH_TENANT_ID_MAX + 8U], const char *prefix, femu_slice_t id) {
  size_t p = strlen(prefix);
  memcpy(buf, prefix, p);
  memcpy(buf + p, id.ptr, id.len);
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
  if (key.len <= registry_prefix) return true;
  femu_slice_t tenant = femu_slice_from_bytes(key.ptr + registry_prefix, key.len - registry_prefix);
  if (!femu_auth_tenant_id_ok(tenant.ptr, tenant.len)) return true;
  tn_provider_transfer_t *move = ctx;
  if (!move->remove && !tn_has(move->staged, kRegPrefix, tenant)) return true;
  uint8_t key_buf[FEMU_AUTH_TENANT_ID_MAX + 8U];
  femu_slice_t prefix = tn_fixed_key(key_buf, kDataPrefix, tenant);
  key_buf[prefix.len++] = (uint8_t)'/';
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
  uint64_t live;
  return femu_btree_get(project_store, tn_fixed_key(key, kRegPrefix, tenant), &stored) &&
         tn_parse_u64(stored, &live, NULL) && live == incarnation;
}

/* Whether a reset or a restore removed tenant `id` (its ID is not handed out again). */
static bool tn_past(const femu_cow_btree_t *store, femu_slice_t id) {
  return femu_auth_tenant_id_ok(id.ptr, id.len) && tn_has(store, kPastPrefix, id);
}

/* One record of the history. A test build can make the n-th write from now, and every one after it, fail as
 * allocations fail once memory is out (`femu_auth_tenant_debug_fail_history_write`; 0 switches it off). */
#ifdef FEMU_TEST_ALLOC_COUNTERS
static size_t g_tn_history_fail_in;
void femu_auth_tenant_debug_fail_history_write(size_t nth) {
  g_tn_history_fail_in = nth;
}
#endif

static bool tn_history_put(femu_cow_btree_t *to, femu_slice_t key, femu_slice_t val) {
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (g_tn_history_fail_in == 1U) return false;
  if (g_tn_history_fail_in > 1U) g_tn_history_fail_in--;
#endif
  return femu_btree_upsert(to, key, val, NULL) == FEMU_STORE_OK;
}

typedef struct {
  femu_cow_btree_t *to;
  size_t prefix_len;
  /* The prefix a record of a tenant that is no longer there is written under. */
  const char *as_prefix;
  bool failed;
} tn_keep_t;

/* One registry record of the store before: kept unless its tenant lives in the store after, and unless the store
 * after already says the tenant was deleted. */
static bool tn_keep_cb(femu_slice_t key, femu_slice_t val, void *ctx) {
  tn_keep_t *k = (tn_keep_t *)ctx;
  femu_slice_t id = femu_slice_from_bytes(key.ptr + k->prefix_len, key.len - k->prefix_len);
  if (!femu_auth_tenant_id_ok(id.ptr, id.len) || tn_has(k->to, kRegPrefix, id) || tn_has(k->to, kGonePrefix, id)) return true;
  uint8_t buf[FEMU_AUTH_TENANT_ID_MAX + 8U];
  uint64_t inc = 0ULL;
  (void)tn_parse_u64(val, &inc, NULL);
  char text[24];
  int n = snprintf(text, sizeof(text), "%" PRIu64, inc);
  if (!tn_history_put(k->to, tn_fixed_key(buf, k->as_prefix, id), femu_slice_from_bytes((const uint8_t *)text, (size_t)n))) {
    k->failed = true;
    return false;
  }
  return true;
}

static uint64_t tn_stored_seq(const femu_cow_btree_t *store) {
  uint64_t seq = 1ULL;
  femu_slice_t stored;
  if (femu_btree_get(store, femu_slice_from_cstr(kSeqKey), &stored)) (void)tn_parse_u64(stored, &seq, NULL);
  return seq;
}

/* Writes into `to` (the store that replaces `before`) what outlives the replacement: the creation sequence never
 * goes back, a tenant deleted in this run stays deleted, and a tenant that merely disappeared keeps its ID taken. `false` when a record could not be written (`to` is then incomplete
 * and must not be used). The scans themselves allocate nothing; only a write can fail. */
static bool tn_write_history(const femu_cow_btree_t *before, femu_cow_btree_t *to) {
  uint64_t seq = tn_stored_seq(before);
  if (seq > tn_stored_seq(to)) {
    char text[24];
    int n = snprintf(text, sizeof(text), "%" PRIu64, seq);
    if (!tn_history_put(to, femu_slice_from_cstr(kSeqKey), femu_slice_from_bytes((const uint8_t *)text, (size_t)n))) return false;
  }
  /* Deletions first: a tenant deleted before is recorded as deleted, not as merely gone. */
  static const char *const kKept[][3] = {
      {kGonePrefix, kGoneEnd, kGonePrefix}, {kRegPrefix, kRegEnd, kPastPrefix}, {kPastPrefix, kPastEnd, kPastPrefix}};
  for (size_t r = 0U; r < sizeof(kKept) / sizeof(kKept[0]); r++) {
    tn_keep_t keep = {to, strlen(kKept[r][0]), kKept[r][2], false};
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
  bool ok = e == FEMU_STORE_OK && tn_write_history(&before, out_next) &&
            auth_saml_config_drop(out_next) && auth_saml_config_copy(&before, out_next) &&
            auth_oidc_and_didp_config_drop(out_next) && auth_oidc_and_didp_config_copy(&before, out_next) &&
            (checkpoint == NULL || auth_tenant_restore_providers(&before, out_next));
  femu_btree_destroy(&before);
  if (!ok) femu_btree_destroy(out_next);
  return ok;
}


/* Draws the next sequence number and the ID of a new tenant (a taken or deleted ID moves on to the next one). */
static bool tn_new_id(const femu_cow_btree_t *store, const femu_json_val_t *display, femu_arena_t *arena, femu_slice_t *out_id,
                      uint64_t *out_seq) {
  uint64_t seq = 1ULL;
  femu_slice_t stored;
  if (femu_btree_get(store, femu_slice_from_cstr(kSeqKey), &stored)) (void)tn_parse_u64(stored, &seq, NULL);
  for (int tries = 0; tries < 1000; tries++, seq++) {
    femu_slice_t id = tn_generated_id(arena, display, seq);
    uint64_t inc;
    if (id.ptr == NULL) return false;
    if (tn_load(store, id, arena, &inc, NULL) || tn_gone(store, id, arena, &inc) || tn_past(store, id)) continue;
    *out_id = id;
    *out_seq = seq;
    return true;
  }
  return false;
}

static bool tn_create(femu_services_t *svc, const femu_http1_req_t *req, const femu_qparams_t *qp, femu_slice_t project, bool strict,
                      femu_i128_t now, femu_arena_t *arena, uint16_t *out_status, const char **out_reason,
                      const char **out_content_type, femu_slice_t *out_body) {
  const femu_json_val_t *doc;
  if (auth_config_tenant_write(NULL, req, qp, true, strict, now, arena, &doc, AUTH_OUT)) return true;
  femu_slice_t id;
  uint64_t seq;
  if (!tn_new_id(&svc->auth_store, femu_json_object_get(doc, femu_slice_from_cstr("displayName")), arena, &id, &seq)) {
    return auth_reply_oom(arena, AUTH_OUT);
  }
  doc = auth_config_apply_tenant_overrides(svc, &svc->auth_store, project, id, doc, arena);
  if (doc == NULL) return auth_reply_oom(arena, AUTH_OUT);
  char next[24];
  int n = snprintf(next, sizeof(next), "%" PRIu64, (uint64_t)(seq + 1ULL));
  femu_cow_btree_t staged;
  femu_btree_fork_view(&svc->auth_store, &staged);
  if (!tn_store_record(&staged, id, seq, doc, arena) ||
      femu_btree_upsert(&staged, femu_slice_from_cstr(kSeqKey), femu_slice_from_bytes((const uint8_t *)next, (size_t)n), NULL) !=
          FEMU_STORE_OK) {
    femu_btree_destroy(&staged);
    return auth_reply_oom(arena, AUTH_OUT);
  }
  femu_btree_adopt_fork(&svc->auth_store, &staged);
  femu_slice_t text;
  if (!tn_answer_text(svc, project, id, doc, false, arena, &text)) return auth_reply_oom(arena, AUTH_OUT);
  return tn_reply_text(arena, text, AUTH_OUT);
}

/* Removes tenant `id` and its own keys, and remembers it as deleted in this run. */
static bool tn_delete(femu_services_t *svc, femu_slice_t id, uint64_t inc, femu_arena_t *arena) {
  femu_slice_t lo, hi;
  tn_scan_t s;
  if (!tn_data_range(arena, id, &lo, &hi) || !tn_scan(&svc->auth_store, lo, hi, arena, &s)) return false;
  femu_slice_t reg = tn_key(arena, kRegPrefix, id, femu_slice_from_bytes(NULL, 0U));
  femu_slice_t gone = tn_key(arena, kGonePrefix, id, femu_slice_from_bytes(NULL, 0U));
  char text[24];
  int n = snprintf(text, sizeof(text), "%" PRIu64, inc);
  if (reg.ptr == NULL || gone.ptr == NULL) return false;
  femu_cow_btree_t staged;
  femu_btree_fork_view(&svc->auth_store, &staged);
  bool ok = femu_btree_remove(&staged, reg, NULL) == FEMU_STORE_OK &&
            femu_btree_upsert(&staged, gone, femu_slice_from_bytes((const uint8_t *)text, (size_t)n), NULL) == FEMU_STORE_OK;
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
    if (arena->allocation_failed) {
      femu_btree_destroy(&staged);
      return false;
    }
    if (exists) {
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
    if (auth_config_tenant_write(NULL, &fake_req, NULL, true, strict, now, arena, &doc, &status, &reason, &ct,
                                 &resp_body) ||
        doc == NULL || arena->allocation_failed) {
      femu_btree_destroy(&staged);
      return false;
    }
    doc = auth_config_apply_tenant_overrides(svc, &staged, target_project, seed->id, doc, arena);
    if (doc == NULL || arena->allocation_failed) {
      femu_btree_destroy(&staged);
      return false;
    }
    /* Fixed-ID tenant seeds do not consume `tseq` (`next_tenant_id`, Rust store.rs:9055-9062). */
    uint64_t inc = 1ULL;
    uint64_t gone_inc = 0ULL;
    if (tn_gone(&staged, seed->id, arena, &gone_inc)) {
      if (gone_inc >= inc) inc = gone_inc + 1ULL;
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
  bool get = femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"GET", sizeof("GET") - 1U);
  bool allowed = named ? (get || femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"PATCH", sizeof("PATCH") - 1U) || femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"DELETE", sizeof("DELETE") - 1U)) : (get || femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"POST", sizeof("POST") - 1U));
  if (!allowed) return auth_reply_identity_error(arena, 405U, "Method Not Allowed", "METHOD_NOT_ALLOWED", AUTH_OUT);
  /* Another project, and under strict a project with multi-tenancy off, is INVALID_PROJECT_ID (switch-off). */
  if (default_project_id.len == 0U || !femu_slice_eq(project, default_project_id) || (strict && !auth_config_allows_tenants(svc, arena))) {
    return auth_config_reply_v2(arena, 400U, "INVALID_PROJECT_ID", AUTH_OUT);
  }
  if (!named) {
    return get ? tn_list(svc, req->query_raw, project, strict, arena, AUTH_OUT) : tn_create(svc, req, qp, project, strict, now, arena, AUTH_OUT);
  }
  uint64_t inc = 0ULL;
  const femu_json_val_t *doc = NULL;
  bool found = tn_load(&svc->auth_store, tenant, arena, &inc, &doc);
  if (femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"PATCH", sizeof("PATCH") - 1U)) {
    const femu_json_val_t *next;
    if (auth_config_tenant_write(found ? doc : NULL, req, qp, false, strict, now, arena, &next, AUTH_OUT)) return true;
    if (!found) return auth_config_reply_v2(arena, 404U, "TENANT_NOT_FOUND", AUTH_OUT);
    femu_cow_btree_t staged;
    femu_btree_fork_view(&svc->auth_store, &staged);
    if (!tn_store_record(&staged, tenant, inc, next, arena)) {
      femu_btree_destroy(&staged);
      return auth_reply_oom(arena, AUTH_OUT);
    }
    femu_btree_adopt_fork(&svc->auth_store, &staged);
    doc = next;
  }
  if (!found) return auth_config_reply_v2(arena, 404U, "TENANT_NOT_FOUND", AUTH_OUT);
  if (femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"DELETE", sizeof("DELETE") - 1U)) {
    if (!tn_delete(svc, tenant, inc, arena)) return auth_reply_oom(arena, AUTH_OUT);
    return tn_reply_text(arena, femu_slice_from_cstr("{}"), AUTH_OUT);
  }
  femu_slice_t text;
  if (!tn_answer_text(svc, project, tenant, doc, get, arena, &text)) return auth_reply_oom(arena, AUTH_OUT);
  return tn_reply_text(arena, text, AUTH_OUT);
}

/* --- The Tenant a Request Is For --- */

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

/* The route class and, for a tenant path, the tenant and the route without its `tenants/{t}` segments. */
static tn_route_t tn_classify(const femu_rest_path_t *rp, femu_slice_t *out_tenant, femu_rest_path_t *out_rp) {
  const femu_slice_t *s = rp->segments;
  size_t n = rp->segment_count;
  *out_rp = *rp;
  if (n == 0U) return TN_ROUTE_NONE;
  if ((n == 3U && femu_auth_text_is(s[0].ptr, s[0].len, (const uint8_t *)"securetoken.googleapis.com", sizeof("securetoken.googleapis.com") - 1U) && femu_auth_text_is(s[1].ptr, s[1].len, (const uint8_t *)"v1", sizeof("v1") - 1U) && femu_auth_text_is(s[2].ptr, s[2].len, (const uint8_t *)"token", sizeof("token") - 1U)) ||
      (n == 2U && femu_auth_text_is(s[0].ptr, s[0].len, (const uint8_t *)"v1", sizeof("v1") - 1U) && femu_auth_text_is(s[1].ptr, s[1].len, (const uint8_t *)"token", sizeof("token") - 1U))) {
    return TN_ROUTE_SECURE_TOKEN;
  }
  if (n == 5U && femu_auth_text_is(s[0].ptr, s[0].len, (const uint8_t *)"www.googleapis.com", sizeof("www.googleapis.com") - 1U) && femu_auth_text_is(s[1].ptr, s[1].len, (const uint8_t *)"identitytoolkit", sizeof("identitytoolkit") - 1U)) return TN_ROUTE_END_USER;
  if (n == 7U && femu_auth_text_is(s[0].ptr, s[0].len, (const uint8_t *)"emulator", sizeof("emulator") - 1U) && femu_auth_text_is(s[1].ptr, s[1].len, (const uint8_t *)"v1", sizeof("v1") - 1U) && femu_auth_text_is(s[2].ptr, s[2].len, (const uint8_t *)"projects", sizeof("projects") - 1U) && femu_auth_text_is(s[4].ptr, s[4].len, (const uint8_t *)"tenants", sizeof("tenants") - 1U)) {
    *out_tenant = s[5];
    out_rp->segments[4] = s[6];
    out_rp->segment_count = 5U;
    return TN_ROUTE_EMULATOR_PATH;
  }
  size_t a = femu_auth_text_is(s[0].ptr, s[0].len, (const uint8_t *)"identitytoolkit.googleapis.com", sizeof("identitytoolkit.googleapis.com") - 1U) ? 1U : 0U;
  if (n < a + 2U) return TN_ROUTE_NONE;
  if (femu_auth_text_is(s[a].ptr, s[a].len, (const uint8_t *)"v1", sizeof("v1") - 1U) && femu_auth_text_is((s[a + 1U]).ptr, (s[a + 1U]).len, (const uint8_t *)"projects", sizeof("projects") - 1U) && n >= a + 5U && femu_auth_text_is((s[a + 3U]).ptr, (s[a + 3U]).len, (const uint8_t *)"tenants", sizeof("tenants") - 1U)) {
    *out_tenant = s[a + 4U];
    for (size_t i = a + 3U; i + 2U < n; i++) out_rp->segments[i] = s[i + 2U];
    out_rp->segment_count = n - 2U;
    return TN_ROUTE_TENANT_PATH;
  }
  /* A tenant's provider configurations (OIDC, SAML and default IdPs, `admin/` prefixed or not): the path without its
   * tenant, run in the tenant's store. */
  size_t v = a < n && femu_auth_text_is(s[a].ptr, s[a].len, (const uint8_t *)"admin", sizeof("admin") - 1U) ? a + 1U : a;
  if (n >= v + 6U && femu_auth_text_is(s[v].ptr, s[v].len, (const uint8_t *)"v2", sizeof("v2") - 1U) && femu_auth_text_is((s[v + 1U]).ptr, (s[v + 1U]).len, (const uint8_t *)"projects", sizeof("projects") - 1U) && (n == v + 6U || n == v + 7U) && femu_auth_text_is((s[v + 3U]).ptr, (s[v + 3U]).len, (const uint8_t *)"tenants", sizeof("tenants") - 1U) &&
      (femu_auth_text_is((s[v + 5U]).ptr, (s[v + 5U]).len, (const uint8_t *)"oauthIdpConfigs", sizeof("oauthIdpConfigs") - 1U) || femu_auth_text_is((s[v + 5U]).ptr, (s[v + 5U]).len, (const uint8_t *)"defaultSupportedIdpConfigs", sizeof("defaultSupportedIdpConfigs") - 1U) ||
       femu_auth_text_is((s[v + 5U]).ptr, (s[v + 5U]).len, (const uint8_t *)"inboundSamlConfigs", sizeof("inboundSamlConfigs") - 1U)) && rp->custom_method.len == 0U) {
    *out_tenant = s[v + 4U];
    for (size_t i = v + 3U; i + 2U < n; i++) out_rp->segments[i] = s[i + 2U];
    out_rp->segment_count = n - 2U;
    return femu_auth_text_is((s[v + 5U]).ptr, (s[v + 5U]).len, (const uint8_t *)"inboundSamlConfigs", sizeof("inboundSamlConfigs") - 1U) ? TN_ROUTE_SAML : TN_ROUTE_TENANT_IDP;
  }
  if ((n == v + 4U || n == v + 5U) && femu_auth_text_is(s[v].ptr, s[v].len, (const uint8_t *)"v2", sizeof("v2") - 1U) && femu_auth_text_is((s[v + 1U]).ptr, (s[v + 1U]).len, (const uint8_t *)"projects", sizeof("projects") - 1U) &&
      femu_auth_text_is((s[v + 3U]).ptr, (s[v + 3U]).len, (const uint8_t *)"inboundSamlConfigs", sizeof("inboundSamlConfigs") - 1U) && rp->custom_method.len == 0U) {
    return TN_ROUTE_SAML;
  }
  if (femu_auth_text_is(s[a].ptr, s[a].len, (const uint8_t *)"v1", sizeof("v1") - 1U) && femu_auth_text_is((s[a + 1U]).ptr, (s[a + 1U]).len, (const uint8_t *)"accounts", sizeof("accounts") - 1U) && n == a + 2U) return TN_ROUTE_END_USER;
  if (a == 1U && n == 4U && femu_auth_text_is(s[1].ptr, s[1].len, (const uint8_t *)"v2", sizeof("v2") - 1U) && femu_auth_text_is(s[2].ptr, s[2].len, (const uint8_t *)"accounts", sizeof("accounts") - 1U)) return TN_ROUTE_END_USER;
  if (femu_auth_text_is(s[a].ptr, s[a].len, (const uint8_t *)"v1", sizeof("v1") - 1U) && femu_auth_text_is((s[a + 1U]).ptr, (s[a + 1U]).len, (const uint8_t *)"projects", sizeof("projects") - 1U) &&
      ((n == a + 4U && femu_auth_text_is((s[a + 3U]).ptr, (s[a + 3U]).len, (const uint8_t *)"accounts", sizeof("accounts") - 1U)) || (n == a + 3U && rp->custom_method.len > 0U))) {
    return TN_ROUTE_PROJECT_ADMIN;
  }
  if (n == a + 2U && femu_auth_text_is(s[a].ptr, s[a].len, (const uint8_t *)"v2", sizeof("v2") - 1U) && (femu_auth_text_is((s[a + 1U]).ptr, (s[a + 1U]).len, (const uint8_t *)"passwordPolicy", sizeof("passwordPolicy") - 1U) || femu_auth_text_is((s[a + 1U]).ptr, (s[a + 1U]).len, (const uint8_t *)"recaptchaConfig", sizeof("recaptchaConfig") - 1U))) {
    return TN_ROUTE_CLIENT_CONFIG;
  }
  return TN_ROUTE_NONE;
}

/* The `firebase.tenant` of an ID token this session wrote (`{NULL, 0}` for none, or a token it did not write). */
static femu_slice_t tn_token_tenant(const femu_services_t *svc, const femu_json_val_t *body, femu_arena_t *arena) {
  femu_slice_t tok = auth_json_str_member(body, "idToken");
  femu_json_val_t claims;
  if (tok.len == 0U || !auth_decode_session_jwt(svc, tok, arena, &claims)) return femu_slice_from_bytes(NULL, 0U);
  const femu_json_val_t *fb = femu_json_object_get(&claims, femu_slice_from_cstr("firebase"));
  const femu_json_val_t *t = fb != NULL && fb->kind == FEMU_JSON_OBJECT ? femu_json_object_get(fb, femu_slice_from_cstr("tenant")) : NULL;
  return t != NULL && t->kind == FEMU_JSON_STRING && t->u.str_val.len > 0U ? t->u.str_val : femu_slice_from_bytes(NULL, 0U);
}

/* The refresh token a Secure Token request names (JSON or form body). */
static femu_slice_t tn_refresh_token(const femu_http1_req_t *req, femu_arena_t *arena) {
  femu_json_val_t jb;
  femu_slice_t rtok = femu_slice_from_cstr("");
  if (femu_json_parse(req->body, arena, &jb) == FEMU_JSON_OK && jb.kind == FEMU_JSON_OBJECT) {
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
  if (token.len < 2U || token.ptr[0] != (uint8_t)'t' || token.ptr[1] != (uint8_t)'.') return false;
  size_t d1 = 2U;
  while (d1 < token.len && token.ptr[d1] != (uint8_t)'.') d1++;
  if (d1 >= token.len) return false;
  femu_slice_t inc_and_rest = femu_slice_from_bytes(token.ptr + d1 + 1U, token.len - d1 - 1U);
  femu_slice_t rest;
  if (!tn_parse_u64(inc_and_rest, out_inc, &rest) || rest.len == 0U || rest.ptr[0] != (uint8_t)'.' || rest.len < 2U) return false;
  if (femu_base64url_decode(femu_slice_from_bytes(token.ptr + 2U, d1 - 2U), arena, out_tenant) != FEMU_CRYPTO_OK ||
      !femu_auth_tenant_id_ok(out_tenant->ptr, out_tenant->len)) {
    return false;
  }
  *out_inner = femu_slice_from_bytes(rest.ptr + 1U, rest.len - 1U);
  return true;
}

bool auth_tenant_strip_refresh_prefix(femu_slice_t token, femu_arena_t *arena, femu_slice_t *out) {
  femu_slice_t tenant, inner;
  uint64_t inc;
  bool prefixed = tn_split_refresh(token, arena, &tenant, &inc, &inner);
  if (!g_tenant.active) {
    *out = token;
    return !prefixed && !(token.len >= 2U && token.ptr[0] == (uint8_t)'t' && token.ptr[1] == (uint8_t)'.');
  }
  if (!prefixed || inc != g_tenant.incarnation || !femu_slice_eq(tenant, auth_tenant_current())) return false;
  *out = inner;
  return true;
}

/* An end user's method (`accounts:<m>`, `mfaSignIn:<m>`), empty for none. */
static femu_slice_t tn_method(const femu_rest_path_t *rp) {
  return rp->custom_method;
}


/* `tenant_policy_denial_with_metadata`: a tenant's own switches before an end user's route runs. */
static const char *tn_policy_denial(const femu_json_val_t *doc, tn_route_t route, const femu_rest_path_t *rp,
                                    const femu_json_val_t *body, bool strict, bool *out_secure_token) {
  *out_secure_token = route == TN_ROUTE_SECURE_TOKEN;
  femu_slice_t m = tn_method(rp);
  bool v2_mfa_finalize = rp->segment_count >= 1U && femu_auth_text_is((rp->segments[rp->segment_count - 1U]).ptr, (rp->segments[rp->segment_count - 1U]).len, (const uint8_t *)"mfaSignIn", sizeof("mfaSignIn") - 1U) && femu_auth_text_is(m.ptr, m.len, (const uint8_t *)"finalize", sizeof("finalize") - 1U);
  bool v1 = route == TN_ROUTE_END_USER && !(rp->segment_count >= 1U && (femu_auth_text_is((rp->segments[rp->segment_count - 1U]).ptr, (rp->segments[rp->segment_count - 1U]).len, (const uint8_t *)"mfaSignIn", sizeof("mfaSignIn") - 1U) ||
                                                                         femu_auth_text_is((rp->segments[rp->segment_count - 1U]).ptr, (rp->segments[rp->segment_count - 1U]).len, (const uint8_t *)"mfaEnrollment", sizeof("mfaEnrollment") - 1U)));
  bool sign_up = v1 && femu_auth_text_is(m.ptr, m.len, (const uint8_t *)"signUp", sizeof("signUp") - 1U);
  bool password_sign_in = v1 && femu_auth_text_is(m.ptr, m.len, (const uint8_t *)"signInWithPassword", sizeof("signInWithPassword") - 1U);
  bool email_link = v1 && femu_auth_text_is(m.ptr, m.len, (const uint8_t *)"signInWithEmailLink", sizeof("signInWithEmailLink") - 1U);
  bool send_oob = v1 && femu_auth_text_is(m.ptr, m.len, (const uint8_t *)"sendOobCode", sizeof("sendOobCode") - 1U);
  bool reset = v1 && femu_auth_text_is(m.ptr, m.len, (const uint8_t *)"resetPassword", sizeof("resetPassword") - 1U);
  bool lookup = v1 && femu_auth_text_is(m.ptr, m.len, (const uint8_t *)"lookup", sizeof("lookup") - 1U);
  bool authenticates = route == TN_ROUTE_SECURE_TOKEN || sign_up || password_sign_in || email_link || send_oob || reset || lookup ||
                       v2_mfa_finalize ||
                       (v1 && (femu_auth_text_is(m.ptr, m.len, (const uint8_t *)"signInWithCustomToken", sizeof("signInWithCustomToken") - 1U) || femu_auth_text_is(m.ptr, m.len, (const uint8_t *)"signInWithPhoneNumber", sizeof("signInWithPhoneNumber") - 1U) ||
                               femu_auth_text_is(m.ptr, m.len, (const uint8_t *)"signInWithIdp", sizeof("signInWithIdp") - 1U)));
  const femu_json_val_t *jdisable = femu_json_object_get(doc, femu_slice_from_cstr("disableAuth"));
  const femu_json_val_t *jpassword = femu_json_object_get(doc, femu_slice_from_cstr("allowPasswordSignup"));
  const femu_json_val_t *jlink = femu_json_object_get(doc, femu_slice_from_cstr("enableEmailLinkSignin"));
  const femu_json_val_t *janon = femu_json_object_get(doc, femu_slice_from_cstr("enableAnonymousUser"));
  bool disabled = jdisable != NULL && jdisable->kind == FEMU_JSON_BOOL && jdisable->u.bool_val;
  bool password_on = jpassword != NULL && jpassword->kind == FEMU_JSON_BOOL && jpassword->u.bool_val;
  bool link_on = jlink != NULL && jlink->kind == FEMU_JSON_BOOL && jlink->u.bool_val;
  bool anonymous_on = janon != NULL && janon->kind == FEMU_JSON_BOOL && janon->u.bool_val;
  if (disabled && authenticates) {
    if (!strict) return "PROJECT_DISABLED";
    if (lookup && auth_json_has_non_null(femu_json_object_get(body, femu_slice_from_cstr("idToken")))) return "TOKEN_EXPIRED";
    return "TENANT_DISABLED";
  }
  *out_secure_token = false;
  if (password_sign_in && !password_on) return strict ? "PASSWORD_LOGIN_DISABLED" : "OPERATION_NOT_ALLOWED";
  if (email_link && !link_on) return "OPERATION_NOT_ALLOWED";
  femu_slice_t request_type = auth_json_str_member(body, "requestType");
  if (send_oob || reset) {
    bool password_operation = reset || (!strict && femu_auth_text_is(request_type.ptr, request_type.len, (const uint8_t *)"PASSWORD_RESET", sizeof("PASSWORD_RESET") - 1U));
    if (password_operation && !password_on) return "OPERATION_NOT_ALLOWED";
    if (femu_auth_text_is(request_type.ptr, request_type.len, (const uint8_t *)"EMAIL_SIGNIN", sizeof("EMAIL_SIGNIN") - 1U) && !link_on) return "OPERATION_NOT_ALLOWED";
  }
  if (sign_up) {
    bool links = auth_json_has_non_null(femu_json_object_get(body, femu_slice_from_cstr("idToken")));
    bool has_password = auth_json_str_member(body, "password").ptr != NULL;
    bool has_email = auth_json_str_member(body, "email").ptr != NULL;
    if (has_password && !links && !password_on) return "OPERATION_NOT_ALLOWED";
    if (!has_email && !has_password && !links && !anonymous_on) return strict ? "ADMIN_ONLY_OPERATION" : "OPERATION_NOT_ALLOWED";
  }
  /* Phone codes are not sent for a tenant under strict (identity_toolkit.rs 4946). */
  if (strict && v1 && femu_auth_text_is(m.ptr, m.len, (const uint8_t *)"sendVerificationCode", sizeof("sendVerificationCode") - 1U)) return "UNSUPPORTED_TENANT_OPERATION";
  return NULL;
}

/* The refusal of a tenant that does not exist: TENANT_DELETED when it was deleted in this run, else
 * INVALID_TENANT_ID (`missing_tenant`); a client policy read answers in the v2 shape (`unknown_tenant_refusal`). */
static bool tn_reply_missing(const femu_services_t *svc, femu_slice_t id, tn_route_t route, bool strict, femu_arena_t *arena,
                             uint16_t *out_status, const char **out_reason, const char **out_content_type, femu_slice_t *out_body) {
  uint64_t inc;
  const char *message = tn_gone(&svc->auth_store, id, arena, &inc) ? "TENANT_DELETED" : "INVALID_TENANT_ID";
  if (route == TN_ROUTE_CLIENT_CONFIG) return auth_config_reply_v2(arena, 400U, message, AUTH_OUT);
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
    ok = femu_btree_upsert(&tree, femu_slice_from_bytes(s.keys[i].ptr + lo.len, s.keys[i].len - lo.len), s.vals[i], NULL) == FEMU_STORE_OK;
  }
  ok = ok && auth_config_install_tenant(svc, &tree, doc, arena);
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
  memcpy(g_tenant.id, id.ptr, id.len);
  g_tenant.id_len = id.len;
  g_tenant.incarnation = inc;
  g_tenant.saml_tenant_from_query = false;
  g_tenant.active = true;
  return true;
}

/* The official Admin account operations on the project's path (`official_admin_account_handler`): the create
 * (`POST accounts`), lookup, update, delete, batchCreate, batchDelete, query, sendOobCode and createSessionCookie. */
static bool tn_official_admin_method(const femu_http1_req_t *req, const femu_rest_path_t *rp) {
  static const char *const kMethods[] = {"lookup", "update", "delete", "batchCreate", "batchDelete", "query", "sendOobCode",
                                         "createSessionCookie"};
  femu_slice_t m = rp->custom_method;
  if (m.len == 0U) return femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"POST", sizeof("POST") - 1U) && femu_auth_text_is((rp->segments[rp->segment_count - 1U]).ptr, (rp->segments[rp->segment_count - 1U]).len, (const uint8_t *)"accounts", sizeof("accounts") - 1U);
  for (size_t i = 0U; i < sizeof(kMethods) / sizeof(kMethods[0]); i++) {
    if (femu_auth_text_is(m.ptr, m.len, (const uint8_t *)kMethods[i], strlen(kMethods[i]))) return true;
  }
  return false;
}

bool auth_tenant_leave(femu_services_t *svc, auth_tenant_scope_t *scope, femu_arena_t *arena) {
  if (!scope->active) return true;
  femu_cow_btree_t tree = svc->auth_store;
  svc->auth_store = scope->project_store;
  scope->active = false;
  g_tenant.active = false;
  bool ok = true;
  /* Every write (an upsert in place, a remove or an adopted fork) moves the version; a root alone could be a freed
   * node's address reused. */
  if (tree.commit_version != scope->installed_version) {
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

/* Read the raw query because the general parser accepts an empty or malformed value and keeps only its first 32 pairs. */
static bool tn_saml_query_tenant(femu_slice_t query, femu_arena_t *arena, femu_slice_t *out) {
  const size_t max_encoded_name = 3U * (sizeof("tenantId") - 1U);
  *out = femu_slice_from_bytes(NULL, 0U);
  bool has_key = false;
  for (size_t at = 0U; at < query.len;) {
    size_t start = at;
    while (at < query.len && query.ptr[at] != '&' && query.ptr[at] != '=') at++;
    femu_slice_t name = femu_slice_from_bytes(query.ptr + start, at - start);
    bool has_value = at < query.len && query.ptr[at] == '=';
    if (has_value) at++;
    start = at;
    while (at < query.len && query.ptr[at] != '&') at++;
    femu_slice_t value = femu_slice_from_bytes(query.ptr + start, at - start);
    if (at < query.len) at++;
    if (name.len <= max_encoded_name && memchr(name.ptr, '%', name.len) != NULL) {
      (void)femu_svc_percent_decode_ex(name, true, arena, &name);
    }
    bool is_key = femu_auth_text_is(name.ptr, name.len, (const uint8_t *)"key", sizeof("key") - 1U) || femu_auth_text_is(name.ptr, name.len, (const uint8_t *)"apiKey", sizeof("apiKey") - 1U);
    bool is_tenant = femu_auth_text_is(name.ptr, name.len, (const uint8_t *)"tenantId", sizeof("tenantId") - 1U);
    if (!is_key && !is_tenant) continue;
    if (!has_value || value.len == 0U || !femu_rtdb_escapes_well_formed(value.ptr, value.len)) return false;
    if (is_key) {
      if (has_key) return false;
      has_key = true;
    } else if (out->ptr != NULL || !femu_rtdb_percent_decode(value.ptr, value.len, true, arena, out)) {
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

static size_t tn_saml_route_base(const femu_rest_path_t *rp) {
  size_t v = femu_auth_text_is(rp->segments[0].ptr, rp->segments[0].len, (const uint8_t *)"identitytoolkit.googleapis.com", sizeof("identitytoolkit.googleapis.com") - 1U) ? 1U : 0U;
  return femu_auth_text_is(rp->segments[v].ptr, rp->segments[v].len, (const uint8_t *)"admin", sizeof("admin") - 1U) ? v + 1U : v;
}

static bool tn_saml_method_matches(const femu_rest_path_t *normalized, femu_slice_t method) {
  bool has_id = normalized->segment_count == tn_saml_route_base(normalized) + 5U;
  return femu_auth_text_is(method.ptr, method.len, (const uint8_t *)"GET", sizeof("GET") - 1U) ||
         (has_id ? femu_auth_text_is(method.ptr, method.len, (const uint8_t *)"PATCH", sizeof("PATCH") - 1U) || femu_auth_text_is(method.ptr, method.len, (const uint8_t *)"DELETE", sizeof("DELETE") - 1U) : femu_auth_text_is(method.ptr, method.len, (const uint8_t *)"POST", sizeof("POST") - 1U));
}

bool auth_tenant_saml_method_unmatched(const femu_rest_path_t *rp, femu_slice_t method) {
  femu_rest_path_t normalized;
  femu_slice_t tenant;
  return tn_classify(rp, &tenant, &normalized) == TN_ROUTE_SAML && !tn_saml_method_matches(&normalized, method);
}

bool auth_tenant_saml_selector_refusal(const femu_http1_req_t *req, const femu_rest_path_t *rp, femu_arena_t *arena,
                                      uint16_t *out_status, const char **out_reason, const char **out_content_type,
                                      femu_slice_t *out_body) {
  femu_rest_path_t normalized;
  femu_slice_t unused_tenant;
  if (tn_classify(rp, &unused_tenant, &normalized) != TN_ROUTE_SAML) return false;
  if (tn_saml_query_tenant(req->query_raw, arena, &unused_tenant)) return false;
  if (arena->allocation_failed) return auth_reply_oom(arena, AUTH_OUT);
  return tn_saml_selector_error(arena, tn_saml_method_matches(&normalized, req->method), "INVALID_ARGUMENT", AUTH_OUT);
}

/* An explicit query tenant must agree with a verified body token even though the owner authorizes the operation. */
static bool tn_saml_signed_token_conflicts(const femu_services_t *svc, const femu_json_val_t *body,
                                           femu_slice_t requested, femu_arena_t *arena) {
  if (requested.ptr == NULL || !svc->profile.id_token_signing_session_rsa) return false;
  femu_slice_t token = auth_json_str_member(body, "idToken");
  femu_json_val_t claims;
  if (token.len == 0U || !auth_decode_session_jwt(svc, token, arena, &claims) ||
      auth_json_str_member(&claims, "aud").ptr == NULL) return false;
  const femu_json_val_t *firebase = femu_json_object_get(&claims, femu_slice_from_cstr("firebase"));
  return !femu_slice_eq(auth_json_str_member(firebase, "tenant"), requested);
}

static bool tn_saml_enter(femu_services_t *svc, const femu_http1_req_t *req, const femu_rest_path_t *rp,
                           femu_slice_t current_project, femu_slice_t path_tenant, femu_arena_t *arena,
                           auth_tenant_scope_t *scope, uint16_t *out_status, const char **out_reason,
                           const char **out_content_type, femu_slice_t *out_body) {
  size_t v = tn_saml_route_base(rp);
  bool matched = tn_saml_method_matches(&scope->rp, req->method);
  femu_slice_t requested;
  if (!tn_saml_query_tenant(req->query_raw, arena, &requested)) {
    if (arena->allocation_failed) return auth_reply_oom(arena, AUTH_OUT);
    return tn_saml_selector_error(arena, matched, "INVALID_ARGUMENT", AUTH_OUT);
  }
  femu_slice_t target = path_tenant.ptr != NULL ? path_tenant : requested;
  if (path_tenant.ptr != NULL && requested.ptr != NULL && !femu_slice_eq(path_tenant, requested)) {
    return tn_saml_selector_error(arena, matched, "TENANT_ID_MISMATCH", AUTH_OUT);
  }
  if (req->body.len > 0U) {
    femu_json_val_t body;
    if (femu_json_parse(req->body, arena, &body) == FEMU_JSON_OK) {
      const femu_json_val_t *tenant = femu_json_object_get(&body, femu_slice_from_cstr("tenantId"));
      if ((tenant != NULL && tenant->kind == FEMU_JSON_STRING &&
           (target.ptr == NULL || !femu_slice_eq(tenant->u.str_val, target))) ||
          tn_saml_signed_token_conflicts(svc, &body, requested, arena)) {
        return tn_saml_selector_error(arena, matched, "TENANT_ID_MISMATCH", AUTH_OUT);
      }
    }
    if (arena->allocation_failed) return auth_reply_oom(arena, AUTH_OUT);
  }
  bool project_matches = femu_slice_eq(rp->segments[v + 2U], current_project);
  uint64_t inc;
  const femu_json_val_t *doc;
  if (target.ptr != NULL && (!project_matches || !auth_config_allows_tenants(svc, arena) ||
                             !tn_load(&svc->auth_store, target, arena, &inc, matched ? &doc : NULL))) {
    if (arena->allocation_failed) return auth_reply_oom(arena, AUTH_OUT);
    if (matched) return auth_idp_reply_v2(arena, 404U, "CONFIGURATION_NOT_FOUND", AUTH_OUT);
    return auth_reply_identity_error(arena, 404U, "Not Found", "TENANT_NOT_FOUND", AUTH_OUT);
  }
  if (!matched) {
    if (!project_matches) return auth_config_reply_invalid_project(arena, current_project, false, AUTH_OUT);
    return auth_reply_identity_error(arena, 405U, "Method Not Allowed", "METHOD_NOT_ALLOWED", AUTH_OUT);
  }
  if (target.ptr != NULL) {
    if (!tn_install(svc, target, inc, doc, arena, scope)) return auth_reply_oom(arena, AUTH_OUT);
    /* A query selector picks the store, but resource names follow the requested path. */
    g_tenant.saml_tenant_from_query = path_tenant.ptr == NULL;
  }
  return false;
}

bool auth_tenant_enter(femu_services_t *svc,
                       const femu_http1_req_t *req,
                       const femu_rest_path_t *rp,
                       const femu_qparams_t *qp,
                       femu_slice_t default_project_id,
                       bool admin_bypass,
                       femu_i128_t now,
                       femu_arena_t *arena,
                       auth_tenant_scope_t *scope,
                       uint16_t *out_status,
                       const char **out_reason,
                       const char **out_content_type,
                       femu_slice_t *out_body) {
  (void)now;
  memset(scope, 0, sizeof(*scope));
  g_tenant.active = false;
  bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  femu_slice_t path_tenant = femu_slice_from_bytes(NULL, 0U);
  tn_route_t route = tn_classify(rp, &path_tenant, &scope->rp);
  if (route == TN_ROUTE_NONE) return false;
  if (svc->profile.kind == FEMU_PROFILE_EMULATOR && (route == TN_ROUTE_SAML || route == TN_ROUTE_TENANT_IDP)) {
    if (path_tenant.ptr == NULL) return false;
    size_t base = femu_auth_text_is(rp->segments[0].ptr, rp->segments[0].len, (const uint8_t *)"identitytoolkit.googleapis.com", sizeof("identitytoolkit.googleapis.com") - 1U) ? 1U : 0U;
    if (femu_auth_text_is(rp->segments[base].ptr, rp->segments[base].len, (const uint8_t *)"admin", sizeof("admin") - 1U)) return auth_reply_not_found(AUTH_OUT);
    if (!admin_bypass) return auth_config_reply_admin_refusal(req, qp, arena, AUTH_OUT);
    route = TN_ROUTE_TENANT_IDP;
  }
  if (route == TN_ROUTE_SAML) {
    if (!strict || !admin_bypass) return false;
    return tn_saml_enter(svc, req, rp, default_project_id, path_tenant, arena, scope, AUTH_OUT);
  }
  if (route == TN_ROUTE_TENANT_IDP) {
    /* A denied caller gets the unscoped route's response, which says nothing about the tenant. */
    if ((!strict && svc->profile.kind != FEMU_PROFILE_EMULATOR) || !admin_bypass) return false;
    uint64_t inc;
    const femu_json_val_t *doc;
    if (!tn_load(&svc->auth_store, path_tenant, arena, &inc, &doc)) {
      if (!strict) return auth_reply_identity_error(arena, 404U, "Not Found", "TENANT_NOT_FOUND", AUTH_OUT);
      return auth_config_reply_v2(arena, 404U, "TENANT_NOT_FOUND", AUTH_OUT);
    }
    (void)tn_classify(rp, &path_tenant, &scope->rp);
    if (!tn_install(svc, path_tenant, inc, doc, arena, scope)) return auth_reply_oom(arena, AUTH_OUT);
    return false;
  }

  femu_slice_t target = femu_slice_from_bytes(NULL, 0U);
  femu_json_val_t body;
  memset(&body, 0, sizeof(body));
  body.kind = FEMU_JSON_OBJECT;
  if (route == TN_ROUTE_SECURE_TOKEN) {
    femu_slice_t tenant, inner;
    uint64_t inc, current;
    if (!tn_split_refresh(tn_refresh_token(req, arena), arena, &tenant, &inc, &inner)) return false;
    if (tn_load(&svc->auth_store, tenant, arena, &current, NULL) && current == inc) {
      target = tenant;
    } else {
      uint64_t gone;
      /* A token of a deleted tenant (`strict_refreshed_tenant`); any other prefix is no token of this emulator's. */
      if (!tn_gone(&svc->auth_store, tenant, arena, &gone) || gone != inc) return false;
      if (!strict) return auth_reply_invalid(arena, "TENANT_DELETED", AUTH_OUT);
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
    /* A body that is no JSON object names no tenant; the route refuses it itself. */
    if (req->body.len > 0U && (femu_json_parse(req->body, arena, &body) != FEMU_JSON_OK || body.kind != FEMU_JSON_OBJECT)) {
      memset(&body, 0, sizeof(body));
      body.kind = FEMU_JSON_OBJECT;
    }
    /* `strict_named_tenant`: a tenantId that is not a string is INVALID_TENANT_ID, an empty one names the project. */
    const femu_json_val_t *jt = femu_json_object_get(&body, femu_slice_from_cstr("tenantId"));
    if (strict && jt != NULL && jt->kind != FEMU_JSON_NULL && jt->kind != FEMU_JSON_STRING) {
      return auth_reply_invalid(arena, "INVALID_TENANT_ID", AUTH_OUT);
    }
    femu_slice_t body_tenant = jt != NULL && jt->kind == FEMU_JSON_STRING && jt->u.str_val.len > 0U ? jt->u.str_val : femu_slice_from_bytes(NULL, 0U);
    femu_slice_t token_tenant = tn_token_tenant(svc, &body, arena);
    femu_slice_t named = body_tenant.ptr != NULL ? body_tenant : path_tenant;
    /* An ID token of another tenant than the one named is a mismatch before the named one is looked up. */
    if (named.ptr != NULL && token_tenant.ptr != NULL && !femu_slice_eq(named, token_tenant)) {
      return auth_reply_invalid(arena, kMismatchIdToken, AUTH_OUT);
    }
    bool admin_create = route == TN_ROUTE_TENANT_PATH && rp->custom_method.len == 0U;
    if (route == TN_ROUTE_TENANT_PATH) {
      /* The named tenant must exist (`strict_named_tenant`) before the path's is compared (`select_store`). */
      uint64_t inc;
      if (strict && body_tenant.ptr != NULL && !tn_load(&svc->auth_store, body_tenant, arena, &inc, NULL)) {
        return tn_reply_missing(svc, body_tenant, route, strict, arena, AUTH_OUT);
      }
      if (body_tenant.ptr != NULL && !femu_slice_eq(body_tenant, path_tenant) && !(strict && admin_create)) {
        return auth_reply_invalid(arena, "TENANT_ID_MISMATCH", AUTH_OUT);
      }
      target = path_tenant;
    } else if (route == TN_ROUTE_END_USER) {
      target = named.ptr != NULL ? named : token_tenant;
    } else {
      /* On the project's path the body's tenant scopes the Admin lookup, and the ID token's the session cookie
       * (`select_store`, strict); another route stays in the project once the named tenant is known to exist. The
       * emulator profile scopes every official Admin account operation by the body's tenant, else the token's
       * (`official_admin_account_handler`). */
      bool lookup = femu_auth_text_is(rp->custom_method.ptr, rp->custom_method.len, (const uint8_t *)"lookup", sizeof("lookup") - 1U);
      bool cookie = femu_auth_text_is(rp->custom_method.ptr, rp->custom_method.len, (const uint8_t *)"createSessionCookie", sizeof("createSessionCookie") - 1U);
      if (strict && body_tenant.ptr != NULL) {
        uint64_t inc;
        if (!tn_load(&svc->auth_store, body_tenant, arena, &inc, NULL)) return tn_reply_missing(svc, body_tenant, route, strict, arena, AUTH_OUT);
      }
      if (strict && lookup) target = body_tenant;
      if (strict && cookie && target.ptr == NULL) target = token_tenant;
      if (!strict && tn_official_admin_method(req, rp)) target = body_tenant.ptr != NULL ? body_tenant : token_tenant;
    }
  }
  if (target.ptr == NULL) return false;
  uint64_t inc;
  const femu_json_val_t *doc;
  if (!tn_load(&svc->auth_store, target, arena, &inc, &doc)) {
    if (strict) {
      if (route == TN_ROUTE_EMULATOR_PATH) return auth_reply_identity_error(arena, 404U, "Not Found", "TENANT_NOT_FOUND", AUTH_OUT);
      return tn_reply_missing(svc, target, route, strict, arena, AUTH_OUT);
    }
    /* The emulator profile keeps its earlier reading of a tenant that never existed (the project's store; the
     * reference makes it on the way, `emulator_creates_named_tenant`, which this build does not). A tenant deleted
     * in this run is refused rather than read as the project, so a request for it never touches the project's
     * accounts or codes. */
    uint64_t gone;
    if (!tn_gone(&svc->auth_store, target, arena, &gone)) {
      if (route == TN_ROUTE_TENANT_PATH) return auth_reply_identity_error(arena, 404U, "Not Found", "TENANT_NOT_FOUND", AUTH_OUT);
      return false;
    }
    if (route == TN_ROUTE_TENANT_PATH || route == TN_ROUTE_EMULATOR_PATH) {
      return auth_reply_identity_error(arena, 404U, "Not Found", "TENANT_NOT_FOUND", AUTH_OUT);
    }
    return tn_reply_missing(svc, target, route, strict, arena, AUTH_OUT);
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
  if (strict && admin_bypass && (route == TN_ROUTE_TENANT_PATH || route == TN_ROUTE_PROJECT_ADMIN) &&
      femu_auth_text_is((tn_method(&scope->rp)).ptr, (tn_method(&scope->rp)).len, (const uint8_t *)"lookup", sizeof("lookup") - 1U) && femu_auth_text_is((scope->rp.segments[scope->rp.segment_count - 1U]).ptr, (scope->rp.segments[scope->rp.segment_count - 1U]).len, (const uint8_t *)"accounts", sizeof("accounts") - 1U)) {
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
  if (t == NULL || t->kind == FEMU_JSON_NULL) return true;
  if (t->kind != FEMU_JSON_STRING) return false;
  if (t->u.str_val.len == 0U) return true;
  uint64_t inc;
  /* A tenant that exists, or that left in this run, deleted or taken away by a reset or a restore: Firestore checks
   * the token of a tenant that is not live against the project (rules.rs 960-1016, `removed_tenant`;
   * `verify_firestore_rules_token_of_removed_tenant`, observed 200 after a reset). A name this project never gave
   * out stays refused here, although the reference admits it too (only a forged unsigned token can carry one). The
   * project's store, and so each of its tenants, has no lifecycle epoch (store.rs 7009-7021 gives the default
   * project's store none, and a tenant has one only when its parent does, 8285-8311), so the token names none to
   * compare (`validate_token_claims` 1418-1430 compares only `Some(expected)`). */
  if (tn_load(&svc->auth_store, t->u.str_val, arena, &inc, NULL)) return true;
  if (tn_gone(&svc->auth_store, t->u.str_val, arena, &inc)) return true;
  return tn_past(&svc->auth_store, t->u.str_val);
}
