/* The strict profile's framing of Cloud Storage answers (see femu_storage_production.h). Everything here follows the
 * reference's `storage_production.rs` (`frame`, `plan`, `layout_json`, `set_production_etags`, `http_date`) and
 * `storage.rs` (`production_framing`, `google_error_layout`), which come from production recordings. */

#include "femu_svc_decimal.h"
#include "femu_storage_production.h"
#include "femu_storage_production_rules.h"
#include "femu_svc_same.h"
#include "femu_text_slice.h"
#include "femu_storage_base64.h"
#include "femu_storage_varint.h"

#include "femu_services_internal.h"

_Static_assert(FEMU_ST_WIRE_GCS == 1 && FEMU_ST_WIRE_FIREBASE == 2 && FEMU_ST_WIRE_XML == 3, "Storage wire codes");
_Static_assert(FEMU_JSON_ARRAY == 5 && FEMU_JSON_OBJECT == 6, "JSON container codes");

/* --- Etags and Dates --- */

size_t femu_storage_production_etag(uint64_t generation, uint64_t metageneration, char *out, size_t cap) {
  /* The base64 of a two-field message: field 1 (varint) = generation, field 2 (varint) = metageneration. */
  uint8_t msg[24];
  msg[0] = 0x08U;
  size_t len = femu_storage_varint_put(generation, msg, 1U);
  msg[len] = 0x10U;
  len = femu_storage_varint_put(metageneration, msg, len + 1U);
  size_t o = femu_storage_base64(msg, len, (uint8_t *)out, cap);
  out[o] = '\0';
  return o;
}

void femu_storage_http_date(int64_t unix_seconds, char out[32]) {
  static const char *const k_days[7] = {"Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"};
  static const char *const k_months[12] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                           "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
  uint32_t secs, within, ordinal, day;
  int64_t days = st_split_day(unix_seconds, &secs);
  /* Civil date from a day count (Howard Hinnant's algorithm), as the reference computes it. */
  int64_t era = st_calendar_era(days, &within);
  uint32_t yoe = st_era_year(within, &ordinal);
  uint32_t month = st_calendar_month(ordinal, &day);
  int64_t year = yoe + era * 400LL + (month <= 2U ? 1 : 0);
  uint32_t wd = st_weekday(days);
  (void)snprintf(out, 32U, "%s, %02d %s %04d %02d:%02d:%02d GMT", k_days[wd], (int)day, k_months[month - 1],
                 (int)year, (int)(secs / 3600), (int)(secs % 3600 / 60), (int)(secs % 60));
}

/* --- Body Layout and Member Order --- */

/* The JSON API's member order (`GCS_ORDER`): object, list, rewrite response and error body share one sequence. */
static const char *const k_gcs_order[] = {
    "kind",        "id",          "selfLink",     "mediaLink",       "name",
    "bucket",      "generation",  "metageneration", "contentType",   "storageClass",
    "size",        "componentCount", "md5Hash",     "contentEncoding", "contentDisposition", "contentLanguage",
    "cacheControl", "crc32c",     "etag",         "timeCreated",     "updated",
    "timeStorageClassUpdated", "timeFinalized", "metadata", "owner", "nextPageToken",
    "prefixes",    "items",       "totalBytesRewritten", "objectSize", "done",
    "rewriteToken", "resource",   "code",         "message",         "errors",
    "domain",      "reason",      "locationType", "location"};

/* A bucket resource's member order (`BUCKET_ORDER`). */
static const char *const k_bucket_order[] = {
    "kind",          "selfLink",       "id",          "name",           "projectNumber",
    "generation",    "metageneration", "location",    "storageClass",   "etag",
    "timeCreated",   "updated",        "versioning",  "labels",         "softDeletePolicy",
    "iamConfiguration", "locationType", "satisfiesPZI", "bucketPolicyOnly", "uniformBucketLevelAccess",
    "publicAccessPrevention", "enabled", "lockedTime", "retentionDurationSeconds", "effectiveTime"};

/* The Firebase dialect's member order (`FIREBASE_ORDER`). */
static const char *const k_firebase_order[] = {
    "name",          "bucket",        "generation",   "metageneration", "contentType",
    "timeCreated",   "updated",       "storageClass", "size",           "md5Hash",
    "contentEncoding", "contentDisposition", "contentLanguage", "cacheControl", "crc32c",
    "etag",          "downloadTokens", "metadata",    "prefixes",       "items",
    "nextPageToken", "code",          "message"};

typedef struct {
  const char *const *names;
  size_t count;
} st_order_t;

static size_t st_rank(const st_order_t *order, femu_slice_t key) {
  for (size_t i = 0U; i < order->count; i++) {
    const char *name = order->names[i];
    if (femu_svc_same(key.ptr, key.len, (const uint8_t *)name, strlen(name))) return i;
  }
  return order->count;
}

bool st_str_member(const femu_json_val_t *obj, const char *key, femu_slice_t *out) {
  const femu_json_val_t *v = femu_json_object_get(obj, femu_slice_from_cstr(key));
  if (v == NULL || v->kind != FEMU_JSON_STRING) return false;
  *out = v->u.str_val;
  return true;
}

/* The production etag an object resource is given (`set_production_etags`), or `false` for an object that is not one:
 * a bucket, or one without `etag`, `generation` and `metageneration`. */
static bool st_object_etag(const femu_json_val_t *obj, char out[40]) {
  femu_slice_t kind, gen_text, meta_text;
  uint64_t gen = 0ULL, meta = 0ULL;
  if (st_str_member(obj, "kind", &kind) && femu_slice_eq(kind, femu_slice_from_cstr("storage#bucket"))) return false;
  if (femu_json_object_get(obj, femu_slice_from_cstr("etag")) == NULL) return false;
  if (!st_str_member(obj, "generation", &gen_text) || !(gen_text.len <= 20U && femu_svc_decimal_bounded(gen_text.ptr, 0U, gen_text.len, UINT64_MAX, &gen))) return false;
  if (!st_str_member(obj, "metageneration", &meta_text) || !(meta_text.len <= 20U && femu_svc_decimal_bounded(meta_text.ptr, 0U, meta_text.len, UINT64_MAX, &meta))) return false;
  (void)femu_storage_production_etag(gen, meta, out, 40U);
  return true;
}

static void st_indent(femu_sbuf_t *b, size_t levels) {
  for (size_t i = 0U; i < levels; i++) (void)femu_sbuf_put(b, "  ", 2U);
}

static void st_write_value(femu_sbuf_t *b, const femu_json_val_t *v, size_t indent, const st_order_t *order,
                           bool ranked);

static void st_write_object(femu_sbuf_t *b, const femu_json_val_t *v, size_t indent, const st_order_t *order,
                            bool ranked) {
  size_t n = v->u.object_val.count;
  if (n == 0U) {
    (void)femu_sbuf_put(b, "{}", 2U);
    return;
  }
  static const st_order_t k_bucket = {k_bucket_order, sizeof(k_bucket_order) / sizeof(k_bucket_order[0])};
  femu_slice_t kind;
  if (st_str_member(v, "kind", &kind) && femu_slice_eq(kind, femu_slice_from_cstr("storage#bucket"))) order = &k_bucket;
  char etag[40];
  bool rewrite_etag = ranked && st_object_etag(v, etag);
  /* Members are kept sorted by key; a stable selection by rank keeps that order among equal ranks, as the
   * reference's stable sort over a sorted map does. */
  if (n > SIZE_MAX / sizeof(size_t)) {
    b->oom = true;
    return;
  }
  size_t *idx = (size_t *)malloc(n * sizeof(size_t));
  if (idx == NULL) {
    b->oom = true;
    return;
  }
  for (size_t i = 0U; i < n; i++) idx[i] = i;
  if (ranked) {
    for (size_t i = 1U; i < n; i++) {
      size_t cur = idx[i];
      size_t r = st_rank(order, v->u.object_val.members[cur].key);
      size_t j = i;
      while (j > 0U && st_rank(order, v->u.object_val.members[idx[j - 1U]].key) > r) {
        idx[j] = idx[j - 1U];
        j--;
      }
      idx[j] = cur;
    }
  }
  (void)femu_sbuf_put(b, "{\n", 2U);
  for (size_t k = 0U; k < n; k++) {
    const femu_json_member_t *m = &v->u.object_val.members[idx[k]];
    st_indent(b, indent + 1U);
    (void)femu_sbuf_put_json_str(b, m->key);
    (void)femu_sbuf_put(b, ": ", 2U);
    int rule = st_member_rule(ranked, rewrite_etag, rewrite_etag && femu_slice_eq(m->key, femu_slice_from_cstr("etag")),
                              ranked && femu_slice_eq(m->key, femu_slice_from_cstr("metadata")),
                              ranked && femu_slice_eq(m->key, femu_slice_from_cstr("owner")));
    if (rule == ST_REWRITE_ETAG) {
      (void)femu_sbuf_put_json_str(b, femu_slice_from_cstr(etag));
    } else {
      st_write_value(b, m->value, indent + 1U, order, rule == ST_RANKED_MEMBER);
    }
    (void)femu_sbuf_puts(b, k + 1U == n ? "\n" : ",\n");
  }
  free(idx);
  st_indent(b, indent);
  (void)femu_sbuf_put_byte(b, '}');
}

static void st_write_value(femu_sbuf_t *b, const femu_json_val_t *v, size_t indent, const st_order_t *order,
                           bool ranked) {
  size_t n = v->kind == FEMU_JSON_ARRAY ? v->u.array_val.count : 0U;
  int kind = st_value_kind(v->kind, n);
  if (kind == ST_OBJECT) {
    st_write_object(b, v, indent, order, ranked);
    return;
  }
  if (kind == ST_EMPTY_ARRAY) {
    (void)femu_sbuf_put(b, "[]", 2U);
    return;
  }
  if (kind == ST_ARRAY) {
    (void)femu_sbuf_put(b, "[\n", 2U);
    for (size_t i = 0U; i < n; i++) {
      st_indent(b, indent + 1U);
      st_write_value(b, &v->u.array_val.items[i], indent + 1U, order, ranked);
      (void)femu_sbuf_puts(b, i + 1U == n ? "\n" : ",\n");
    }
    st_indent(b, indent);
    (void)femu_sbuf_put_byte(b, ']');
    return;
  }
  femu_slice_t text;
  if (femu_json_write(v, b->arena, &text) != FEMU_JSON_OK) {
    b->oom = true;
    return;
  }
  (void)femu_sbuf_put(b, text.ptr, text.len);
}

static bool st_layout_value(femu_st_wire_t wire, femu_slice_t body, const femu_json_val_t *root, femu_arena_t *arena,
                            femu_slice_t *out) {
  int mode = st_layout_mode(wire, root->kind, st_formatted(body.ptr, body.len, true));
  if (mode == 0) return false;
  static const st_order_t k_gcs = {k_gcs_order, sizeof(k_gcs_order) / sizeof(k_gcs_order[0])};
  static const st_order_t k_firebase = {k_firebase_order, sizeof(k_firebase_order) / sizeof(k_firebase_order[0])};
  const st_order_t *order = mode == FEMU_ST_WIRE_GCS ? &k_gcs : &k_firebase;
  size_t capacity = st_body_capacity(body.len, 16U, SIZE_MAX);
  if (!capacity) return false;
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, capacity);
  st_write_value(&b, root, 0U, order, true);
  if (mode == FEMU_ST_WIRE_GCS) (void)femu_sbuf_put_byte(&b, '\n');
  return femu_sbuf_finish_arena(&b, out);
}

static bool st_parse(femu_slice_t body, femu_arena_t *arena, femu_json_val_t *root) {
  if (body.len == 0U) return false;
  femu_slice_t copy = femu_svc_arena_dup(arena, body);
  return copy.ptr != NULL && femu_json_parse(copy, arena, root) == FEMU_JSON_OK;
}

bool femu_storage_layout_json(femu_st_wire_t wire, femu_slice_t body, femu_arena_t *arena, femu_slice_t *out) {
  femu_json_val_t root;
  if (!st_parse(body, arena, &root)) return false;
  return st_layout_value(wire, body, &root, arena, out);
}

/* --- `production_framing` --- */

/* `google_error_layout`: `{"error":{"code","message","errors":[{"message","domain","reason"}]}}` in the Google-fronted
 * layout, or `false` for a body of another shape. */
static bool st_google_error_layout(femu_slice_t body, femu_arena_t *arena, femu_slice_t *out) {
  femu_json_val_t root;
  if (!st_parse(body, arena, &root) || root.kind != FEMU_JSON_OBJECT) return false;
  const femu_json_val_t *error = femu_json_object_get(&root, femu_slice_from_cstr("error"));
  if (error == NULL || error->kind != FEMU_JSON_OBJECT) return false;
  const femu_json_val_t *errors = femu_json_object_get(error, femu_slice_from_cstr("errors"));
  if (errors == NULL || errors->kind != FEMU_JSON_ARRAY || errors->u.array_val.count == 0U) return false;
  const femu_json_val_t *entry = &errors->u.array_val.items[0];
  if (entry->kind != FEMU_JSON_OBJECT) return false;
  femu_slice_t message, inner, domain, reason;
  if (!st_str_member(error, "message", &message) || !st_str_member(entry, "message", &inner) ||
      !st_str_member(entry, "domain", &domain) || !st_str_member(entry, "reason", &reason)) {
    return false;
  }
  const femu_json_val_t *code = femu_json_object_get(error, femu_slice_from_cstr("code"));
  if (code == NULL || code->kind != FEMU_JSON_INT64 || code->u.int64_val < 0) return false;
  size_t capacity = st_body_capacity(body.len, 64U, SIZE_MAX);
  if (!capacity) return false;
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, capacity);
  char head[64];
  int hn = snprintf(head, sizeof(head), "{\n  \"error\": {\n    \"code\": %lld,\n    \"message\": ",
                    (long long)code->u.int64_val);
  if (hn < 0 || (size_t)hn >= sizeof(head)) {
    femu_sbuf_free(&b);
    return false;
  }
  (void)femu_sbuf_put(&b, head, (size_t)hn);
  (void)femu_sbuf_put_json_str(&b, message);
  (void)femu_sbuf_puts(&b, ",\n    \"errors\": [\n      {\n        \"message\": ");
  (void)femu_sbuf_put_json_str(&b, inner);
  (void)femu_sbuf_puts(&b, ",\n        \"domain\": ");
  (void)femu_sbuf_put_json_str(&b, domain);
  (void)femu_sbuf_puts(&b, ",\n        \"reason\": ");
  (void)femu_sbuf_put_json_str(&b, reason);
  (void)femu_sbuf_puts(&b, "\n      }\n    ]\n  }\n}\n");
  return femu_sbuf_finish_arena(&b, out);
}

void femu_storage_production_charset(bool gcs, femu_st_answer_t *a, femu_arena_t *arena) {
  bool has_ct = *a->ct != NULL;
  int mode = st_charset(gcs, gcs ? *a->status : 0U, has_ct, has_ct && strcmp(*a->ct, "application/json; charset=utf-8") == 0,
                        has_ct && strcmp(*a->ct, "text/html; charset=utf-8") == 0);
  if (mode == ST_JSON_UTF8) *a->ct = "application/json; charset=UTF-8";
  if (mode == ST_HTML_UTF8) *a->ct = "text/html; charset=UTF-8";
  if (mode == ST_DEFAULT_JSON) *a->ct = "application/json";
  if (!gcs) return;
  femu_slice_t body = *a->body;
  if (st_formatted(body.ptr, body.len, false)) return;
  femu_slice_t laid;
  if (st_google_error_layout(body, arena, &laid)) *a->body = laid;
}

/* --- `frame` --- */

#define ST_NO_CACHE "no-cache, no-store, max-age=0, must-revalidate"
#define ST_READ_CACHE "private, max-age=0, must-revalidate, no-transform"
#define ST_PRIVATE "private, max-age=0"
#define ST_EPOCH_EXPIRES "Mon, 01 Jan 1990 00:00:00 GMT"
#define ST_FIREBASE_EXPOSED "Content-Range, X-Firebase-Storage-XSRF"

static void st_add(femu_st_answer_t *a, const char *name, femu_slice_t value) {
  size_t count = *a->hdr_cnt;
  size_t next = st_header_count(count, a->hdr_cap);
  if (next == count) return;
  a->hdrs[count].name = femu_slice_from_cstr(name);
  a->hdrs[count].value = value;
  *a->hdr_cnt = next;
}

static void st_remove_where(femu_st_answer_t *a, bool is_media, bool access_control_only) {
  size_t kept = 0U;
  for (size_t i = 0U; i < *a->hdr_cnt; i++) {
    femu_slice_t name = a->hdrs[i].name;
    bool access = st_istarts(name.ptr, name.len, (const uint8_t *)"access-control-", 15U);
    bool framing = !access_control_only &&
                   (ascii_ieq_cstr(name, "cache-control") || ascii_ieq_cstr(name, "expires") || ascii_ieq_cstr(name, "pragma") ||
                    ascii_ieq_cstr(name, "vary") || ascii_ieq_cstr(name, "x-content-type-options") ||
                    ascii_ieq_cstr(name, "x-gupload-uploadid"));
    bool representation = !access_control_only && !is_media &&
                          (ascii_ieq_cstr(name, "content-disposition") || ascii_ieq_cstr(name, "content-encoding") ||
                           ascii_ieq_cstr(name, "content-language"));
    if (!st_is_replaced(access_control_only, is_media, access, framing, representation)) a->hdrs[kept++] = a->hdrs[i];
  }
  *a->hdr_cnt = kept;
}

/* `reflect_origin`: the request's origin, the storage port's exposed headers and `Vary: Origin` when no `Vary` is set. */
static void st_reflect_origin(const femu_st_shape_t *shape, femu_st_answer_t *a) {
  if (!shape->has_origin) return;
  st_remove_where(a, false, true);
  st_add(a, "access-control-allow-origin", shape->origin);
  st_add(a, "access-control-expose-headers", femu_slice_from_cstr(FEMU_STORAGE_EXPOSED_HEADERS));
  for (size_t i = 0U; i < *a->hdr_cnt; i++) {
    if (ascii_ieq_cstr(a->hdrs[i].name, "vary")) return;
  }
  st_add(a, "vary", femu_slice_from_cstr("Origin"));
}

bool femu_storage_production_frame(const femu_st_shape_t *shape, femu_st_answer_t *a, femu_arena_t *arena) {
  if (shape->wire == FEMU_ST_WIRE_NONE) return false;
  if (shape->wire == FEMU_ST_WIRE_XML && *a->status == 204U) *a->ct = NULL;
  const char *type = *a->ct == NULL ? "" : *a->ct;
  size_t type_len = strlen(type);
  bool is_json = st_istarts((const uint8_t *)type, type_len, (const uint8_t *)"application/json", 16U);
  bool is_text = st_istarts((const uint8_t *)type, type_len, (const uint8_t *)"text/plain", 10U);
  femu_slice_t object_etag = femu_slice_from_bytes(NULL, 0U);
  femu_json_val_t root;
  int media = st_media_mode(shape->media, shape->end_user_read, *a->status);
  bool media_answer = media == ST_OPEN_MEDIA || media == ST_PRIVATE_MEDIA;
  if (!media_answer && is_json && st_parse(*a->body, arena, &root)) {
    femu_slice_t kind;
    char etag[40];
    if (shape->wire == FEMU_ST_WIRE_GCS && *a->status == 200U && root.kind == FEMU_JSON_OBJECT &&
        st_str_member(&root, "kind", &kind) &&
        (femu_slice_eq(kind, femu_slice_from_cstr("storage#object")) ||
         femu_slice_eq(kind, femu_slice_from_cstr("storage#bucket")))) {
      femu_slice_t raw;
      if (st_object_etag(&root, etag)) {
        object_etag = femu_svc_arena_dup(arena, femu_slice_from_cstr(etag));
      } else if (st_str_member(&root, "etag", &raw)) {
        object_etag = raw;
      }
    }
    femu_slice_t laid;
    if (st_layout_value(shape->wire, *a->body, &root, arena, &laid)) *a->body = laid;
  }
  bool private_method = ascii_ieq_cstr(shape->method, "GET") || ascii_ieq_cstr(shape->method, "DELETE");
  st_plan_t plan = st_plan(shape->wire, media, *a->status, shape->list || shape->object_read, private_method, is_json, is_text);
  if (plan.cache == ST_CACHE_NONE && !plan.firebase_cors && !plan.vary && !plan.vary_origin) {
    st_reflect_origin(shape, a);
    return true;
  }
  st_remove_where(a, media_answer, false);
  if (plan.cache != ST_CACHE_NONE) {
    if (plan.cache == ST_CACHE_NO_CACHE) {
      st_add(a, "cache-control", femu_slice_from_cstr(ST_NO_CACHE));
      st_add(a, "expires", femu_slice_from_cstr(ST_EPOCH_EXPIRES));
      st_add(a, "pragma", femu_slice_from_cstr("no-cache"));
    } else {
      char date[32];
      femu_storage_http_date(shape->now_unix_seconds, date);
      st_add(a, "cache-control", femu_slice_from_cstr(plan.cache == ST_CACHE_READ ? ST_READ_CACHE : ST_PRIVATE));
      st_add(a, "expires", femu_svc_arena_dup(arena, femu_slice_from_cstr(date)));
    }
  }
  if (plan.vary) {
    st_add(a, "vary", femu_slice_from_cstr("Origin"));
    st_add(a, "vary", femu_slice_from_cstr("X-Origin"));
  }
  if (plan.vary_origin) st_add(a, "vary", femu_slice_from_cstr("Origin"));
  if (object_etag.ptr != NULL) st_add(a, "etag", object_etag);
  if (plan.firebase_cors) {
    st_add(a, "access-control-allow-origin", femu_slice_from_cstr("*"));
    st_add(a, "access-control-expose-headers", femu_slice_from_cstr(ST_FIREBASE_EXPOSED));
  }
  if (plan.nosniff) st_add(a, "x-content-type-options", femu_slice_from_cstr("nosniff"));
  st_reflect_origin(shape, a);
  return true;
}
