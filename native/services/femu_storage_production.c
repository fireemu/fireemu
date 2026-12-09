/* The strict profile's framing of Cloud Storage answers (see femu_storage_production.h). Everything here follows the
 * reference's `storage_production.rs` (`frame`, `plan`, `layout_json`, `set_production_etags`, `http_date`) and
 * `storage.rs` (`production_framing`, `google_error_layout`), which come from production recordings. */

#include "femu_storage_production.h"

#include "femu_services_internal.h"

/* --- Etags and Dates --- */

static void st_varint(uint64_t value, uint8_t *out, size_t *len) {
  while (value >= 0x80ULL) {
    out[(*len)++] = (uint8_t)((value & 0x7FULL) | 0x80ULL);
    value >>= 7U;
  }
  out[(*len)++] = (uint8_t)value;
}

static size_t st_base64(const uint8_t *raw, size_t n, char *out, size_t cap) {
  static const char k_alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t o = 0U;
  for (size_t i = 0U; i < n && o + 4U < cap; i += 3U) {
    uint32_t v = (uint32_t)raw[i] << 16U;
    if (i + 1U < n) v |= (uint32_t)raw[i + 1U] << 8U;
    if (i + 2U < n) v |= (uint32_t)raw[i + 2U];
    out[o++] = k_alphabet[(v >> 18U) & 0x3FU];
    out[o++] = k_alphabet[(v >> 12U) & 0x3FU];
    out[o++] = i + 1U < n ? k_alphabet[(v >> 6U) & 0x3FU] : '=';
    out[o++] = i + 2U < n ? k_alphabet[v & 0x3FU] : '=';
  }
  out[o] = '\0';
  return o;
}

size_t femu_storage_production_etag(uint64_t generation, uint64_t metageneration, char *out, size_t cap) {
  uint8_t msg[24];
  size_t len = 0U;
  msg[len++] = 0x08U;
  st_varint(generation, msg, &len);
  msg[len++] = 0x10U;
  st_varint(metageneration, msg, &len);
  return st_base64(msg, len, out, cap);
}

void femu_storage_http_date(int64_t unix_seconds, char out[32]) {
  static const char *const k_days[7] = {"Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"};
  static const char *const k_months[12] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                           "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
  int64_t days = unix_seconds / 86400;
  int64_t secs = unix_seconds % 86400;
  if (secs < 0) {
    secs += 86400;
    days -= 1;
  }
  /* Civil date from a day count (Howard Hinnant's algorithm), as the reference computes it. */
  int64_t z = days + 719468;
  int64_t era = (z >= 0 ? z : z - 146096) / 146097;
  int64_t doe = z - era * 146097;
  int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  int64_t mp = (5 * doy + 2) / 153;
  int64_t day = doy - (153 * mp + 2) / 5 + 1;
  int64_t month = mp < 10 ? mp + 3 : mp - 9;
  int64_t year = yoe + era * 400 + (month <= 2 ? 1 : 0);
  int64_t wd = days % 7;
  if (wd < 0) wd += 7;
  (void)snprintf(out, 32U, "%s, %02d %s %04d %02d:%02d:%02d GMT", k_days[wd], (int)day, k_months[month - 1],
                 (int)year, (int)(secs / 3600), (int)(secs % 3600 / 60), (int)(secs % 60));
}

/* --- Body Layout and Member Order --- */

/* The JSON API's member order (`GCS_ORDER`): object, list, rewrite response and error body share one sequence. */
static const char *const k_gcs_order[] = {
    "kind",        "id",          "selfLink",     "mediaLink",       "name",
    "bucket",      "generation",  "metageneration", "contentType",   "storageClass",
    "size",        "md5Hash",     "contentEncoding", "contentDisposition", "contentLanguage",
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
    if (femu_slice_eq(key, femu_slice_from_cstr(order->names[i]))) return i;
  }
  return order->count;
}

static bool st_str_member(const femu_json_val_t *obj, const char *key, femu_slice_t *out) {
  const femu_json_val_t *v = femu_json_object_get(obj, femu_slice_from_cstr(key));
  if (v == NULL || v->kind != FEMU_JSON_STRING) return false;
  *out = v->u.str_val;
  return true;
}

static bool st_u64_text(femu_slice_t s, uint64_t *out) {
  if (s.len == 0U || s.len > 20U) return false;
  uint64_t v = 0ULL;
  for (size_t i = 0U; i < s.len; i++) {
    if (s.ptr[i] < '0' || s.ptr[i] > '9') return false;
    uint64_t d = (uint64_t)(s.ptr[i] - '0');
    if (v > (UINT64_MAX - d) / 10ULL) return false;
    v = v * 10ULL + d;
  }
  *out = v;
  return true;
}

/* The production etag an object resource is given (`set_production_etags`), or `false` for an object that is not one:
 * a bucket, or one without `etag`, `generation` and `metageneration`. */
static bool st_object_etag(const femu_json_val_t *obj, char out[40]) {
  femu_slice_t kind, gen_text, meta_text;
  uint64_t gen = 0ULL, meta = 0ULL;
  if (st_str_member(obj, "kind", &kind) && femu_slice_eq(kind, femu_slice_from_cstr("storage#bucket"))) return false;
  if (femu_json_object_get(obj, femu_slice_from_cstr("etag")) == NULL) return false;
  if (!st_str_member(obj, "generation", &gen_text) || !st_u64_text(gen_text, &gen)) return false;
  if (!st_str_member(obj, "metageneration", &meta_text) || !st_u64_text(meta_text, &meta)) return false;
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
    if (rewrite_etag && femu_slice_eq(m->key, femu_slice_from_cstr("etag"))) {
      (void)femu_sbuf_put_json_str(b, femu_slice_from_cstr(etag));
    } else {
      bool member_ranked = ranked && !femu_slice_eq(m->key, femu_slice_from_cstr("metadata")) &&
                           !femu_slice_eq(m->key, femu_slice_from_cstr("owner"));
      st_write_value(b, m->value, indent + 1U, order, member_ranked);
    }
    (void)femu_sbuf_puts(b, k + 1U == n ? "\n" : ",\n");
  }
  free(idx);
  st_indent(b, indent);
  (void)femu_sbuf_put_byte(b, '}');
}

static void st_write_value(femu_sbuf_t *b, const femu_json_val_t *v, size_t indent, const st_order_t *order,
                           bool ranked) {
  if (v->kind == FEMU_JSON_OBJECT) {
    st_write_object(b, v, indent, order, ranked);
    return;
  }
  if (v->kind == FEMU_JSON_ARRAY) {
    size_t n = v->u.array_val.count;
    if (n == 0U) {
      (void)femu_sbuf_put(b, "[]", 2U);
      return;
    }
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
  if (body.len >= 2U && (body.ptr[0] == '{' || body.ptr[0] == '[') && body.ptr[1] == '\n') return false;
  if (root->kind != FEMU_JSON_OBJECT && root->kind != FEMU_JSON_ARRAY) return false;
  static const st_order_t k_gcs = {k_gcs_order, sizeof(k_gcs_order) / sizeof(k_gcs_order[0])};
  static const st_order_t k_firebase = {k_firebase_order, sizeof(k_firebase_order) / sizeof(k_firebase_order[0])};
  const st_order_t *order = NULL;
  if (wire == FEMU_ST_WIRE_GCS) order = &k_gcs;
  if (wire == FEMU_ST_WIRE_FIREBASE) order = &k_firebase;
  if (order == NULL) return false;
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, body.len * 2U + 16U);
  st_write_value(&b, root, 0U, order, true);
  if (wire == FEMU_ST_WIRE_GCS) (void)femu_sbuf_put_byte(&b, '\n');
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

static bool st_ieq(femu_slice_t s, const char *lit) {
  size_t n = strlen(lit);
  if (s.len != n) return false;
  for (size_t i = 0U; i < n; i++) {
    uint8_t a = s.ptr[i], b = (uint8_t)lit[i];
    if (a >= 'A' && a <= 'Z') a = (uint8_t)(a + 32U);
    if (b >= 'A' && b <= 'Z') b = (uint8_t)(b + 32U);
    if (a != b) return false;
  }
  return true;
}

static bool st_istarts(const char *s, const char *prefix) {
  if (s == NULL) return false;
  size_t n = strlen(prefix);
  if (strlen(s) < n) return false;
  return st_ieq(femu_slice_from_bytes((const uint8_t *)s, n), prefix);
}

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
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, body.len * 2U + 64U);
  char head[64];
  int hn = snprintf(head, sizeof(head), "{\n  \"error\": {\n    \"code\": %lld,\n    \"message\": ",
                    (long long)code->u.int64_val);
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
  if (has_ct && strcmp(*a->ct, "application/json; charset=utf-8") == 0) *a->ct = "application/json; charset=UTF-8";
  if (has_ct && strcmp(*a->ct, "text/html; charset=utf-8") == 0) *a->ct = "text/html; charset=UTF-8";
  if (!gcs) return;
  if (*a->status == 204U && !has_ct) *a->ct = "application/json";
  femu_slice_t body = *a->body;
  if (body.len >= 2U && body.ptr[0] == '{' && body.ptr[1] == '\n') return;
  femu_slice_t laid;
  if (st_google_error_layout(body, arena, &laid)) *a->body = laid;
}

/* --- `frame` --- */

#define ST_NO_CACHE "no-cache, no-store, max-age=0, must-revalidate"
#define ST_READ_CACHE "private, max-age=0, must-revalidate, no-transform"
#define ST_PRIVATE "private, max-age=0"
#define ST_EPOCH_EXPIRES "Mon, 01 Jan 1990 00:00:00 GMT"
#define ST_FIREBASE_EXPOSED "Content-Range, X-Firebase-Storage-XSRF"

typedef enum { ST_CACHE_NONE, ST_CACHE_NO_CACHE, ST_CACHE_READ, ST_CACHE_PRIVATE } st_cache_t;

typedef struct {
  st_cache_t cache;
  bool vary;        /* `Vary: Origin` and `Vary: X-Origin` (JSON API) */
  bool vary_origin; /* `Vary: Origin` alone (XML API) */
  bool firebase_cors;
  bool nosniff;
} st_plan_t;

static st_plan_t st_plan(const femu_st_shape_t *shape, uint16_t status, bool is_json, bool is_text) {
  st_plan_t p = {ST_CACHE_NONE, false, false, false, false};
  bool get = st_ieq(shape->method, "GET");
  switch (shape->wire) {
    case FEMU_ST_WIRE_XML:
      p.cache = ST_CACHE_PRIVATE;
      p.vary_origin = true;
      return p;
    case FEMU_ST_WIRE_GCS:
      if (status == 308U) return p;
      if (shape->media) {
        p.cache = (status == 200U || status == 206U) ? ST_CACHE_NO_CACHE : ST_CACHE_PRIVATE;
      } else if ((shape->list || shape->object_read) && (status == 200U || status == 304U)) {
        p.cache = ST_CACHE_READ;
      } else {
        p.cache = ST_CACHE_NO_CACHE;
      }
      p.vary = true;
      return p;
    case FEMU_ST_WIRE_FIREBASE:
      if (shape->media && (status == 200U || status == 206U)) {
        p.cache = shape->end_user_read ? ST_CACHE_PRIVATE : ST_CACHE_NO_CACHE;
        return p;
      }
      if (shape->media && status == 416U) {
        p.cache = ST_CACHE_PRIVATE;
        return p;
      }
      if (is_text || !(is_json || status == 204U)) return p;
      p.cache = (get || st_ieq(shape->method, "DELETE")) ? ST_CACHE_PRIVATE : ST_CACHE_NONE;
      p.firebase_cors = true;
      p.nosniff = status != 204U;
      return p;
    case FEMU_ST_WIRE_NONE:
    default:
      return p;
  }
}

static bool st_is_replaced(femu_slice_t name, bool is_media) {
  static const char *const k_always[] = {"cache-control", "expires", "pragma", "vary", "x-content-type-options",
                                         "x-gupload-uploadid"};
  for (size_t i = 0U; i < sizeof(k_always) / sizeof(k_always[0]); i++) {
    if (st_ieq(name, k_always[i])) return true;
  }
  if (name.len >= 15U && st_ieq(femu_slice_from_bytes(name.ptr, 15U), "access-control-")) return true;
  if (!is_media && (st_ieq(name, "content-disposition") || st_ieq(name, "content-encoding") ||
                    st_ieq(name, "content-language"))) {
    return true;
  }
  return false;
}

static void st_add(femu_st_answer_t *a, const char *name, femu_slice_t value) {
  if (*a->hdr_cnt >= a->hdr_cap) return;
  a->hdrs[*a->hdr_cnt].name = femu_slice_from_cstr(name);
  a->hdrs[*a->hdr_cnt].value = value;
  (*a->hdr_cnt)++;
}

static void st_remove_where(femu_st_answer_t *a, bool is_media, bool access_control_only) {
  size_t kept = 0U;
  for (size_t i = 0U; i < *a->hdr_cnt; i++) {
    femu_slice_t name = a->hdrs[i].name;
    bool drop = access_control_only ? (name.len >= 15U && st_ieq(femu_slice_from_bytes(name.ptr, 15U), "access-control-"))
                                    : st_is_replaced(name, is_media);
    if (!drop) a->hdrs[kept++] = a->hdrs[i];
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
    if (st_ieq(a->hdrs[i].name, "vary")) return;
  }
  st_add(a, "vary", femu_slice_from_cstr("Origin"));
}

bool femu_storage_production_frame(const femu_st_shape_t *shape, femu_st_answer_t *a, femu_arena_t *arena) {
  if (shape->wire == FEMU_ST_WIRE_NONE) return false;
  if (shape->wire == FEMU_ST_WIRE_XML && *a->status == 204U) *a->ct = NULL;
  bool is_json = st_istarts(*a->ct, "application/json");
  bool is_text = st_istarts(*a->ct, "text/plain");
  femu_slice_t object_etag = femu_slice_from_bytes(NULL, 0U);
  femu_json_val_t root;
  if (is_json && st_parse(*a->body, arena, &root)) {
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
  st_plan_t plan = st_plan(shape, *a->status, is_json, is_text);
  if (plan.cache == ST_CACHE_NONE && !plan.firebase_cors && !plan.vary && !plan.vary_origin) {
    st_reflect_origin(shape, a);
    return true;
  }
  bool media_answer = shape->media && (*a->status == 200U || *a->status == 206U);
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
