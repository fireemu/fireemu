/* Cloud Storage object versioning and the bucket resource under the strict profile: the store keys of noncurrent
 * generations and bucket configuration, the page token of a versions listing and the `fields` partial response. See
 * `femu_storage_versions.h`; the handlers are in `femu_storage.c`. */

#include "femu_storage_versions.h"
#include "femu_storage_fields.h"

#include "femu_services_internal.h"
#include "femu_storage_scan.h"
#include "femu_storage_versions_scan.h"
#include "femu_storage_name_hash.h"
#include "femu_storage_base64.h"
#include "femu_storage_varint.h"
#include "femu_crypto.h"
#include "femu_storage_version_rules.h"

_Static_assert(FEMU_JSON_ARRAY == 5 && FEMU_JSON_OBJECT == 6, "Projection kinds must agree with the parser");
_Static_assert(FEMU_STORAGE_NAME_HASH_PRIME == 2147483647U, "The field mask base uses the name hash prime");

/* --- Bucket configuration --- */

void femu_st_bucket_conf_init(femu_st_bucket_conf_t *conf) {
  memset(conf, 0, sizeof(*conf));
  conf->versioning = -1;
  conf->uniform_access = -1;
  conf->retention_seconds = 604800ULL;
  conf->metageneration = 1ULL;
}

bool femu_st_bucket_conf_key(femu_slice_t bucket, femu_arena_t *arena, femu_slice_t *out) {
  femu_sbuf_t b;
  size_t capacity = vs_key_capacity(bucket.len, 0U, 8U, SIZE_MAX);
  if (capacity == 0U) return false;
  femu_sbuf_init(&b, arena, capacity);
  (void)femu_sbuf_puts(&b, "bkt/");
  (void)femu_sbuf_put(&b, bucket.ptr, bucket.len);
  return femu_sbuf_finish_arena(&b, out);
}

bool femu_st_bucket_conf_parse(femu_slice_t stored, femu_arena_t *arena, femu_st_bucket_conf_t *conf) {
  femu_st_bucket_conf_init(conf);
  femu_json_val_t root;
  femu_slice_t copy = femu_svc_arena_dup(arena, stored);
  if (copy.ptr == NULL || femu_json_parse(copy, arena, &root) != FEMU_JSON_OK || root.kind != FEMU_JSON_OBJECT) {
    return false;
  }
  const femu_json_val_t *versioning = femu_json_object_get(&root, femu_slice_from_cstr("versioning"));
  const femu_json_val_t *uniform = femu_json_object_get(&root, femu_slice_from_cstr("uniformAccess"));
  bool has_versioning = versioning != NULL && versioning->kind == FEMU_JSON_BOOL;
  bool has_uniform = uniform != NULL && uniform->kind == FEMU_JSON_BOOL;
  conf->versioning = vs_tri(has_versioning, has_versioning && versioning->u.bool_val);
  conf->uniform_access = vs_tri(has_uniform, has_uniform && uniform->u.bool_val);
  const femu_json_val_t *enabled = femu_json_object_get(&root, femu_slice_from_cstr("ublaEnabledAtMs"));
  if (conf->uniform_access > 0 && enabled && enabled->kind == FEMU_JSON_INT64) {
    conf->has_ubla_enabled_at_ms = true;
    conf->ubla_enabled_at_ms = enabled->u.int64_val;
  }
  const femu_json_val_t *pap = femu_json_object_get(&root, femu_slice_from_cstr("publicAccessPrevention"));
  if (pap != NULL) {
    if (pap->kind != FEMU_JSON_STRING || !femu_storage_pap_valid(pap->u.str_val.ptr, pap->u.str_val.len)) return false;
    conf->public_access_prevention = pap->u.str_val;
  }
  const femu_json_val_t *retention = femu_json_object_get(&root, femu_slice_from_cstr("retentionDurationSeconds"));
  if (retention && retention->kind == FEMU_JSON_INT64 && retention->u.int64_val >= 0)
    conf->retention_seconds = (uint64_t)retention->u.int64_val;
  const femu_json_val_t *meta = femu_json_object_get(&root, femu_slice_from_cstr("metageneration"));
  conf->metageneration = vs_metageneration(meta != NULL && meta->kind == FEMU_JSON_INT64 ? meta->u.int64_val : 0);
  const femu_json_val_t *location = femu_json_object_get(&root, femu_slice_from_cstr("location"));
  const femu_json_val_t *storage_class = femu_json_object_get(&root, femu_slice_from_cstr("storageClass"));
  if (location != NULL && location->kind == FEMU_JSON_STRING) conf->location = location->u.str_val;
  if (storage_class != NULL && storage_class->kind == FEMU_JSON_STRING) conf->storage_class = storage_class->u.str_val;
  femu_slice_t *fields[] = {&conf->created, &conf->updated, &conf->soft_time, &conf->retention_time, &conf->retention_period};
  static const char *const names[] = {"timeCreated", "updated", "softTime", "retentionTime", "retentionPeriod"};
  for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
    const femu_json_val_t *v = femu_json_object_get(&root, femu_slice_from_cstr(names[i]));
    if (v && v->kind == FEMU_JSON_STRING) *fields[i] = v->u.str_val;
  }
  const femu_json_val_t *hold = femu_json_object_get(&root, femu_slice_from_cstr("defaultEventBasedHold"));
  conf->default_hold = hold && hold->kind == FEMU_JSON_BOOL && hold->u.bool_val;
  conf->lifecycle = femu_json_object_get(&root, femu_slice_from_cstr("lifecycle"));
  conf->website = femu_json_object_get(&root, femu_slice_from_cstr("website"));
  conf->cors = femu_json_object_get(&root, femu_slice_from_cstr("cors"));
  const femu_json_val_t *labels = femu_json_object_get(&root, femu_slice_from_cstr("labels"));
  if (labels != NULL && labels->kind == FEMU_JSON_OBJECT) {
    for (size_t i = 0U; i < labels->u.object_val.count; i++) {
      const femu_json_member_t *m = &labels->u.object_val.members[i];
      if (m->value->kind != FEMU_JSON_STRING) continue;
      if (!femu_st_bucket_conf_label(conf, m->key, m->value->u.str_val, false, arena)) return false;
    }
  }
  return true;
}

bool femu_st_bucket_conf_write(const femu_st_bucket_conf_t *conf, femu_arena_t *arena, femu_slice_t *out) {
  femu_sbuf_t b;
  char num[32];
  femu_sbuf_init(&b, arena, 128U);
  (void)snprintf(num, sizeof(num), "%" PRIu64, conf->metageneration);
  (void)femu_sbuf_puts(&b, "{\"metageneration\":");
  (void)femu_sbuf_puts(&b, num);
  const femu_slice_t fields[] = {conf->created, conf->updated, conf->soft_time, conf->retention_time, conf->retention_period};
  static const char *const names[] = {"timeCreated", "updated", "softTime", "retentionTime", "retentionPeriod"};
  for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
    if (!fields[i].len) continue;
    (void)femu_sbuf_put_byte(&b, ',');
    (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(names[i]));
    (void)femu_sbuf_put_byte(&b, ':');
    (void)femu_sbuf_put_json_str(&b, fields[i]);
  }
  if (conf->default_hold) (void)femu_sbuf_puts(&b, ",\"defaultEventBasedHold\":true");
  const femu_json_val_t *objects[] = {conf->lifecycle, conf->website};
  for (size_t i = 0; i < 2; ++i) {
    if (!objects[i]) continue;
    femu_slice_t json;
    if (femu_json_write(objects[i], arena, &json) != FEMU_JSON_OK) return false;
    (void)femu_sbuf_puts(&b, i ? ",\"website\":" : ",\"lifecycle\":");
    (void)femu_sbuf_put(&b, json.ptr, json.len);
  }
  if (conf->retention_seconds != 604800ULL) {
    (void)snprintf(num, sizeof(num), "%" PRIu64, conf->retention_seconds);
    (void)femu_sbuf_puts(&b, ",\"retentionDurationSeconds\":");
    (void)femu_sbuf_puts(&b, num);
  }
  int versioning = vs_tri(conf->versioning >= 0, conf->versioning > 0);
  if (versioning >= 0) {
    (void)femu_sbuf_puts(&b, versioning > 0 ? ",\"versioning\":true" : ",\"versioning\":false");
  }
  int uniform_access = vs_tri(conf->uniform_access >= 0, conf->uniform_access > 0);
  if (uniform_access > 0 && conf->has_ubla_enabled_at_ms) {
    (void)snprintf(num, sizeof(num), "%" PRId64, conf->ubla_enabled_at_ms);
    (void)femu_sbuf_puts(&b, ",\"ublaEnabledAtMs\":");
    (void)femu_sbuf_puts(&b, num);
  }
  if (uniform_access >= 0) {
    (void)femu_sbuf_puts(&b, uniform_access > 0 ? ",\"uniformAccess\":true" : ",\"uniformAccess\":false");
  }
  if (conf->public_access_prevention.len > 0U) {
    (void)femu_sbuf_puts(&b, ",\"publicAccessPrevention\":");
    (void)femu_sbuf_put_json_str(&b, conf->public_access_prevention);
  }
  if (conf->location.len > 0U) {
    (void)femu_sbuf_puts(&b, ",\"location\":");
    (void)femu_sbuf_put_json_str(&b, conf->location);
  }
  if (conf->storage_class.len > 0U) {
    (void)femu_sbuf_puts(&b, ",\"storageClass\":");
    (void)femu_sbuf_put_json_str(&b, conf->storage_class);
  }
  if (conf->cors != NULL) {
    femu_slice_t rules;
    if (femu_json_write(conf->cors, arena, &rules) != FEMU_JSON_OK) return false;
    (void)femu_sbuf_puts(&b, ",\"cors\":");
    (void)femu_sbuf_put(&b, rules.ptr, rules.len);
  }
  (void)femu_sbuf_puts(&b, ",\"labels\":{");
  for (size_t i = 0U; i < conf->label_count; i++) {
    if (i > 0U) (void)femu_sbuf_put_byte(&b, ',');
    (void)femu_sbuf_put_json_str(&b, conf->label_keys[i]);
    (void)femu_sbuf_put_byte(&b, ':');
    (void)femu_sbuf_put_json_str(&b, conf->label_values[i]);
  }
  (void)femu_sbuf_puts(&b, "}}");
  return femu_sbuf_finish_arena(&b, out);
}

bool femu_st_bucket_conf_known(const femu_st_bucket_conf_t *conf) {
  return conf->public_access_prevention.len > 0U || vs_bucket_known(conf->versioning, conf->uniform_access);
}

bool femu_st_bucket_conf_label(femu_st_bucket_conf_t *conf, femu_slice_t key, femu_slice_t value, bool remove,
                               femu_arena_t *arena) {
  size_t at = 0U;
  while (at < conf->label_count && femu_slice_cmp(conf->label_keys[at], key) < 0) at++;
  bool present = at < conf->label_count && femu_slice_eq(conf->label_keys[at], key);
  int action = vs_label_action(remove, present, conf->label_count, conf->label_cap);
  if (action == VS_UNCHANGED) return true;
  if (action == VS_REMOVE) {
    for (size_t i = at; i + 1U < conf->label_count; i++) {
      conf->label_keys[i] = conf->label_keys[i + 1U];
      conf->label_values[i] = conf->label_values[i + 1U];
    }
    conf->label_count--;
    return true;
  }
  femu_slice_t k = femu_svc_arena_dup(arena, key), v = femu_svc_arena_dup(arena, value);
  if ((key.len > 0U && k.ptr == NULL) || (value.len > 0U && v.ptr == NULL)) return false;
  if (action == VS_UPDATE) {
    conf->label_values[at] = v;
    return true;
  }
  if (action == VS_GROW) {
    size_t cap = vs_grown(conf->label_cap, 8U, SIZE_MAX / sizeof(femu_slice_t));
    if (cap == 0U) return false;
    femu_slice_t *keys = (femu_slice_t *)femu_arena_alloc(arena, cap * sizeof(femu_slice_t));
    femu_slice_t *values = (femu_slice_t *)femu_arena_alloc(arena, cap * sizeof(femu_slice_t));
    if (keys == NULL || values == NULL) return false;
    if (conf->label_count > 0U) {
      memcpy(keys, conf->label_keys, conf->label_count * sizeof(femu_slice_t));
      memcpy(values, conf->label_values, conf->label_count * sizeof(femu_slice_t));
    }
    conf->label_keys = keys;
    conf->label_values = values;
    conf->label_cap = cap;
  }
  for (size_t i = conf->label_count; i > at; i--) {
    conf->label_keys[i] = conf->label_keys[i - 1U];
    conf->label_values[i] = conf->label_values[i - 1U];
  }
  conf->label_keys[at] = k;
  conf->label_values[at] = v;
  conf->label_count++;
  return true;
}

size_t femu_st_bucket_etag(uint64_t metageneration, char *out, size_t cap) {
  /* The etag is the base64 of a one-field message: field 1 (varint) = the metageneration. */
  uint8_t msg[12];
  msg[0] = 0x08U;
  size_t n = femu_storage_varint_put(metageneration, msg, 1U);
  size_t w = femu_storage_base64(msg, n, (uint8_t *)out, cap);
  if (cap > 0U) out[w] = '\0';
  return w;
}

/* --- Noncurrent generations --- */

bool femu_st_version_key(femu_slice_t bucket, femu_slice_t name, uint64_t generation, femu_arena_t *arena,
                         femu_slice_t *out) {
  char digits[24];
  int dn = snprintf(digits, sizeof(digits), "%020" PRIu64, generation);
  femu_sbuf_t b;
  size_t capacity = vs_key_capacity(bucket.len, name.len, 32U, SIZE_MAX);
  if (capacity == 0U) return false;
  femu_sbuf_init(&b, arena, capacity);
  (void)femu_sbuf_puts(&b, "ver/");
  (void)femu_sbuf_put(&b, bucket.ptr, bucket.len);
  (void)femu_sbuf_put_byte(&b, '/');
  (void)femu_sbuf_put(&b, name.ptr, name.len);
  (void)femu_sbuf_put_byte(&b, 0U);
  (void)femu_sbuf_put(&b, digits, (size_t)dn);
  return femu_sbuf_finish_arena(&b, out);
}

bool femu_st_version_range(femu_slice_t bucket, femu_arena_t *arena, femu_slice_t *lo, femu_slice_t *hi) {
  femu_sbuf_t b;
  size_t capacity = vs_key_capacity(bucket.len, 0U, 16U, SIZE_MAX);
  if (capacity == 0U) return false;
  femu_sbuf_init(&b, arena, capacity);
  (void)femu_sbuf_puts(&b, "ver/");
  (void)femu_sbuf_put(&b, bucket.ptr, bucket.len);
  (void)femu_sbuf_put_byte(&b, '/');
  if (!femu_sbuf_finish_arena(&b, lo)) return false;
  /* `0` follows `/`: past every key of the bucket and before the keys of a bucket whose name extends this one. */
  femu_sbuf_init(&b, arena, capacity);
  (void)femu_sbuf_puts(&b, "ver/");
  (void)femu_sbuf_put(&b, bucket.ptr, bucket.len);
  (void)femu_sbuf_put_byte(&b, '0');
  return femu_sbuf_finish_arena(&b, hi);
}

bool femu_st_version_key_split(femu_slice_t key, femu_slice_t bucket, femu_slice_t *name, uint64_t *generation) {
  if (bucket.len > key.len) return false;
  uint64_t g = 0U;
  if (!femu_storage_version_key_shape(key.ptr, key.len, bucket.ptr, bucket.len, &g)) return false;
  size_t head = 4U + bucket.len + 1U;
  *name = femu_slice_from_bytes(key.ptr + head, key.len - 21U - head);
  *generation = g;
  return true;
}

/* --- The page token of a versions listing --- */

bool femu_st_version_cursor_parse(femu_slice_t token, femu_st_version_cursor_t *out) {
  memset(out, 0, sizeof(*out));
  if (femu_svc_prefix(token.ptr, token.len, (const uint8_t *)"p:", 2U)) {
    out->prefix = true;
    out->name = femu_slice_from_bytes(token.ptr + 2U, token.len - 2U);
    return true;
  }
  if (!femu_svc_prefix(token.ptr, token.len, (const uint8_t *)"i:", 2U)) return false;
  size_t colon = femu_svc_find(token.ptr, 2U, token.len, ':');
  if (colon >= token.len) return false;
  if (!femu_storage_plus_decimal(token.ptr, 2U, colon, UINT64_MAX, &out->generation)) return false;
  out->name = femu_slice_from_bytes(token.ptr + colon + 1U, token.len - colon - 1U);
  return true;
}

bool femu_st_version_cursor_format(const femu_st_version_cursor_t *cursor, femu_arena_t *arena, femu_slice_t *out) {
  femu_sbuf_t b;
  char head[32];
  size_t capacity = vs_key_capacity(0U, cursor->name.len, 32U, SIZE_MAX);
  if (capacity == 0U) return false;
  femu_sbuf_init(&b, arena, capacity);
  if (cursor->prefix) {
    (void)femu_sbuf_puts(&b, "p:");
  } else {
    (void)snprintf(head, sizeof(head), "i:%" PRIu64 ":", cursor->generation);
    (void)femu_sbuf_puts(&b, head);
  }
  (void)femu_sbuf_put(&b, cursor->name.ptr, cursor->name.len);
  return femu_sbuf_finish_arena(&b, out);
}

/* --- The `fields` partial response --- */

typedef struct vs_mask vs_mask_t;

typedef struct {
  femu_slice_t name;
  vs_mask_t *sub; /* NULL: the whole value */
} vs_mask_entry_t;

/* The entries in insertion order, and an open-addressing table of their positions (plus one; 0 is a free slot) keyed
 * by femu_storage_name_hash under `base`, at most half full, so that finding a name takes constant time whatever the
 * number of names a request lists. */
struct vs_mask {
  vs_mask_entry_t *entries;
  size_t count, cap;
  size_t *slots;
  size_t nslots; /* a power of two, at least twice `cap`; 0 before the first name */
  uint64_t base; /* below FEMU_STORAGE_NAME_HASH_PRIME */
};

static femu_slice_t vs_trim(femu_slice_t s) {
  size_t start = femu_storage_vs_blank_end(s.ptr, 0U, s.len);
  size_t end = femu_storage_vs_blank_start(s.ptr, start, s.len);
  return femu_slice_from_bytes(s.ptr + start, end - start);
}

/* The slot that holds `name`, or the free slot where it belongs. Needs `nslots > 0`. */
static size_t vs_mask_slot(const vs_mask_t *m, femu_slice_t name) {
  size_t mask = m->nslots - 1U;
  size_t at = (size_t)femu_storage_name_hash(m->base, name.ptr, name.len) & mask;
  while (m->slots[at] != 0U && !femu_slice_eq(m->entries[m->slots[at] - 1U].name, name)) at = (at + 1U) & mask;
  return at;
}

static vs_mask_entry_t *vs_mask_find(const vs_mask_t *m, femu_slice_t name) {
  if (m->nslots == 0U) return NULL;
  size_t at = vs_mask_slot(m, name);
  size_t index = vs_mask_index(m->slots[at], m->count);
  return index == m->count ? NULL : &m->entries[index];
}

static vs_mask_t *vs_mask_new(femu_arena_t *arena, uint64_t base) {
  vs_mask_t *m = (vs_mask_t *)femu_arena_alloc(arena, sizeof(*m));
  if (m == NULL) return NULL;
  memset(m, 0, sizeof(*m));
  m->base = base;
  return m;
}

/* Inserts or replaces `name` (BTreeMap::insert). `false` when out of memory. */
static bool vs_mask_put(vs_mask_t *m, femu_slice_t name, vs_mask_t *sub, femu_arena_t *arena) {
  vs_mask_entry_t *e = vs_mask_find(m, name);
  if (e != NULL) {
    e->sub = sub;
    return true;
  }
  if (m->count == m->cap) {
    size_t entries_limit = SIZE_MAX / sizeof(vs_mask_entry_t);
    size_t slots_limit = SIZE_MAX / (2U * sizeof(size_t));
    size_t cap = vs_grown(m->cap, 4U, entries_limit < slots_limit ? entries_limit : slots_limit);
    if (cap == 0U) return false;
    vs_mask_entry_t *n = (vs_mask_entry_t *)femu_arena_alloc(arena, cap * sizeof(*n));
    size_t *slots = (size_t *)femu_arena_alloc(arena, 2U * cap * sizeof(*slots));
    if (n == NULL || slots == NULL) return false;
    if (m->count > 0U) memcpy(n, m->entries, m->count * sizeof(*n));
    memset(slots, 0, 2U * cap * sizeof(*slots));
    m->entries = n;
    m->cap = cap;
    m->slots = slots;
    m->nslots = 2U * cap;
    for (size_t i = 0U; i < m->count; i++) m->slots[vs_mask_slot(m, m->entries[i].name)] = i + 1U;
  }
  m->entries[m->count].name = name;
  m->entries[m->count].sub = sub;
  m->count++;
  m->slots[vs_mask_slot(m, name)] = m->count;
  return true;
}

/* The next part of `spec` from `*at` up to a comma outside parentheses (`split_top_level`); `false` past the end. */
static bool vs_next_part(femu_slice_t spec, size_t *at, bool *done, femu_slice_t *part) {
  if (*done) return false;
  size_t start = *at;
  size_t comma = femu_storage_fields_comma(spec.ptr, start, spec.len);
  *part = femu_slice_from_bytes(spec.ptr + start, comma - start);
  if (comma < spec.len) {
    *at = comma + 1U;
  } else {
    *done = true;
  }
  return true;
}

static bool vs_mask_add(vs_mask_t *m, femu_slice_t selector, femu_arena_t *arena, unsigned depth);

static bool vs_mask_add_all(vs_mask_t *m, femu_slice_t spec, femu_arena_t *arena, unsigned depth) {
  size_t at = 0U;
  bool done = false;
  femu_slice_t part;
  while (vs_next_part(spec, &at, &done, &part)) {
    if (!vs_mask_add(m, vs_trim(part), arena, depth)) return false;
  }
  return true;
}

/* `FieldMask::add`. `depth` bounds the nesting a query can ask for. */
static bool vs_mask_add(vs_mask_t *m, femu_slice_t selector, femu_arena_t *arena, unsigned depth) {
  if (depth > 64U) return true;
  size_t at = vs_name_end(selector.ptr, selector.len);
  if (at == selector.len) {
    if (selector.len == 0U) return true;
    return vs_mask_put(m, selector, NULL, arena);
  }
  femu_slice_t name = vs_trim(femu_slice_from_bytes(selector.ptr, at));
  femu_slice_t rest = femu_slice_from_bytes(selector.ptr + at, selector.len - at);
  vs_mask_entry_t *existing = vs_mask_find(m, name);
  int action = vs_child_action(existing != NULL, existing != NULL && existing->sub != NULL);
  if (action == VS_KEEP) return true;
  vs_mask_t *sub = action == VS_REUSE_CHILD ? existing->sub : vs_mask_new(arena, m->base);
  if (sub == NULL) return false;
  if (rest.ptr[0] == '(') {
    femu_slice_t inner = femu_slice_from_bytes(rest.ptr + 1U, rest.len - 1U);
    inner.len = vs_group_length(inner.ptr, inner.len);
    if (!vs_mask_add_all(sub, inner, arena, depth + 1U)) return false;
  } else {
    if (!vs_mask_add(sub, vs_trim(femu_slice_from_bytes(rest.ptr + 1U, rest.len - 1U)), arena, depth + 1U)) {
      return false;
    }
  }
  return vs_mask_put(m, name, sub, arena);
}

/* `project_fields` into `out`. */
static bool vs_project(const femu_json_val_t *v, const vs_mask_t *mask, femu_arena_t *arena, femu_json_val_t *out,
                       unsigned depth) {
  *out = *v;
  int projection = vs_projection(depth, v->kind);
  if (projection == VS_COPY_VALUE) return true;
  if (projection == VS_PROJECT_ARRAY) {
    size_t n = v->u.array_val.count;
    femu_json_val_t *items = (femu_json_val_t *)femu_arena_alloc(arena, (n + 1U) * sizeof(*items));
    if (items == NULL) return false;
    for (size_t i = 0U; i < n; i++) {
      if (!vs_project(&v->u.array_val.items[i], mask, arena, &items[i], depth + 1U)) return false;
    }
    out->u.array_val.items = items;
    return true;
  }
  const vs_mask_entry_t *any = vs_mask_find(mask, femu_slice_from_cstr("*"));
  size_t n = v->u.object_val.count, kept = 0U;
  femu_json_member_t *members = (femu_json_member_t *)femu_arena_alloc(arena, (n + 1U) * sizeof(*members));
  if (members == NULL) return false;
  for (size_t i = 0U; i < n; i++) {
    const femu_json_member_t *mem = &v->u.object_val.members[i];
    const vs_mask_entry_t *sel = vs_mask_find(mask, mem->key);
    int selection = vs_selection(sel != NULL, any != NULL);
    if (selection == 0) continue;
    if (selection == 2) sel = any;
    members[kept].key = mem->key;
    if (sel->sub == NULL) {
      members[kept].value = mem->value;
    } else {
      femu_json_val_t *pv = (femu_json_val_t *)femu_arena_alloc(arena, sizeof(*pv));
      if (pv == NULL || !vs_project(mem->value, sel->sub, arena, pv, depth + 1U)) return false;
      members[kept].value = pv;
    }
    kept++;
  }
  out->u.object_val.members = members;
  out->u.object_val.count = kept;
  return true;
}

bool femu_st_fields_project(femu_slice_t json, femu_slice_t spec, femu_arena_t *arena, femu_slice_t *out) {
  uint8_t seed[8];
  uint64_t base = 0U;
  if (femu_crypto_random_bytes(seed, sizeof(seed))) {
    for (size_t i = 0U; i < sizeof(seed); i++) base = (base << 8) | seed[i];
  }
  base = vs_hash_base(base);
  vs_mask_t mask;
  memset(&mask, 0, sizeof(mask));
  mask.base = base;
  if (!vs_mask_add_all(&mask, spec, arena, 0U)) return false;
  femu_json_val_t root, projected;
  femu_slice_t copy = femu_svc_arena_dup(arena, json);
  if (copy.ptr == NULL || femu_json_parse(copy, arena, &root) != FEMU_JSON_OK) return false;
  if (!vs_project(&root, &mask, arena, &projected, 0U)) return false;
  return femu_json_write(&projected, arena, out) == FEMU_JSON_OK;
}
