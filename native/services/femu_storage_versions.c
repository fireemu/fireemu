/* Cloud Storage object versioning and the bucket resource under the strict profile: the store keys of noncurrent
 * generations and bucket configuration, the page token of a versions listing and the `fields` partial response. See
 * `femu_storage_versions.h`; the handlers are in `femu_storage.c`. */

#include "femu_storage_versions.h"

#include "femu_services_internal.h"
#include "femu_storage_scan.h"
#include "femu_storage_versions_scan.h"
#include "femu_storage_name_hash.h"
#include "femu_crypto.h"

/* --- Bucket configuration --- */

void femu_st_bucket_conf_init(femu_st_bucket_conf_t *conf) {
  memset(conf, 0, sizeof(*conf));
  conf->versioning = -1;
  conf->uniform_access = -1;
  conf->metageneration = 1ULL;
}

bool femu_st_bucket_conf_key(femu_slice_t bucket, femu_arena_t *arena, femu_slice_t *out) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 8U + bucket.len);
  (void)femu_sbuf_puts(&b, "bkt/");
  (void)femu_sbuf_put(&b, bucket.ptr, bucket.len);
  return femu_sbuf_finish_arena(&b, out);
}

static int vs_tri(const femu_json_val_t *root, const char *key) {
  const femu_json_val_t *v = femu_json_object_get(root, femu_slice_from_cstr(key));
  if (v == NULL || v->kind != FEMU_JSON_BOOL) return -1;
  return v->u.bool_val ? 1 : 0;
}

bool femu_st_bucket_conf_parse(femu_slice_t stored, femu_arena_t *arena, femu_st_bucket_conf_t *conf) {
  femu_st_bucket_conf_init(conf);
  femu_json_val_t root;
  femu_slice_t copy = femu_svc_arena_dup(arena, stored);
  if (copy.ptr == NULL || femu_json_parse(copy, arena, &root) != FEMU_JSON_OK || root.kind != FEMU_JSON_OBJECT) {
    return false;
  }
  conf->versioning = vs_tri(&root, "versioning");
  conf->uniform_access = vs_tri(&root, "uniformAccess");
  const femu_json_val_t *meta = femu_json_object_get(&root, femu_slice_from_cstr("metageneration"));
  if (meta != NULL && meta->kind == FEMU_JSON_INT64 && meta->u.int64_val > 0) {
    conf->metageneration = (uint64_t)meta->u.int64_val;
  }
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
  if (conf->versioning >= 0) {
    (void)femu_sbuf_puts(&b, conf->versioning > 0 ? ",\"versioning\":true" : ",\"versioning\":false");
  }
  if (conf->uniform_access >= 0) {
    (void)femu_sbuf_puts(&b, conf->uniform_access > 0 ? ",\"uniformAccess\":true" : ",\"uniformAccess\":false");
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
  return conf->versioning >= 0 || conf->uniform_access >= 0;
}

bool femu_st_bucket_conf_label(femu_st_bucket_conf_t *conf, femu_slice_t key, femu_slice_t value, bool remove,
                               femu_arena_t *arena) {
  size_t at = 0U;
  while (at < conf->label_count && femu_slice_cmp(conf->label_keys[at], key) < 0) at++;
  bool present = at < conf->label_count && femu_slice_eq(conf->label_keys[at], key);
  if (remove) {
    if (!present) return true;
    for (size_t i = at; i + 1U < conf->label_count; i++) {
      conf->label_keys[i] = conf->label_keys[i + 1U];
      conf->label_values[i] = conf->label_values[i + 1U];
    }
    conf->label_count--;
    return true;
  }
  femu_slice_t k = femu_svc_arena_dup(arena, key), v = femu_svc_arena_dup(arena, value);
  if ((key.len > 0U && k.ptr == NULL) || (value.len > 0U && v.ptr == NULL)) return false;
  if (present) {
    conf->label_values[at] = v;
    return true;
  }
  if (conf->label_count == conf->label_cap) {
    size_t cap = conf->label_cap == 0U ? 8U : conf->label_cap * 2U;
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
  static const char k_alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  uint8_t msg[12];
  size_t n = 0U;
  msg[n++] = 0x08U;
  uint64_t v = metageneration;
  while (v >= 0x80ULL) {
    msg[n++] = (uint8_t)((v & 0x7FULL) | 0x80ULL);
    v >>= 7;
  }
  msg[n++] = (uint8_t)v;
  size_t w = 0U;
  for (size_t i = 0U; i < n && w + 4U < cap; i += 3U) {
    uint32_t chunk = (uint32_t)msg[i] << 16;
    if (i + 1U < n) chunk |= (uint32_t)msg[i + 1U] << 8;
    if (i + 2U < n) chunk |= (uint32_t)msg[i + 2U];
    out[w++] = k_alphabet[(chunk >> 18) & 0x3FU];
    out[w++] = k_alphabet[(chunk >> 12) & 0x3FU];
    out[w++] = i + 1U < n ? k_alphabet[(chunk >> 6) & 0x3FU] : '=';
    out[w++] = i + 2U < n ? k_alphabet[chunk & 0x3FU] : '=';
  }
  if (cap > 0U) out[w < cap ? w : cap - 1U] = '\0';
  return w;
}

/* --- Noncurrent generations --- */

bool femu_st_version_key(femu_slice_t bucket, femu_slice_t name, uint64_t generation, femu_arena_t *arena,
                         femu_slice_t *out) {
  char digits[24];
  int dn = snprintf(digits, sizeof(digits), "%020" PRIu64, generation);
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 32U + bucket.len + name.len);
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
  femu_sbuf_init(&b, arena, 16U + bucket.len);
  (void)femu_sbuf_puts(&b, "ver/");
  (void)femu_sbuf_put(&b, bucket.ptr, bucket.len);
  (void)femu_sbuf_put_byte(&b, '/');
  if (!femu_sbuf_finish_arena(&b, lo)) return false;
  /* `0` follows `/`: past every key of the bucket and before the keys of a bucket whose name extends this one. */
  femu_sbuf_init(&b, arena, 16U + bucket.len);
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

/* Rust's `u64::from_str`: an optional `+`, then decimal digits, within range. */
static bool vs_parse_u64(femu_slice_t s, uint64_t *out) {
  uint64_t v = 0U;
  if (!femu_storage_plus_decimal(s.ptr, 0U, s.len, UINT64_MAX, &v)) return false;
  *out = v;
  return true;
}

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
  if (!vs_parse_u64(femu_slice_from_bytes(token.ptr + 2U, colon - 2U), &out->generation)) return false;
  out->name = femu_slice_from_bytes(token.ptr + colon + 1U, token.len - colon - 1U);
  return true;
}

bool femu_st_version_cursor_format(const femu_st_version_cursor_t *cursor, femu_arena_t *arena, femu_slice_t *out) {
  femu_sbuf_t b;
  char head[32];
  femu_sbuf_init(&b, arena, 32U + cursor->name.len);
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
  return m->slots[at] == 0U ? NULL : &m->entries[m->slots[at] - 1U];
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
    size_t cap = m->cap == 0U ? 4U : m->cap * 2U;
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
  size_t at = 0U;
  while (at < selector.len && selector.ptr[at] != '/' && selector.ptr[at] != '(') at++;
  if (at == selector.len) {
    if (selector.len == 0U) return true;
    return vs_mask_put(m, selector, NULL, arena);
  }
  femu_slice_t name = vs_trim(femu_slice_from_bytes(selector.ptr, at));
  femu_slice_t rest = femu_slice_from_bytes(selector.ptr + at, selector.len - at);
  vs_mask_entry_t *existing = vs_mask_find(m, name);
  if (existing != NULL && existing->sub == NULL) return true; /* A name selected whole stays whole. */
  vs_mask_t *sub = existing != NULL ? existing->sub : NULL;
  if (sub == NULL) {
    sub = vs_mask_new(arena, m->base);
    if (sub == NULL) return false;
  }
  if (rest.ptr[0] == '(') {
    femu_slice_t inner = femu_slice_from_bytes(rest.ptr + 1U, rest.len - 1U);
    if (inner.len > 0U && inner.ptr[inner.len - 1U] == ')') inner.len--;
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
  if (depth > 64U) return true;
  if (v->kind == FEMU_JSON_ARRAY) {
    size_t n = v->u.array_val.count;
    femu_json_val_t *items = (femu_json_val_t *)femu_arena_alloc(arena, (n + 1U) * sizeof(*items));
    if (items == NULL) return false;
    for (size_t i = 0U; i < n; i++) {
      if (!vs_project(&v->u.array_val.items[i], mask, arena, &items[i], depth + 1U)) return false;
    }
    out->u.array_val.items = items;
    return true;
  }
  if (v->kind != FEMU_JSON_OBJECT) return true;
  const vs_mask_entry_t *any = vs_mask_find(mask, femu_slice_from_cstr("*"));
  size_t n = v->u.object_val.count, kept = 0U;
  femu_json_member_t *members = (femu_json_member_t *)femu_arena_alloc(arena, (n + 1U) * sizeof(*members));
  if (members == NULL) return false;
  for (size_t i = 0U; i < n; i++) {
    const femu_json_member_t *mem = &v->u.object_val.members[i];
    const vs_mask_entry_t *sel = vs_mask_find(mask, mem->key);
    if (sel == NULL) sel = any;
    if (sel == NULL) continue;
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
  base %= FEMU_STORAGE_NAME_HASH_PRIME;
  if (base < 2U) base = 131U; /* no entropy: still correct, only predictable */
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
