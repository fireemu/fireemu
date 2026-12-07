#include "femu_services.h"

#include <fcntl.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "FemuPbWire.h"
#include "femu_crypto.h"

static bool svc_csprng_bytes(uint8_t *out, size_t len) {
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
  arc4random_buf(out, len);
  return true;
#else
  int fd = open("/dev/urandom", O_RDONLY);
  if (fd < 0) return false;
  size_t got = 0U;
  while (got < len) {
    ssize_t r = read(fd, out + got, len - got);
    if (r <= 0) {
      close(fd);
      return false;
    }
    got += (size_t)r;
  }
  close(fd);
  return true;
#endif
}

static int64_t saturating_add_i64(int64_t a, int64_t b) {
  if (b > 0LL && a > INT64_MAX - b) return INT64_MAX;
  if (b < 0LL && a < INT64_MIN - b) return INT64_MIN;
  return a + b;
}

typedef struct {
  femu_arena_t *arena;
  uint8_t *buf;
  size_t len;
  size_t cap;
  bool oom;
} svc_buf_t;

static void sbuf_init(svc_buf_t *b, femu_arena_t *arena, size_t init_cap) {
  memset(b, 0, sizeof(*b));
  b->arena = arena;
  if (init_cap > 0U) {
    b->buf = (uint8_t *)malloc(init_cap);
    if (b->buf == NULL) b->oom = true;
    else b->cap = init_cap;
  }
}

static void sbuf_free(svc_buf_t *b) {
  free(b->buf);
  b->buf = NULL;
  b->len = 0U;
  b->cap = 0U;
}

static bool sbuf_put(svc_buf_t *b, const void *src, size_t n) {
  if (b->oom) return false;
  if (n == 0U) return true;
  if (n > SIZE_MAX - b->len) {
    b->oom = true;
    return false;
  }
  size_t need = b->len + n;
  if (need > b->cap) {
    size_t ncap = b->cap == 0U ? 256U : b->cap;
    while (ncap < need) {
      if (ncap > SIZE_MAX / 2U) {
        ncap = need;
        break;
      }
      ncap *= 2U;
    }
    uint8_t *nb = (uint8_t *)realloc(b->buf, ncap);
    if (nb == NULL) {
      b->oom = true;
      return false;
    }
    b->buf = nb;
    b->cap = ncap;
  }
  memcpy(b->buf + b->len, src, n);
  b->len += n;
  return true;
}

static bool sbuf_puts(svc_buf_t *b, const char *s) {
  return sbuf_put(b, s, strlen(s));
}

static bool sbuf_put_byte(svc_buf_t *b, uint8_t c) {
  return sbuf_put(b, &c, 1U);
}

static bool sbuf_put_json_str(svc_buf_t *b, femu_slice_t s) {
  femu_json_val_t jv;
  memset(&jv, 0, sizeof(jv));
  jv.kind = FEMU_JSON_STRING;
  jv.u.str_val = s;
  femu_slice_t encoded;
  if (femu_json_write(&jv, b->arena, &encoded) != FEMU_JSON_OK) {
    b->oom = true;
    return false;
  }
  return sbuf_put(b, encoded.ptr, encoded.len);
}

static bool sbuf_finish_arena(svc_buf_t *b, femu_slice_t *out) {
  if (b->oom) {
    sbuf_free(b);
    return false;
  }
  uint8_t *dst = (uint8_t *)femu_arena_alloc(b->arena, b->len + 1U);
  if (dst == NULL) {
    sbuf_free(b);
    return false;
  }
  if (b->len > 0U) memcpy(dst, b->buf, b->len);
  dst[b->len] = '\0';
  *out = femu_slice_from_bytes(dst, b->len);
  sbuf_free(b);
  return true;
}

static femu_slice_t svc_arena_dup(femu_arena_t *arena, femu_slice_t s) {
  uint8_t *p = (uint8_t *)femu_arena_alloc(arena, s.len == 0U ? 1U : s.len);
  if (p == NULL) return femu_slice_from_bytes(NULL, 0U);
  if (s.len > 0U) memcpy(p, s.ptr, s.len);
  return femu_slice_from_bytes(p, s.len);
}

static bool svc_mint_uuid_v4(femu_arena_t *arena, femu_slice_t *out_tok) {
  uint8_t b[16];
  if (!svc_csprng_bytes(b, sizeof(b))) return false;
  b[6] = (uint8_t)((b[6] & 0x0FU) | 0x40U); /* RFC 4122 version 4 */
  b[8] = (uint8_t)((b[8] & 0x3FU) | 0x80U); /* RFC 4122 variant */
  char uuid[40];
  int n = snprintf(uuid,
                   sizeof(uuid),
                   "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                   b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                   b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
  if (n != 36) return false;
  *out_tok = svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)uuid, 36U));
  return out_tok->ptr != NULL;
}

static femu_timestamp_t i128_to_ts(femu_i128_t now) {
  __int128 raw = femu_i128_to_native(now);
  __int128 q = raw / 1000000000;
  __int128 r = raw % 1000000000;
  if (r < 0) {
    r += 1000000000;
    q -= 1;
  }
  femu_timestamp_t ts;
  ts.seconds = (int64_t)q;
  ts.nanos = (uint32_t)r;
  return ts;
}

/* --- Services Lifecycle & Unified O(1) CoW Snapshot Hooks --- */

bool femu_services_init_with_csprng(femu_services_t *svc,
                                    femu_cow_btree_t *firestore_store,
                                    femu_csprng_fn_t rng_fn) {
  if (svc == NULL || rng_fn == NULL) return false;
  memset(svc, 0, sizeof(*svc));
  if (!rng_fn(svc->jwt_secret_buf, sizeof(svc->jwt_secret_buf))) {
    memset(svc, 0, sizeof(*svc));
    return false;
  }
  svc->firestore_store = firestore_store;
  femu_btree_init(&svc->auth_store);
  femu_btree_init(&svc->storage_store);
  svc->next_uid_seq = 1ULL;
  svc->next_storage_gen = 1ULL;
  svc->jwt_secret = femu_slice_from_bytes(svc->jwt_secret_buf, sizeof(svc->jwt_secret_buf));
  svc->allow_unsigned_tokens = false;
  return true;
}

bool femu_services_init(femu_services_t *svc, femu_cow_btree_t *firestore_store) {
  return femu_services_init_with_csprng(svc, firestore_store, svc_csprng_bytes);
}

void femu_services_destroy(femu_services_t *svc) {
  if (svc == NULL) return;
  femu_btree_destroy(&svc->auth_store);
  femu_btree_destroy(&svc->storage_store);
  if (svc->active_rules != NULL) {
    femu_cel_destroy(svc->active_rules);
    svc->active_rules = NULL;
  }
  free(svc->active_rules_source);
  svc->active_rules_source = NULL;
  svc->active_rules_source_len = 0U;
}

static int find_svc_snap_slot(const femu_services_t *svc, femu_slice_t name) {
  for (size_t i = 0U; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) {
    if (svc->snap_valid[i] && svc->snap_name_len[i] == name.len &&
        memcmp(svc->snap_name[i], name.ptr, name.len) == 0) {
      return (int)i;
    }
  }
  return -1;
}

femu_store_err_t femu_services_checkpoint(femu_services_t *svc, femu_slice_t name) {
  femu_store_err_t e1 = femu_btree_checkpoint(&svc->auth_store, name);
  if (e1 != FEMU_STORE_OK) return e1;
  femu_store_err_t e2 = femu_btree_checkpoint(&svc->storage_store, name);
  if (e2 != FEMU_STORE_OK) {
    (void)femu_btree_delete_checkpoint(&svc->auth_store, name);
    return e2;
  }
  int slot = find_svc_snap_slot(svc, name);
  if (slot < 0) {
    for (size_t i = 0U; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) {
      if (!svc->snap_valid[i]) {
        slot = (int)i;
        break;
      }
    }
  }
  if (slot >= 0 && name.len <= FEMU_BTREE_MAX_SNAP_NAME_LEN) {
    svc->snap_valid[slot] = true;
    svc->snap_name_len[slot] = (uint8_t)name.len;
    memcpy(svc->snap_name[slot], name.ptr, name.len);
    svc->snap_uid_seq[slot] = svc->next_uid_seq;
    svc->snap_storage_gen[slot] = svc->next_storage_gen;
    svc->snap_has_last_commit_ns[slot] = svc->has_last_commit_ns;
    svc->snap_last_commit_ns[slot] = svc->last_commit_ns;
  }
  return FEMU_STORE_OK;
}

femu_store_err_t femu_services_restore(femu_services_t *svc, femu_slice_t name) {
  int slot = find_svc_snap_slot(svc, name);
  if (slot < 0) return FEMU_STORE_ERR_SNAPSHOT_NOT_FOUND;
  /* Pre-check both B+Trees have `name` before mutating either */
  bool auth_ok = false, st_ok = false;
  for (size_t i = 0U; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) {
    if (svc->auth_store.snapshots[i].valid && svc->auth_store.snapshots[i].name_len == name.len &&
        memcmp(svc->auth_store.snapshots[i].name, name.ptr, name.len) == 0) {
      auth_ok = true;
    }
    if (svc->storage_store.snapshots[i].valid &&
        svc->storage_store.snapshots[i].name_len == name.len &&
        memcmp(svc->storage_store.snapshots[i].name, name.ptr, name.len) == 0) {
      st_ok = true;
    }
  }
  if (!auth_ok || !st_ok) return FEMU_STORE_ERR_SNAPSHOT_NOT_FOUND;
  (void)femu_btree_restore(&svc->auth_store, name);
  (void)femu_btree_restore(&svc->storage_store, name);
  svc->next_uid_seq = svc->snap_uid_seq[slot];
  svc->next_storage_gen = svc->snap_storage_gen[slot];
  svc->has_last_commit_ns = svc->snap_has_last_commit_ns[slot];
  svc->last_commit_ns = svc->snap_last_commit_ns[slot];
  return FEMU_STORE_OK;
}

femu_store_err_t femu_services_delete_checkpoint(femu_services_t *svc, femu_slice_t name) {
  int slot = find_svc_snap_slot(svc, name);
  if (slot >= 0) {
    svc->snap_valid[slot] = false;
    svc->snap_name_len[slot] = 0U;
  }
  (void)femu_btree_delete_checkpoint(&svc->auth_store, name);
  return femu_btree_delete_checkpoint(&svc->storage_store, name);
}

void femu_services_reset_all(femu_services_t *svc) {
  for (size_t i = 0U; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) {
    svc->snap_valid[i] = false;
    svc->snap_name_len[i] = 0U;
    if (svc->auth_store.snapshots[i].valid) {
      femu_slice_t sn = femu_slice_from_bytes(
          (const uint8_t *)svc->auth_store.snapshots[i].name, svc->auth_store.snapshots[i].name_len);
      (void)femu_btree_delete_checkpoint(&svc->auth_store, sn);
    }
    if (svc->storage_store.snapshots[i].valid) {
      femu_slice_t sn = femu_slice_from_bytes(
          (const uint8_t *)svc->storage_store.snapshots[i].name, svc->storage_store.snapshots[i].name_len);
      (void)femu_btree_delete_checkpoint(&svc->storage_store, sn);
    }
  }
  (void)femu_btree_reset_state(&svc->auth_store);
  (void)femu_btree_reset_state(&svc->storage_store);
  svc->next_uid_seq = 1ULL;
  svc->next_storage_gen = 1ULL;
  svc->has_last_commit_ns = false;
  svc->last_commit_ns = femu_i128_zero();
}

static femu_i128_t next_firestore_commit_ns(const femu_services_t *svc, femu_i128_t now) {
  if (svc->has_last_commit_ns && femu_i128_cmp(now, svc->last_commit_ns) <= 0) {
    femu_i128_t bumped;
    if (femu_i128_checked_add(svc->last_commit_ns, femu_i128_from_i64(1LL), &bumped)) {
      return bumped;
    }
  }
  return now;
}

femu_cel_err_t femu_services_set_rules(femu_services_t *svc,
                                       femu_slice_t rules_source,
                                       uint32_t *out_line,
                                       uint32_t *out_col) {
  if (svc == NULL) return FEMU_CEL_ERR_SYNTAX;
  if (rules_source.len == 0U) {
    if (svc->active_rules != NULL) {
      femu_cel_destroy(svc->active_rules);
      svc->active_rules = NULL;
    }
    free(svc->active_rules_source);
    svc->active_rules_source = NULL;
    svc->active_rules_source_len = 0U;
    return FEMU_CEL_OK;
  }

  femu_cel_ruleset_t *compiled = NULL;
  femu_cel_err_t err = femu_cel_compile(rules_source, &compiled, out_line, out_col);
  if (err != FEMU_CEL_OK) {
    return err;
  }

  char *scopy = (char *)malloc(rules_source.len + 1U);
  if (scopy == NULL) {
    femu_cel_destroy(compiled);
    return FEMU_CEL_ERR_OOM;
  }
  memcpy(scopy, rules_source.ptr, rules_source.len);
  scopy[rules_source.len] = '\0';

  if (svc->active_rules != NULL) {
    femu_cel_destroy(svc->active_rules);
  }
  free(svc->active_rules_source);
  svc->active_rules = compiled;
  svc->active_rules_source = scopy;
  svc->active_rules_source_len = rules_source.len;
  return FEMU_CEL_OK;
}

/* --- Firestore JSON <-> `femu_value_t` Codec --- */

static bool parse_i64_decimal_slice(femu_slice_t s, int64_t *out) {
  if (s.len == 0U || s.len > 24U) return false;
  size_t i = 0U;
  bool neg = false;
  if (s.ptr[0] == '-') {
    neg = true;
    i = 1U;
  }
  if (i >= s.len) return false;
  uint64_t acc = 0ULL;
  uint64_t lim = neg ? 9223372036854775808ULL : 9223372036854775807ULL;
  for (; i < s.len; i++) {
    if (s.ptr[i] < '0' || s.ptr[i] > '9') return false;
    uint64_t d = (uint64_t)(s.ptr[i] - '0');
    if (acc > (lim - d) / 10ULL) return false;
    acc = acc * 10ULL + d;
  }
  *out = neg ? (acc == 9223372036854775808ULL ? (-9223372036854775807LL - 1LL) : -(int64_t)acc)
             : (int64_t)acc;
  return true;
}

static bool json_to_value_depth(const femu_json_val_t *jv,
                                femu_arena_t *arena,
                                uint32_t depth,
                                femu_value_t *out_val,
                                bool *io_oom) {
  if (jv == NULL || jv->kind != FEMU_JSON_OBJECT || depth > FEMU_MAX_NESTING_DEPTH) {
    return false;
  }
  if (jv->u.object_val.count != 1U) {
    return false;
  }
  memset(out_val, 0, sizeof(*out_val));
  femu_slice_t tag = jv->u.object_val.members[0].key;
  const femu_json_val_t *pay = jv->u.object_val.members[0].value;

  if (femu_slice_eq(tag, femu_slice_from_cstr("nullValue"))) {
    out_val->kind = FEMU_VAL_NULL;
    return pay->kind == FEMU_JSON_NULL || pay->kind == FEMU_JSON_STRING || pay->kind == FEMU_JSON_INT64;
  }
  if (femu_slice_eq(tag, femu_slice_from_cstr("booleanValue"))) {
    if (pay->kind != FEMU_JSON_BOOL) return false;
    out_val->kind = FEMU_VAL_BOOL;
    out_val->u.bool_val = pay->u.bool_val;
    return true;
  }
  if (femu_slice_eq(tag, femu_slice_from_cstr("integerValue"))) {
    int64_t iv = 0LL;
    if (pay->kind == FEMU_JSON_INT64) iv = pay->u.int64_val;
    else if (pay->kind == FEMU_JSON_STRING) {
      if (!parse_i64_decimal_slice(pay->u.str_val, &iv)) return false;
    } else {
      return false;
    }
    out_val->kind = FEMU_VAL_INT64;
    out_val->u.int64_val = iv;
    return true;
  }
  if (femu_slice_eq(tag, femu_slice_from_cstr("doubleValue"))) {
    double dv = 0.0;
    if (pay->kind == FEMU_JSON_DOUBLE) dv = pay->u.double_val;
    else if (pay->kind == FEMU_JSON_INT64) dv = (double)pay->u.int64_val;
    else if (pay->kind == FEMU_JSON_STRING) {
      if (femu_slice_eq(pay->u.str_val, femu_slice_from_cstr("NaN"))) dv = NAN;
      else if (femu_slice_eq(pay->u.str_val, femu_slice_from_cstr("Infinity"))) dv = INFINITY;
      else if (femu_slice_eq(pay->u.str_val, femu_slice_from_cstr("-Infinity"))) dv = -INFINITY;
      else return false;
    } else {
      return false;
    }
    out_val->kind = FEMU_VAL_DOUBLE;
    out_val->u.double_val = dv;
    return true;
  }
  if (femu_slice_eq(tag, femu_slice_from_cstr("timestampValue"))) {
    if (pay->kind != FEMU_JSON_STRING) return false;
    femu_i128_t inst;
    if (femu_parse_rfc3339(pay->u.str_val, &inst, NULL) != FEMU_CLOCK_OK) return false;
    out_val->kind = FEMU_VAL_TIMESTAMP;
    out_val->u.timestamp_val = i128_to_ts(inst);
    return true;
  }
  if (femu_slice_eq(tag, femu_slice_from_cstr("stringValue"))) {
    if (pay->kind != FEMU_JSON_STRING) return false;
    out_val->kind = FEMU_VAL_STRING;
    out_val->u.slice_val = svc_arena_dup(arena, pay->u.str_val);
    if (out_val->u.slice_val.ptr == NULL) {
      if (io_oom != NULL) *io_oom = true;
      return false;
    }
    return true;
  }
  if (femu_slice_eq(tag, femu_slice_from_cstr("bytesValue"))) {
    if (pay->kind != FEMU_JSON_STRING) return false;
    femu_slice_t raw;
    femu_crypto_err_t cerr = femu_base64_std_decode(pay->u.str_val, arena, &raw);
    if (cerr != FEMU_CRYPTO_OK) {
      if (cerr == FEMU_CRYPTO_ERR_OOM && io_oom != NULL) *io_oom = true;
      return false;
    }
    out_val->kind = FEMU_VAL_BYTES;
    out_val->u.slice_val = raw;
    return true;
  }
  if (femu_slice_eq(tag, femu_slice_from_cstr("referenceValue"))) {
    if (pay->kind != FEMU_JSON_STRING) return false;
    femu_doc_path_view_t vw;
    if (femu_firestore_parse_document_path(pay->u.str_val, &vw) != FEMU_PATH_OK) return false;
    out_val->kind = FEMU_VAL_REFERENCE;
    out_val->u.slice_val = svc_arena_dup(arena, pay->u.str_val);
    if (out_val->u.slice_val.ptr == NULL) {
      if (io_oom != NULL) *io_oom = true;
      return false;
    }
    return true;
  }
  if (femu_slice_eq(tag, femu_slice_from_cstr("geoPointValue"))) {
    if (pay->kind != FEMU_JSON_OBJECT) return false;
    const femu_json_val_t *jlat = femu_json_object_get(pay, femu_slice_from_cstr("latitude"));
    const femu_json_val_t *jlng = femu_json_object_get(pay, femu_slice_from_cstr("longitude"));
    double lat = 0.0, lng = 0.0;
    if (jlat != NULL) {
      if (jlat->kind == FEMU_JSON_DOUBLE) lat = jlat->u.double_val;
      else if (jlat->kind == FEMU_JSON_INT64) lat = (double)jlat->u.int64_val;
      else return false;
    }
    if (jlng != NULL) {
      if (jlng->kind == FEMU_JSON_DOUBLE) lng = jlng->u.double_val;
      else if (jlng->kind == FEMU_JSON_INT64) lng = (double)jlng->u.int64_val;
      else return false;
    }
    if (isnan(lat) || isnan(lng) || lat < -90.0 || lat > 90.0 || lng < -180.0 || lng > 180.0) {
      return false;
    }
    out_val->kind = FEMU_VAL_GEOPOINT;
    out_val->u.geopoint_val.latitude = lat;
    out_val->u.geopoint_val.longitude = lng;
    return true;
  }
  if (femu_slice_eq(tag, femu_slice_from_cstr("arrayValue"))) {
    if (depth >= FEMU_MAX_NESTING_DEPTH || pay->kind != FEMU_JSON_OBJECT) return false;
    const femu_json_val_t *jvals = femu_json_object_get(pay, femu_slice_from_cstr("values"));
    if (jvals == NULL) {
      out_val->kind = FEMU_VAL_ARRAY;
      return true;
    }
    if (jvals->kind != FEMU_JSON_ARRAY) return false;
    size_t cnt = jvals->u.array_val.count;
    femu_value_t *items = NULL;
    if (cnt > 0U) {
      items = (femu_value_t *)femu_arena_alloc(arena, cnt * sizeof(femu_value_t));
      if (items == NULL) {
        if (io_oom != NULL) *io_oom = true;
        return false;
      }
      for (size_t i = 0U; i < cnt; i++) {
        if (!json_to_value_depth(&jvals->u.array_val.items[i], arena, depth + 1U, &items[i], io_oom)) {
          return false;
        }
      }
    }
    out_val->kind = FEMU_VAL_ARRAY;
    out_val->u.array_val.items = items;
    out_val->u.array_val.count = cnt;
    return true;
  }
  if (femu_slice_eq(tag, femu_slice_from_cstr("mapValue"))) {
    if (depth >= FEMU_MAX_NESTING_DEPTH || pay->kind != FEMU_JSON_OBJECT) return false;
    const femu_json_val_t *jfields = femu_json_object_get(pay, femu_slice_from_cstr("fields"));
    if (jfields == NULL) {
      out_val->kind = FEMU_VAL_MAP;
      return true;
    }
    if (jfields->kind != FEMU_JSON_OBJECT) return false;
    /* Check Vector sentinel `{"__type__":{"stringValue":"__vector__"},"value":{"arrayValue":...}}` */
    if (jfields->u.object_val.count == 2U) {
      const femu_json_val_t *jt = femu_json_object_get(jfields, femu_slice_from_cstr("__type__"));
      const femu_json_val_t *jv_arr = femu_json_object_get(jfields, femu_slice_from_cstr("value"));
      femu_value_t tv, av;
      if (jt != NULL && jv_arr != NULL &&
          json_to_value_depth(jt, arena, depth, &tv, io_oom) && tv.kind == FEMU_VAL_STRING &&
          femu_slice_eq(tv.u.slice_val, femu_slice_from_cstr("__vector__")) &&
          json_to_value_depth(jv_arr, arena, depth, &av, io_oom) && av.kind == FEMU_VAL_ARRAY) {
        size_t dcnt = av.u.array_val.count;
        if (dcnt == 0U || dcnt > FEMU_MAX_VECTOR_DIMENSIONS) return false;
        double *dims = (double *)femu_arena_alloc(arena, dcnt * sizeof(double));
        if (dims == NULL) {
          if (io_oom != NULL) *io_oom = true;
          return false;
        }
        for (size_t i = 0U; i < dcnt; i++) {
          if (av.u.array_val.items[i].kind != FEMU_VAL_DOUBLE ||
              isnan(av.u.array_val.items[i].u.double_val)) {
            return false;
          }
          dims[i] = av.u.array_val.items[i].u.double_val;
        }
        out_val->kind = FEMU_VAL_VECTOR;
        out_val->u.vector_val.dims = dims;
        out_val->u.vector_val.count = dcnt;
        return true;
      }
      if (io_oom != NULL && *io_oom) return false;
    }

    size_t cnt = jfields->u.object_val.count;
    femu_map_entry_t *ents = NULL;
    if (cnt > 0U) {
      ents = (femu_map_entry_t *)femu_arena_alloc(arena, cnt * sizeof(femu_map_entry_t));
      femu_value_t *vs = (femu_value_t *)femu_arena_alloc(arena, cnt * sizeof(femu_value_t));
      if (ents == NULL || vs == NULL) {
        if (io_oom != NULL) *io_oom = true;
        return false;
      }
      for (size_t i = 0U; i < cnt; i++) {
        femu_slice_t k = jfields->u.object_val.members[i].key;
        if (femu_firestore_validate_field_name(k, false) != FEMU_PATH_OK) return false;
        if (!json_to_value_depth(jfields->u.object_val.members[i].value, arena, depth + 1U, &vs[i], io_oom)) {
          return false;
        }
        ents[i].key = svc_arena_dup(arena, k);
        if (ents[i].key.ptr == NULL) {
          if (io_oom != NULL) *io_oom = true;
          return false;
        }
        ents[i].value = &vs[i];
      }
    }
    out_val->kind = FEMU_VAL_MAP;
    out_val->u.map_val.entries = ents;
    out_val->u.map_val.count = cnt;
    return true;
  }
  return false;
}

static bool fs_json_to_value_ex(const femu_json_val_t *jv,
                                femu_arena_t *arena,
                                femu_value_t *out_val,
                                bool *io_oom) {
  return json_to_value_depth(jv, arena, 0U, out_val, io_oom);
}

bool femu_fs_json_to_value(const femu_json_val_t *jv, femu_arena_t *arena, femu_value_t *out_val) {
  return json_to_value_depth(jv, arena, 0U, out_val, NULL);
}

static bool write_value_json(svc_buf_t *b, const femu_value_t *fv) {
  switch (fv->kind) {
    case FEMU_VAL_NULL:
      return sbuf_puts(b, "{\"nullValue\":null}");
    case FEMU_VAL_BOOL:
      return sbuf_puts(b, fv->u.bool_val ? "{\"booleanValue\":true}" : "{\"booleanValue\":false}");
    case FEMU_VAL_INT64: {
      char tmp[64];
      int n = snprintf(tmp, sizeof(tmp), "{\"integerValue\":\"%" PRId64 "\"}", fv->u.int64_val);
      return sbuf_put(b, tmp, (size_t)n);
    }
    case FEMU_VAL_DOUBLE: {
      if (isnan(fv->u.double_val)) return sbuf_puts(b, "{\"doubleValue\":\"NaN\"}");
      if (isinf(fv->u.double_val)) {
        return sbuf_puts(b, fv->u.double_val < 0.0 ? "{\"doubleValue\":\"-Infinity\"}"
                                                   : "{\"doubleValue\":\"Infinity\"}");
      }
      char tmp[96];
      int n = snprintf(tmp, sizeof(tmp), "{\"doubleValue\":%.17g}", fv->u.double_val);
      return sbuf_put(b, tmp, (size_t)n);
    }
    case FEMU_VAL_TIMESTAMP: {
      char rfc[FEMU_RFC3339_MAX_BYTES];
      femu_i128_t inst = femu_i128_from_sec_nanos(fv->u.timestamp_val.seconds, fv->u.timestamp_val.nanos);
      if (femu_format_rfc3339(inst, true, rfc, NULL) != FEMU_CLOCK_OK) return false;
      return sbuf_puts(b, "{\"timestampValue\":\"") && sbuf_puts(b, rfc) && sbuf_puts(b, "\"}");
    }
    case FEMU_VAL_STRING:
      return sbuf_puts(b, "{\"stringValue\":") &&
             sbuf_put_json_str(b, fv->u.slice_val) &&
             sbuf_put_byte(b, '}');
    case FEMU_VAL_BYTES: {
      femu_slice_t b64;
      if (femu_base64_std_encode(fv->u.slice_val, b->arena, &b64) != FEMU_CRYPTO_OK) return false;
      return sbuf_puts(b, "{\"bytesValue\":\"") &&
             sbuf_put(b, b64.ptr, b64.len) &&
             sbuf_puts(b, "\"}");
    }
    case FEMU_VAL_REFERENCE:
      return sbuf_puts(b, "{\"referenceValue\":") &&
             sbuf_put_json_str(b, fv->u.slice_val) &&
             sbuf_put_byte(b, '}');
    case FEMU_VAL_GEOPOINT: {
      char tmp[160];
      int n = snprintf(tmp,
                       sizeof(tmp),
                       "{\"geoPointValue\":{\"latitude\":%.17g,\"longitude\":%.17g}}",
                       fv->u.geopoint_val.latitude,
                       fv->u.geopoint_val.longitude);
      return sbuf_put(b, tmp, (size_t)n);
    }
    case FEMU_VAL_ARRAY: {
      if (!sbuf_puts(b, "{\"arrayValue\":{")) return false;
      if (fv->u.array_val.count > 0U) {
        if (!sbuf_puts(b, "\"values\":[")) return false;
        for (size_t i = 0U; i < fv->u.array_val.count; i++) {
          if (i > 0U && !sbuf_put_byte(b, ',')) return false;
          if (!write_value_json(b, &fv->u.array_val.items[i])) return false;
        }
        if (!sbuf_put_byte(b, ']')) return false;
      }
      return sbuf_puts(b, "}}");
    }
    case FEMU_VAL_VECTOR: {
      if (!sbuf_puts(b, "{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[")) {
        return false;
      }
      for (size_t i = 0U; i < fv->u.vector_val.count; i++) {
        if (i > 0U && !sbuf_put_byte(b, ',')) return false;
        char tmp[64];
        int n = snprintf(tmp, sizeof(tmp), "{\"doubleValue\":%.17g}", fv->u.vector_val.dims[i]);
        if (!sbuf_put(b, tmp, (size_t)n)) return false;
      }
      return sbuf_puts(b, "]}}}}}") ;
    }
    case FEMU_VAL_MAP: {
      if (!sbuf_puts(b, "{\"mapValue\":{")) return false;
      if (fv->u.map_val.count > 0U) {
        if (!sbuf_puts(b, "\"fields\":{")) return false;
        for (size_t i = 0U; i < fv->u.map_val.count; i++) {
          if (i > 0U && !sbuf_put_byte(b, ',')) return false;
          if (!sbuf_put_json_str(b, fv->u.map_val.entries[i].key) ||
              !sbuf_put_byte(b, ':') ||
              !write_value_json(b, fv->u.map_val.entries[i].value)) {
            return false;
          }
        }
        if (!sbuf_put_byte(b, '}')) return false;
      }
      return sbuf_puts(b, "}}");
    }
  }
  return false;
}

bool femu_fs_value_to_json(const femu_value_t *fv, femu_arena_t *arena, femu_slice_t *out_json) {
  if (fv == NULL || arena == NULL || out_json == NULL) return false;
  svc_buf_t b;
  sbuf_init(&b, arena, 128U);
  if (!write_value_json(&b, fv)) {
    sbuf_free(&b);
    return false;
  }
  return sbuf_finish_arena(&b, out_json);
}

/* Convert plain/legacy JSON value (from M3 `PUT` raw JSON) into `femu_value_t` */
static bool plain_json_to_fs_value_ex(const femu_json_val_t *jv,
                                      femu_arena_t *arena,
                                      femu_value_t *out,
                                      bool *io_oom) {
  memset(out, 0, sizeof(*out));
  switch (jv->kind) {
    case FEMU_JSON_NULL:
      out->kind = FEMU_VAL_NULL;
      return true;
    case FEMU_JSON_BOOL:
      out->kind = FEMU_VAL_BOOL;
      out->u.bool_val = jv->u.bool_val;
      return true;
    case FEMU_JSON_INT64:
      out->kind = FEMU_VAL_INT64;
      out->u.int64_val = jv->u.int64_val;
      return true;
    case FEMU_JSON_DOUBLE:
      out->kind = FEMU_VAL_DOUBLE;
      out->u.double_val = jv->u.double_val;
      return true;
    case FEMU_JSON_STRING:
      out->kind = FEMU_VAL_STRING;
      out->u.slice_val = svc_arena_dup(arena, jv->u.str_val);
      if (out->u.slice_val.ptr == NULL) {
        if (io_oom != NULL) *io_oom = true;
        return false;
      }
      return true;
    case FEMU_JSON_ARRAY: {
      size_t cnt = jv->u.array_val.count;
      femu_value_t *arr = NULL;
      if (cnt > 0U) {
        arr = (femu_value_t *)femu_arena_alloc(arena, cnt * sizeof(femu_value_t));
        if (arr == NULL) {
          if (io_oom != NULL) *io_oom = true;
          return false;
        }
        for (size_t i = 0U; i < cnt; i++) {
          if (!plain_json_to_fs_value_ex(&jv->u.array_val.items[i], arena, &arr[i], io_oom)) return false;
        }
      }
      out->kind = FEMU_VAL_ARRAY;
      out->u.array_val.items = arr;
      out->u.array_val.count = cnt;
      return true;
    }
    case FEMU_JSON_OBJECT: {
      size_t cnt = jv->u.object_val.count;
      femu_map_entry_t *ents = NULL;
      if (cnt > 0U) {
        ents = (femu_map_entry_t *)femu_arena_alloc(arena, cnt * sizeof(femu_map_entry_t));
        femu_value_t *vs = (femu_value_t *)femu_arena_alloc(arena, cnt * sizeof(femu_value_t));
        if (ents == NULL || vs == NULL) {
          if (io_oom != NULL) *io_oom = true;
          return false;
        }
        for (size_t i = 0U; i < cnt; i++) {
          if (!plain_json_to_fs_value_ex(jv->u.object_val.members[i].value, arena, &vs[i], io_oom)) return false;
          ents[i].key = svc_arena_dup(arena, jv->u.object_val.members[i].key);
          if (ents[i].key.ptr == NULL) {
            if (io_oom != NULL) *io_oom = true;
            return false;
          }
          ents[i].value = &vs[i];
        }
      }
      out->kind = FEMU_VAL_MAP;
      out->u.map_val.entries = ents;
      out->u.map_val.count = cnt;
      return true;
    }
  }
  return false;
}

static bool plain_json_to_fs_value(const femu_json_val_t *jv,
                                   femu_arena_t *arena,
                                   femu_value_t *out) {
  return plain_json_to_fs_value_ex(jv, arena, out, NULL);
}

/* --- FieldPath & DocumentMask Helpers --- */

static size_t split_field_path(femu_slice_t fp, femu_slice_t out_segs[32]) {
  size_t cnt = 0U;
  size_t i = 0U;
  while (i < fp.len && cnt < 32U) {
    if (fp.ptr[i] == '`') {
      i++;
      size_t st = i;
      while (i < fp.len && fp.ptr[i] != '`') i++;
      out_segs[cnt++] = femu_slice_from_bytes(fp.ptr + st, i - st);
      if (i < fp.len && fp.ptr[i] == '`') i++;
      if (i < fp.len && fp.ptr[i] == '.') i++;
    } else {
      size_t st = i;
      while (i < fp.len && fp.ptr[i] != '.') i++;
      out_segs[cnt++] = femu_slice_from_bytes(fp.ptr + st, i - st);
      if (i < fp.len && fp.ptr[i] == '.') i++;
    }
  }
  return cnt;
}

static const femu_value_t *lookup_field_path(const femu_value_t *fields_map, femu_slice_t fp) {
  femu_slice_t segs[32];
  size_t scnt = split_field_path(fp, segs);
  if (scnt == 0U) return NULL;
  const femu_value_t *cur = fields_map;
  for (size_t s = 0U; s < scnt; s++) {
    if (cur == NULL || cur->kind != FEMU_VAL_MAP) return NULL;
    const femu_value_t *found = NULL;
    for (size_t i = 0U; i < cur->u.map_val.count; i++) {
      if (femu_slice_eq(cur->u.map_val.entries[i].key, segs[s])) {
        found = cur->u.map_val.entries[i].value;
        break;
      }
    }
    if (found == NULL) return NULL;
    cur = found;
  }
  return cur;
}

static int cmp_map_entry_key(const void *a, const void *b) {
  const femu_map_entry_t *ea = (const femu_map_entry_t *)a;
  const femu_map_entry_t *eb = (const femu_map_entry_t *)b;
  return femu_slice_cmp(ea->key, eb->key);
}

static bool map_set_path(femu_value_t *map,
                         const femu_slice_t *segs,
                         size_t seg_cnt,
                         const femu_value_t *new_val, /* NULL = delete leaf */
                         femu_arena_t *arena) {
  if (seg_cnt == 0U || map->kind != FEMU_VAL_MAP) return false;
  femu_slice_t head = segs[0];

  ssize_t found_idx = -1;
  for (size_t i = 0U; i < map->u.map_val.count; i++) {
    if (femu_slice_eq(map->u.map_val.entries[i].key, head)) {
      found_idx = (ssize_t)i;
      break;
    }
  }

  if (seg_cnt == 1U) {
    if (new_val == NULL) {
      /* Delete key if present */
      if (found_idx < 0) return true;
      size_t cnt = map->u.map_val.count;
      femu_map_entry_t *ents = (femu_map_entry_t *)femu_arena_alloc(arena, (cnt <= 1U ? 1U : cnt - 1U) * sizeof(femu_map_entry_t));
      if (ents == NULL) return false;
      size_t k = 0U;
      for (size_t i = 0U; i < cnt; i++) {
        if ((ssize_t)i != found_idx) ents[k++] = map->u.map_val.entries[i];
      }
      map->u.map_val.entries = ents;
      map->u.map_val.count = k;
      return true;
    }

    femu_value_t *vcopy = (femu_value_t *)femu_arena_alloc(arena, sizeof(femu_value_t));
    if (vcopy == NULL) return false;
    *vcopy = *new_val;

    size_t cnt = map->u.map_val.count;
    size_t ncnt = found_idx >= 0 ? cnt : (cnt + 1U);
    femu_map_entry_t *ents = (femu_map_entry_t *)femu_arena_alloc(arena, ncnt * sizeof(femu_map_entry_t));
    if (ents == NULL) return false;
    if (cnt > 0U) memcpy(ents, map->u.map_val.entries, cnt * sizeof(femu_map_entry_t));
    if (found_idx >= 0) {
      ents[found_idx].value = vcopy;
    } else {
      ents[cnt].key = svc_arena_dup(arena, head);
      if (ents[cnt].key.ptr == NULL) return false;
      ents[cnt].value = vcopy;
      qsort(ents, ncnt, sizeof(femu_map_entry_t), cmp_map_entry_key);
    }
    map->u.map_val.entries = ents;
    map->u.map_val.count = ncnt;
    return true;
  }

  /* Nested path `segs[0].segs[1..]` */
  femu_value_t sub_map;
  memset(&sub_map, 0, sizeof(sub_map));
  sub_map.kind = FEMU_VAL_MAP;
  if (found_idx >= 0 && map->u.map_val.entries[found_idx].value->kind == FEMU_VAL_MAP) {
    sub_map = *map->u.map_val.entries[found_idx].value;
  } else if (new_val == NULL) {
    return true;
  }
  if (!map_set_path(&sub_map, segs + 1U, seg_cnt - 1U, new_val, arena)) return false;
  return map_set_path(map, segs, 1U, &sub_map, arena);
}

static bool apply_projection_mask(const femu_value_t *src_map,
                                  const femu_fs_mask_t *mask,
                                  femu_arena_t *arena,
                                  femu_value_t *out_map) {
  if (mask == NULL || mask->count == 0U) {
    *out_map = *src_map;
    return true;
  }
  memset(out_map, 0, sizeof(*out_map));
  out_map->kind = FEMU_VAL_MAP;
  for (size_t i = 0U; i < mask->count; i++) {
    const femu_value_t *v = lookup_field_path(src_map, mask->field_paths[i]);
    if (v != NULL) {
      femu_slice_t segs[32];
      size_t scnt = split_field_path(mask->field_paths[i], segs);
      if (scnt > 0U && !map_set_path(out_map, segs, scnt, v, arena)) return false;
    }
  }
  return true;
}

bool femu_fs_doc_to_json(const femu_fs_doc_t *doc,
                         const femu_fs_mask_t *mask,
                         femu_arena_t *arena,
                         femu_slice_t *out_json) {
  femu_value_t projected;
  if (!apply_projection_mask(&doc->fields_map, mask, arena, &projected)) return false;

  char ct_buf[FEMU_RFC3339_MAX_BYTES];
  char ut_buf[FEMU_RFC3339_MAX_BYTES];
  if (femu_format_rfc3339(
          femu_i128_from_sec_nanos(doc->create_time.seconds, doc->create_time.nanos),
          true,
          ct_buf,
          NULL) != FEMU_CLOCK_OK ||
      femu_format_rfc3339(
          femu_i128_from_sec_nanos(doc->update_time.seconds, doc->update_time.nanos),
          true,
          ut_buf,
          NULL) != FEMU_CLOCK_OK) {
    return false;
  }

  svc_buf_t b;
  sbuf_init(&b, arena, 256U);
  if (!sbuf_puts(&b, "{\"name\":") || !sbuf_put_json_str(&b, doc->name)) {
    sbuf_free(&b);
    return false;
  }
  if (projected.u.map_val.count > 0U) {
    if (!sbuf_puts(&b, ",\"fields\":{")) { sbuf_free(&b); return false; }
    for (size_t i = 0U; i < projected.u.map_val.count; i++) {
      if (i > 0U && !sbuf_put_byte(&b, ',')) { sbuf_free(&b); return false; }
      if (!sbuf_put_json_str(&b, projected.u.map_val.entries[i].key) ||
          !sbuf_put_byte(&b, ':') ||
          !write_value_json(&b, projected.u.map_val.entries[i].value)) {
        sbuf_free(&b);
        return false;
      }
    }
    if (!sbuf_put_byte(&b, '}')) { sbuf_free(&b); return false; }
  }
  if (!sbuf_puts(&b, ",\"createTime\":\"") || !sbuf_puts(&b, ct_buf) ||
      !sbuf_puts(&b, "\",\"updateTime\":\"") || !sbuf_puts(&b, ut_buf) ||
      !sbuf_puts(&b, "\"}")) {
    sbuf_free(&b);
    return false;
  }
  return sbuf_finish_arena(&b, out_json);
}

/* --- Protobuf `Value` & `Document` Encoder / Decoder --- */

static size_t put_varint(uint8_t out[10], uint64_t v) {
  size_t n = 0U;
  while (v >= 0x80ULL) {
    out[n++] = (uint8_t)(0x80U | (v & 0x7FU));
    v >>= 7U;
  }
  out[n++] = (uint8_t)v;
  return n;
}

static bool sbuf_put_varint(svc_buf_t *b, uint64_t v) {
  uint8_t tmp[10];
  size_t n = put_varint(tmp, v);
  return sbuf_put(b, tmp, n);
}

static bool sbuf_put_tag_len(svc_buf_t *b, uint32_t field_no, size_t len) {
  return sbuf_put_varint(b, ((uint64_t)field_no << 3U) | 2ULL) &&
         sbuf_put_varint(b, (uint64_t)len);
}

static bool encode_pb_value(svc_buf_t *b, const femu_value_t *fv, uint32_t depth);

static bool encode_pb_map_entry(svc_buf_t *b, femu_slice_t key, const femu_value_t *val, uint32_t field_no, uint32_t depth) {
  svc_buf_t vb;
  sbuf_init(&vb, b->arena, 64U);
  if (!encode_pb_value(&vb, val, depth)) {
    sbuf_free(&vb);
    return false;
  }
  uint8_t kl[10], vl[10];
  size_t kl_n = put_varint(kl, (uint64_t)key.len);
  size_t vl_n = put_varint(vl, (uint64_t)vb.len);
  size_t entry_len = 1U + kl_n + key.len + 1U + vl_n + vb.len;
  bool ok = sbuf_put_tag_len(b, field_no, entry_len) &&
            sbuf_put_byte(b, 0x0AU) && sbuf_put(b, kl, kl_n) && sbuf_put(b, key.ptr, key.len) &&
            sbuf_put_byte(b, 0x12U) && sbuf_put(b, vl, vl_n) && sbuf_put(b, vb.buf, vb.len);
  sbuf_free(&vb);
  return ok;
}

static bool encode_pb_timestamp_msg(svc_buf_t *b, uint32_t field_no, femu_timestamp_t ts) {
  uint8_t sub[24];
  size_t sp = 0U;
  if (ts.seconds != 0LL) {
    sub[sp++] = 0x08U;
    sp += put_varint(sub + sp, (uint64_t)ts.seconds);
  }
  if (ts.nanos != 0U) {
    sub[sp++] = 0x10U;
    sp += put_varint(sub + sp, (uint64_t)ts.nanos);
  }
  return sbuf_put_tag_len(b, field_no, sp) && sbuf_put(b, sub, sp);
}

static bool encode_pb_value(svc_buf_t *b, const femu_value_t *fv, uint32_t depth) {
  if (depth > FEMU_MAX_NESTING_DEPTH + 2U) return false;
  switch (fv->kind) {
    case FEMU_VAL_NULL:
      /* `11: null_value = 0` (`0x58, 0x00`) */
      return sbuf_put_byte(b, 0x58U) && sbuf_put_byte(b, 0x00U);
    case FEMU_VAL_BOOL:
      return sbuf_put_byte(b, 0x08U) && sbuf_put_byte(b, fv->u.bool_val ? 1U : 0U);
    case FEMU_VAL_INT64:
      return sbuf_put_byte(b, 0x10U) && sbuf_put_varint(b, (uint64_t)fv->u.int64_val);
    case FEMU_VAL_DOUBLE:
      return sbuf_put_byte(b, 0x19U) && sbuf_put(b, &fv->u.double_val, 8U);
    case FEMU_VAL_TIMESTAMP:
      return encode_pb_timestamp_msg(b, 10U, fv->u.timestamp_val);
    case FEMU_VAL_STRING:
      return sbuf_put_tag_len(b, 17U, fv->u.slice_val.len) &&
             sbuf_put(b, fv->u.slice_val.ptr, fv->u.slice_val.len);
    case FEMU_VAL_BYTES:
      return sbuf_put_tag_len(b, 18U, fv->u.slice_val.len) &&
             sbuf_put(b, fv->u.slice_val.ptr, fv->u.slice_val.len);
    case FEMU_VAL_REFERENCE:
      return sbuf_put_tag_len(b, 5U, fv->u.slice_val.len) &&
             sbuf_put(b, fv->u.slice_val.ptr, fv->u.slice_val.len);
    case FEMU_VAL_GEOPOINT: {
      uint8_t gp[20];
      size_t p = 0U;
      gp[p++] = 0x09U;
      memcpy(gp + p, &fv->u.geopoint_val.latitude, 8U);
      p += 8U;
      gp[p++] = 0x11U;
      memcpy(gp + p, &fv->u.geopoint_val.longitude, 8U);
      p += 8U;
      return sbuf_put_tag_len(b, 8U, p) && sbuf_put(b, gp, p);
    }
    case FEMU_VAL_ARRAY: {
      svc_buf_t ab;
      sbuf_init(&ab, b->arena, 64U);
      for (size_t i = 0U; i < fv->u.array_val.count; i++) {
        svc_buf_t eb;
        sbuf_init(&eb, b->arena, 32U);
        if (!encode_pb_value(&eb, &fv->u.array_val.items[i], depth + 1U) ||
            !sbuf_put_tag_len(&ab, 1U, eb.len) || !sbuf_put(&ab, eb.buf, eb.len)) {
          sbuf_free(&eb);
          sbuf_free(&ab);
          return false;
        }
        sbuf_free(&eb);
      }
      bool ok = sbuf_put_tag_len(b, 9U, ab.len) && sbuf_put(b, ab.buf, ab.len);
      sbuf_free(&ab);
      return ok;
    }
    case FEMU_VAL_VECTOR: {
      /* Encode Vector sentinel as MapValue `{ "__type__": "__vector__", "value": [dims...] }` */
      femu_value_t *items = (femu_value_t *)femu_arena_alloc(b->arena, fv->u.vector_val.count * sizeof(femu_value_t));
      if (items == NULL) return false;
      for (size_t i = 0U; i < fv->u.vector_val.count; i++) {
        memset(&items[i], 0, sizeof(items[i]));
        items[i].kind = FEMU_VAL_DOUBLE;
        items[i].u.double_val = fv->u.vector_val.dims[i];
      }
      femu_value_t tv = {.kind = FEMU_VAL_STRING, .u.slice_val = femu_slice_from_cstr("__vector__")};
      femu_value_t av = {.kind = FEMU_VAL_ARRAY, .u.array_val = {items, fv->u.vector_val.count}};
      femu_map_entry_t ents[2] = {
          {femu_slice_from_cstr("__type__"), &tv},
          {femu_slice_from_cstr("value"), &av}};
      femu_value_t mv = {.kind = FEMU_VAL_MAP, .u.map_val = {ents, 2U}};
      return encode_pb_value(b, &mv, depth);
    }
    case FEMU_VAL_MAP: {
      svc_buf_t mb;
      sbuf_init(&mb, b->arena, 64U);
      for (size_t i = 0U; i < fv->u.map_val.count; i++) {
        if (!encode_pb_map_entry(
                &mb, fv->u.map_val.entries[i].key, fv->u.map_val.entries[i].value, 1U, depth + 1U)) {
          sbuf_free(&mb);
          return false;
        }
      }
      bool ok = sbuf_put_tag_len(b, 6U, mb.len) && sbuf_put(b, mb.buf, mb.len);
      sbuf_free(&mb);
      return ok;
    }
  }
  return false;
}

bool femu_fs_doc_to_pb(const femu_fs_doc_t *doc,
                       const femu_fs_mask_t *mask,
                       femu_arena_t *arena,
                       femu_slice_t *out_pb) {
  femu_value_t projected;
  if (!apply_projection_mask(&doc->fields_map, mask, arena, &projected)) return false;

  svc_buf_t b;
  sbuf_init(&b, arena, 256U);
  if (!sbuf_put_tag_len(&b, 1U, doc->name.len) || !sbuf_put(&b, doc->name.ptr, doc->name.len)) {
    sbuf_free(&b);
    return false;
  }
  for (size_t i = 0U; i < projected.u.map_val.count; i++) {
    if (!encode_pb_map_entry(
            &b, projected.u.map_val.entries[i].key, projected.u.map_val.entries[i].value, 2U, 0U)) {
      sbuf_free(&b);
      return false;
    }
  }
  if ((doc->create_time.seconds != 0LL || doc->create_time.nanos != 0U) &&
      !encode_pb_timestamp_msg(&b, 3U, doc->create_time)) {
    sbuf_free(&b);
    return false;
  }
  if ((doc->update_time.seconds != 0LL || doc->update_time.nanos != 0U) &&
      !encode_pb_timestamp_msg(&b, 4U, doc->update_time)) {
    sbuf_free(&b);
    return false;
  }
  return sbuf_finish_arena(&b, out_pb);
}

/* Decode repeated `entry_field_no: MapEntry { 1: string key, 2: Value value }` directly at
 * top-level `depth = 0` so `Document.fields` does not consume a synthetic outer `MapValue` level! */
static bool decode_pb_doc_entries(femu_slice_t pb_buf,
                                  uint32_t entry_field_no,
                                  bool parse_doc_name,
                                  femu_arena_t *arena,
                                  femu_slice_t *out_name,
                                  femu_value_t *out_fields_map,
                                  bool *out_oom) {
  if (out_oom != NULL) *out_oom = false;
  if (out_name != NULL) *out_name = femu_slice_from_bytes(NULL, 0U);
  memset(out_fields_map, 0, sizeof(*out_fields_map));
  out_fields_map->kind = FEMU_VAL_MAP;
  if (pb_buf.len > (size_t)UINT32_MAX) return false;

  /* Copy `pb_buf` into `arena` once so all zero-copy slices inside `out_fields_map` live in `arena` */
  femu_slice_t owned_pb = svc_arena_dup(arena, pb_buf);
  if (pb_buf.len > 0U && owned_pb.ptr == NULL) {
    if (out_oom != NULL) *out_oom = true;
    return false;
  }

  uint32_t pos = 0U;
  uint32_t lim = (uint32_t)owned_pb.len;
  size_t entry_cnt = 0U;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wtype = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned_pb.ptr, lim, pos, lim, &fno, &wtype, &next) != 0U) {
      return false;
    }
    pos = next;
    if (parse_doc_name && fno == 1U && wtype == 2U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned_pb.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      femu_slice_t nm = femu_slice_from_bytes(owned_pb.ptr + pf, (size_t)(pl - pf));
      if (nm.len > 0U && !femu_utf8_validate(nm.ptr, nm.len)) return false;
      if (out_name != NULL) *out_name = nm;
      pos = pl;
    } else if (fno == entry_field_no && wtype == 2U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned_pb.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      entry_cnt++;
      pos = pl;
    } else {
      uint32_t snext = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned_pb.ptr, lim, wtype, pos, lim, &snext) != 0U) {
        return false;
      }
      pos = snext;
    }
  }

  if (entry_cnt == 0U) return true;

  femu_map_entry_t *ents = (femu_map_entry_t *)femu_arena_alloc(arena, entry_cnt * sizeof(femu_map_entry_t));
  femu_value_t *vs = (femu_value_t *)femu_arena_alloc(arena, entry_cnt * sizeof(femu_value_t));
  if (ents == NULL || vs == NULL) {
    if (out_oom != NULL) *out_oom = true;
    return false;
  }

  size_t actual_cnt = 0U;
  pos = 0U;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wtype = 0U;
    (void)FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned_pb.ptr, lim, pos, lim, &fno, &wtype, &next);
    pos = next;
    if (fno == entry_field_no && wtype == 2U) {
      uint32_t pf = 0U, pl = 0U;
      (void)FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned_pb.ptr, lim, pos, lim, &pf, &pl);
      pos = pl;

      femu_slice_t kslice = femu_slice_from_bytes((const uint8_t *)"", 0U);
      femu_slice_t vslice = femu_slice_from_bytes((const uint8_t *)"", 0U);
      bool has_val = false;
      uint32_t ep = pf;
      while (ep < pl) {
        uint32_t ef = 0U, en = 0U;
        uint8_t ew = 0U;
        if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)owned_pb.ptr, lim, ep, pl, &ef, &ew, &en) != 0U) {
          return false;
        }
        ep = en;
        if (ef == 1U && ew == 2U) {
          uint32_t kpf = 0U, kpl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned_pb.ptr, lim, ep, pl, &kpf, &kpl) != 0U) {
            return false;
          }
          kslice = femu_slice_from_bytes(owned_pb.ptr + kpf, (size_t)(kpl - kpf));
          ep = kpl;
        } else if (ef == 2U && ew == 2U) {
          uint32_t vpf = 0U, vpl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)owned_pb.ptr, lim, ep, pl, &vpf, &vpl) != 0U) {
            return false;
          }
          vslice = femu_slice_from_bytes(owned_pb.ptr + vpf, (size_t)(vpl - vpf));
          has_val = true;
          ep = vpl;
        } else {
          uint32_t esn = 0U;
          if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned_pb.ptr, lim, ew, ep, pl, &esn) != 0U) {
            return false;
          }
          ep = esn;
        }
      }

      if (!has_val || femu_firestore_validate_field_name(kslice, false) != FEMU_PATH_OK) {
        return false;
      }
      femu_value_t decoded_v;
      femu_codec_err_t cerr = femu_pb_decode_firestore_value(vslice, arena, &decoded_v);
      if (cerr != FEMU_CODEC_OK) {
        if (cerr == FEMU_CODEC_ERR_OOM && out_oom != NULL) *out_oom = true;
        return false;
      }

      /* Protobuf map last-wins deduplication */
      ssize_t dup_idx = -1;
      for (size_t d = 0U; d < actual_cnt; d++) {
        if (femu_slice_eq(ents[d].key, kslice)) {
          dup_idx = (ssize_t)d;
          break;
        }
      }
      if (dup_idx >= 0) {
        vs[(size_t)dup_idx] = decoded_v;
      } else {
        vs[actual_cnt] = decoded_v;
        ents[actual_cnt].key = kslice;
        ents[actual_cnt].value = &vs[actual_cnt];
        actual_cnt++;
      }
    } else {
      uint32_t snext = 0U;
      (void)FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)owned_pb.ptr, lim, wtype, pos, lim, &snext);
      pos = snext;
    }
  }

  if (actual_cnt > 1U) {
    qsort(ents, actual_cnt, sizeof(femu_map_entry_t), cmp_map_entry_key);
  }
  out_fields_map->u.map_val.entries = ents;
  out_fields_map->u.map_val.count = actual_cnt;
  return true;
}

bool femu_fs_pb_to_doc_fields(femu_slice_t doc_pb,
                              femu_arena_t *arena,
                              femu_slice_t *out_name,
                              femu_value_t *out_fields_map) {
  return decode_pb_doc_entries(doc_pb, 2U, true, arena, out_name, out_fields_map, NULL);
}

/* --- Stored Document Load / Save + Security Rules Bridge --- */

static bool decode_stored_doc_bytes_ex(femu_slice_t doc_name,
                                       femu_slice_t raw,
                                       femu_arena_t *arena,
                                       femu_fs_doc_t *out_doc,
                                       bool *out_oom) {
  if (out_oom != NULL) *out_oom = false;
  memset(out_doc, 0, sizeof(*out_doc));
  if (raw.len >= 28U && (memcmp(raw.ptr, "FPB2", 4U) == 0 || memcmp(raw.ptr, "FPB1", 4U) == 0)) {
    bool is_v2 = (memcmp(raw.ptr, "FPB2", 4U) == 0);
    out_doc->name = svc_arena_dup(arena, doc_name);
    if (doc_name.len > 0U && out_doc->name.ptr == NULL) {
      if (out_oom != NULL) *out_oom = true;
      return false;
    }
    memcpy(&out_doc->create_time.seconds, raw.ptr + 4U, 8U);
    memcpy(&out_doc->create_time.nanos, raw.ptr + 12U, 4U);
    memcpy(&out_doc->update_time.seconds, raw.ptr + 16U, 8U);
    memcpy(&out_doc->update_time.nanos, raw.ptr + 24U, 4U);
    femu_slice_t pb_tail = femu_slice_from_bytes(raw.ptr + 28U, raw.len - 28U);
    if (is_v2) {
      return decode_pb_doc_entries(pb_tail, 1U, false, arena, NULL, &out_doc->fields_map, out_oom);
    }
    femu_slice_t pb_body = svc_arena_dup(arena, pb_tail);
    if (pb_tail.len > 0U && pb_body.ptr == NULL) {
      if (out_oom != NULL) *out_oom = true;
      return false;
    }
    femu_codec_err_t cerr = femu_pb_decode_firestore_value(pb_body, arena, &out_doc->fields_map);
    if (cerr != FEMU_CODEC_OK || out_doc->fields_map.kind != FEMU_VAL_MAP) {
      if (cerr == FEMU_CODEC_ERR_OOM && out_oom != NULL) *out_oom = true;
      return false;
    }
    return true;
  }

  femu_json_val_t jdoc;
  femu_json_err_t jerr = femu_json_parse(raw, arena, &jdoc);
  if (jerr != FEMU_JSON_OK || jdoc.kind != FEMU_JSON_OBJECT) {
    if (jerr == FEMU_JSON_ERR_OOM && out_oom != NULL) *out_oom = true;
    return false;
  }
  out_doc->name = svc_arena_dup(arena, doc_name);
  if (doc_name.len > 0U && out_doc->name.ptr == NULL) {
    if (out_oom != NULL) *out_oom = true;
    return false;
  }

  const femu_json_val_t *jn = femu_json_object_get(&jdoc, femu_slice_from_cstr("name"));
  const femu_json_val_t *jf = femu_json_object_get(&jdoc, femu_slice_from_cstr("fields"));
  const femu_json_val_t *jct = femu_json_object_get(&jdoc, femu_slice_from_cstr("createTime"));
  const femu_json_val_t *jut = femu_json_object_get(&jdoc, femu_slice_from_cstr("updateTime"));

  if (jn != NULL && jn->kind == FEMU_JSON_STRING && jut != NULL && jut->kind == FEMU_JSON_STRING) {
    femu_i128_t c_inst = femu_i128_zero(), u_inst = femu_i128_zero();
    if (jct != NULL && jct->kind == FEMU_JSON_STRING) {
      (void)femu_parse_rfc3339(jct->u.str_val, &c_inst, NULL);
    }
    (void)femu_parse_rfc3339(jut->u.str_val, &u_inst, NULL);
    out_doc->create_time = i128_to_ts(c_inst);
    out_doc->update_time = i128_to_ts(u_inst);
    out_doc->fields_map.kind = FEMU_VAL_MAP;
    if (jf != NULL && jf->kind == FEMU_JSON_OBJECT && jf->u.object_val.count > 0U) {
      size_t cnt = jf->u.object_val.count;
      femu_map_entry_t *ents = (femu_map_entry_t *)femu_arena_alloc(arena, cnt * sizeof(femu_map_entry_t));
      femu_value_t *vs = (femu_value_t *)femu_arena_alloc(arena, cnt * sizeof(femu_value_t));
      if (ents == NULL || vs == NULL) {
        if (out_oom != NULL) *out_oom = true;
        return false;
      }
      for (size_t i = 0U; i < cnt; i++) {
        if (!fs_json_to_value_ex(jf->u.object_val.members[i].value, arena, &vs[i], out_oom)) {
          return false;
        }
        ents[i].key = svc_arena_dup(arena, jf->u.object_val.members[i].key);
        if (ents[i].key.ptr == NULL) {
          if (out_oom != NULL) *out_oom = true;
          return false;
        }
        ents[i].value = &vs[i];
      }
      out_doc->fields_map.u.map_val.entries = ents;
      out_doc->fields_map.u.map_val.count = cnt;
    }
    return true;
  }

  /* Legacy M3 raw JSON object compatibility (`PUT` with `{"score":1000000}`) */
  return plain_json_to_fs_value_ex(&jdoc, arena, &out_doc->fields_map, out_oom);
}

static bool load_stored_doc(const femu_cow_btree_t *store,
                            femu_slice_t doc_name,
                            femu_arena_t *arena,
                            bool *out_exists,
                            femu_fs_doc_t *out_doc) {
  *out_exists = false;
  femu_slice_t raw;
  if (!femu_btree_get(store, doc_name, &raw)) {
    return true;
  }
  if (!decode_stored_doc_bytes_ex(doc_name, raw, arena, out_doc, NULL)) {
    return false;
  }
  *out_exists = true;
  return true;
}

static bool validate_value_write(const femu_value_t *v, uint32_t depth) {
  if (v == NULL || depth > FEMU_MAX_NESTING_DEPTH) return false;
  if (v->kind == FEMU_VAL_VECTOR) {
    if (depth >= FEMU_MAX_NESTING_DEPTH) return false;
    return femu_firestore_validate_vector_write(v) == FEMU_CODEC_OK;
  }
  if (v->kind == FEMU_VAL_ARRAY) {
    if (depth >= FEMU_MAX_NESTING_DEPTH) return false;
    for (size_t i = 0U; i < v->u.array_val.count; i++) {
      if (!validate_value_write(&v->u.array_val.items[i], depth + 1U)) return false;
    }
    return true;
  }
  if (v->kind == FEMU_VAL_MAP) {
    if (depth >= FEMU_MAX_NESTING_DEPTH) return false;
    for (size_t i = 0U; i < v->u.map_val.count; i++) {
      if (femu_firestore_validate_field_name(v->u.map_val.entries[i].key, false) != FEMU_PATH_OK) {
        return false;
      }
      if (!validate_value_write(v->u.map_val.entries[i].value, depth + 1U)) return false;
    }
    return true;
  }
  return true;
}

static bool validate_fields_map_write(const femu_value_t *fields_map) {
  if (fields_map == NULL || fields_map->kind != FEMU_VAL_MAP) return false;
  for (size_t i = 0U; i < fields_map->u.map_val.count; i++) {
    if (femu_firestore_validate_field_name(fields_map->u.map_val.entries[i].key, false) != FEMU_PATH_OK) {
      return false;
    }
    if (!validate_value_write(fields_map->u.map_val.entries[i].value, 0U)) {
      return false;
    }
  }
  return true;
}

static bool save_stored_doc(femu_cow_btree_t *store,
                            const femu_fs_doc_t *doc,
                            femu_arena_t *arena) {
  if (!validate_fields_map_write(&doc->fields_map)) {
    return false;
  }
  svc_buf_t b;
  sbuf_init(&b, arena, 128U);
  if (!sbuf_put(&b, "FPB2", 4U) ||
      !sbuf_put(&b, &doc->create_time.seconds, 8U) ||
      !sbuf_put(&b, &doc->create_time.nanos, 4U) ||
      !sbuf_put(&b, &doc->update_time.seconds, 8U) ||
      !sbuf_put(&b, &doc->update_time.nanos, 4U)) {
    sbuf_free(&b);
    return false;
  }
  for (size_t i = 0U; i < doc->fields_map.u.map_val.count; i++) {
    if (!encode_pb_map_entry(&b,
                             doc->fields_map.u.map_val.entries[i].key,
                             doc->fields_map.u.map_val.entries[i].value,
                             1U,
                             0U)) {
      sbuf_free(&b);
      return false;
    }
  }
  femu_slice_t bin;
  if (!sbuf_finish_arena(&b, &bin)) return false;
  return femu_btree_upsert(store, doc->name, bin, NULL) == FEMU_STORE_OK;
}

/* Shared multi-operation `RULES-DOC-ACCESS-MULTI-TOTAL` (`20`) deduplicated path tracker (`rules.rs:133`) */
typedef struct {
  femu_slice_t seen_paths[FEMU_CEL_DOC_READS_MULTI + 1U];
  size_t seen_count;
  bool exceeded;
} svc_read_budget_t;

typedef struct {
  femu_services_t *svc;
  femu_slice_t project_id;
  const femu_cow_btree_t *after_tree; /* Optional staged post-commit tree for `getAfter` */
  svc_read_budget_t *multi_budget;    /* Optional shared 20-document budget across `:commit` / `:batchGet` / query */
} svc_rules_lookup_ctx_t;

static bool svc_doc_lookup_cb(void *user_ctx,
                              femu_slice_t canonical_path,
                              bool after_write,
                              femu_arena_t *arena,
                              bool *out_exists,
                              femu_cel_val_t *out_doc_map) {
  svc_rules_lookup_ctx_t *ctx = (svc_rules_lookup_ctx_t *)user_ctx;
  /* `canonical_path` = `"/databases/{db}/documents/{rel...}"` -> prepend `"projects/{proj}"` */
  if (canonical_path.len < 2U || canonical_path.ptr[0] != '/') {
    *out_exists = false;
    return true;
  }
  size_t full_len = 9U + ctx->project_id.len + canonical_path.len;
  uint8_t *full = (uint8_t *)femu_arena_alloc(arena, full_len);
  if (full == NULL) return false;
  memcpy(full, "projects/", 9U);
  memcpy(full + 9U, ctx->project_id.ptr, ctx->project_id.len);
  memcpy(full + 9U + ctx->project_id.len, canonical_path.ptr, canonical_path.len);

  femu_slice_t doc_name = femu_slice_from_bytes(full, full_len);
  femu_doc_path_view_t vw;
  if (femu_firestore_parse_document_path(doc_name, &vw) != FEMU_PATH_OK) {
    *out_exists = false;
    return true;
  }

  /* Record distinct document accesses in shared multi-operation budget (`RULES-DOC-ACCESS-MULTI-TOTAL = 20`) */
  if (ctx->multi_budget != NULL) {
    bool already_seen = false;
    for (size_t i = 0U; i < ctx->multi_budget->seen_count; i++) {
      if (femu_slice_eq(ctx->multi_budget->seen_paths[i], doc_name)) {
        already_seen = true;
        break;
      }
    }
    if (!already_seen) {
      if (ctx->multi_budget->seen_count >= FEMU_CEL_DOC_READS_MULTI) {
        ctx->multi_budget->exceeded = true;
        return false; /* Triggers `HARD_ERR` -> `PERMISSION_DENIED` */
      }
      ctx->multi_budget->seen_paths[ctx->multi_budget->seen_count++] = doc_name;
    }
  }

  const femu_cow_btree_t *tree =
      (after_write && ctx->after_tree != NULL) ? ctx->after_tree : ctx->svc->firestore_store;
  femu_fs_doc_t fdoc;
  bool exists = false;
  if (!load_stored_doc(tree, doc_name, arena, &exists, &fdoc)) return false;
  if (!exists) {
    *out_exists = false;
    return true;
  }
  *out_exists = true;
  return femu_cel_make_firestore_resource(
      vw.database_id, vw.relative_path, &fdoc.fields_map, arena, out_doc_map);
}

static femu_svc_err_t check_firestore_rules_ex(femu_services_t *svc,
                                               const femu_doc_path_view_t *vw,
                                               femu_cel_method_t method,
                                               const femu_cel_auth_t *auth,
                                               bool bypass_rules,
                                               femu_i128_t now,
                                               const femu_value_t *existing_fields,
                                               bool include_req_res,
                                               const femu_value_t *req_fields,
                                               bool has_q_limit,
                                               int64_t q_limit,
                                               bool has_q_offset,
                                               int64_t q_offset,
                                               const femu_cow_btree_t *after_tree,
                                               uint32_t max_doc_reads,
                                               svc_read_budget_t *multi_budget,
                                               bool fail_on_absent_resource_used,
                                               femu_arena_t *arena) {
  if (bypass_rules || svc->active_rules == NULL) {
    return FEMU_SVC_OK;
  }

  femu_slice_t segs[FEMU_CEL_MAX_PATH_SEGS];
  size_t scnt = 0U;
  segs[scnt++] = femu_slice_from_cstr("databases");
  segs[scnt++] = vw->database_id;
  segs[scnt++] = femu_slice_from_cstr("documents");
  size_t p = 0U;
  while (p < vw->relative_path.len) {
    if (scnt >= FEMU_CEL_MAX_PATH_SEGS) {
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
    size_t st = p;
    while (p < vw->relative_path.len && vw->relative_path.ptr[p] != '/') p++;
    segs[scnt++] = femu_slice_from_bytes(vw->relative_path.ptr + st, p - st);
    if (p < vw->relative_path.len && vw->relative_path.ptr[p] == '/') p++;
  }

  femu_cel_val_t ex_res, rq_res;
  if (existing_fields != NULL) {
    if (!femu_cel_make_firestore_resource(
            vw->database_id, vw->relative_path, existing_fields, arena, &ex_res)) {
      return FEMU_SVC_ERR_OOM;
    }
  }
  if (include_req_res && req_fields != NULL) {
    if (!femu_cel_make_firestore_resource(
            vw->database_id, vw->relative_path, req_fields, arena, &rq_res)) {
      return FEMU_SVC_ERR_OOM;
    }
  }

  svc_rules_lookup_ctx_t lctx = {svc, vw->project_id, after_tree, multi_budget};
  femu_cel_eval_req_t ereq;
  memset(&ereq, 0, sizeof(ereq));
  ereq.service = FEMU_CEL_SERVICE_FIRESTORE;
  ereq.method = method;
  ereq.path_segs = segs;
  ereq.path_seg_count = scnt;
  ereq.request_time = now;
  if (auth != NULL) ereq.auth = *auth;
  ereq.has_existing_resource = (existing_fields != NULL);
  ereq.existing_resource = existing_fields != NULL ? &ex_res : NULL;
  ereq.include_request_resource = include_req_res;
  ereq.has_request_resource = (include_req_res && req_fields != NULL);
  ereq.request_resource = (include_req_res && req_fields != NULL) ? &rq_res : NULL;
  ereq.has_query_limit = has_q_limit;
  ereq.query_limit = q_limit;
  ereq.has_query_offset = has_q_offset;
  ereq.query_offset = q_offset;
  ereq.max_doc_reads = max_doc_reads;
  ereq.doc_lookup = svc_doc_lookup_cb;
  ereq.doc_lookup_ctx = &lctx;

  femu_cel_eval_res_t eres;
  if (femu_cel_evaluate(svc->active_rules, &ereq, arena, &eres) != FEMU_CEL_OK) {
    return FEMU_SVC_ERR_OOM;
  }
  if (multi_budget != NULL && multi_budget->exceeded) {
    return FEMU_SVC_ERR_PERMISSION_DENIED;
  }
  if (fail_on_absent_resource_used && existing_fields == NULL && eres.absent_resource_used) {
    return FEMU_SVC_ERR_PERMISSION_DENIED;
  }
  return eres.decision == FEMU_CEL_DECISION_ALLOW ? FEMU_SVC_OK : FEMU_SVC_ERR_PERMISSION_DENIED;
}

static femu_svc_err_t check_firestore_rules(femu_services_t *svc,
                                            const femu_doc_path_view_t *vw,
                                            femu_cel_method_t method,
                                            const femu_cel_auth_t *auth,
                                            bool bypass_rules,
                                            femu_i128_t now,
                                            const femu_value_t *existing_fields,
                                            bool include_req_res,
                                            const femu_value_t *req_fields,
                                            bool has_q_limit,
                                            int64_t q_limit,
                                            bool has_q_offset,
                                            int64_t q_offset,
                                            const femu_cow_btree_t *after_tree,
                                            uint32_t max_doc_reads,
                                            femu_arena_t *arena) {
  return check_firestore_rules_ex(svc,
                                  vw,
                                  method,
                                  auth,
                                  bypass_rules,
                                  now,
                                  existing_fields,
                                  include_req_res,
                                  req_fields,
                                  has_q_limit,
                                  q_limit,
                                  has_q_offset,
                                  q_offset,
                                  after_tree,
                                  max_doc_reads,
                                  NULL,
                                  false,
                                  arena);
}

static femu_svc_err_t check_precond(const femu_fs_precond_t *pc,
                                    bool exists,
                                    femu_timestamp_t cur_ut,
                                    bool is_update_rpc,
                                    bool is_delete_rpc) {
  if (pc == NULL) return FEMU_SVC_OK;
  if (pc->has_exists && pc->has_update_time) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT; /* Protobuf `oneof condition_type` */
  }
  if (pc->has_exists) {
    if (pc->exists && !exists) {
      return (is_update_rpc || is_delete_rpc) ? FEMU_SVC_ERR_NOT_FOUND
                                              : FEMU_SVC_ERR_FAILED_PRECONDITION;
    }
    if (!pc->exists && exists) {
      return is_update_rpc ? FEMU_SVC_ERR_ALREADY_EXISTS : FEMU_SVC_ERR_FAILED_PRECONDITION;
    }
  }
  if (pc->has_update_time) {
    if (!exists || cur_ut.seconds != pc->update_time.seconds ||
        cur_ut.nanos != pc->update_time.nanos) {
      return FEMU_SVC_ERR_FAILED_PRECONDITION;
    }
  }
  return FEMU_SVC_OK;
}

/* --- Programmatic Firestore CRUD --- */

femu_svc_err_t femu_fs_get_doc(femu_services_t *svc,
                               femu_slice_t doc_name,
                               const femu_cel_auth_t *auth,
                               bool bypass_rules,
                               femu_i128_t now,
                               femu_arena_t *arena,
                               femu_fs_doc_t *out_doc) {
  femu_doc_path_view_t vw;
  if (femu_firestore_parse_document_path(doc_name, &vw) != FEMU_PATH_OK) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  bool exists = false;
  femu_fs_doc_t doc;
  if (!load_stored_doc(svc->firestore_store, doc_name, arena, &exists, &doc)) {
    return FEMU_SVC_ERR_OOM;
  }
  femu_svc_err_t rerr = check_firestore_rules(svc,
                                              &vw,
                                              FEMU_CEL_METHOD_GET,
                                              auth,
                                              bypass_rules,
                                              now,
                                              exists ? &doc.fields_map : NULL,
                                              false,
                                              NULL,
                                              false,
                                              0LL,
                                              false,
                                              0LL,
                                              NULL,
                                              FEMU_CEL_DOC_READS_SINGLE,
                                              arena);
  if (rerr != FEMU_SVC_OK) return rerr;
  if (!exists) return FEMU_SVC_ERR_NOT_FOUND;
  *out_doc = doc;
  return FEMU_SVC_OK;
}

femu_svc_err_t femu_fs_create_doc(femu_services_t *svc,
                                  femu_slice_t doc_name,
                                  const femu_value_t *fields_map,
                                  const femu_cel_auth_t *auth,
                                  bool bypass_rules,
                                  femu_i128_t now,
                                  femu_arena_t *arena,
                                  femu_fs_doc_t *out_doc) {
  femu_doc_path_view_t vw;
  if (fields_map == NULL || fields_map->kind != FEMU_VAL_MAP ||
      femu_firestore_parse_document_path(doc_name, &vw) != FEMU_PATH_OK ||
      !validate_fields_map_write(fields_map)) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  bool exists = false;
  femu_fs_doc_t cur;
  if (!load_stored_doc(svc->firestore_store, doc_name, arena, &exists, &cur)) {
    return FEMU_SVC_ERR_OOM;
  }
  femu_i128_t commit_ns = next_firestore_commit_ns(svc, now);
  femu_timestamp_t ts = i128_to_ts(commit_ns);
  femu_fs_doc_t ndoc;
  ndoc.name = svc_arena_dup(arena, doc_name);
  if (doc_name.len > 0U && ndoc.name.ptr == NULL) {
    return FEMU_SVC_ERR_OOM;
  }
  ndoc.fields_map = *fields_map;
  ndoc.create_time = ts;
  ndoc.update_time = ts;

  /* Stage post-write CoW view so `getAfter()` / `existsAfter()` sees `ndoc` */
  femu_cow_btree_t staged_tree;
  femu_btree_fork_view(svc->firestore_store, &staged_tree);
  if (!exists && !save_stored_doc(&staged_tree, &ndoc, arena)) {
    femu_btree_destroy(&staged_tree);
    return FEMU_SVC_ERR_OOM;
  }
  femu_svc_err_t rerr = check_firestore_rules(svc,
                                              &vw,
                                              FEMU_CEL_METHOD_CREATE,
                                              auth,
                                              bypass_rules,
                                              now,
                                              exists ? &cur.fields_map : NULL,
                                              true,
                                              fields_map,
                                              false,
                                              0LL,
                                              false,
                                              0LL,
                                              &staged_tree,
                                              FEMU_CEL_DOC_READS_SINGLE,
                                              arena);
  if (rerr != FEMU_SVC_OK) {
    femu_btree_destroy(&staged_tree);
    return rerr;
  }
  if (exists) {
    femu_btree_destroy(&staged_tree);
    return FEMU_SVC_ERR_ALREADY_EXISTS;
  }
  femu_btree_adopt_fork(svc->firestore_store, &staged_tree);
  svc->last_commit_ns = commit_ns;
  svc->has_last_commit_ns = true;
  if (out_doc != NULL) *out_doc = ndoc;
  return FEMU_SVC_OK;
}

femu_svc_err_t femu_fs_update_doc(femu_services_t *svc,
                                  femu_slice_t doc_name,
                                  const femu_value_t *fields_map,
                                  const femu_fs_mask_t *update_mask,
                                  const femu_fs_precond_t *precond,
                                  const femu_cel_auth_t *auth,
                                  bool bypass_rules,
                                  femu_i128_t now,
                                  femu_arena_t *arena,
                                  femu_fs_doc_t *out_doc) {
  femu_doc_path_view_t vw;
  if (fields_map == NULL || fields_map->kind != FEMU_VAL_MAP ||
      femu_firestore_parse_document_path(doc_name, &vw) != FEMU_PATH_OK ||
      !validate_fields_map_write(fields_map)) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }

  bool exists = false;
  femu_fs_doc_t cur;
  if (!load_stored_doc(svc->firestore_store, doc_name, arena, &exists, &cur)) {
    return FEMU_SVC_ERR_OOM;
  }

  /* Compute merged post-write `fields_map` before Rules evaluation (`request.resource.data` is post-merge!).
   * Note: an explicit empty `update_mask` (`update_mask != NULL && update_mask->count == 0`) touches zero
   * fields and therefore preserves `cur.fields_map` (or `{}` when `!exists`)! */
  femu_value_t merged;
  if (update_mask != NULL) {
    if (exists) {
      merged = cur.fields_map;
    } else {
      memset(&merged, 0, sizeof(merged));
      merged.kind = FEMU_VAL_MAP;
    }
    for (size_t i = 0U; i < update_mask->count; i++) {
      femu_slice_t segs[32];
      size_t scnt = split_field_path(update_mask->field_paths[i], segs);
      if (scnt == 0U) return FEMU_SVC_ERR_INVALID_ARGUMENT;
      for (size_t s = 0U; s < scnt; s++) {
        if (femu_firestore_validate_field_name(segs[s], false) != FEMU_PATH_OK) {
          return FEMU_SVC_ERR_INVALID_ARGUMENT;
        }
      }
      const femu_value_t *nv = lookup_field_path(fields_map, update_mask->field_paths[i]);
      if (!map_set_path(&merged, segs, scnt, nv, arena)) return FEMU_SVC_ERR_OOM;
    }
  } else {
    merged = *fields_map;
  }
  if (!validate_fields_map_write(&merged)) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }

  femu_i128_t commit_ns = next_firestore_commit_ns(svc, now);
  femu_timestamp_t ts = i128_to_ts(commit_ns);
  femu_fs_doc_t ndoc;
  ndoc.name = svc_arena_dup(arena, doc_name);
  if (doc_name.len > 0U && ndoc.name.ptr == NULL) {
    return FEMU_SVC_ERR_OOM;
  }
  ndoc.fields_map = merged;
  ndoc.create_time = exists ? cur.create_time : ts;
  ndoc.update_time = ts;

  /* Precondition governs method (`rules.rs:1402`) */
  femu_cel_method_t method = FEMU_CEL_METHOD_CREATE;
  if (precond != NULL && ((precond->has_exists && precond->exists) || precond->has_update_time)) {
    method = FEMU_CEL_METHOD_UPDATE;
  } else if ((precond == NULL || !precond->has_exists) && exists) {
    method = FEMU_CEL_METHOD_UPDATE;
  }

  femu_cow_btree_t staged_tree;
  femu_btree_fork_view(svc->firestore_store, &staged_tree);
  if (!save_stored_doc(&staged_tree, &ndoc, arena)) {
    femu_btree_destroy(&staged_tree);
    return FEMU_SVC_ERR_OOM;
  }

  femu_svc_err_t rerr = check_firestore_rules(svc,
                                              &vw,
                                              method,
                                              auth,
                                              bypass_rules,
                                              now,
                                              exists ? &cur.fields_map : NULL,
                                              true,
                                              &merged,
                                              false,
                                              0LL,
                                              false,
                                              0LL,
                                              &staged_tree,
                                              FEMU_CEL_DOC_READS_SINGLE,
                                              arena);
  if (rerr != FEMU_SVC_OK) {
    femu_btree_destroy(&staged_tree);
    return rerr;
  }

  femu_svc_err_t perr = check_precond(precond, exists, cur.update_time, true, false);
  if (perr != FEMU_SVC_OK) {
    femu_btree_destroy(&staged_tree);
    return perr;
  }

  femu_btree_adopt_fork(svc->firestore_store, &staged_tree);
  svc->last_commit_ns = commit_ns;
  svc->has_last_commit_ns = true;
  if (out_doc != NULL) *out_doc = ndoc;
  return FEMU_SVC_OK;
}

femu_svc_err_t femu_fs_delete_doc(femu_services_t *svc,
                                  femu_slice_t doc_name,
                                  const femu_fs_precond_t *precond,
                                  const femu_cel_auth_t *auth,
                                  bool bypass_rules,
                                  femu_i128_t now,
                                  femu_arena_t *arena) {
  femu_doc_path_view_t vw;
  if (femu_firestore_parse_document_path(doc_name, &vw) != FEMU_PATH_OK) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  bool exists = false;
  femu_fs_doc_t cur;
  if (!load_stored_doc(svc->firestore_store, doc_name, arena, &exists, &cur)) {
    return FEMU_SVC_ERR_OOM;
  }

  femu_i128_t commit_ns = next_firestore_commit_ns(svc, now);
  femu_cow_btree_t staged_tree;
  femu_btree_fork_view(svc->firestore_store, &staged_tree);
  if (exists && femu_btree_remove(&staged_tree, doc_name, NULL) != FEMU_STORE_OK) {
    femu_btree_destroy(&staged_tree);
    return FEMU_SVC_ERR_OOM;
  }

  femu_svc_err_t rerr = check_firestore_rules(svc,
                                              &vw,
                                              FEMU_CEL_METHOD_DELETE,
                                              auth,
                                              bypass_rules,
                                              now,
                                              exists ? &cur.fields_map : NULL,
                                              true,
                                              NULL,
                                              false,
                                              0LL,
                                              false,
                                              0LL,
                                              &staged_tree,
                                              FEMU_CEL_DOC_READS_SINGLE,
                                              arena);
  if (rerr != FEMU_SVC_OK) {
    femu_btree_destroy(&staged_tree);
    return rerr;
  }

  femu_svc_err_t perr = check_precond(precond, exists, cur.update_time, false, true);
  if (perr != FEMU_SVC_OK) {
    femu_btree_destroy(&staged_tree);
    return perr;
  }

  femu_btree_adopt_fork(svc->firestore_store, &staged_tree);
  svc->last_commit_ns = commit_ns;
  svc->has_last_commit_ns = true;
  return FEMU_SVC_OK;
}

/* --- `StructuredQuery` Evaluator (Memcomparable Order Keys + Composite Filters + Cursors) --- */

static uint8_t fs_val_type_rank(const femu_value_t *v) {
  switch (v->kind) {
    case FEMU_VAL_NULL:      return 1U;
    case FEMU_VAL_BOOL:      return 2U;
    case FEMU_VAL_INT64:
    case FEMU_VAL_DOUBLE:    return 3U;
    case FEMU_VAL_TIMESTAMP: return 4U;
    case FEMU_VAL_STRING:    return 5U;
    case FEMU_VAL_BYTES:     return 6U;
    case FEMU_VAL_REFERENCE: return 7U;
    case FEMU_VAL_GEOPOINT:  return 8U;
    case FEMU_VAL_ARRAY:     return 9U;
    case FEMU_VAL_VECTOR:    return 10U;
    case FEMU_VAL_MAP:       return 11U;
  }
  return 0U;
}

static bool fs_val_is_nan(const femu_value_t *v) {
  return v != NULL && v->kind == FEMU_VAL_DOUBLE && isnan(v->u.double_val);
}

static int fs_cmp_values_checked(const femu_value_t *a,
                                 const femu_value_t *b,
                                 femu_arena_t *arena,
                                 bool *io_oom) {
  femu_slice_t ka, kb;
  femu_codec_err_t ea = femu_encode_order_key(a, arena, &ka);
  if (ea != FEMU_CODEC_OK) {
    if (ea == FEMU_CODEC_ERR_OOM && io_oom != NULL) *io_oom = true;
    return 0;
  }
  femu_codec_err_t eb = femu_encode_order_key(b, arena, &kb);
  if (eb != FEMU_CODEC_OK) {
    if (eb == FEMU_CODEC_ERR_OOM && io_oom != NULL) *io_oom = true;
    return 0;
  }
  return femu_compare_order_keys(ka, kb);
}

static bool fs_values_query_eq_checked(const femu_value_t *a,
                                       const femu_value_t *b,
                                       femu_arena_t *arena,
                                       bool *io_oom) {
  if (fs_val_is_nan(a) || fs_val_is_nan(b)) return false;
  if (fs_val_type_rank(a) != fs_val_type_rank(b)) return false;
  int c = fs_cmp_values_checked(a, b, arena, io_oom);
  if (io_oom != NULL && *io_oom) return false;
  return c == 0;
}

static const femu_value_t *resolve_doc_field_or_name(const femu_fs_doc_t *doc,
                                                     femu_slice_t fp,
                                                     femu_value_t *name_tmp) {
  if (femu_slice_eq(fp, femu_slice_from_cstr("__name__"))) {
    memset(name_tmp, 0, sizeof(*name_tmp));
    name_tmp->kind = FEMU_VAL_REFERENCE;
    name_tmp->u.slice_val = doc->name;
    return name_tmp;
  }
  return lookup_field_path(&doc->fields_map, fp);
}

static bool eval_query_filter_checked(const femu_fs_doc_t *doc,
                                      const femu_query_filter_t *f,
                                      femu_arena_t *arena,
                                      bool *io_oom) {
  if (f == NULL) return true;
  if (io_oom != NULL && *io_oom) return false;
  switch (f->kind) {
    case FEMU_FILTER_AND:
      for (size_t i = 0U; i < f->sub_count; i++) {
        if (!eval_query_filter_checked(doc, &f->subfilters[i], arena, io_oom)) return false;
      }
      return true;
    case FEMU_FILTER_OR:
      for (size_t i = 0U; i < f->sub_count; i++) {
        bool m = eval_query_filter_checked(doc, &f->subfilters[i], arena, io_oom);
        if (io_oom != NULL && *io_oom) return false;
        if (m) return true;
      }
      return false;
    case FEMU_FILTER_UNARY: {
      femu_value_t ntmp;
      const femu_value_t *fv = resolve_doc_field_or_name(doc, f->field_path, &ntmp);
      if (fv == NULL) return false; /* Missing field matches NO unary filter in Firestore! */
      switch (f->uop) {
        case FEMU_UOP_IS_NAN:      return fs_val_is_nan(fv);
        case FEMU_UOP_IS_NULL:     return fv->kind == FEMU_VAL_NULL;
        case FEMU_UOP_IS_NOT_NAN:  return !fs_val_is_nan(fv) && fv->kind != FEMU_VAL_NULL;
        case FEMU_UOP_IS_NOT_NULL: return fv->kind != FEMU_VAL_NULL;
      }
      return false;
    }
    case FEMU_FILTER_FIELD: {
      femu_value_t ntmp;
      const femu_value_t *fv = resolve_doc_field_or_name(doc, f->field_path, &ntmp);
      if (fv == NULL) return false;
      switch (f->fop) {
        case FEMU_QOP_EQUAL:
          return fs_values_query_eq_checked(fv, &f->value, arena, io_oom);
        case FEMU_QOP_NOT_EQUAL: {
          /* `!=` matches existing fields not equal to `f->value` (note: `null != x` is false when `x != null`!) */
          if (f->value.kind != FEMU_VAL_NULL && fv->kind == FEMU_VAL_NULL) return false;
          if (fs_val_is_nan(&f->value)) return !fs_val_is_nan(fv) && fv->kind != FEMU_VAL_NULL;
          if (fs_val_is_nan(fv)) return true;
          if (fs_val_type_rank(fv) != fs_val_type_rank(&f->value)) return true;
          int c = fs_cmp_values_checked(fv, &f->value, arena, io_oom);
          if (io_oom != NULL && *io_oom) return false;
          return c != 0;
        }
        case FEMU_QOP_LESS_THAN:
        case FEMU_QOP_LESS_THAN_OR_EQUAL:
        case FEMU_QOP_GREATER_THAN:
        case FEMU_QOP_GREATER_THAN_OR_EQUAL: {
          if (fv->kind == FEMU_VAL_NULL || f->value.kind == FEMU_VAL_NULL ||
              fs_val_is_nan(fv) || fs_val_is_nan(&f->value)) {
            return false;
          }
          if (fs_val_type_rank(fv) != fs_val_type_rank(&f->value)) return false;
          int c = fs_cmp_values_checked(fv, &f->value, arena, io_oom);
          if (io_oom != NULL && *io_oom) return false;
          if (f->fop == FEMU_QOP_LESS_THAN) return c < 0;
          if (f->fop == FEMU_QOP_LESS_THAN_OR_EQUAL) return c <= 0;
          if (f->fop == FEMU_QOP_GREATER_THAN) return c > 0;
          return c >= 0;
        }
        case FEMU_QOP_ARRAY_CONTAINS: {
          if (fv->kind != FEMU_VAL_ARRAY) return false;
          for (size_t i = 0U; i < fv->u.array_val.count; i++) {
            bool m = fs_values_query_eq_checked(&fv->u.array_val.items[i], &f->value, arena, io_oom);
            if (io_oom != NULL && *io_oom) return false;
            if (m) return true;
          }
          return false;
        }
        case FEMU_QOP_IN: {
          if (f->value.kind != FEMU_VAL_ARRAY) return false;
          for (size_t i = 0U; i < f->value.u.array_val.count; i++) {
            bool m = fs_values_query_eq_checked(fv, &f->value.u.array_val.items[i], arena, io_oom);
            if (io_oom != NULL && *io_oom) return false;
            if (m) return true;
          }
          return false;
        }
        case FEMU_QOP_NOT_IN: {
          if (f->value.kind != FEMU_VAL_ARRAY || fv->kind == FEMU_VAL_NULL) return false;
          for (size_t i = 0U; i < f->value.u.array_val.count; i++) {
            bool m = fs_values_query_eq_checked(fv, &f->value.u.array_val.items[i], arena, io_oom);
            if (io_oom != NULL && *io_oom) return false;
            if (m) return false;
          }
          return true;
        }
        case FEMU_QOP_ARRAY_CONTAINS_ANY: {
          if (fv->kind != FEMU_VAL_ARRAY || f->value.kind != FEMU_VAL_ARRAY) return false;
          for (size_t i = 0U; i < fv->u.array_val.count; i++) {
            for (size_t j = 0U; j < f->value.u.array_val.count; j++) {
              bool m = fs_values_query_eq_checked(
                  &fv->u.array_val.items[i], &f->value.u.array_val.items[j], arena, io_oom);
              if (io_oom != NULL && *io_oom) return false;
              if (m) return true;
            }
          }
          return false;
        }
      }
    }
  }
  return false;
}

typedef struct {
  femu_fs_doc_t doc;
  femu_slice_t composite_sort_key;
} query_cand_t;

typedef struct {
  femu_arena_t *arena;
  femu_slice_t parent_rel;
  femu_slice_t collection_id;
  bool all_descendants;
  const femu_structured_query_t *q;
  const femu_query_order_t *eff_orders;
  size_t eff_order_count;
  query_cand_t *cands;
  size_t count;
  size_t cap;
  bool oom;
} query_scan_ctx_t;

static bool build_composite_order_key(const femu_query_order_t *orders,
                                      size_t order_cnt,
                                      const femu_fs_doc_t *doc,
                                      const femu_value_t *cursor_vals, /* non-NULL for cursor key */
                                      size_t cursor_cnt,
                                      femu_arena_t *arena,
                                      femu_slice_t *out_key,
                                      bool *out_oom) {
  if (out_oom != NULL) *out_oom = false;
  uint8_t sfast[256];
  size_t sfast_len = 0U;
  svc_buf_t b;
  bool use_heap = false;
  size_t n = doc != NULL ? order_cnt : cursor_cnt;
  for (size_t i = 0U; i < n; i++) {
    femu_value_t ntmp;
    const femu_value_t *v = NULL;
    if (doc != NULL) {
      v = resolve_doc_field_or_name(doc, orders[i].field_path, &ntmp);
      if (v == NULL) {
        if (use_heap) sbuf_free(&b);
        return false; /* Firestore `orderBy` excludes documents missing any ordered field! */
      }
    } else {
      v = &cursor_vals[i];
    }
    femu_slice_t fk;
    femu_codec_err_t cerr = femu_encode_order_key(v, arena, &fk);
    if (cerr != FEMU_CODEC_OK) {
      if (cerr == FEMU_CODEC_ERR_OOM && out_oom != NULL) *out_oom = true;
      if (use_heap) sbuf_free(&b);
      return false;
    }
    if (!use_heap && sfast_len + fk.len + 1U <= sizeof(sfast)) {
      if (!orders[i].descending) {
        memcpy(sfast + sfast_len, fk.ptr, fk.len);
        sfast_len += fk.len;
        sfast[sfast_len++] = 0x00U;
      } else {
        for (size_t k = 0U; k < fk.len; k++) {
          sfast[sfast_len++] = (uint8_t)~fk.ptr[k];
        }
        sfast[sfast_len++] = 0xFFU;
      }
    } else {
      if (!use_heap) {
        sbuf_init(&b, arena, sfast_len + fk.len + 64U);
        (void)sbuf_put(&b, sfast, sfast_len);
        use_heap = true;
      }
      if (!orders[i].descending) {
        if (!sbuf_put(&b, fk.ptr, fk.len) || !sbuf_put_byte(&b, 0x00U)) {
          if (out_oom != NULL) *out_oom = true;
          sbuf_free(&b);
          return false;
        }
      } else {
        for (size_t k = 0U; k < fk.len; k++) {
          if (!sbuf_put_byte(&b, (uint8_t)~fk.ptr[k])) {
            if (out_oom != NULL) *out_oom = true;
            sbuf_free(&b);
            return false;
          }
        }
        if (!sbuf_put_byte(&b, 0xFFU)) {
          if (out_oom != NULL) *out_oom = true;
          sbuf_free(&b);
          return false;
        }
      }
    }
  }
  if (!use_heap) {
    *out_key = svc_arena_dup(arena, femu_slice_from_bytes(sfast, sfast_len));
    if (sfast_len > 0U && out_key->ptr == NULL) {
      if (out_oom != NULL) *out_oom = true;
      return false;
    }
    return true;
  }
  if (!sbuf_finish_arena(&b, out_key)) {
    if (out_oom != NULL) *out_oom = true;
    return false;
  }
  return true;
}

static bool doc_matches_collection_scope(const femu_doc_path_view_t *vw,
                                         femu_slice_t parent_rel,
                                         femu_slice_t collection_id,
                                         bool all_descendants) {
  femu_slice_t rel = vw->relative_path;
  if (parent_rel.len > 0U) {
    if (rel.len <= parent_rel.len + 1U ||
        memcmp(rel.ptr, parent_rel.ptr, parent_rel.len) != 0 ||
        rel.ptr[parent_rel.len] != '/') {
      return false;
    }
    rel = femu_slice_from_bytes(rel.ptr + parent_rel.len + 1U, rel.len - parent_rel.len - 1U);
  }
  /* Find last `/` in `rel`: segment immediately before docId is the document's collectionId */
  ssize_t last_slash = -1;
  ssize_t prev_slash = -1;
  for (size_t i = 0U; i < rel.len; i++) {
    if (rel.ptr[i] == '/') {
      prev_slash = last_slash;
      last_slash = (ssize_t)i;
    }
  }
  if (last_slash <= 0) return false;
  if (!all_descendants && prev_slash >= 0) {
    return false; /* Subcollection deeper than direct child */
  }
  size_t col_st = prev_slash >= 0 ? (size_t)(prev_slash + 1) : 0U;
  femu_slice_t col = femu_slice_from_bytes(rel.ptr + col_st, (size_t)last_slash - col_st);
  return collection_id.len == 0U || femu_slice_eq(col, collection_id);
}

static bool query_scan_visit_cb(femu_slice_t key, femu_slice_t val, void *user_ctx) {
  query_scan_ctx_t *ctx = (query_scan_ctx_t *)user_ctx;
  femu_doc_path_view_t vw;
  if (femu_firestore_parse_document_path(key, &vw) != FEMU_PATH_OK) return true;
  if (!doc_matches_collection_scope(
          &vw, ctx->parent_rel, ctx->collection_id, ctx->all_descendants)) {
    return true;
  }

  femu_fs_doc_t doc;
  bool step_oom = false;
  if (!decode_stored_doc_bytes_ex(key, val, ctx->arena, &doc, &step_oom)) {
    if (step_oom) {
      ctx->oom = true;
      return false;
    }
    return true;
  }

  bool matched = eval_query_filter_checked(&doc, ctx->q->where, ctx->arena, &step_oom);
  if (step_oom) {
    ctx->oom = true;
    return false;
  }
  if (!matched) {
    return true;
  }

  femu_slice_t skey;
  if (!build_composite_order_key(
          ctx->eff_orders, ctx->eff_order_count, &doc, NULL, 0U, ctx->arena, &skey, &step_oom)) {
    if (step_oom) {
      ctx->oom = true;
      return false;
    }
    return true; /* Missing ordered field -> excluded */
  }

  if (ctx->count >= ctx->cap) {
    size_t ncap = ctx->cap == 0U ? 32U : ctx->cap * 2U;
    query_cand_t *nc = (query_cand_t *)realloc(ctx->cands, ncap * sizeof(query_cand_t));
    if (nc == NULL) {
      ctx->oom = true;
      return false;
    }
    ctx->cands = nc;
    ctx->cap = ncap;
  }
  ctx->cands[ctx->count].doc = doc;
  ctx->cands[ctx->count].composite_sort_key = skey;
  ctx->count++;
  return true;
}

static int cmp_query_cand(const void *a, const void *b) {
  const query_cand_t *ca = (const query_cand_t *)a;
  const query_cand_t *cb = (const query_cand_t *)b;
  return femu_slice_cmp(ca->composite_sort_key, cb->composite_sort_key);
}

static bool cursor_allows_key(femu_slice_t doc_skey,
                              femu_slice_t cur_skey,
                              bool is_start,
                              bool before) {
  /* `cur_skey` may be a prefix of `doc_skey` when cursor specifies fewer columns than `eff_orders` */
  size_t pfx = cur_skey.len <= doc_skey.len ? cur_skey.len : doc_skey.len;
  int c = pfx > 0U ? memcmp(doc_skey.ptr, cur_skey.ptr, pfx) : 0;
  if (is_start) {
    /* `startAt(before=true)` => `doc >= cur`; `startAt(before=false)` (`startAfter`) => `doc > cur` */
    return before ? (c >= 0) : (c > 0);
  }
  /* `endAt(before=true)` (`endBefore`) => `doc < cur`; `endAt(before=false)` (`endAt`) => `doc <= cur` */
  return before ? (c < 0) : (c <= 0);
}

/* Returns `true` iff `v` is an `Int64` or `Double` that shares an identical Firestore canonical
 * order key with a value of the opposite numeric type (`Int(1)` <-> `Float(1.0)`), populating
 * both runtime CEL representations so `list` authorization verifies ALL reachable types! */
static bool fs_number_cross_type_twin(const femu_value_t *v,
                                      femu_arena_t *arena,
                                      femu_cel_val_t *out_primary,
                                      femu_cel_val_t *out_twin,
                                      bool *io_oom) {
  memset(out_primary, 0, sizeof(*out_primary));
  memset(out_twin, 0, sizeof(*out_twin));
  if (v->kind == FEMU_VAL_INT64) {
    out_primary->kind = FEMU_CEL_VAL_INT;
    out_primary->u.int_v = v->u.int64_val;
    femu_value_t dv = {.kind = FEMU_VAL_DOUBLE, .u.double_val = (double)v->u.int64_val};
    femu_slice_t k1, k2;
    femu_codec_err_t e1 = femu_encode_order_key(v, arena, &k1);
    femu_codec_err_t e2 = (e1 == FEMU_CODEC_OK) ? femu_encode_order_key(&dv, arena, &k2) : e1;
    if (e1 == FEMU_CODEC_ERR_OOM || e2 == FEMU_CODEC_ERR_OOM) {
      if (io_oom != NULL) *io_oom = true;
      return false;
    }
    if (e1 == FEMU_CODEC_OK && e2 == FEMU_CODEC_OK && femu_slice_eq(k1, k2)) {
      out_twin->kind = FEMU_CEL_VAL_FLOAT;
      out_twin->u.float_v = dv.u.double_val;
      return true;
    }
    return false;
  }
  if (v->kind == FEMU_VAL_DOUBLE) {
    double d = v->u.double_val;
    out_primary->kind = FEMU_CEL_VAL_FLOAT;
    out_primary->u.float_v = d;
    if (isfinite(d) && trunc(d) == d &&
        d >= -9223372036854775808.0 && d < 9223372036854775808.0) {
      femu_value_t iv = {.kind = FEMU_VAL_INT64, .u.int64_val = (int64_t)d};
      femu_slice_t k1, k2;
      femu_codec_err_t e1 = femu_encode_order_key(v, arena, &k1);
      femu_codec_err_t e2 = (e1 == FEMU_CODEC_OK) ? femu_encode_order_key(&iv, arena, &k2) : e1;
      if (e1 == FEMU_CODEC_ERR_OOM || e2 == FEMU_CODEC_ERR_OOM) {
        if (io_oom != NULL) *io_oom = true;
        return false;
      }
      if (e1 == FEMU_CODEC_OK && e2 == FEMU_CODEC_OK && femu_slice_eq(k1, k2)) {
        out_twin->kind = FEMU_CEL_VAL_INT;
        out_twin->u.int_v = iv.u.int64_val;
        return true;
      }
    }
    return false;
  }
  return false;
}

static bool fs_composite_has_ambiguous_number(const femu_value_t *v, femu_arena_t *arena, bool *io_oom) {
  femu_cel_val_t p, t;
  if (v->kind == FEMU_VAL_INT64 || v->kind == FEMU_VAL_DOUBLE) {
    return fs_number_cross_type_twin(v, arena, &p, &t, io_oom);
  }
  if (v->kind == FEMU_VAL_ARRAY) {
    for (size_t i = 0U; i < v->u.array_val.count; i++) {
      if (fs_composite_has_ambiguous_number(&v->u.array_val.items[i], arena, io_oom)) return true;
      if (io_oom != NULL && *io_oom) return false;
    }
    return false;
  }
  if (v->kind == FEMU_VAL_MAP) {
    for (size_t i = 0U; i < v->u.map_val.count; i++) {
      if (fs_composite_has_ambiguous_number(v->u.map_val.entries[i].value, arena, io_oom)) return true;
      if (io_oom != NULL && *io_oom) return false;
    }
    return false;
  }
  return false;
}

typedef struct {
  femu_cel_kv_t kvs[32];
  femu_cel_val_t vals[32];
  femu_value_t raw_vals[32];
  bool conflicted[32];
  size_t count;
  size_t ambig_slots[4];
  femu_cel_val_t ambig_alt0[4];
  femu_cel_val_t ambig_alt1[4];
  size_t ambig_count;
  femu_slice_t exact_name;
  bool exact_name_conflict;
  bool oom;
} query_eq_plan_t;

/* Collect top-level `field == value` constraints (and optional `__name__ == <doc_path>`) from a query branch */
static void collect_query_eq_constraints(const femu_query_filter_t *f,
                                         femu_arena_t *arena,
                                         query_eq_plan_t *plan) {
  if (f == NULL || plan->oom) return;
  if (f->kind == FEMU_FILTER_AND) {
    for (size_t i = 0U; i < f->sub_count; i++) {
      collect_query_eq_constraints(&f->subfilters[i], arena, plan);
      if (plan->oom) return;
    }
    return;
  }
  if (f->kind == FEMU_FILTER_FIELD && f->fop == FEMU_QOP_EQUAL) {
    if (femu_slice_eq(f->field_path, femu_slice_from_cstr("__name__"))) {
      if ((f->value.kind == FEMU_VAL_REFERENCE || f->value.kind == FEMU_VAL_STRING) &&
          f->value.u.slice_val.len > 0U) {
        if (plan->exact_name.len > 0U && !femu_slice_eq(plan->exact_name, f->value.u.slice_val)) {
          plan->exact_name_conflict = true;
        } else {
          plan->exact_name = f->value.u.slice_val;
        }
      }
      return;
    }
    /* Only top-level single-segment field equalities are placed directly in `PartialMap` */
    for (size_t i = 0U; i < f->field_path.len; i++) {
      if (f->field_path.ptr[i] == '.') return;
    }
    for (size_t i = 0U; i < plan->count; i++) {
      if (femu_slice_eq(plan->kvs[i].key, f->field_path)) {
        if (!plan->conflicted[i]) {
          bool eq = fs_values_query_eq_checked(&plan->raw_vals[i], &f->value, arena, &plan->oom);
          if (plan->oom) return;
          if (!eq) {
            plan->conflicted[i] = true;
            plan->vals[i].kind = FEMU_CEL_VAL_SOFT_ERR;
          }
        }
        return;
      }
    }
    if (plan->count >= 32U) return;

    femu_cel_val_t alt0, alt1;
    size_t idx = plan->count;
    if ((f->value.kind == FEMU_VAL_ARRAY || f->value.kind == FEMU_VAL_MAP) &&
        fs_composite_has_ambiguous_number(&f->value, arena, &plan->oom)) {
      memset(&plan->vals[idx], 0, sizeof(plan->vals[idx]));
      plan->vals[idx].kind = FEMU_CEL_VAL_SOFT_ERR;
    } else if (plan->oom) {
      return;
    } else if (fs_number_cross_type_twin(&f->value, arena, &alt0, &alt1, &plan->oom)) {
      if (plan->ambig_count < 4U) {
        size_t a = plan->ambig_count++;
        plan->ambig_slots[a] = idx;
        plan->ambig_alt0[a] = alt0;
        plan->ambig_alt1[a] = alt1;
        plan->vals[idx] = alt0;
      } else {
        memset(&plan->vals[idx], 0, sizeof(plan->vals[idx]));
        plan->vals[idx].kind = FEMU_CEL_VAL_SOFT_ERR;
      }
    } else if (plan->oom) {
      return;
    } else {
      if (!femu_cel_val_from_firestore(&f->value, arena, &plan->vals[idx])) {
        plan->oom = true;
        return;
      }
    }
    plan->raw_vals[idx] = f->value;
    plan->kvs[idx].key = f->field_path;
    plan->kvs[idx].val = &plan->vals[idx];
    plan->count++;
  }
}

/* Authorize a `list` query purely from its scope + `where` constraints (`rules.rs:1278`),
 * independent of stored documents, `offset`, or `limit`, universally checking both `Int` and
 * `Float` representations for any cross-numerically ambiguous `EQUAL` literal! */
static femu_svc_err_t authorize_query_from_constraints(femu_services_t *svc,
                                                       femu_slice_t project_id,
                                                       femu_slice_t database_id,
                                                       const femu_structured_query_t *query,
                                                       const femu_cel_auth_t *auth,
                                                       bool bypass_rules,
                                                       femu_i128_t now,
                                                       femu_arena_t *arena) {
  if (bypass_rules || svc->active_rules == NULL) {
    return FEMU_SVC_OK;
  }

  const femu_query_filter_t *branches[32];
  size_t bcnt = 0U;
  if (query->where != NULL && query->where->kind == FEMU_FILTER_OR && query->where->sub_count > 0U) {
    if (query->where->sub_count > 32U) return FEMU_SVC_ERR_INVALID_ARGUMENT;
    for (size_t i = 0U; i < query->where->sub_count; i++) {
      branches[bcnt++] = &query->where->subfilters[i];
    }
  } else {
    branches[bcnt++] = query->where; /* May be NULL (unconstrained collection scan) */
  }

  svc_read_budget_t q_budget;
  memset(&q_budget, 0, sizeof(q_budget));

  for (size_t b = 0U; b < bcnt; b++) {
    query_eq_plan_t plan;
    memset(&plan, 0, sizeof(plan));
    collect_query_eq_constraints(branches[b], arena, &plan);
    if (plan.oom) return FEMU_SVC_ERR_OOM;

    if (plan.exact_name.len > 0U && !plan.exact_name_conflict) {
      femu_doc_path_view_t vw;
      if (femu_firestore_parse_document_path(plan.exact_name, &vw) != FEMU_PATH_OK) {
        return FEMU_SVC_ERR_PERMISSION_DENIED;
      }
      femu_fs_doc_t ex_doc;
      bool exists = false;
      if (!load_stored_doc(svc->firestore_store, plan.exact_name, arena, &exists, &ex_doc)) {
        return FEMU_SVC_ERR_OOM;
      }
      femu_svc_err_t rerr = check_firestore_rules_ex(svc,
                                                     &vw,
                                                     FEMU_CEL_METHOD_LIST,
                                                     auth,
                                                     false,
                                                     now,
                                                     exists ? &ex_doc.fields_map : NULL,
                                                     false,
                                                     NULL,
                                                     query->has_limit,
                                                     (int64_t)query->limit,
                                                     query->offset > 0U,
                                                     (int64_t)query->offset,
                                                     NULL,
                                                     FEMU_CEL_DOC_READS_SINGLE,
                                                     &q_budget,
                                                     true, /* `rules.rs:1477`: missing doc + `resource` read -> deny */
                                                     arena);
      if (rerr != FEMU_SVC_OK) return rerr;
      continue;
    }

    /* Abstract path segments: `["databases", db, "documents", parent..., (ABSTRACT_PREFIX?), (col?), ABSTRACT_SEGMENT]` */
    femu_slice_t segs[FEMU_CEL_MAX_PATH_SEGS];
    size_t scnt = 0U;
    segs[scnt++] = femu_slice_from_cstr("databases");
    segs[scnt++] = database_id;
    segs[scnt++] = femu_slice_from_cstr("documents");
    size_t p = 0U;
    while (p < query->parent_doc.len) {
      if (scnt + 4U > FEMU_CEL_MAX_PATH_SEGS) {
        return FEMU_SVC_ERR_INVALID_ARGUMENT;
      }
      size_t st = p;
      while (p < query->parent_doc.len && query->parent_doc.ptr[p] != '/') p++;
      if (p > st) segs[scnt++] = femu_slice_from_bytes(query->parent_doc.ptr + st, p - st);
      if (p < query->parent_doc.len && query->parent_doc.ptr[p] == '/') p++;
    }
    if (query->all_descendants) {
      segs[scnt++] = femu_slice_from_cstr(FEMU_CEL_ABSTRACT_PREFIX);
    }
    if (query->collection_id.len > 0U) {
      segs[scnt++] = query->collection_id;
    }
    segs[scnt++] = femu_slice_from_cstr(FEMU_CEL_ABSTRACT_SEGMENT);

    /* Abstract `resource` = `{"data": PartialMap(plan.kvs), "id": SoftErr, "__name__": SoftErr}` */
    femu_cel_val_t data_pmap;
    memset(&data_pmap, 0, sizeof(data_pmap));
    data_pmap.kind = FEMU_CEL_VAL_PARTIAL_MAP;
    data_pmap.u.map_v.entries = plan.count > 0U ? plan.kvs : NULL;
    data_pmap.u.map_v.count = plan.count;

    femu_cel_val_t unk_val = {.kind = FEMU_CEL_VAL_SOFT_ERR};
    femu_cel_kv_t res_ents[3] = {
        {femu_slice_from_cstr("data"), &data_pmap},
        {femu_slice_from_cstr("id"), &unk_val},
        {femu_slice_from_cstr("__name__"), &unk_val}};
    femu_cel_val_t abs_res;
    memset(&abs_res, 0, sizeof(abs_res));
    abs_res.kind = FEMU_CEL_VAL_MAP;
    abs_res.u.map_v.entries = res_ents;
    abs_res.u.map_v.count = 3U;

    uint32_t combos = 1U << (uint32_t)plan.ambig_count;
    for (uint32_t mask = 0U; mask < combos; mask++) {
      for (size_t a = 0U; a < plan.ambig_count; a++) {
        size_t slot = plan.ambig_slots[a];
        if (!plan.conflicted[slot]) {
          plan.vals[slot] = ((mask & (1U << (uint32_t)a)) != 0U) ? plan.ambig_alt1[a] : plan.ambig_alt0[a];
        }
      }

      svc_rules_lookup_ctx_t lctx = {svc, project_id, NULL, &q_budget};
      femu_cel_eval_req_t ereq;
      memset(&ereq, 0, sizeof(ereq));
      ereq.service = FEMU_CEL_SERVICE_FIRESTORE;
      ereq.method = FEMU_CEL_METHOD_LIST;
      ereq.path_segs = segs;
      ereq.path_seg_count = scnt;
      ereq.request_time = now;
      if (auth != NULL) ereq.auth = *auth;
      ereq.has_existing_resource = true;
      ereq.existing_resource = &abs_res;
      ereq.include_request_resource = false;
      ereq.has_query_limit = query->has_limit;
      ereq.query_limit = (int64_t)query->limit;
      ereq.has_query_offset = query->offset > 0U;
      ereq.query_offset = (int64_t)query->offset;
      ereq.abstract_path = true;
      ereq.max_doc_reads = FEMU_CEL_DOC_READS_SINGLE;
      ereq.doc_lookup = svc_doc_lookup_cb;
      ereq.doc_lookup_ctx = &lctx;

      femu_cel_eval_res_t eres;
      if (femu_cel_evaluate(svc->active_rules, &ereq, arena, &eres) != FEMU_CEL_OK) {
        return FEMU_SVC_ERR_OOM;
      }
      if (q_budget.exceeded || eres.decision != FEMU_CEL_DECISION_ALLOW) {
        return FEMU_SVC_ERR_PERMISSION_DENIED;
      }
    }
  }
  return FEMU_SVC_OK;
}

static int cmp_field_path_canonical(femu_slice_t a, femu_slice_t b) {
  femu_slice_t sa[32], sb[32];
  size_t na = split_field_path(a, sa);
  size_t nb = split_field_path(b, sb);
  size_t mn = na < nb ? na : nb;
  for (size_t i = 0U; i < mn; i++) {
    int c = femu_slice_cmp(sa[i], sb[i]);
    if (c != 0) return c;
  }
  if (na < nb) return -1;
  if (na > nb) return 1;
  return 0;
}

static int cmp_field_path_qsort(const void *a, const void *b) {
  return cmp_field_path_canonical(*(const femu_slice_t *)a, *(const femu_slice_t *)b);
}

static void collect_inequality_fields(const femu_query_filter_t *f,
                                      femu_slice_t out_fps[32],
                                      size_t *io_cnt) {
  if (f == NULL || *io_cnt >= 32U) return;
  if (f->kind == FEMU_FILTER_AND || f->kind == FEMU_FILTER_OR) {
    for (size_t i = 0U; i < f->sub_count; i++) {
      collect_inequality_fields(&f->subfilters[i], out_fps, io_cnt);
    }
    return;
  }
  bool is_ineq = false;
  if (f->kind == FEMU_FILTER_FIELD) {
    is_ineq = (f->fop == FEMU_QOP_LESS_THAN ||
               f->fop == FEMU_QOP_LESS_THAN_OR_EQUAL ||
               f->fop == FEMU_QOP_GREATER_THAN ||
               f->fop == FEMU_QOP_GREATER_THAN_OR_EQUAL ||
               f->fop == FEMU_QOP_NOT_EQUAL ||
               f->fop == FEMU_QOP_NOT_IN);
  } else if (f->kind == FEMU_FILTER_UNARY) {
    is_ineq = (f->uop == FEMU_UOP_IS_NOT_NULL || f->uop == FEMU_UOP_IS_NOT_NAN);
  }
  if (!is_ineq || f->field_path.len == 0U) return;
  for (size_t i = 0U; i < *io_cnt; i++) {
    if (cmp_field_path_canonical(out_fps[i], f->field_path) == 0) return;
  }
  out_fps[(*io_cnt)++] = f->field_path;
}

femu_svc_err_t femu_fs_run_query(femu_services_t *svc,
                                 femu_slice_t project_id,
                                 femu_slice_t database_id,
                                 const femu_structured_query_t *query,
                                 const femu_cel_auth_t *auth,
                                 bool bypass_rules,
                                 femu_i128_t now,
                                 femu_arena_t *arena,
                                 femu_fs_doc_t **out_docs,
                                 size_t *out_count) {
  if (svc == NULL || query == NULL || arena == NULL || out_docs == NULL || out_count == NULL) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  *out_docs = NULL;
  *out_count = 0U;

  /* Build effective `orderBy` (`query.rs:782`):
   * 1. Explicit `query->order_by` clauses.
   * 2. Implicit distinct inequality fields (`<, <=, >, >=, !=, NOT_IN, IS_NOT_NULL, IS_NOT_NAN`)
   *    in canonical `FieldPath` order (excluding `__name__`), inheriting `last_desc`.
   * 3. Trailing `__name__` tiebreaker inheriting `last_desc` if not already present. */
  femu_query_order_t eff_orders[66];
  size_t eff_cnt = 0U;
  bool has_name_order = false;
  for (size_t i = 0U; i < query->order_count && eff_cnt < 32U; i++) {
    eff_orders[eff_cnt++] = query->order_by[i];
    if (femu_slice_eq(query->order_by[i].field_path, femu_slice_from_cstr("__name__"))) {
      has_name_order = true;
    }
  }
  bool last_desc = (eff_cnt > 0U) ? eff_orders[eff_cnt - 1U].descending : false;

  femu_slice_t ineq_fps[32];
  size_t ineq_cnt = 0U;
  collect_inequality_fields(query->where, ineq_fps, &ineq_cnt);
  if (ineq_cnt > 1U) {
    qsort(ineq_fps, ineq_cnt, sizeof(femu_slice_t), cmp_field_path_qsort);
  }
  for (size_t i = 0U; i < ineq_cnt && eff_cnt < 64U; i++) {
    if (femu_slice_eq(ineq_fps[i], femu_slice_from_cstr("__name__"))) continue;
    bool already = false;
    for (size_t k = 0U; k < query->order_count; k++) {
      if (cmp_field_path_canonical(query->order_by[k].field_path, ineq_fps[i]) == 0) {
        already = true;
        break;
      }
    }
    if (!already) {
      eff_orders[eff_cnt].field_path = ineq_fps[i];
      eff_orders[eff_cnt].descending = last_desc;
      eff_cnt++;
    }
  }

  if (!has_name_order) {
    eff_orders[eff_cnt].field_path = femu_slice_from_cstr("__name__");
    eff_orders[eff_cnt].descending = last_desc;
    eff_cnt++;
  }

  if ((query->start_at.present && query->start_at.value_count > eff_cnt) ||
      (query->end_at.present && query->end_at.value_count > eff_cnt)) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }

  /* Authorize `list` from query constraints first (`rules.rs:1278`), independent of stored data or `offset`/`limit`! */
  femu_svc_err_t qauth_err = authorize_query_from_constraints(
      svc, project_id, database_id, query, auth, bypass_rules, now, arena);
  if (qauth_err != FEMU_SVC_OK) {
    return qauth_err;
  }

  /* Tight B+Tree prefix scan bounds over `"projects/{p}/databases/{db}/documents/..."` */
  char pfx[512];
  char pfx_hi[512];
  int n = 0;
  if (!query->all_descendants && query->collection_id.len > 0U) {
    if (query->parent_doc.len > 0U) {
      n = snprintf(pfx,
                   sizeof(pfx),
                   "projects/%.*s/databases/%.*s/documents/%.*s/%.*s/",
                   (int)project_id.len,
                   (const char *)project_id.ptr,
                   (int)database_id.len,
                   (const char *)database_id.ptr,
                   (int)query->parent_doc.len,
                   (const char *)query->parent_doc.ptr,
                   (int)query->collection_id.len,
                   (const char *)query->collection_id.ptr);
    } else {
      n = snprintf(pfx,
                   sizeof(pfx),
                   "projects/%.*s/databases/%.*s/documents/%.*s/",
                   (int)project_id.len,
                   (const char *)project_id.ptr,
                   (int)database_id.len,
                   (const char *)database_id.ptr,
                   (int)query->collection_id.len,
                   (const char *)query->collection_id.ptr);
    }
  } else {
    n = snprintf(pfx,
                 sizeof(pfx),
                 "projects/%.*s/databases/%.*s/documents/",
                 (int)project_id.len,
                 (const char *)project_id.ptr,
                 (int)database_id.len,
                 (const char *)database_id.ptr);
  }
  if (n <= 0 || (size_t)n >= sizeof(pfx)) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  memcpy(pfx_hi, pfx, (size_t)n + 1U);
  pfx_hi[n - 1] = '0'; /* `'/' + 1` */

  query_scan_ctx_t sctx;
  memset(&sctx, 0, sizeof(sctx));
  sctx.arena = arena;
  sctx.parent_rel = query->parent_doc;
  sctx.collection_id = query->collection_id;
  sctx.all_descendants = query->all_descendants;
  sctx.q = query;
  sctx.eff_orders = eff_orders;
  sctx.eff_order_count = eff_cnt;

  femu_range_bound_t lo = {FEMU_BOUND_INCLUDED, femu_slice_from_bytes((const uint8_t *)pfx, (size_t)n)};
  femu_range_bound_t hi = {FEMU_BOUND_EXCLUDED, femu_slice_from_bytes((const uint8_t *)pfx_hi, (size_t)n)};
  (void)femu_btree_range_scan(svc->firestore_store, lo, hi, false, 0U, 0U, query_scan_visit_cb, &sctx);
  if (sctx.oom) {
    free(sctx.cands);
    return FEMU_SVC_ERR_OOM;
  }

  if (sctx.count > 1U) {
    qsort(sctx.cands, sctx.count, sizeof(query_cand_t), cmp_query_cand);
  }

  femu_slice_t start_key = femu_slice_from_bytes(NULL, 0U);
  femu_slice_t end_key = femu_slice_from_bytes(NULL, 0U);
  if (query->start_at.present) {
    bool cur_oom = false;
    if (!build_composite_order_key(eff_orders,
                                   eff_cnt,
                                   NULL,
                                   query->start_at.values,
                                   query->start_at.value_count,
                                   arena,
                                   &start_key,
                                   &cur_oom)) {
      free(sctx.cands);
      return cur_oom ? FEMU_SVC_ERR_OOM : FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
  }
  if (query->end_at.present) {
    bool cur_oom = false;
    if (!build_composite_order_key(eff_orders,
                                   eff_cnt,
                                   NULL,
                                   query->end_at.values,
                                   query->end_at.value_count,
                                   arena,
                                   &end_key,
                                   &cur_oom)) {
      free(sctx.cands);
      return cur_oom ? FEMU_SVC_ERR_OOM : FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
  }

  femu_fs_doc_t *res_arr = NULL;
  if (sctx.count > 0U) {
    res_arr = (femu_fs_doc_t *)femu_arena_alloc(arena, sctx.count * sizeof(femu_fs_doc_t));
    if (res_arr == NULL) {
      free(sctx.cands);
      return FEMU_SVC_ERR_OOM;
    }
  }

  size_t skipped = 0U;
  size_t emitted = 0U;
  for (size_t i = 0U; i < sctx.count; i++) {
    if (query->start_at.present &&
        !cursor_allows_key(sctx.cands[i].composite_sort_key, start_key, true, query->start_at.before)) {
      continue;
    }
    if (query->end_at.present &&
        !cursor_allows_key(sctx.cands[i].composite_sort_key, end_key, false, query->end_at.before)) {
      continue;
    }
    if (skipped < query->offset) {
      skipped++;
      continue;
    }
    if (query->has_limit && emitted >= query->limit) {
      break;
    }

    femu_fs_doc_t proj = sctx.cands[i].doc;
    if (query->select_mask.count > 0U) {
      if (!apply_projection_mask(&sctx.cands[i].doc.fields_map, &query->select_mask, arena, &proj.fields_map)) {
        free(sctx.cands);
        return FEMU_SVC_ERR_OOM;
      }
    }
    res_arr[emitted++] = proj;
  }

  free(sctx.cands);
  *out_docs = res_arr;
  *out_count = emitted;
  return FEMU_SVC_OK;
}

/* --- Auth Service (Identity Toolkit REST + Secure Token JWT) --- */

bool femu_auth_extract_bearer(const femu_services_t *svc,
                              femu_slice_t auth_header,
                              femu_i128_t now,
                              femu_arena_t *arena,
                              femu_cel_auth_t *out_auth,
                              bool *out_is_admin_bypass) {
  memset(out_auth, 0, sizeof(*out_auth));
  if (out_is_admin_bypass != NULL) *out_is_admin_bypass = false;
  if (auth_header.len == 0U) return true;
  if (auth_header.len < 8U || memcmp(auth_header.ptr, "Bearer ", 7U) != 0) {
    return false;
  }
  femu_slice_t tok = femu_slice_from_bytes(auth_header.ptr + 7U, auth_header.len - 7U);
  if (femu_slice_eq(tok, femu_slice_from_cstr("owner"))) {
    if (out_is_admin_bypass != NULL) *out_is_admin_bypass = true;
    return true;
  }

  femu_jwt_verified_t jv;
  if (femu_jwt_decode_and_verify(tok, svc->jwt_secret, svc->allow_unsigned_tokens, arena, &jv) !=
      FEMU_CRYPTO_OK) {
    return false;
  }
  int64_t now_secs = i128_to_ts(now).seconds;
  const femu_json_val_t *jexp = femu_json_object_get(&jv.payload, femu_slice_from_cstr("exp"));
  if (jexp != NULL && jexp->kind == FEMU_JSON_INT64 && now_secs >= jexp->u.int64_val) {
    return false; /* Expired JWT */
  }
  const femu_json_val_t *jsub = femu_json_object_get(&jv.payload, femu_slice_from_cstr("sub"));
  if (jsub == NULL) jsub = femu_json_object_get(&jv.payload, femu_slice_from_cstr("user_id"));
  if (jsub == NULL || jsub->kind != FEMU_JSON_STRING || jsub->u.str_val.len == 0U) {
    return false;
  }

  /* Convert JWT payload JSON object into `femu_cel_val_t` Map for `request.auth.token` */
  femu_value_t fv_tok;
  femu_cel_val_t *cel_tok = (femu_cel_val_t *)femu_arena_alloc(arena, sizeof(femu_cel_val_t));
  if (cel_tok == NULL || !plain_json_to_fs_value(&jv.payload, arena, &fv_tok) ||
      !femu_cel_val_from_firestore(&fv_tok, arena, cel_tok)) {
    return false;
  }

  out_auth->present = true;
  out_auth->uid = svc_arena_dup(arena, jsub->u.str_val);
  out_auth->token_map = cel_tok;
  return true;
}

static bool issue_auth_tokens(const femu_services_t *svc,
                              femu_slice_t project_id,
                              femu_slice_t uid,
                              femu_slice_t email,
                              const femu_json_val_t *custom_claims,
                              femu_i128_t now,
                              femu_arena_t *arena,
                              femu_slice_t *out_id_tok,
                              femu_slice_t *out_refresh_tok) {
  int64_t iat = i128_to_ts(now).seconds;
  int64_t exp = iat + 3600LL;
  svc_buf_t pb;
  sbuf_init(&pb, arena, 256U);
  if (!sbuf_puts(&pb, "{\"sub\":") || !sbuf_put_json_str(&pb, uid) ||
      !sbuf_puts(&pb, ",\"user_id\":") || !sbuf_put_json_str(&pb, uid) ||
      !sbuf_puts(&pb, ",\"aud\":") || !sbuf_put_json_str(&pb, project_id)) {
    sbuf_free(&pb);
    return false;
  }
  if (email.len > 0U) {
    if (!sbuf_puts(&pb, ",\"email\":") || !sbuf_put_json_str(&pb, email)) {
      sbuf_free(&pb);
      return false;
    }
  }
  char tbuf[96];
  int tn = snprintf(tbuf, sizeof(tbuf), ",\"iat\":%" PRId64 ",\"exp\":%" PRId64, iat, exp);
  if (!sbuf_put(&pb, tbuf, (size_t)tn)) {
    sbuf_free(&pb);
    return false;
  }
  if (custom_claims != NULL && custom_claims->kind == FEMU_JSON_OBJECT) {
    for (size_t i = 0U; i < custom_claims->u.object_val.count; i++) {
      femu_slice_t ck = custom_claims->u.object_val.members[i].key;
      if (femu_slice_eq(ck, femu_slice_from_cstr("sub")) ||
          femu_slice_eq(ck, femu_slice_from_cstr("user_id")) ||
          femu_slice_eq(ck, femu_slice_from_cstr("iat")) ||
          femu_slice_eq(ck, femu_slice_from_cstr("exp"))) {
        continue;
      }
      femu_slice_t cv_json;
      if (femu_json_write(custom_claims->u.object_val.members[i].value, arena, &cv_json) != FEMU_JSON_OK) {
        sbuf_free(&pb);
        return false;
      }
      if (!sbuf_put_byte(&pb, ',') || !sbuf_put_json_str(&pb, ck) ||
          !sbuf_put_byte(&pb, ':') || !sbuf_put(&pb, cv_json.ptr, cv_json.len)) {
        sbuf_free(&pb);
        return false;
      }
    }
  }
  if (!sbuf_put_byte(&pb, '}')) {
    sbuf_free(&pb);
    return false;
  }

  femu_slice_t payload_json;
  if (!sbuf_finish_arena(&pb, &payload_json)) return false;
  if (femu_jwt_encode_hs256(payload_json, svc->jwt_secret, arena, out_id_tok) != FEMU_CRYPTO_OK) {
    return false;
  }

  /* Refresh token = `"rt." + base64url(uid) + "." + hex(hmac(secret, uid))` */
  uint8_t mac[32];
  femu_hmac_sha256(svc->jwt_secret, uid, mac);
  femu_slice_t b64_uid, b64_mac;
  if (femu_base64url_encode(uid, arena, &b64_uid) != FEMU_CRYPTO_OK ||
      femu_base64url_encode(femu_slice_from_bytes(mac, 16U), arena, &b64_mac) != FEMU_CRYPTO_OK) {
    return false;
  }
  svc_buf_t rb;
  sbuf_init(&rb, arena, 128U);
  if (!sbuf_puts(&rb, "rt.") || !sbuf_put(&rb, b64_uid.ptr, b64_uid.len) ||
      !sbuf_put_byte(&rb, '.') || !sbuf_put(&rb, b64_mac.ptr, b64_mac.len)) {
    sbuf_free(&rb);
    return false;
  }
  return sbuf_finish_arena(&rb, out_refresh_tok);
}

static femu_slice_t lower_email_key(femu_arena_t *arena, femu_slice_t email) {
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, 6U + email.len);
  if (buf == NULL) return femu_slice_from_bytes(NULL, 0U);
  memcpy(buf, "email/", 6U);
  for (size_t i = 0U; i < email.len; i++) {
    uint8_t c = email.ptr[i];
    buf[6U + i] = (c >= 'A' && c <= 'Z') ? (uint8_t)(c + 32U) : c;
  }
  return femu_slice_from_bytes(buf, 6U + email.len);
}

static femu_slice_t uid_store_key(femu_arena_t *arena, femu_slice_t uid) {
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, 4U + uid.len);
  if (buf == NULL) return femu_slice_from_bytes(NULL, 0U);
  memcpy(buf, "uid/", 4U);
  memcpy(buf + 4U, uid.ptr, uid.len);
  return femu_slice_from_bytes(buf, 4U + uid.len);
}

static void hash_password_hex(const femu_services_t *svc, femu_slice_t pw, char out_hex[65]) {
  uint8_t mac[32];
  femu_hmac_sha256(svc->jwt_secret, pw, mac);
  static const char k_hex[] = "0123456789abcdef";
  for (size_t i = 0U; i < 32U; i++) {
    out_hex[i * 2U] = k_hex[mac[i] >> 4U];
    out_hex[i * 2U + 1U] = k_hex[mac[i] & 0x0FU];
  }
  out_hex[64] = '\0';
}

/* --- Query-String & REST StructuredQuery / Commit Parsers --- */

typedef struct {
  femu_slice_t keys[32];
  femu_slice_t vals[32];
  size_t count;
} query_params_t;

static int hex_nibble(uint8_t c) {
  if (c >= '0' && c <= '9') return (int)(c - '0');
  if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
  if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
  return -1;
}

static bool svc_percent_decode(femu_slice_t in, femu_arena_t *arena, femu_slice_t *out) {
  uint8_t *dst = (uint8_t *)femu_arena_alloc(arena, in.len == 0U ? 1U : in.len);
  if (dst == NULL) return false;
  size_t o = 0U;
  for (size_t i = 0U; i < in.len; i++) {
    if (in.ptr[i] == '%') {
      if (i + 2U >= in.len) return false;
      int hi = hex_nibble(in.ptr[i + 1U]);
      int lo = hex_nibble(in.ptr[i + 2U]);
      if (hi < 0 || lo < 0) return false;
      dst[o++] = (uint8_t)((hi << 4) | lo);
      i += 2U;
    } else if (in.ptr[i] == '+') {
      dst[o++] = ' ';
    } else {
      dst[o++] = in.ptr[i];
    }
  }
  if (o > 0U && !femu_utf8_validate(dst, o)) return false;
  *out = femu_slice_from_bytes(dst, o);
  return true;
}

static void parse_query_params(femu_slice_t qraw, femu_arena_t *arena, query_params_t *out) {
  memset(out, 0, sizeof(*out));
  size_t i = 0U;
  while (i < qraw.len && out->count < 32U) {
    size_t st = i;
    while (i < qraw.len && qraw.ptr[i] != '&') i++;
    femu_slice_t pair = femu_slice_from_bytes(qraw.ptr + st, i - st);
    if (i < qraw.len && qraw.ptr[i] == '&') i++;
    if (pair.len == 0U) continue;
    size_t eq = 0U;
    while (eq < pair.len && pair.ptr[eq] != '=') eq++;
    femu_slice_t rk = femu_slice_from_bytes(pair.ptr, eq);
    femu_slice_t rv = eq < pair.len ? femu_slice_from_bytes(pair.ptr + eq + 1U, pair.len - eq - 1U)
                                    : femu_slice_from_bytes((const uint8_t *)"", 0U);
    femu_slice_t dk = rk, dv = rv;
    (void)svc_percent_decode(rk, arena, &dk);
    (void)svc_percent_decode(rv, arena, &dv);
    out->keys[out->count] = dk;
    out->vals[out->count] = dv;
    out->count++;
  }
}

static bool get_query_param(const query_params_t *qp, const char *name, femu_slice_t *out) {
  for (size_t i = 0U; i < qp->count; i++) {
    if (femu_slice_eq(qp->keys[i], femu_slice_from_cstr(name))) {
      *out = qp->vals[i];
      return true;
    }
  }
  return false;
}

static bool parse_json_filter(const femu_json_val_t *jf,
                              femu_arena_t *arena,
                              uint32_t depth,
                              femu_query_filter_t *out) {
  if (jf == NULL || jf->kind != FEMU_JSON_OBJECT || depth > 16U) return false;
  memset(out, 0, sizeof(*out));

  const femu_json_val_t *jff = femu_json_object_get(jf, femu_slice_from_cstr("fieldFilter"));
  if (jff != NULL && jff->kind == FEMU_JSON_OBJECT) {
    const femu_json_val_t *jfield = femu_json_object_get(jff, femu_slice_from_cstr("field"));
    const femu_json_val_t *jop = femu_json_object_get(jff, femu_slice_from_cstr("op"));
    const femu_json_val_t *jval = femu_json_object_get(jff, femu_slice_from_cstr("value"));
    if (jfield == NULL || jfield->kind != FEMU_JSON_OBJECT || jop == NULL ||
        jop->kind != FEMU_JSON_STRING || jval == NULL) {
      return false;
    }
    const femu_json_val_t *jfp = femu_json_object_get(jfield, femu_slice_from_cstr("fieldPath"));
    if (jfp == NULL || jfp->kind != FEMU_JSON_STRING) return false;
    if (!femu_fs_json_to_value(jval, arena, &out->value)) return false;

    femu_slice_t os = jop->u.str_val;
    if (femu_slice_eq(os, femu_slice_from_cstr("LESS_THAN"))) out->fop = FEMU_QOP_LESS_THAN;
    else if (femu_slice_eq(os, femu_slice_from_cstr("LESS_THAN_OR_EQUAL"))) out->fop = FEMU_QOP_LESS_THAN_OR_EQUAL;
    else if (femu_slice_eq(os, femu_slice_from_cstr("GREATER_THAN"))) out->fop = FEMU_QOP_GREATER_THAN;
    else if (femu_slice_eq(os, femu_slice_from_cstr("GREATER_THAN_OR_EQUAL"))) out->fop = FEMU_QOP_GREATER_THAN_OR_EQUAL;
    else if (femu_slice_eq(os, femu_slice_from_cstr("EQUAL"))) out->fop = FEMU_QOP_EQUAL;
    else if (femu_slice_eq(os, femu_slice_from_cstr("NOT_EQUAL"))) out->fop = FEMU_QOP_NOT_EQUAL;
    else if (femu_slice_eq(os, femu_slice_from_cstr("ARRAY_CONTAINS"))) out->fop = FEMU_QOP_ARRAY_CONTAINS;
    else if (femu_slice_eq(os, femu_slice_from_cstr("IN"))) out->fop = FEMU_QOP_IN;
    else if (femu_slice_eq(os, femu_slice_from_cstr("ARRAY_CONTAINS_ANY"))) out->fop = FEMU_QOP_ARRAY_CONTAINS_ANY;
    else if (femu_slice_eq(os, femu_slice_from_cstr("NOT_IN"))) out->fop = FEMU_QOP_NOT_IN;
    else return false;

    out->kind = FEMU_FILTER_FIELD;
    out->field_path = svc_arena_dup(arena, jfp->u.str_val);
    return true;
  }

  const femu_json_val_t *juf = femu_json_object_get(jf, femu_slice_from_cstr("unaryFilter"));
  if (juf != NULL && juf->kind == FEMU_JSON_OBJECT) {
    const femu_json_val_t *jfield = femu_json_object_get(juf, femu_slice_from_cstr("field"));
    const femu_json_val_t *jop = femu_json_object_get(juf, femu_slice_from_cstr("op"));
    if (jfield == NULL || jfield->kind != FEMU_JSON_OBJECT || jop == NULL ||
        jop->kind != FEMU_JSON_STRING) {
      return false;
    }
    const femu_json_val_t *jfp = femu_json_object_get(jfield, femu_slice_from_cstr("fieldPath"));
    if (jfp == NULL || jfp->kind != FEMU_JSON_STRING) return false;
    femu_slice_t os = jop->u.str_val;
    if (femu_slice_eq(os, femu_slice_from_cstr("IS_NAN"))) out->uop = FEMU_UOP_IS_NAN;
    else if (femu_slice_eq(os, femu_slice_from_cstr("IS_NULL"))) out->uop = FEMU_UOP_IS_NULL;
    else if (femu_slice_eq(os, femu_slice_from_cstr("IS_NOT_NAN"))) out->uop = FEMU_UOP_IS_NOT_NAN;
    else if (femu_slice_eq(os, femu_slice_from_cstr("IS_NOT_NULL"))) out->uop = FEMU_UOP_IS_NOT_NULL;
    else return false;
    out->kind = FEMU_FILTER_UNARY;
    out->field_path = svc_arena_dup(arena, jfp->u.str_val);
    return true;
  }

  const femu_json_val_t *jcf = femu_json_object_get(jf, femu_slice_from_cstr("compositeFilter"));
  if (jcf != NULL && jcf->kind == FEMU_JSON_OBJECT) {
    const femu_json_val_t *jop = femu_json_object_get(jcf, femu_slice_from_cstr("op"));
    const femu_json_val_t *jarr = femu_json_object_get(jcf, femu_slice_from_cstr("filters"));
    if (jop == NULL || jop->kind != FEMU_JSON_STRING || jarr == NULL || jarr->kind != FEMU_JSON_ARRAY) {
      return false;
    }
    if (femu_slice_eq(jop->u.str_val, femu_slice_from_cstr("AND"))) out->kind = FEMU_FILTER_AND;
    else if (femu_slice_eq(jop->u.str_val, femu_slice_from_cstr("OR"))) out->kind = FEMU_FILTER_OR;
    else return false;
    size_t cnt = jarr->u.array_val.count;
    femu_query_filter_t *subs = (femu_query_filter_t *)femu_arena_alloc(arena, (cnt == 0U ? 1U : cnt) * sizeof(femu_query_filter_t));
    if (subs == NULL) return false;
    for (size_t i = 0U; i < cnt; i++) {
      if (!parse_json_filter(&jarr->u.array_val.items[i], arena, depth + 1U, &subs[i])) return false;
    }
    out->subfilters = subs;
    out->sub_count = cnt;
    return true;
  }

  return false;
}

static bool parse_json_cursor(const femu_json_val_t *jc,
                              bool default_before,
                              femu_arena_t *arena,
                              femu_query_cursor_t *out) {
  if (jc == NULL || jc->kind != FEMU_JSON_OBJECT) return false;
  const femu_json_val_t *jvals = femu_json_object_get(jc, femu_slice_from_cstr("values"));
  const femu_json_val_t *jbef = femu_json_object_get(jc, femu_slice_from_cstr("before"));
  if (jvals == NULL || jvals->kind != FEMU_JSON_ARRAY) return false;
  size_t cnt = jvals->u.array_val.count;
  femu_value_t *vs = (femu_value_t *)femu_arena_alloc(arena, (cnt == 0U ? 1U : cnt) * sizeof(femu_value_t));
  if (vs == NULL) return false;
  for (size_t i = 0U; i < cnt; i++) {
    if (!femu_fs_json_to_value(&jvals->u.array_val.items[i], arena, &vs[i])) return false;
  }
  out->present = true;
  out->before = (jbef != NULL && jbef->kind == FEMU_JSON_BOOL) ? jbef->u.bool_val : default_before;
  out->values = vs;
  out->value_count = cnt;
  return true;
}

static bool parse_json_structured_query(const femu_json_val_t *jsq,
                                        femu_slice_t parent_rel,
                                        femu_arena_t *arena,
                                        femu_structured_query_t *out) {
  if (jsq == NULL || jsq->kind != FEMU_JSON_OBJECT) return false;
  memset(out, 0, sizeof(*out));
  out->parent_doc = parent_rel;

  const femu_json_val_t *jfrom = femu_json_object_get(jsq, femu_slice_from_cstr("from"));
  if (jfrom != NULL) {
    if (jfrom->kind != FEMU_JSON_ARRAY || jfrom->u.array_val.count != 1U ||
        jfrom->u.array_val.items[0].kind != FEMU_JSON_OBJECT) {
      return false;
    }
    const femu_json_val_t *jf0 = &jfrom->u.array_val.items[0];
    const femu_json_val_t *jcid = femu_json_object_get(jf0, femu_slice_from_cstr("collectionId"));
    const femu_json_val_t *jall = femu_json_object_get(jf0, femu_slice_from_cstr("allDescendants"));
    if (jcid != NULL && jcid->kind == FEMU_JSON_STRING) {
      out->collection_id = svc_arena_dup(arena, jcid->u.str_val);
    }
    if (jall != NULL && jall->kind == FEMU_JSON_BOOL) {
      out->all_descendants = jall->u.bool_val;
    }
  }

  const femu_json_val_t *jwhere = femu_json_object_get(jsq, femu_slice_from_cstr("where"));
  if (jwhere != NULL) {
    femu_query_filter_t *wf = (femu_query_filter_t *)femu_arena_alloc(arena, sizeof(femu_query_filter_t));
    if (wf == NULL || !parse_json_filter(jwhere, arena, 0U, wf)) return false;
    out->where = wf;
  }

  const femu_json_val_t *jord = femu_json_object_get(jsq, femu_slice_from_cstr("orderBy"));
  if (jord != NULL) {
    if (jord->kind != FEMU_JSON_ARRAY) return false;
    size_t cnt = jord->u.array_val.count;
    femu_query_order_t *ords = (femu_query_order_t *)femu_arena_alloc(arena, (cnt == 0U ? 1U : cnt) * sizeof(femu_query_order_t));
    if (ords == NULL) return false;
    for (size_t i = 0U; i < cnt; i++) {
      const femu_json_val_t *oi = &jord->u.array_val.items[i];
      if (oi->kind != FEMU_JSON_OBJECT) return false;
      const femu_json_val_t *jf = femu_json_object_get(oi, femu_slice_from_cstr("field"));
      const femu_json_val_t *jd = femu_json_object_get(oi, femu_slice_from_cstr("direction"));
      if (jf == NULL || jf->kind != FEMU_JSON_OBJECT) return false;
      const femu_json_val_t *jfp = femu_json_object_get(jf, femu_slice_from_cstr("fieldPath"));
      if (jfp == NULL || jfp->kind != FEMU_JSON_STRING) return false;
      ords[i].field_path = svc_arena_dup(arena, jfp->u.str_val);
      ords[i].descending =
          (jd != NULL && jd->kind == FEMU_JSON_STRING &&
           femu_slice_eq(jd->u.str_val, femu_slice_from_cstr("DESCENDING")));
    }
    out->order_by = ords;
    out->order_count = cnt;
  }

  const femu_json_val_t *jstart = femu_json_object_get(jsq, femu_slice_from_cstr("startAt"));
  if (jstart != NULL && !parse_json_cursor(jstart, false, arena, &out->start_at)) return false;

  const femu_json_val_t *jend = femu_json_object_get(jsq, femu_slice_from_cstr("endAt"));
  if (jend != NULL && !parse_json_cursor(jend, false, arena, &out->end_at)) return false;

  const femu_json_val_t *joff = femu_json_object_get(jsq, femu_slice_from_cstr("offset"));
  if (joff != NULL) {
    if (joff->kind != FEMU_JSON_INT64 || joff->u.int64_val < 0LL) return false;
    out->offset = (uint32_t)joff->u.int64_val;
  }

  const femu_json_val_t *jlim = femu_json_object_get(jsq, femu_slice_from_cstr("limit"));
  if (jlim != NULL) {
    int64_t lv = -1LL;
    if (jlim->kind == FEMU_JSON_INT64) lv = jlim->u.int64_val;
    else if (jlim->kind == FEMU_JSON_OBJECT) {
      const femu_json_val_t *jv = femu_json_object_get(jlim, femu_slice_from_cstr("value"));
      if (jv != NULL && jv->kind == FEMU_JSON_INT64) lv = jv->u.int64_val;
    }
    if (lv < 0LL) return false;
    out->has_limit = true;
    out->limit = (uint32_t)lv;
  }

  const femu_json_val_t *jsel = femu_json_object_get(jsq, femu_slice_from_cstr("select"));
  if (jsel != NULL && jsel->kind == FEMU_JSON_OBJECT) {
    const femu_json_val_t *jfs = femu_json_object_get(jsel, femu_slice_from_cstr("fields"));
    if (jfs != NULL && jfs->kind == FEMU_JSON_ARRAY && jfs->u.array_val.count > 0U) {
      size_t cnt = jfs->u.array_val.count;
      femu_slice_t *fps = (femu_slice_t *)femu_arena_alloc(arena, cnt * sizeof(femu_slice_t));
      if (fps == NULL) return false;
      for (size_t i = 0U; i < cnt; i++) {
        const femu_json_val_t *fi = &jfs->u.array_val.items[i];
        if (fi->kind != FEMU_JSON_OBJECT) return false;
        const femu_json_val_t *jfp = femu_json_object_get(fi, femu_slice_from_cstr("fieldPath"));
        if (jfp == NULL || jfp->kind != FEMU_JSON_STRING) return false;
        fps[i] = svc_arena_dup(arena, jfp->u.str_val);
      }
      out->select_mask.field_paths = fps;
      out->select_mask.count = cnt;
    }
  }
  return true;
}

/* --- HTTP/1.1 Response Formatting Helpers --- */

static bool reply_json_err(femu_arena_t *arena,
                           uint16_t code,
                           const char *reason,
                           const char *status_str,
                           const char *msg,
                           uint16_t *out_status,
                           const char **out_reason,
                           const char **out_ct,
                           femu_slice_t *out_body) {
  *out_status = code;
  *out_reason = reason;
  *out_ct = "application/json";
  svc_buf_t b;
  sbuf_init(&b, arena, 192U);
  char hdr[96];
  int n = snprintf(hdr, sizeof(hdr), "{\"error\":{\"code\":%u,\"status\":\"%s\",\"message\":",
                   (unsigned)code, status_str);
  (void)sbuf_put(&b, hdr, (size_t)n);
  (void)sbuf_put_json_str(&b, femu_slice_from_cstr(msg));
  (void)sbuf_puts(&b, "}}");
  if (!sbuf_finish_arena(&b, out_body)) {
    *out_status = 500U;
    *out_reason = "Internal Server Error";
    *out_body = femu_slice_from_cstr(
        "{\"error\":{\"code\":500,\"status\":\"INTERNAL\",\"message\":\"Out of memory\"}}");
  }
  return true;
}

static bool reply_svc_err(femu_svc_err_t err,
                          femu_arena_t *arena,
                          uint16_t *out_status,
                          const char **out_reason,
                          const char **out_ct,
                          femu_slice_t *out_body) {
  switch (err) {
    case FEMU_SVC_ERR_NOT_FOUND:
      return reply_json_err(arena, 404U, "Not Found", "NOT_FOUND", "Document not found",
                            out_status, out_reason, out_ct, out_body);
    case FEMU_SVC_ERR_ALREADY_EXISTS:
      return reply_json_err(arena, 409U, "Conflict", "ALREADY_EXISTS", "Document already exists",
                            out_status, out_reason, out_ct, out_body);
    case FEMU_SVC_ERR_FAILED_PRECONDITION:
      return reply_json_err(arena, 400U, "Bad Request", "FAILED_PRECONDITION", "Precondition failed",
                            out_status, out_reason, out_ct, out_body);
    case FEMU_SVC_ERR_PERMISSION_DENIED:
      return reply_json_err(arena, 403U, "Forbidden", "PERMISSION_DENIED",
                            "Missing or insufficient permissions.",
                            out_status, out_reason, out_ct, out_body);
    case FEMU_SVC_ERR_UNAUTHENTICATED:
      return reply_json_err(arena, 401U, "Unauthorized", "UNAUTHENTICATED", "Unauthenticated",
                            out_status, out_reason, out_ct, out_body);
    case FEMU_SVC_ERR_INVALID_ARGUMENT:
      return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", "Invalid argument",
                            out_status, out_reason, out_ct, out_body);
    default:
      return reply_json_err(arena, 500U, "Internal Server Error", "INTERNAL", "Internal error",
                            out_status, out_reason, out_ct, out_body);
  }
}

/* --- HTTP/1.1 Auth, Storage, Security Rules, & Firestore v1 Dispatcher --- */

bool femu_services_handle_put_rules(femu_services_t *svc,
                                    femu_slice_t body,
                                    femu_arena_t *arena,
                                    uint16_t *out_status,
                                    const char **out_reason,
                                    const char **out_content_type,
                                    femu_slice_t *out_body) {
  femu_slice_t rsrc = body;
  femu_json_val_t jr;
  if (femu_json_parse(body, arena, &jr) == FEMU_JSON_OK && jr.kind == FEMU_JSON_OBJECT) {
    const femu_json_val_t *jsrc = femu_json_object_get(&jr, femu_slice_from_cstr("source"));
    if (jsrc != NULL && jsrc->kind == FEMU_JSON_STRING) {
      rsrc = jsrc->u.str_val;
    } else {
      const femu_json_val_t *jrules = femu_json_object_get(&jr, femu_slice_from_cstr("rules"));
      if (jrules != NULL && jrules->kind == FEMU_JSON_OBJECT) {
        const femu_json_val_t *jfiles = femu_json_object_get(jrules, femu_slice_from_cstr("files"));
        if (jfiles == NULL || jfiles->kind != FEMU_JSON_ARRAY || jfiles->u.array_val.count != 1U ||
            jfiles->u.array_val.items[0].kind != FEMU_JSON_OBJECT) {
          return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT",
                                "rules.files must contain exactly one rules file",
                                out_status, out_reason, out_content_type, out_body);
        }
        const femu_json_val_t *jc =
            femu_json_object_get(&jfiles->u.array_val.items[0], femu_slice_from_cstr("content"));
        if (jc == NULL || jc->kind != FEMU_JSON_STRING) {
          return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT",
                                "rules.files[0].content must be a string",
                                out_status, out_reason, out_content_type, out_body);
        }
        rsrc = jc->u.str_val;
      }
    }
  }
  uint32_t ln = 1U, cl = 1U;
  femu_cel_err_t cerr = femu_services_set_rules(svc, rsrc, &ln, &cl);
  if (cerr != FEMU_CEL_OK) {
    return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT",
                          "Failed to compile security rules",
                          out_status, out_reason, out_content_type, out_body);
  }
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  *out_body = femu_slice_from_cstr("{\"status\":\"ok\"}");
  return true;
}

static bool resolve_authorized_account_uid(const femu_services_t *svc,
                                           const femu_json_val_t *jb,
                                           bool admin_bypass,
                                           femu_i128_t now,
                                           femu_arena_t *arena,
                                           femu_slice_t *out_uid,
                                           const char **out_err_code) {
  const femu_json_val_t *jlid = femu_json_object_get(jb, femu_slice_from_cstr("localId"));
  const femu_json_val_t *jtok = femu_json_object_get(jb, femu_slice_from_cstr("idToken"));
  femu_slice_t lid =
      (jlid != NULL && jlid->kind == FEMU_JSON_STRING) ? jlid->u.str_val : femu_slice_from_cstr("");
  bool has_tok = (jtok != NULL && jtok->kind == FEMU_JSON_STRING && jtok->u.str_val.len > 0U);
  femu_slice_t tok_uid = femu_slice_from_cstr("");

  if (has_tok) {
    femu_jwt_verified_t jv;
    /* Identity Toolkit ownership checks ALWAYS verify against this session's HS256 `jwt_secret` (`allow_alg_none = false`)! */
    if (femu_jwt_decode_and_verify(jtok->u.str_val, svc->jwt_secret, false, arena, &jv) !=
        FEMU_CRYPTO_OK) {
      *out_err_code = "INVALID_ID_TOKEN";
      return false;
    }
    int64_t now_secs = i128_to_ts(now).seconds;
    const femu_json_val_t *jexp = femu_json_object_get(&jv.payload, femu_slice_from_cstr("exp"));
    if (jexp != NULL && jexp->kind == FEMU_JSON_INT64 && now_secs >= jexp->u.int64_val) {
      *out_err_code = "TOKEN_EXPIRED";
      return false;
    }
    const femu_json_val_t *jsub = femu_json_object_get(&jv.payload, femu_slice_from_cstr("sub"));
    if (jsub == NULL) jsub = femu_json_object_get(&jv.payload, femu_slice_from_cstr("user_id"));
    if (jsub == NULL || jsub->kind != FEMU_JSON_STRING || jsub->u.str_val.len == 0U) {
      *out_err_code = "INVALID_ID_TOKEN";
      return false;
    }
    tok_uid = jsub->u.str_val;
  }

  if (!admin_bypass) {
    if (!has_tok) {
      *out_err_code = lid.len > 0U ? "OPERATION_NOT_ALLOWED" : "MISSING_ID_TOKEN";
      return false;
    }
    if (lid.len > 0U && !femu_slice_eq(lid, tok_uid)) {
      *out_err_code = "OPERATION_NOT_ALLOWED";
      return false;
    }
    *out_uid = svc_arena_dup(arena, tok_uid);
    return out_uid->ptr != NULL;
  }

  if (lid.len > 0U && has_tok && !femu_slice_eq(lid, tok_uid)) {
    *out_err_code = "INVALID_ID_TOKEN";
    return false;
  }
  femu_slice_t chosen = lid.len > 0U ? lid : tok_uid;
  if (chosen.len == 0U) {
    *out_err_code = "MISSING_LOCAL_ID";
    return false;
  }
  *out_uid = svc_arena_dup(arena, chosen);
  return out_uid->ptr != NULL;
}

static bool build_storage_existing_resource(femu_slice_t bucket,
                                            femu_slice_t obj_name,
                                            const femu_json_val_t *ex_json,
                                            femu_arena_t *arena,
                                            femu_cel_val_t *out_map) {
  femu_cel_kv_t *ents = (femu_cel_kv_t *)femu_arena_alloc(arena, 8U * sizeof(femu_cel_kv_t));
  femu_cel_val_t *vs = (femu_cel_val_t *)femu_arena_alloc(arena, 8U * sizeof(femu_cel_val_t));
  if (ents == NULL || vs == NULL) return false;
  memset(vs, 0, 8U * sizeof(femu_cel_val_t));

  int64_t gen_i = 0LL, sz_i = 0LL;
  const femu_json_val_t *jgen = femu_json_object_get(ex_json, femu_slice_from_cstr("generation"));
  if (jgen != NULL && jgen->kind == FEMU_JSON_STRING) {
    (void)parse_i64_decimal_slice(jgen->u.str_val, &gen_i);
  }
  const femu_json_val_t *jsz = femu_json_object_get(ex_json, femu_slice_from_cstr("size"));
  if (jsz != NULL && jsz->kind == FEMU_JSON_STRING) {
    (void)parse_i64_decimal_slice(jsz->u.str_val, &sz_i);
  }
  const femu_json_val_t *jct = femu_json_object_get(ex_json, femu_slice_from_cstr("contentType"));
  const femu_json_val_t *jcrc = femu_json_object_get(ex_json, femu_slice_from_cstr("crc32c"));
  const femu_json_val_t *jet = femu_json_object_get(ex_json, femu_slice_from_cstr("etag"));

  vs[0].kind = FEMU_CEL_VAL_STRING; vs[0].u.slice_v = obj_name;
  vs[1].kind = FEMU_CEL_VAL_STRING; vs[1].u.slice_v = bucket;
  vs[2].kind = FEMU_CEL_VAL_INT;    vs[2].u.int_v = gen_i;
  vs[3].kind = FEMU_CEL_VAL_INT;    vs[3].u.int_v = 1LL;
  vs[4].kind = FEMU_CEL_VAL_INT;    vs[4].u.int_v = sz_i;
  vs[5].kind = FEMU_CEL_VAL_STRING;
  vs[5].u.slice_v = (jct != NULL && jct->kind == FEMU_JSON_STRING)
                        ? jct->u.str_val
                        : femu_slice_from_cstr("application/octet-stream");
  vs[6].kind = FEMU_CEL_VAL_STRING;
  vs[6].u.slice_v = (jcrc != NULL && jcrc->kind == FEMU_JSON_STRING)
                        ? jcrc->u.str_val
                        : femu_slice_from_cstr("");
  vs[7].kind = FEMU_CEL_VAL_STRING;
  vs[7].u.slice_v = (jet != NULL && jet->kind == FEMU_JSON_STRING)
                        ? jet->u.str_val
                        : femu_slice_from_cstr("");

  ents[0] = (femu_cel_kv_t){femu_slice_from_cstr("name"), &vs[0]};
  ents[1] = (femu_cel_kv_t){femu_slice_from_cstr("bucket"), &vs[1]};
  ents[2] = (femu_cel_kv_t){femu_slice_from_cstr("generation"), &vs[2]};
  ents[3] = (femu_cel_kv_t){femu_slice_from_cstr("metageneration"), &vs[3]};
  ents[4] = (femu_cel_kv_t){femu_slice_from_cstr("size"), &vs[4]};
  ents[5] = (femu_cel_kv_t){femu_slice_from_cstr("contentType"), &vs[5]};
  ents[6] = (femu_cel_kv_t){femu_slice_from_cstr("crc32c"), &vs[6]};
  ents[7] = (femu_cel_kv_t){femu_slice_from_cstr("etag"), &vs[7]};

  memset(out_map, 0, sizeof(*out_map));
  out_map->kind = FEMU_CEL_VAL_MAP;
  out_map->u.map_v.entries = ents;
  out_map->u.map_v.count = 8U;
  return true;
}

static bool apply_field_transforms_json(const femu_json_val_t *jarr,
                                        femu_timestamp_t commit_ts,
                                        femu_value_t *io_merged,
                                        femu_arena_t *arena,
                                        femu_value_t **out_results,
                                        size_t *out_result_count,
                                        bool *out_oom) {
  if (out_oom != NULL) *out_oom = false;
  if (out_results != NULL) *out_results = NULL;
  if (out_result_count != NULL) *out_result_count = 0U;
  if (jarr == NULL) return true;
  if (jarr->kind != FEMU_JSON_ARRAY) return false;
  size_t cnt = jarr->u.array_val.count;
  if (cnt == 0U) return true;
  femu_value_t *results = (femu_value_t *)femu_arena_alloc(arena, cnt * sizeof(femu_value_t));
  if (results == NULL) {
    if (out_oom != NULL) *out_oom = true;
    return false;
  }
  for (size_t t = 0U; t < cnt; t++) {
    const femu_json_val_t *tf = &jarr->u.array_val.items[t];
    if (tf->kind != FEMU_JSON_OBJECT) return false;
    const femu_json_val_t *jfp = femu_json_object_get(tf, femu_slice_from_cstr("fieldPath"));
    if (jfp == NULL || jfp->kind != FEMU_JSON_STRING) return false;
    femu_slice_t segs[32];
    size_t scnt = split_field_path(jfp->u.str_val, segs);
    if (scnt == 0U) return false;
    for (size_t s = 0U; s < scnt; s++) {
      if (femu_firestore_validate_field_name(segs[s], false) != FEMU_PATH_OK) return false;
    }
    const femu_json_val_t *jsv = femu_json_object_get(tf, femu_slice_from_cstr("setToServerValue"));
    const femu_json_val_t *jinc = femu_json_object_get(tf, femu_slice_from_cstr("increment"));
    if ((jsv != NULL) + (jinc != NULL) != 1) return false;
    if (jsv != NULL) {
      if (jsv->kind != FEMU_JSON_STRING ||
          !femu_slice_eq(jsv->u.str_val, femu_slice_from_cstr("REQUEST_TIME"))) {
        return false;
      }
      femu_value_t tv = {.kind = FEMU_VAL_TIMESTAMP, .u.timestamp_val = commit_ts};
      if (!map_set_path(io_merged, segs, scnt, &tv, arena)) {
        if (out_oom != NULL) *out_oom = true;
        return false;
      }
      results[t] = tv;
    } else {
      femu_value_t inc_v;
      if (!fs_json_to_value_ex(jinc, arena, &inc_v, out_oom)) {
        return false;
      }
      if (inc_v.kind != FEMU_VAL_INT64 && inc_v.kind != FEMU_VAL_DOUBLE) return false;
      const femu_value_t *old_v = lookup_field_path(io_merged, jfp->u.str_val);
      femu_value_t res_v = inc_v;
      if (old_v != NULL && old_v->kind == FEMU_VAL_INT64 && inc_v.kind == FEMU_VAL_INT64) {
        res_v.kind = FEMU_VAL_INT64;
        res_v.u.int64_val = saturating_add_i64(old_v->u.int64_val, inc_v.u.int64_val);
      } else if (old_v != NULL &&
                 (old_v->kind == FEMU_VAL_INT64 || old_v->kind == FEMU_VAL_DOUBLE) &&
                 (inc_v.kind == FEMU_VAL_INT64 || inc_v.kind == FEMU_VAL_DOUBLE)) {
        double a = old_v->kind == FEMU_VAL_INT64 ? (double)old_v->u.int64_val : old_v->u.double_val;
        double b = inc_v.kind == FEMU_VAL_INT64 ? (double)inc_v.u.int64_val : inc_v.u.double_val;
        res_v.kind = FEMU_VAL_DOUBLE;
        res_v.u.double_val = a + b;
      }
      if (!map_set_path(io_merged, segs, scnt, &res_v, arena)) {
        if (out_oom != NULL) *out_oom = true;
        return false;
      }
      results[t] = res_v;
    }
  }
  if (out_results != NULL) *out_results = results;
  if (out_result_count != NULL) *out_result_count = cnt;
  return true;
}

static bool parse_doc_fields_body_ex(femu_slice_t body,
                                     femu_arena_t *arena,
                                     femu_value_t *out_fields_map,
                                     bool *out_is_legacy_raw,
                                     bool *out_oom) {
  if (out_oom != NULL) *out_oom = false;
  memset(out_fields_map, 0, sizeof(*out_fields_map));
  out_fields_map->kind = FEMU_VAL_MAP;
  if (out_is_legacy_raw != NULL) *out_is_legacy_raw = false;
  if (body.len == 0U) return true;

  femu_json_val_t jroot;
  femu_json_err_t jerr = femu_json_parse(body, arena, &jroot);
  if (jerr != FEMU_JSON_OK || jroot.kind != FEMU_JSON_OBJECT) {
    if (jerr == FEMU_JSON_ERR_OOM && out_oom != NULL) *out_oom = true;
    return false;
  }
  const femu_json_val_t *jf = femu_json_object_get(&jroot, femu_slice_from_cstr("fields"));
  if (jf != NULL) {
    if (jf->kind != FEMU_JSON_OBJECT) return false;
    size_t cnt = jf->u.object_val.count;
    if (cnt == 0U) return true;
    femu_map_entry_t *ents = (femu_map_entry_t *)femu_arena_alloc(arena, cnt * sizeof(femu_map_entry_t));
    femu_value_t *vs = (femu_value_t *)femu_arena_alloc(arena, cnt * sizeof(femu_value_t));
    if (ents == NULL || vs == NULL) {
      if (out_oom != NULL) *out_oom = true;
      return false;
    }
    for (size_t i = 0U; i < cnt; i++) {
      femu_slice_t k = jf->u.object_val.members[i].key;
      if (femu_firestore_validate_field_name(k, false) != FEMU_PATH_OK) return false;
      if (!fs_json_to_value_ex(jf->u.object_val.members[i].value, arena, &vs[i], out_oom)) return false;
      ents[i].key = svc_arena_dup(arena, k);
      if (ents[i].key.ptr == NULL) {
        if (out_oom != NULL) *out_oom = true;
        return false;
      }
      ents[i].value = &vs[i];
    }
    out_fields_map->u.map_val.entries = ents;
    out_fields_map->u.map_val.count = cnt;
    return true;
  }
  if (jroot.u.object_val.count == 0U) return true;
  /* Support empty/name-only `Document` OR legacy M3 `PUT` flat JSON */
  if (jroot.u.object_val.count == 1U &&
      femu_json_object_get(&jroot, femu_slice_from_cstr("name")) != NULL) {
    return true;
  }
  if (out_is_legacy_raw != NULL) *out_is_legacy_raw = true;
  return plain_json_to_fs_value_ex(&jroot, arena, out_fields_map, out_oom);
}

static bool parse_doc_fields_body(femu_slice_t body,
                                  femu_arena_t *arena,
                                  femu_value_t *out_fields_map,
                                  bool *out_is_legacy_raw) {
  return parse_doc_fields_body_ex(body, arena, out_fields_map, out_is_legacy_raw, NULL);
}

static bool extract_query_masks_and_precond(const query_params_t *qp,
                                            const char *mask_key,
                                            femu_arena_t *arena,
                                            femu_fs_mask_t *out_mask,
                                            femu_fs_precond_t *out_precond) {
  memset(out_mask, 0, sizeof(*out_mask));
  memset(out_precond, 0, sizeof(*out_precond));
  femu_slice_t fps[32];
  size_t mcnt = 0U;
  for (size_t i = 0U; i < qp->count; i++) {
    if (femu_slice_eq(qp->keys[i], femu_slice_from_cstr(mask_key)) && mcnt < 32U) {
      fps[mcnt++] = qp->vals[i];
    } else if (femu_slice_eq(qp->keys[i], femu_slice_from_cstr("currentDocument.exists"))) {
      if (out_precond->has_update_time) return false;
      if (femu_slice_eq(qp->vals[i], femu_slice_from_cstr("true"))) {
        out_precond->exists = true;
      } else if (femu_slice_eq(qp->vals[i], femu_slice_from_cstr("false"))) {
        out_precond->exists = false;
      } else {
        return false;
      }
      out_precond->has_exists = true;
    } else if (femu_slice_eq(qp->keys[i], femu_slice_from_cstr("currentDocument.updateTime"))) {
      if (out_precond->has_exists) return false;
      femu_i128_t inst;
      if (femu_parse_rfc3339(qp->vals[i], &inst, NULL) != FEMU_CLOCK_OK) return false;
      out_precond->has_update_time = true;
      out_precond->update_time = i128_to_ts(inst);
    }
  }
  if (mcnt > 0U) {
    femu_slice_t *arr = (femu_slice_t *)femu_arena_alloc(arena, mcnt * sizeof(femu_slice_t));
    if (arr == NULL) return false;
    memcpy(arr, fps, mcnt * sizeof(femu_slice_t));
    out_mask->field_paths = arr;
    out_mask->count = mcnt;
  }
  return true;
}

static bool parse_json_precond(const femu_json_val_t *jcd, femu_fs_precond_t *out_pc) {
  memset(out_pc, 0, sizeof(*out_pc));
  if (jcd == NULL) return true;
  if (jcd->kind != FEMU_JSON_OBJECT) return false;
  for (size_t i = 0U; i < jcd->u.object_val.count; i++) {
    femu_slice_t k = jcd->u.object_val.members[i].key;
    const femu_json_val_t *v = jcd->u.object_val.members[i].value;
    if (femu_slice_eq(k, femu_slice_from_cstr("exists"))) {
      if (v->kind != FEMU_JSON_BOOL || out_pc->has_update_time || out_pc->has_exists) return false;
      out_pc->has_exists = true;
      out_pc->exists = v->u.bool_val;
    } else if (femu_slice_eq(k, femu_slice_from_cstr("updateTime"))) {
      if (v->kind != FEMU_JSON_STRING || out_pc->has_exists || out_pc->has_update_time) return false;
      femu_i128_t ui;
      if (femu_parse_rfc3339(v->u.str_val, &ui, NULL) != FEMU_CLOCK_OK) return false;
      out_pc->has_update_time = true;
      out_pc->update_time = i128_to_ts(ui);
    } else {
      return false;
    }
  }
  return true;
}

static bool parse_storage_encoded_path(femu_slice_t path_raw,
                                       femu_arena_t *arena,
                                       femu_slice_t *out_bucket,
                                       femu_slice_t *out_obj_name) {
  /* Matches `/v0/b/{bucket}/o[/{encoded_obj_name}]`, `/b/{bucket}/o[...]`, `/upload/storage/v1/b/{bucket}/o[...]` */
  static const char *const k_pfxs[] = {"/v0/b/", "/upload/storage/v1/b/", "/b/"};
  for (size_t k = 0U; k < 3U; k++) {
    size_t pl = strlen(k_pfxs[k]);
    if (path_raw.len <= pl || memcmp(path_raw.ptr, k_pfxs[k], pl) != 0) continue;
    size_t b_start = pl;
    size_t b_end = b_start;
    while (b_end < path_raw.len && path_raw.ptr[b_end] != '/') b_end++;
    if (b_end == b_start || b_end + 2U > path_raw.len ||
        path_raw.ptr[b_end] != '/' || path_raw.ptr[b_end + 1U] != 'o') {
      continue;
    }
    if (b_end + 2U < path_raw.len && path_raw.ptr[b_end + 2U] != '/') {
      continue;
    }
    *out_bucket = femu_slice_from_bytes(path_raw.ptr + b_start, b_end - b_start);
    if (b_end + 2U == path_raw.len) {
      *out_obj_name = femu_slice_from_cstr("");
      return true;
    }
    femu_slice_t enc_obj = femu_slice_from_bytes(
        path_raw.ptr + b_end + 3U, path_raw.len - (b_end + 3U));
    return svc_percent_decode(enc_obj, arena, out_obj_name);
  }
  return false;
}

bool femu_services_dispatch_http1(femu_services_t *svc,
                                  const femu_http1_req_t *req,
                                  femu_slice_t default_project_id,
                                  femu_i128_t now,
                                  femu_arena_t *arena,
                                  uint16_t *out_status,
                                  const char **out_reason,
                                  const char **out_content_type,
                                  femu_http_header_t *out_extra_hdrs,
                                  size_t *out_extra_hdr_count,
                                  femu_slice_t *out_body) {
  *out_extra_hdr_count = 0U;
  (void)out_extra_hdrs;

  femu_slice_t st_pre_bucket = femu_slice_from_cstr("");
  femu_slice_t st_pre_obj = femu_slice_from_cstr("");
  bool has_st_pre = parse_storage_encoded_path(req->path_raw, arena, &st_pre_bucket, &st_pre_obj);

  femu_rest_path_t rp;
  memset(&rp, 0, sizeof(rp));
  femu_wire_err_t rp_err = femu_rest_split_and_decode_path(req->path_raw, arena, &rp);
  if (rp_err == FEMU_WIRE_ERR_OOM) {
    return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
  }
  if (rp_err != FEMU_WIRE_OK && !has_st_pre) {
    return false;
  }
  query_params_t qp;
  parse_query_params(req->query_raw, arena, &qp);

  /* Note: Privileged rules hot-reload (`PUT /v1/rules` on Control port and
   * `PUT /emulator/v1/projects/...:securityRules` on Firestore port) is handled exclusively
   * in `femu_server.c` after browser privileged-route + control-token admission! */

  femu_slice_t auth_hdr = femu_slice_from_bytes(NULL, 0U);
  (void)femu_http1_get_header(req, "authorization", &auth_hdr);
  femu_cel_auth_t auth;
  bool admin_bypass = false;
  if (!femu_auth_extract_bearer(svc, auth_hdr, now, arena, &auth, &admin_bypass)) {
    return reply_svc_err(FEMU_SVC_ERR_UNAUTHENTICATED, arena, out_status, out_reason, out_content_type, out_body);
  }

  /* 2. Identity Toolkit Auth REST (`/identitytoolkit.googleapis.com/v1/accounts:*` or `/v1/accounts:*`) */
  if (femu_slice_eq(req->method, femu_slice_from_cstr("POST")) && rp.custom_method.len > 0U &&
      ((rp.segment_count == 3U &&
        femu_slice_eq(rp.segments[0], femu_slice_from_cstr("identitytoolkit.googleapis.com")) &&
        femu_slice_eq(rp.segments[1], femu_slice_from_cstr("v1")) &&
        femu_slice_eq(rp.segments[2], femu_slice_from_cstr("accounts"))) ||
       (rp.segment_count == 2U &&
        femu_slice_eq(rp.segments[0], femu_slice_from_cstr("v1")) &&
        femu_slice_eq(rp.segments[1], femu_slice_from_cstr("accounts"))))) {
    femu_json_val_t jb;
    if (femu_json_parse(req->body, arena, &jb) != FEMU_JSON_OK || jb.kind != FEMU_JSON_OBJECT) {
      return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", "Malformed JSON",
                            out_status, out_reason, out_content_type, out_body);
    }

    if (femu_slice_eq(rp.custom_method, femu_slice_from_cstr("signUp"))) {
      const femu_json_val_t *jem = femu_json_object_get(&jb, femu_slice_from_cstr("email"));
      const femu_json_val_t *jpw = femu_json_object_get(&jb, femu_slice_from_cstr("password"));
      const femu_json_val_t *jlid = femu_json_object_get(&jb, femu_slice_from_cstr("localId"));
      const femu_json_val_t *jdn = femu_json_object_get(&jb, femu_slice_from_cstr("displayName"));

      femu_slice_t email = (jem != NULL && jem->kind == FEMU_JSON_STRING) ? jem->u.str_val : femu_slice_from_cstr("");
      femu_slice_t ek = femu_slice_from_bytes(NULL, 0U);
      if (email.len > 0U) {
        ek = lower_email_key(arena, email);
        if (ek.ptr == NULL) {
          return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        femu_slice_t existing_uid;
        if (femu_btree_get(&svc->auth_store, ek, &existing_uid)) {
          return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", "EMAIL_EXISTS",
                                out_status, out_reason, out_content_type, out_body);
        }
      }

      char auto_uid[48];
      femu_slice_t uid;
      uint64_t next_seq = svc->next_uid_seq;
      bool used_auto_uid = false;
      if (jlid != NULL && jlid->kind == FEMU_JSON_STRING && jlid->u.str_val.len > 0U) {
        uid = jlid->u.str_val;
      } else {
        int un = snprintf(auto_uid, sizeof(auto_uid), "user-%" PRIu64, next_seq);
        uid = femu_slice_from_bytes((const uint8_t *)auto_uid, (size_t)un);
        used_auto_uid = true;
      }
      femu_slice_t uk = uid_store_key(arena, uid);
      if (uk.ptr == NULL) {
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_slice_t ex_u;
      if (femu_btree_get(&svc->auth_store, uk, &ex_u)) {
        return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", "DUPLICATE_LOCAL_ID",
                              out_status, out_reason, out_content_type, out_body);
      }

      char pw_hex[65] = {0};
      if (jpw != NULL && jpw->kind == FEMU_JSON_STRING) {
        hash_password_hex(svc, jpw->u.str_val, pw_hex);
      }
      femu_slice_t dname = (jdn != NULL && jdn->kind == FEMU_JSON_STRING) ? jdn->u.str_val : femu_slice_from_cstr("");

      svc_buf_t urec;
      sbuf_init(&urec, arena, 256U);
      (void)sbuf_puts(&urec, "{\"localId\":");
      (void)sbuf_put_json_str(&urec, uid);
      (void)sbuf_puts(&urec, ",\"email\":");
      (void)sbuf_put_json_str(&urec, email);
      (void)sbuf_puts(&urec, ",\"displayName\":");
      (void)sbuf_put_json_str(&urec, dname);
      (void)sbuf_puts(&urec, ",\"passwordHash\":\"");
      (void)sbuf_puts(&urec, pw_hex);
      (void)sbuf_puts(&urec, "\"}");
      femu_slice_t ujson;
      if (!sbuf_finish_arena(&urec, &ujson)) {
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }

      femu_slice_t id_tok, ref_tok;
      if (!issue_auth_tokens(svc, default_project_id, uid, email, NULL, now, arena, &id_tok, &ref_tok)) {
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      svc_buf_t rb;
      sbuf_init(&rb, arena, 512U);
      (void)sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#SignupNewUserResponse\",\"localId\":");
      (void)sbuf_put_json_str(&rb, uid);
      (void)sbuf_puts(&rb, ",\"email\":");
      (void)sbuf_put_json_str(&rb, email);
      (void)sbuf_puts(&rb, ",\"idToken\":\"");
      (void)sbuf_put(&rb, id_tok.ptr, id_tok.len);
      (void)sbuf_puts(&rb, "\",\"refreshToken\":\"");
      (void)sbuf_put(&rb, ref_tok.ptr, ref_tok.len);
      (void)sbuf_puts(&rb, "\",\"expiresIn\":\"3600\"}");
      if (!sbuf_finish_arena(&rb, out_body)) {
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }

      /* Stage both B+Tree indices into a CoW fork and adopt atomically after response formatting */
      femu_cow_btree_t staged_auth;
      femu_btree_fork_view(&svc->auth_store, &staged_auth);
      if (femu_btree_upsert(&staged_auth, uk, ujson, NULL) != FEMU_STORE_OK ||
          (email.len > 0U && femu_btree_upsert(&staged_auth, ek, uid, NULL) != FEMU_STORE_OK)) {
        femu_btree_destroy(&staged_auth);
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_btree_adopt_fork(&svc->auth_store, &staged_auth);
      if (used_auto_uid) svc->next_uid_seq = next_seq + 1ULL;

      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }

    if (femu_slice_eq(rp.custom_method, femu_slice_from_cstr("signInWithPassword"))) {
      const femu_json_val_t *jem = femu_json_object_get(&jb, femu_slice_from_cstr("email"));
      const femu_json_val_t *jpw = femu_json_object_get(&jb, femu_slice_from_cstr("password"));
      if (jem == NULL || jem->kind != FEMU_JSON_STRING || jpw == NULL || jpw->kind != FEMU_JSON_STRING) {
        return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", "MISSING_PASSWORD",
                              out_status, out_reason, out_content_type, out_body);
      }
      femu_slice_t uid, ujson_ref;
      if (!femu_btree_get(&svc->auth_store, lower_email_key(arena, jem->u.str_val), &uid) ||
          !femu_btree_get(&svc->auth_store, uid_store_key(arena, uid), &ujson_ref)) {
        return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", "EMAIL_NOT_FOUND",
                              out_status, out_reason, out_content_type, out_body);
      }
      femu_slice_t ujson = svc_arena_dup(arena, ujson_ref);
      femu_json_val_t ju;
      if ((ujson_ref.len > 0U && ujson.ptr == NULL) ||
          femu_json_parse(ujson, arena, &ju) != FEMU_JSON_OK || ju.kind != FEMU_JSON_OBJECT) {
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      const femu_json_val_t *jph = femu_json_object_get(&ju, femu_slice_from_cstr("passwordHash"));
      char got_hex[65];
      hash_password_hex(svc, jpw->u.str_val, got_hex);
      if (jph == NULL || jph->kind != FEMU_JSON_STRING ||
          !femu_ct_slice_eq(jph->u.str_val, femu_slice_from_bytes((const uint8_t *)got_hex, 64U))) {
        return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", "INVALID_PASSWORD",
                              out_status, out_reason, out_content_type, out_body);
      }
      const femu_json_val_t *jclaims = femu_json_object_get(&ju, femu_slice_from_cstr("customClaims"));
      femu_slice_t id_tok, ref_tok;
      if (!issue_auth_tokens(svc, default_project_id, uid, jem->u.str_val, jclaims, now, arena, &id_tok, &ref_tok)) {
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      svc_buf_t rb;
      sbuf_init(&rb, arena, 512U);
      (void)sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#VerifyPasswordResponse\",\"registered\":true,\"localId\":");
      (void)sbuf_put_json_str(&rb, uid);
      (void)sbuf_puts(&rb, ",\"email\":");
      (void)sbuf_put_json_str(&rb, jem->u.str_val);
      (void)sbuf_puts(&rb, ",\"idToken\":\"");
      (void)sbuf_put(&rb, id_tok.ptr, id_tok.len);
      (void)sbuf_puts(&rb, "\",\"refreshToken\":\"");
      (void)sbuf_put(&rb, ref_tok.ptr, ref_tok.len);
      (void)sbuf_puts(&rb, "\",\"expiresIn\":\"3600\"}");
      if (!sbuf_finish_arena(&rb, out_body)) {
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }

    if (femu_slice_eq(rp.custom_method, femu_slice_from_cstr("lookup"))) {
      const femu_json_val_t *jtok = femu_json_object_get(&jb, femu_slice_from_cstr("idToken"));
      femu_slice_t uid = femu_slice_from_cstr("");
      if (jtok != NULL && jtok->kind == FEMU_JSON_STRING) {
        femu_jwt_verified_t jv;
        if (femu_jwt_decode_and_verify(jtok->u.str_val, svc->jwt_secret, false, arena, &jv) != FEMU_CRYPTO_OK) {
          return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", "INVALID_ID_TOKEN",
                                out_status, out_reason, out_content_type, out_body);
        }
        const femu_json_val_t *jsub = femu_json_object_get(&jv.payload, femu_slice_from_cstr("sub"));
        if (jsub != NULL && jsub->kind == FEMU_JSON_STRING) uid = jsub->u.str_val;
      }
      femu_slice_t ujson;
      if (uid.len == 0U || !femu_btree_get(&svc->auth_store, uid_store_key(arena, uid), &ujson)) {
        return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", "USER_NOT_FOUND",
                              out_status, out_reason, out_content_type, out_body);
      }
      svc_buf_t rb;
      sbuf_init(&rb, arena, 256U);
      (void)sbuf_puts(&rb, "{\"users\":[");
      (void)sbuf_put(&rb, ujson.ptr, ujson.len);
      (void)sbuf_puts(&rb, "]}");
      if (!sbuf_finish_arena(&rb, out_body)) {
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }

    if (femu_slice_eq(rp.custom_method, femu_slice_from_cstr("update"))) {
      bool has_admin_only =
          (femu_json_object_get(&jb, femu_slice_from_cstr("customAttributes")) != NULL ||
           femu_json_object_get(&jb, femu_slice_from_cstr("emailVerified")) != NULL ||
           femu_json_object_get(&jb, femu_slice_from_cstr("mfa")) != NULL ||
           femu_json_object_get(&jb, femu_slice_from_cstr("linkProviderUserInfo")) != NULL ||
           femu_json_object_get(&jb, femu_slice_from_cstr("disableUser")) != NULL);
      if (has_admin_only && !admin_bypass) {
        return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", "OPERATION_NOT_ALLOWED",
                              out_status, out_reason, out_content_type, out_body);
      }

      femu_slice_t uid = femu_slice_from_cstr("");
      const char *auth_err = "INVALID_ID_TOKEN";
      if (!resolve_authorized_account_uid(svc, &jb, admin_bypass, now, arena, &uid, &auth_err)) {
        return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", auth_err,
                              out_status, out_reason, out_content_type, out_body);
      }
      femu_slice_t ujson_ref;
      if (uid.len == 0U || !femu_btree_get(&svc->auth_store, uid_store_key(arena, uid), &ujson_ref)) {
        return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", "USER_NOT_FOUND",
                              out_status, out_reason, out_content_type, out_body);
      }
      /* Copy stored record into `arena` before zero-copy JSON parsing so `femu_btree_upsert`
       * freeing a `refcount == 1` leaf never invalidates borrowed `email` / `customClaims` slices! */
      femu_slice_t ujson = svc_arena_dup(arena, ujson_ref);
      if (ujson_ref.len > 0U && ujson.ptr == NULL) {
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_json_val_t ju;
      if (femu_json_parse(ujson, arena, &ju) != FEMU_JSON_OK || ju.kind != FEMU_JSON_OBJECT) {
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      const femu_json_val_t *jem = femu_json_object_get(&ju, femu_slice_from_cstr("email"));
      const femu_json_val_t *jnew_em = femu_json_object_get(&jb, femu_slice_from_cstr("email"));
      const femu_json_val_t *jdn = femu_json_object_get(&jb, femu_slice_from_cstr("displayName"));
      if (jdn == NULL) jdn = femu_json_object_get(&ju, femu_slice_from_cstr("displayName"));
      const femu_json_val_t *jph = femu_json_object_get(&ju, femu_slice_from_cstr("passwordHash"));
      const femu_json_val_t *jnew_pw = femu_json_object_get(&jb, femu_slice_from_cstr("password"));
      const femu_json_val_t *jca = femu_json_object_get(&jb, femu_slice_from_cstr("customAttributes"));

      femu_json_val_t parsed_claims;
      const femu_json_val_t *claims_ptr = femu_json_object_get(&ju, femu_slice_from_cstr("customClaims"));
      if (jca != NULL) {
        if (jca->kind != FEMU_JSON_STRING ||
            femu_json_parse(jca->u.str_val, arena, &parsed_claims) != FEMU_JSON_OK ||
            parsed_claims.kind != FEMU_JSON_OBJECT) {
          return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", "INVALID_CUSTOM_ATTRIBUTES",
                                out_status, out_reason, out_content_type, out_body);
        }
        claims_ptr = &parsed_claims;
      }

      femu_slice_t old_email =
          (jem != NULL && jem->kind == FEMU_JSON_STRING) ? jem->u.str_val : femu_slice_from_cstr("");
      femu_slice_t email = old_email;
      if (jnew_em != NULL) {
        if (jnew_em->kind != FEMU_JSON_STRING || jnew_em->u.str_val.len == 0U) {
          return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", "INVALID_EMAIL",
                                out_status, out_reason, out_content_type, out_body);
        }
        email = jnew_em->u.str_val;
      }

      femu_slice_t old_ek = femu_slice_from_bytes(NULL, 0U);
      if (old_email.len > 0U) {
        old_ek = lower_email_key(arena, old_email);
        if (old_ek.ptr == NULL) {
          return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
      }
      femu_slice_t new_ek = femu_slice_from_bytes(NULL, 0U);
      if (email.len > 0U) {
        new_ek = lower_email_key(arena, email);
        if (new_ek.ptr == NULL) {
          return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
      }
      if (jnew_em != NULL && (old_email.len == 0U || !femu_slice_eq(old_ek, new_ek))) {
        femu_slice_t ex_uid;
        if (femu_btree_get(&svc->auth_store, new_ek, &ex_uid) && !femu_slice_eq(ex_uid, uid)) {
          return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", "EMAIL_EXISTS",
                                out_status, out_reason, out_content_type, out_body);
        }
      }

      femu_slice_t dname = (jdn != NULL && jdn->kind == FEMU_JSON_STRING) ? jdn->u.str_val : femu_slice_from_cstr("");
      char new_pw_hex[65] = {0};
      femu_slice_t pwh = (jph != NULL && jph->kind == FEMU_JSON_STRING) ? jph->u.str_val : femu_slice_from_cstr("");
      if (jnew_pw != NULL && jnew_pw->kind == FEMU_JSON_STRING) {
        hash_password_hex(svc, jnew_pw->u.str_val, new_pw_hex);
        pwh = femu_slice_from_bytes((const uint8_t *)new_pw_hex, 64U);
      }

      svc_buf_t urec;
      sbuf_init(&urec, arena, 256U);
      (void)sbuf_puts(&urec, "{\"localId\":");
      (void)sbuf_put_json_str(&urec, uid);
      (void)sbuf_puts(&urec, ",\"email\":");
      (void)sbuf_put_json_str(&urec, email);
      (void)sbuf_puts(&urec, ",\"displayName\":");
      (void)sbuf_put_json_str(&urec, dname);
      (void)sbuf_puts(&urec, ",\"passwordHash\":");
      (void)sbuf_put_json_str(&urec, pwh);
      if (claims_ptr != NULL && claims_ptr->kind == FEMU_JSON_OBJECT) {
        femu_slice_t cj;
        if (femu_json_write(claims_ptr, arena, &cj) != FEMU_JSON_OK) {
          sbuf_free(&urec);
          return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        (void)sbuf_puts(&urec, ",\"customClaims\":");
        (void)sbuf_put(&urec, cj.ptr, cj.len);
      }
      (void)sbuf_put_byte(&urec, '}');
      femu_slice_t nujson;
      femu_slice_t uk = uid_store_key(arena, uid);
      if (uk.ptr == NULL || !sbuf_finish_arena(&urec, &nujson)) {
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }

      femu_slice_t id_tok, ref_tok;
      if (!issue_auth_tokens(svc, default_project_id, uid, email, claims_ptr, now, arena, &id_tok, &ref_tok)) {
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      svc_buf_t rb;
      sbuf_init(&rb, arena, 384U);
      (void)sbuf_puts(&rb, "{\"localId\":");
      (void)sbuf_put_json_str(&rb, uid);
      (void)sbuf_puts(&rb, ",\"email\":");
      (void)sbuf_put_json_str(&rb, email);
      (void)sbuf_puts(&rb, ",\"displayName\":");
      (void)sbuf_put_json_str(&rb, dname);
      (void)sbuf_puts(&rb, ",\"idToken\":\"");
      (void)sbuf_put(&rb, id_tok.ptr, id_tok.len);
      (void)sbuf_puts(&rb, "\",\"refreshToken\":\"");
      (void)sbuf_put(&rb, ref_tok.ptr, ref_tok.len);
      (void)sbuf_puts(&rb, "\"}");
      if (!sbuf_finish_arena(&rb, out_body)) {
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }

      femu_cow_btree_t staged_auth;
      femu_btree_fork_view(&svc->auth_store, &staged_auth);
      if (old_email.len > 0U && (email.len == 0U || !femu_slice_eq(old_ek, new_ek))) {
        if (femu_btree_remove(&staged_auth, old_ek, NULL) != FEMU_STORE_OK) {
          femu_btree_destroy(&staged_auth);
          return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
      }
      if (email.len > 0U &&
          femu_btree_upsert(&staged_auth, new_ek, uid, NULL) != FEMU_STORE_OK) {
        femu_btree_destroy(&staged_auth);
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (femu_btree_upsert(&staged_auth, uk, nujson, NULL) != FEMU_STORE_OK) {
        femu_btree_destroy(&staged_auth);
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_btree_adopt_fork(&svc->auth_store, &staged_auth);

      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }

    if (femu_slice_eq(rp.custom_method, femu_slice_from_cstr("delete"))) {
      femu_slice_t uid = femu_slice_from_cstr("");
      const char *auth_err = "INVALID_ID_TOKEN";
      if (!resolve_authorized_account_uid(svc, &jb, admin_bypass, now, arena, &uid, &auth_err)) {
        return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", auth_err,
                              out_status, out_reason, out_content_type, out_body);
      }
      femu_slice_t ujson_ref;
      if (uid.len == 0U || !femu_btree_get(&svc->auth_store, uid_store_key(arena, uid), &ujson_ref)) {
        return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", "USER_NOT_FOUND",
                              out_status, out_reason, out_content_type, out_body);
      }
      femu_slice_t ujson = svc_arena_dup(arena, ujson_ref);
      femu_json_val_t ju;
      if ((ujson_ref.len > 0U && ujson.ptr == NULL) ||
          femu_json_parse(ujson, arena, &ju) != FEMU_JSON_OK || ju.kind != FEMU_JSON_OBJECT) {
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_cow_btree_t staged_auth;
      femu_btree_fork_view(&svc->auth_store, &staged_auth);
      const femu_json_val_t *jem = femu_json_object_get(&ju, femu_slice_from_cstr("email"));
      if (jem != NULL && jem->kind == FEMU_JSON_STRING && jem->u.str_val.len > 0U) {
        femu_slice_t ek = lower_email_key(arena, jem->u.str_val);
        if (ek.ptr == NULL || femu_btree_remove(&staged_auth, ek, NULL) != FEMU_STORE_OK) {
          femu_btree_destroy(&staged_auth);
          return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
      }
      femu_slice_t uk = uid_store_key(arena, uid);
      if (uk.ptr == NULL || femu_btree_remove(&staged_auth, uk, NULL) != FEMU_STORE_OK) {
        femu_btree_destroy(&staged_auth);
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_btree_adopt_fork(&svc->auth_store, &staged_auth);
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      *out_body = femu_slice_from_cstr("{\"kind\":\"identitytoolkit#DeleteAccountResponse\"}");
      return true;
    }
  }

  /* 3. Secure Token refresh endpoint: `POST /securetoken.googleapis.com/v1/token` */
  if (femu_slice_eq(req->method, femu_slice_from_cstr("POST")) && rp.custom_method.len == 0U &&
      rp.segment_count == 3U &&
      femu_slice_eq(rp.segments[0], femu_slice_from_cstr("securetoken.googleapis.com")) &&
      femu_slice_eq(rp.segments[1], femu_slice_from_cstr("v1")) &&
      femu_slice_eq(rp.segments[2], femu_slice_from_cstr("token"))) {
    femu_slice_t rtok = femu_slice_from_cstr("");
    femu_json_val_t jb;
    if (femu_json_parse(req->body, arena, &jb) == FEMU_JSON_OK && jb.kind == FEMU_JSON_OBJECT) {
      const femu_json_val_t *jrt = femu_json_object_get(&jb, femu_slice_from_cstr("refresh_token"));
      if (jrt == NULL) jrt = femu_json_object_get(&jb, femu_slice_from_cstr("refreshToken"));
      if (jrt != NULL && jrt->kind == FEMU_JSON_STRING) rtok = jrt->u.str_val;
    } else {
      query_params_t form_qp;
      parse_query_params(req->body, arena, &form_qp);
      (void)get_query_param(&form_qp, "refresh_token", &rtok);
    }
    if (rtok.len < 6U || memcmp(rtok.ptr, "rt.", 3U) != 0) {
      return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", "INVALID_REFRESH_TOKEN",
                            out_status, out_reason, out_content_type, out_body);
    }
    size_t dot2 = 3U;
    while (dot2 < rtok.len && rtok.ptr[dot2] != '.') dot2++;
    if (dot2 >= rtok.len) {
      return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", "INVALID_REFRESH_TOKEN",
                            out_status, out_reason, out_content_type, out_body);
    }
    femu_slice_t uid, mac_raw;
    if (femu_base64url_decode(femu_slice_from_bytes(rtok.ptr + 3U, dot2 - 3U), arena, &uid) != FEMU_CRYPTO_OK ||
        femu_base64url_decode(femu_slice_from_bytes(rtok.ptr + dot2 + 1U, rtok.len - dot2 - 1U), arena, &mac_raw) != FEMU_CRYPTO_OK ||
        mac_raw.len != 16U) {
      return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", "INVALID_REFRESH_TOKEN",
                            out_status, out_reason, out_content_type, out_body);
    }
    uint8_t exp_mac[32];
    femu_hmac_sha256(svc->jwt_secret, uid, exp_mac);
    femu_slice_t ujson_ref;
    if (!femu_ct_slice_eq(mac_raw, femu_slice_from_bytes(exp_mac, 16U)) ||
        !femu_btree_get(&svc->auth_store, uid_store_key(arena, uid), &ujson_ref)) {
      return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", "USER_NOT_FOUND",
                            out_status, out_reason, out_content_type, out_body);
    }
    femu_slice_t ujson = svc_arena_dup(arena, ujson_ref);
    femu_json_val_t ju;
    if ((ujson_ref.len > 0U && ujson.ptr == NULL) ||
        femu_json_parse(ujson, arena, &ju) != FEMU_JSON_OK || ju.kind != FEMU_JSON_OBJECT) {
      return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    const femu_json_val_t *jem = femu_json_object_get(&ju, femu_slice_from_cstr("email"));
    const femu_json_val_t *jclaims = femu_json_object_get(&ju, femu_slice_from_cstr("customClaims"));
    femu_slice_t email = (jem != NULL && jem->kind == FEMU_JSON_STRING) ? jem->u.str_val : femu_slice_from_cstr("");
    femu_slice_t id_tok = femu_slice_from_cstr("");
    femu_slice_t new_rt = femu_slice_from_cstr("");
    if (!issue_auth_tokens(svc, default_project_id, uid, email, jclaims, now, arena, &id_tok, &new_rt)) {
      return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }

    svc_buf_t rb;
    sbuf_init(&rb, arena, 384U);
    (void)sbuf_puts(&rb, "{\"id_token\":\"");
    (void)sbuf_put(&rb, id_tok.ptr, id_tok.len);
    (void)sbuf_puts(&rb, "\",\"refresh_token\":\"");
    (void)sbuf_put(&rb, new_rt.ptr, new_rt.len);
    (void)sbuf_puts(&rb, "\",\"user_id\":");
    (void)sbuf_put_json_str(&rb, uid);
    (void)sbuf_puts(&rb, ",\"expires_in\":\"3600\",\"token_type\":\"Bearer\"}");
    if (!sbuf_finish_arena(&rb, out_body)) {
      return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    return true;
  }

  /* 4. Firebase Storage (`/v0/b/{bucket}/o[/{name...}]`) & GCS Admin (`/upload/storage/v1/b/{bucket}/o` & `/b/{bucket}/o`) */
  bool is_fb_storage = (req->path_raw.len > 6U && memcmp(req->path_raw.ptr, "/v0/b/", 6U) == 0 && has_st_pre);
  bool is_gcs_upload = (req->path_raw.len > 21U && memcmp(req->path_raw.ptr, "/upload/storage/v1/b/", 21U) == 0 && has_st_pre);
  bool is_gcs_obj = (req->path_raw.len > 3U && memcmp(req->path_raw.ptr, "/b/", 3U) == 0 && has_st_pre);

  if (is_fb_storage || is_gcs_upload || is_gcs_obj) {
    /* GCS JSON API (`/b/...`, `/upload/storage/v1/b/...`) skips Storage Rules and is therefore
     * restricted to privileged Admin SDK callers (`Authorization: Bearer owner`)! */
    if ((is_gcs_upload || is_gcs_obj) && !admin_bypass) {
      return reply_svc_err(
          FEMU_SVC_ERR_PERMISSION_DENIED, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_slice_t bucket = st_pre_bucket;
    femu_slice_t obj_name = st_pre_obj;
    if (obj_name.len == 0U) {
      (void)get_query_param(&qp, "name", &obj_name);
    }
    if (bucket.len == 0U || bucket.len > 222U) {
      return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", "Invalid bucket name",
                            out_status, out_reason, out_content_type, out_body);
    }
    for (size_t bi = 0U; bi < bucket.len; bi++) {
      uint8_t bc = bucket.ptr[bi];
      if (bc == '/' || bc < 0x20U || bc == 0x7FU) {
        return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", "Invalid bucket name",
                              out_status, out_reason, out_content_type, out_body);
      }
    }
    if (obj_name.len == 0U || obj_name.len > 1024U) {
      return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", "Invalid object name",
                            out_status, out_reason, out_content_type, out_body);
    }
    if (obj_name.ptr[0] == '/' || obj_name.ptr[obj_name.len - 1U] == '/') {
      return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT",
                            "Object name must not contain empty path segments",
                            out_status, out_reason, out_content_type, out_body);
    }
    for (size_t oi = 0U; oi < obj_name.len; oi++) {
      uint8_t oc = obj_name.ptr[oi];
      if (oc < 0x20U || oc == 0x7FU || (oc == '/' && oi + 1U < obj_name.len && obj_name.ptr[oi + 1U] == '/')) {
        return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT",
                              "Object name contains invalid characters or empty segments",
                              out_status, out_reason, out_content_type, out_body);
      }
    }

    /* Build Storage Rules path `["b", bucket, "o", seg1, seg2, ...]` without silent truncation */
    femu_slice_t st_segs[128];
    size_t st_scnt = 0U;
    st_segs[st_scnt++] = femu_slice_from_cstr("b");
    st_segs[st_scnt++] = bucket;
    st_segs[st_scnt++] = femu_slice_from_cstr("o");
    size_t p = 0U;
    while (p < obj_name.len) {
      if (st_scnt >= 128U) {
        return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT",
                              "Object path exceeds maximum segment depth",
                              out_status, out_reason, out_content_type, out_body);
      }
      size_t st = p;
      while (p < obj_name.len && obj_name.ptr[p] != '/') p++;
      st_segs[st_scnt++] = femu_slice_from_bytes(obj_name.ptr + st, p - st);
      if (p < obj_name.len && obj_name.ptr[p] == '/') p++;
    }

    svc_buf_t sk_buf;
    sbuf_init(&sk_buf, arena, 16U + bucket.len + obj_name.len);
    (void)sbuf_puts(&sk_buf, "obj/");
    (void)sbuf_put(&sk_buf, bucket.ptr, bucket.len);
    (void)sbuf_put_byte(&sk_buf, '/');
    (void)sbuf_put(&sk_buf, obj_name.ptr, obj_name.len);
    femu_slice_t skey;
    if (!sbuf_finish_arena(&sk_buf, &skey)) {
      return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }

    femu_slice_t existing_raw_ref;
    bool ex_found = femu_btree_get(&svc->storage_store, skey, &existing_raw_ref);
    femu_json_val_t ex_json;
    memset(&ex_json, 0, sizeof(ex_json));
    femu_cel_val_t ex_res_map;
    memset(&ex_res_map, 0, sizeof(ex_res_map));
    if (ex_found) {
      femu_slice_t existing_raw = svc_arena_dup(arena, existing_raw_ref);
      if (existing_raw_ref.len > 0U && existing_raw.ptr == NULL) {
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (femu_json_parse(existing_raw, arena, &ex_json) != FEMU_JSON_OK ||
          !build_storage_existing_resource(bucket, obj_name, &ex_json, arena, &ex_res_map)) {
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
    }

    bool enforce_st_rules = is_fb_storage && !admin_bypass && svc->active_rules != NULL;

    if (femu_slice_eq(req->method, femu_slice_from_cstr("POST")) ||
        femu_slice_eq(req->method, femu_slice_from_cstr("PUT"))) {
      femu_slice_t ct = femu_slice_from_cstr("application/octet-stream");
      (void)femu_http1_get_header(req, "content-type", &ct);
      femu_slice_t dl_tok = femu_slice_from_cstr("");
      (void)get_query_param(&qp, "downloadTokens", &dl_tok);

      /* Prepare `request.resource` map `{name, bucket, size, contentType}` for Storage Rules */
      if (enforce_st_rules) {
        femu_cel_kv_t r_ents[4];
        femu_cel_val_t r_vs[4];
        memset(r_vs, 0, sizeof(r_vs));
        r_vs[0].kind = FEMU_CEL_VAL_STRING; r_vs[0].u.slice_v = obj_name;
        r_vs[1].kind = FEMU_CEL_VAL_STRING; r_vs[1].u.slice_v = bucket;
        r_vs[2].kind = FEMU_CEL_VAL_INT;    r_vs[2].u.int_v = (int64_t)req->body.len;
        r_vs[3].kind = FEMU_CEL_VAL_STRING; r_vs[3].u.slice_v = ct;
        r_ents[0] = (femu_cel_kv_t){femu_slice_from_cstr("name"), &r_vs[0]};
        r_ents[1] = (femu_cel_kv_t){femu_slice_from_cstr("bucket"), &r_vs[1]};
        r_ents[2] = (femu_cel_kv_t){femu_slice_from_cstr("size"), &r_vs[2]};
        r_ents[3] = (femu_cel_kv_t){femu_slice_from_cstr("contentType"), &r_vs[3]};
        femu_cel_val_t rq_map = {.kind = FEMU_CEL_VAL_MAP};
        rq_map.u.map_v.entries = r_ents;
        rq_map.u.map_v.count = 4U;

        svc_rules_lookup_ctx_t lctx = {svc, default_project_id, NULL, NULL};
        femu_cel_eval_req_t ereq;
        memset(&ereq, 0, sizeof(ereq));
        ereq.service = FEMU_CEL_SERVICE_STORAGE;
        ereq.method = ex_found ? FEMU_CEL_METHOD_UPDATE : FEMU_CEL_METHOD_CREATE;
        ereq.path_segs = st_segs;
        ereq.path_seg_count = st_scnt;
        ereq.request_time = now;
        ereq.auth = auth;
        ereq.has_existing_resource = ex_found;
        ereq.existing_resource = ex_found ? &ex_res_map : NULL;
        ereq.include_request_resource = true;
        ereq.has_request_resource = true;
        ereq.request_resource = &rq_map;
        ereq.max_doc_reads = FEMU_CEL_DOC_READS_STORAGE;
        ereq.doc_lookup = svc_doc_lookup_cb;
        ereq.doc_lookup_ctx = &lctx;

        femu_cel_eval_res_t eres;
        if (femu_cel_evaluate(svc->active_rules, &ereq, arena, &eres) != FEMU_CEL_OK ||
            eres.decision != FEMU_CEL_DECISION_ALLOW) {
          return reply_svc_err(FEMU_SVC_ERR_PERMISSION_DENIED, arena, out_status, out_reason, out_content_type, out_body);
        }
      }

      uint32_t crc = femu_crc32c(req->body);
      uint8_t crc_be[4] = {(uint8_t)(crc >> 24U), (uint8_t)(crc >> 16U), (uint8_t)(crc >> 8U), (uint8_t)crc};
      femu_slice_t crc_b64, data_b64;
      if (femu_base64_std_encode(femu_slice_from_bytes(crc_be, 4U), arena, &crc_b64) != FEMU_CRYPTO_OK ||
          femu_base64_std_encode(req->body, arena, &data_b64) != FEMU_CRYPTO_OK) {
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (dl_tok.len == 0U && !svc_mint_uuid_v4(arena, &dl_tok)) {
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      uint64_t gen = svc->next_storage_gen++;

      svc_buf_t st_rec;
      sbuf_init(&st_rec, arena, 256U + data_b64.len);
      char meta_num[128];
      int mn = snprintf(meta_num, sizeof(meta_num),
                        ",\"generation\":\"%" PRIu64 "\",\"size\":\"%zu\",\"etag\":\"\\\"%08x\\\"\"",
                        gen, req->body.len, crc);
      (void)sbuf_puts(&st_rec, "{\"name\":");
      (void)sbuf_put_json_str(&st_rec, obj_name);
      (void)sbuf_puts(&st_rec, ",\"bucket\":");
      (void)sbuf_put_json_str(&st_rec, bucket);
      (void)sbuf_puts(&st_rec, ",\"contentType\":");
      (void)sbuf_put_json_str(&st_rec, ct);
      (void)sbuf_put(&st_rec, meta_num, (size_t)mn);
      (void)sbuf_puts(&st_rec, ",\"crc32c\":\"");
      (void)sbuf_put(&st_rec, crc_b64.ptr, crc_b64.len);
      (void)sbuf_puts(&st_rec, "\",\"downloadTokens\":");
      (void)sbuf_put_json_str(&st_rec, dl_tok);
      (void)sbuf_puts(&st_rec, ",\"dataB64\":\"");
      (void)sbuf_put(&st_rec, data_b64.ptr, data_b64.len);
      (void)sbuf_puts(&st_rec, "\"}");

      femu_slice_t rec_slice;
      if (!sbuf_finish_arena(&st_rec, &rec_slice) ||
          femu_btree_upsert(&svc->storage_store, skey, rec_slice, NULL) != FEMU_STORE_OK) {
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }

      /* Return public metadata JSON (without internal `dataB64`) */
      svc_buf_t pub;
      sbuf_init(&pub, arena, 256U);
      (void)sbuf_puts(&pub, "{\"name\":");
      (void)sbuf_put_json_str(&pub, obj_name);
      (void)sbuf_puts(&pub, ",\"bucket\":");
      (void)sbuf_put_json_str(&pub, bucket);
      (void)sbuf_puts(&pub, ",\"contentType\":");
      (void)sbuf_put_json_str(&pub, ct);
      (void)sbuf_put(&pub, meta_num, (size_t)mn);
      (void)sbuf_puts(&pub, ",\"crc32c\":\"");
      (void)sbuf_put(&pub, crc_b64.ptr, crc_b64.len);
      (void)sbuf_puts(&pub, "\",\"downloadTokens\":");
      (void)sbuf_put_json_str(&pub, dl_tok);
      (void)sbuf_put_byte(&pub, '}');
      if (!sbuf_finish_arena(&pub, out_body)) {
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }

    if (femu_slice_eq(req->method, femu_slice_from_cstr("GET"))) {
      femu_slice_t alt = femu_slice_from_cstr("");
      femu_slice_t q_tok = femu_slice_from_cstr("");
      (void)get_query_param(&qp, "alt", &alt);
      (void)get_query_param(&qp, "token", &q_tok);

      bool tok_bypass = false;
      if (ex_found && q_tok.len > 0U) {
        const femu_json_val_t *jdt = femu_json_object_get(&ex_json, femu_slice_from_cstr("downloadTokens"));
        if (jdt != NULL && jdt->kind == FEMU_JSON_STRING && femu_ct_slice_eq(jdt->u.str_val, q_tok)) {
          tok_bypass = true;
        }
      }

      if (enforce_st_rules && !tok_bypass) {
        svc_rules_lookup_ctx_t lctx = {svc, default_project_id, NULL, NULL};
        femu_cel_eval_req_t ereq;
        memset(&ereq, 0, sizeof(ereq));
        ereq.service = FEMU_CEL_SERVICE_STORAGE;
        ereq.method = FEMU_CEL_METHOD_GET;
        ereq.path_segs = st_segs;
        ereq.path_seg_count = st_scnt;
        ereq.request_time = now;
        ereq.auth = auth;
        ereq.has_existing_resource = ex_found;
        ereq.existing_resource = ex_found ? &ex_res_map : NULL;
        ereq.max_doc_reads = FEMU_CEL_DOC_READS_STORAGE;
        ereq.doc_lookup = svc_doc_lookup_cb;
        ereq.doc_lookup_ctx = &lctx;

        femu_cel_eval_res_t eres;
        if (femu_cel_evaluate(svc->active_rules, &ereq, arena, &eres) != FEMU_CEL_OK ||
            eres.decision != FEMU_CEL_DECISION_ALLOW) {
          return reply_svc_err(FEMU_SVC_ERR_PERMISSION_DENIED, arena, out_status, out_reason, out_content_type, out_body);
        }
      }

      if (!ex_found) {
        return reply_svc_err(FEMU_SVC_ERR_NOT_FOUND, arena, out_status, out_reason, out_content_type, out_body);
      }

      if (femu_slice_eq(alt, femu_slice_from_cstr("media"))) {
        const femu_json_val_t *jdb = femu_json_object_get(&ex_json, femu_slice_from_cstr("dataB64"));
        const femu_json_val_t *jct = femu_json_object_get(&ex_json, femu_slice_from_cstr("contentType"));
        femu_slice_t raw_bytes = femu_slice_from_bytes((const uint8_t *)"", 0U);
        if (jdb != NULL && jdb->kind == FEMU_JSON_STRING && jdb->u.str_val.len > 0U) {
          if (femu_base64_std_decode(jdb->u.str_val, arena, &raw_bytes) != FEMU_CRYPTO_OK) {
            return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
        }
        char *ct_cstr = "application/octet-stream";
        if (jct != NULL && jct->kind == FEMU_JSON_STRING && jct->u.str_val.len > 0U) {
          char *tmp_ct = (char *)femu_arena_alloc(arena, jct->u.str_val.len + 1U);
          if (tmp_ct != NULL) {
            memcpy(tmp_ct, jct->u.str_val.ptr, jct->u.str_val.len);
            tmp_ct[jct->u.str_val.len] = '\0';
            ct_cstr = tmp_ct;
          }
        }
        *out_status = 200U;
        *out_reason = "OK";
        *out_content_type = ct_cstr;
        *out_body = raw_bytes;
        return true;
      }

      /* Metadata GET (strip internal `dataB64`) */
      const femu_json_val_t *jct = femu_json_object_get(&ex_json, femu_slice_from_cstr("contentType"));
      const femu_json_val_t *jgen = femu_json_object_get(&ex_json, femu_slice_from_cstr("generation"));
      const femu_json_val_t *jsz = femu_json_object_get(&ex_json, femu_slice_from_cstr("size"));
      const femu_json_val_t *jcrc = femu_json_object_get(&ex_json, femu_slice_from_cstr("crc32c"));
      const femu_json_val_t *jdt = femu_json_object_get(&ex_json, femu_slice_from_cstr("downloadTokens"));
      svc_buf_t pub;
      sbuf_init(&pub, arena, 256U);
      (void)sbuf_puts(&pub, "{\"name\":");
      (void)sbuf_put_json_str(&pub, obj_name);
      (void)sbuf_puts(&pub, ",\"bucket\":");
      (void)sbuf_put_json_str(&pub, bucket);
      if (jct != NULL && jct->kind == FEMU_JSON_STRING) {
        (void)sbuf_puts(&pub, ",\"contentType\":");
        (void)sbuf_put_json_str(&pub, jct->u.str_val);
      }
      if (jgen != NULL && jgen->kind == FEMU_JSON_STRING) {
        (void)sbuf_puts(&pub, ",\"generation\":");
        (void)sbuf_put_json_str(&pub, jgen->u.str_val);
      }
      if (jsz != NULL && jsz->kind == FEMU_JSON_STRING) {
        (void)sbuf_puts(&pub, ",\"size\":");
        (void)sbuf_put_json_str(&pub, jsz->u.str_val);
      }
      if (jcrc != NULL && jcrc->kind == FEMU_JSON_STRING) {
        (void)sbuf_puts(&pub, ",\"crc32c\":");
        (void)sbuf_put_json_str(&pub, jcrc->u.str_val);
      }
      if (jdt != NULL && jdt->kind == FEMU_JSON_STRING) {
        (void)sbuf_puts(&pub, ",\"downloadTokens\":");
        (void)sbuf_put_json_str(&pub, jdt->u.str_val);
      }
      (void)sbuf_put_byte(&pub, '}');
      if (!sbuf_finish_arena(&pub, out_body)) {
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }

    if (femu_slice_eq(req->method, femu_slice_from_cstr("DELETE"))) {
      if (enforce_st_rules) {
        svc_rules_lookup_ctx_t lctx = {svc, default_project_id, NULL, NULL};
        femu_cel_eval_req_t ereq;
        memset(&ereq, 0, sizeof(ereq));
        ereq.service = FEMU_CEL_SERVICE_STORAGE;
        ereq.method = FEMU_CEL_METHOD_DELETE;
        ereq.path_segs = st_segs;
        ereq.path_seg_count = st_scnt;
        ereq.request_time = now;
        ereq.auth = auth;
        ereq.has_existing_resource = ex_found;
        ereq.existing_resource = ex_found ? &ex_res_map : NULL;
        ereq.max_doc_reads = FEMU_CEL_DOC_READS_STORAGE;
        ereq.doc_lookup = svc_doc_lookup_cb;
        ereq.doc_lookup_ctx = &lctx;
        femu_cel_eval_res_t eres;
        if (femu_cel_evaluate(svc->active_rules, &ereq, arena, &eres) != FEMU_CEL_OK ||
            eres.decision != FEMU_CEL_DECISION_ALLOW) {
          return reply_svc_err(FEMU_SVC_ERR_PERMISSION_DENIED, arena, out_status, out_reason, out_content_type, out_body);
        }
      }
      if (!ex_found) {
        return reply_svc_err(FEMU_SVC_ERR_NOT_FOUND, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (femu_btree_remove(&svc->storage_store, skey, NULL) != FEMU_STORE_OK) {
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      *out_status = 204U;
      *out_reason = "No Content";
      *out_content_type = NULL;
      *out_body = femu_slice_from_bytes(NULL, 0U);
      return true;
    }
  }

  /* 5. Firestore REST v1 (`/v1/projects/{project}/databases/{db}/documents...`) */
  if (rp.segment_count >= 6U &&
      femu_slice_eq(rp.segments[0], femu_slice_from_cstr("v1")) &&
      femu_slice_eq(rp.segments[1], femu_slice_from_cstr("projects")) &&
      femu_slice_eq(rp.segments[3], femu_slice_from_cstr("databases")) &&
      femu_slice_eq(rp.segments[5], femu_slice_from_cstr("documents"))) {
    femu_slice_t proj = rp.segments[2];
    femu_slice_t db = rp.segments[4];

    /* 5a. `:runQuery` */
    if (femu_slice_eq(req->method, femu_slice_from_cstr("POST")) &&
        femu_slice_eq(rp.custom_method, femu_slice_from_cstr("runQuery"))) {
      femu_slice_t parent_rel = femu_slice_from_cstr("");
      if (rp.segment_count > 6U) {
        svc_buf_t pr;
        sbuf_init(&pr, arena, 128U);
        for (size_t k = 6U; k < rp.segment_count; k++) {
          if (k > 6U) (void)sbuf_put_byte(&pr, '/');
          (void)sbuf_put(&pr, rp.segments[k].ptr, rp.segments[k].len);
        }
        if (!sbuf_finish_arena(&pr, &parent_rel)) {
          return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
      }
      femu_json_val_t jbody;
      if (femu_json_parse(req->body, arena, &jbody) != FEMU_JSON_OK || jbody.kind != FEMU_JSON_OBJECT) {
        return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      const femu_json_val_t *jsq = femu_json_object_get(&jbody, femu_slice_from_cstr("structuredQuery"));
      femu_structured_query_t sq;
      if (!parse_json_structured_query(jsq, parent_rel, arena, &sq)) {
        return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_fs_doc_t *docs = NULL;
      size_t dcnt = 0U;
      femu_svc_err_t qerr = femu_fs_run_query(
          svc, proj, db, &sq, &auth, admin_bypass, now, arena, &docs, &dcnt);
      if (qerr != FEMU_SVC_OK) {
        return reply_svc_err(qerr, arena, out_status, out_reason, out_content_type, out_body);
      }

      char rtime[FEMU_RFC3339_MAX_BYTES];
      (void)femu_format_rfc3339(now, true, rtime, NULL);
      svc_buf_t rb;
      sbuf_init(&rb, arena, 256U);
      (void)sbuf_put_byte(&rb, '[');
      if (dcnt == 0U) {
        (void)sbuf_puts(&rb, "{\"readTime\":\"");
        (void)sbuf_puts(&rb, rtime);
        (void)sbuf_puts(&rb, "\"}");
      } else {
        for (size_t i = 0U; i < dcnt; i++) {
          if (i > 0U) (void)sbuf_put_byte(&rb, ',');
          femu_slice_t dj;
          if (!femu_fs_doc_to_json(&docs[i], NULL, arena, &dj)) {
            sbuf_free(&rb);
            return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          (void)sbuf_puts(&rb, "{\"document\":");
          (void)sbuf_put(&rb, dj.ptr, dj.len);
          (void)sbuf_puts(&rb, ",\"readTime\":\"");
          (void)sbuf_puts(&rb, rtime);
          (void)sbuf_puts(&rb, "\"}");
        }
      }
      (void)sbuf_put_byte(&rb, ']');
      if (!sbuf_finish_arena(&rb, out_body)) {
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }

    /* 5b. `:batchGet` */
    if (femu_slice_eq(req->method, femu_slice_from_cstr("POST")) &&
        femu_slice_eq(rp.custom_method, femu_slice_from_cstr("batchGet")) &&
        rp.segment_count == 6U) {
      femu_json_val_t jbody;
      femu_json_err_t jerr = femu_json_parse(req->body, arena, &jbody);
      if (jerr == FEMU_JSON_ERR_OOM) {
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (jerr != FEMU_JSON_OK || jbody.kind != FEMU_JSON_OBJECT) {
        return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      const femu_json_val_t *jdocs = femu_json_object_get(&jbody, femu_slice_from_cstr("documents"));
      if (jdocs == NULL || jdocs->kind != FEMU_JSON_ARRAY) {
        return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }

      femu_fs_mask_t bmask = {NULL, 0U};
      const femu_json_val_t *jmask = femu_json_object_get(&jbody, femu_slice_from_cstr("mask"));
      if (jmask != NULL) {
        if (jmask->kind != FEMU_JSON_OBJECT) {
          return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
        }
        const femu_json_val_t *jfps = femu_json_object_get(jmask, femu_slice_from_cstr("fieldPaths"));
        if (jfps != NULL) {
          if (jfps->kind != FEMU_JSON_ARRAY) {
            return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
          }
          size_t mcnt = jfps->u.array_val.count;
          if (mcnt > 0U) {
            femu_slice_t *arr = (femu_slice_t *)femu_arena_alloc(arena, mcnt * sizeof(femu_slice_t));
            if (arr == NULL) {
              return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
            }
            for (size_t m = 0U; m < mcnt; m++) {
              if (jfps->u.array_val.items[m].kind != FEMU_JSON_STRING ||
                  jfps->u.array_val.items[m].u.str_val.len == 0U) {
                return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
              }
              arr[m] = jfps->u.array_val.items[m].u.str_val;
            }
            bmask.field_paths = arr;
            bmask.count = mcnt;
          }
        }
      }

      /* Pre-validate all document paths and enforce `(proj, db)` scope boundary */
      for (size_t i = 0U; i < jdocs->u.array_val.count; i++) {
        if (jdocs->u.array_val.items[i].kind != FEMU_JSON_STRING) {
          return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
        }
        femu_doc_path_view_t dvw;
        if (femu_firestore_parse_document_path(jdocs->u.array_val.items[i].u.str_val, &dvw) != FEMU_PATH_OK ||
            !femu_slice_eq(dvw.project_id, proj) ||
            !femu_slice_eq(dvw.database_id, db)) {
          return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
        }
      }

      char rtime[FEMU_RFC3339_MAX_BYTES];
      (void)femu_format_rfc3339(now, true, rtime, NULL);
      svc_read_budget_t batch_budget;
      memset(&batch_budget, 0, sizeof(batch_budget));
      svc_buf_t rb;
      sbuf_init(&rb, arena, 256U);
      (void)sbuf_put_byte(&rb, '[');
      for (size_t i = 0U; i < jdocs->u.array_val.count; i++) {
        femu_slice_t dname = jdocs->u.array_val.items[i].u.str_val;
        femu_doc_path_view_t dvw;
        (void)femu_firestore_parse_document_path(dname, &dvw);
        bool exists = false;
        femu_fs_doc_t doc;
        if (!load_stored_doc(svc->firestore_store, dname, arena, &exists, &doc)) {
          sbuf_free(&rb);
          return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        femu_svc_err_t rerr = check_firestore_rules_ex(svc,
                                                       &dvw,
                                                       FEMU_CEL_METHOD_GET,
                                                       &auth,
                                                       admin_bypass,
                                                       now,
                                                       exists ? &doc.fields_map : NULL,
                                                       false,
                                                       NULL,
                                                       false,
                                                       0LL,
                                                       false,
                                                       0LL,
                                                       NULL,
                                                       FEMU_CEL_DOC_READS_SINGLE,
                                                       &batch_budget,
                                                       false,
                                                       arena);
        if (rerr != FEMU_SVC_OK) {
          sbuf_free(&rb);
          return reply_svc_err(rerr, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (i > 0U) (void)sbuf_put_byte(&rb, ',');
        if (exists) {
          femu_slice_t dj;
          if (!femu_fs_doc_to_json(&doc, bmask.count > 0U ? &bmask : NULL, arena, &dj)) {
            sbuf_free(&rb);
            return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          (void)sbuf_puts(&rb, "{\"found\":");
          (void)sbuf_put(&rb, dj.ptr, dj.len);
          (void)sbuf_puts(&rb, ",\"readTime\":\"");
          (void)sbuf_puts(&rb, rtime);
          (void)sbuf_puts(&rb, "\"}");
        } else {
          (void)sbuf_puts(&rb, "{\"missing\":");
          (void)sbuf_put_json_str(&rb, dname);
          (void)sbuf_puts(&rb, ",\"readTime\":\"");
          (void)sbuf_puts(&rb, rtime);
          (void)sbuf_puts(&rb, "\"}");
        }
      }
      (void)sbuf_put_byte(&rb, ']');
      if (!sbuf_finish_arena(&rb, out_body)) {
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }

    /* 5c. `:commit` (Atomic multi-write batch + `REQUEST_TIME` transforms + `getAfter` support!) */
    if (femu_slice_eq(req->method, femu_slice_from_cstr("POST")) &&
        femu_slice_eq(rp.custom_method, femu_slice_from_cstr("commit")) &&
        rp.segment_count == 6U) {
      femu_json_val_t jbody;
      femu_json_err_t jerr = femu_json_parse(req->body, arena, &jbody);
      if (jerr == FEMU_JSON_ERR_OOM) {
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (jerr != FEMU_JSON_OK || jbody.kind != FEMU_JSON_OBJECT) {
        return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      const femu_json_val_t *jwrites = femu_json_object_get(&jbody, femu_slice_from_cstr("writes"));
      if (jwrites != NULL && jwrites->kind != FEMU_JSON_ARRAY) {
        return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      size_t wcnt = jwrites != NULL ? jwrites->u.array_val.count : 0U;

      /* Fork an O(1) CoW staging view `final_tree` from `svc->firestore_store`:
       * - Sequential writes in the batch compose on `final_tree`.
       * - Security Rules evaluate with `get()`/`exists()` pinned to pre-batch `svc->firestore_store`
       *   and `getAfter()`/`existsAfter()` reading post-batch `final_tree` (`rules.rs:884`).
       * - Each write gets `RULES-DOC-ACCESS-SINGLE = 10` reads, and the batch shares
       *   `RULES-DOC-ACCESS-MULTI-TOTAL = 20` distinct reads.
       * - Response body `out_body` is materialized in `arena` BEFORE `femu_btree_adopt_fork`,
       *   guaranteeing zero partial-commit or response-formatting OOM window! */
      typedef struct {
        bool is_delete;
        femu_cel_method_t rule_method;
        femu_slice_t doc_name;
        femu_doc_path_view_t vw;
        bool had_existing;
        femu_fs_doc_t before_doc;
        femu_fs_doc_t after_doc;
        femu_value_t *transform_results;
        size_t transform_result_count;
      } staged_write_t;

      staged_write_t *staged = NULL;
      if (wcnt > 0U) {
        staged = (staged_write_t *)femu_arena_alloc(arena, wcnt * sizeof(staged_write_t));
        if (staged == NULL) {
          return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
      }

      femu_cow_btree_t final_tree;
      femu_btree_fork_view(svc->firestore_store, &final_tree);
      femu_i128_t commit_ns = (wcnt > 0U) ? next_firestore_commit_ns(svc, now) : now;
      femu_timestamp_t commit_ts = i128_to_ts(commit_ns);

      for (size_t i = 0U; i < wcnt; i++) {
        const femu_json_val_t *wi = &jwrites->u.array_val.items[i];
        if (wi->kind != FEMU_JSON_OBJECT) {
          femu_btree_destroy(&final_tree);
          return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
        }
        memset(&staged[i], 0, sizeof(staged[i]));

        femu_fs_precond_t pc = {0};
        const femu_json_val_t *jcd = femu_json_object_get(wi, femu_slice_from_cstr("currentDocument"));
        if (!parse_json_precond(jcd, &pc)) {
          femu_btree_destroy(&final_tree);
          return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
        }

        const femu_json_val_t *jdel = femu_json_object_get(wi, femu_slice_from_cstr("delete"));
        const femu_json_val_t *jupd = femu_json_object_get(wi, femu_slice_from_cstr("update"));
        const femu_json_val_t *jtr = femu_json_object_get(wi, femu_slice_from_cstr("transform"));
        const femu_json_val_t *jum = femu_json_object_get(wi, femu_slice_from_cstr("updateMask"));
        const femu_json_val_t *jutr = femu_json_object_get(wi, femu_slice_from_cstr("updateTransforms"));

        if ((jdel != NULL) + (jupd != NULL) + (jtr != NULL) != 1) {
          femu_btree_destroy(&final_tree);
          return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
        }

        if (jdel != NULL) {
          if (jdel->kind != FEMU_JSON_STRING || jum != NULL || jutr != NULL) {
            femu_btree_destroy(&final_tree);
            return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
          }
          staged[i].is_delete = true;
          staged[i].rule_method = FEMU_CEL_METHOD_DELETE;
          staged[i].doc_name = jdel->u.str_val;
          if (femu_firestore_parse_document_path(staged[i].doc_name, &staged[i].vw) != FEMU_PATH_OK ||
              !femu_slice_eq(staged[i].vw.project_id, proj) ||
              !femu_slice_eq(staged[i].vw.database_id, db)) {
            femu_btree_destroy(&final_tree);
            return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
          }
          if (!load_stored_doc(&final_tree, staged[i].doc_name, arena, &staged[i].had_existing, &staged[i].before_doc)) {
            femu_btree_destroy(&final_tree);
            return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          femu_svc_err_t perr = check_precond(&pc, staged[i].had_existing, staged[i].before_doc.update_time, false, false);
          if (perr != FEMU_SVC_OK) {
            femu_btree_destroy(&final_tree);
            return reply_svc_err(perr, arena, out_status, out_reason, out_content_type, out_body);
          }
          if (staged[i].had_existing &&
              femu_btree_remove(&final_tree, staged[i].doc_name, NULL) != FEMU_STORE_OK) {
            femu_btree_destroy(&final_tree);
            return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
        } else if (jupd != NULL) {
          if (jupd->kind != FEMU_JSON_OBJECT) {
            femu_btree_destroy(&final_tree);
            return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
          }
          const femu_json_val_t *jn = femu_json_object_get(jupd, femu_slice_from_cstr("name"));
          if (jn == NULL || jn->kind != FEMU_JSON_STRING ||
              femu_firestore_parse_document_path(jn->u.str_val, &staged[i].vw) != FEMU_PATH_OK ||
              !femu_slice_eq(staged[i].vw.project_id, proj) ||
              !femu_slice_eq(staged[i].vw.database_id, db)) {
            femu_btree_destroy(&final_tree);
            return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
          }
          staged[i].doc_name = jn->u.str_val;
          if (!load_stored_doc(&final_tree, staged[i].doc_name, arena, &staged[i].had_existing, &staged[i].before_doc)) {
            femu_btree_destroy(&final_tree);
            return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          femu_svc_err_t perr = check_precond(&pc, staged[i].had_existing, staged[i].before_doc.update_time, false, false);
          if (perr != FEMU_SVC_OK) {
            femu_btree_destroy(&final_tree);
            return reply_svc_err(perr, arena, out_status, out_reason, out_content_type, out_body);
          }

          femu_slice_t upd_json;
          if (femu_json_write(jupd, arena, &upd_json) != FEMU_JSON_OK) {
            femu_btree_destroy(&final_tree);
            return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          femu_value_t in_fields;
          bool body_oom = false;
          if (!parse_doc_fields_body_ex(upd_json, arena, &in_fields, NULL, &body_oom) ||
              !validate_fields_map_write(&in_fields)) {
            femu_btree_destroy(&final_tree);
            return reply_svc_err(
                body_oom ? FEMU_SVC_ERR_OOM : FEMU_SVC_ERR_INVALID_ARGUMENT,
                arena, out_status, out_reason, out_content_type, out_body);
          }

          femu_value_t merged = in_fields;
          if (jum != NULL) {
            if (jum->kind != FEMU_JSON_OBJECT) {
              femu_btree_destroy(&final_tree);
              return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
            }
            /* Explicit `updateMask` present (`{}` or `{"fieldPaths":[...]}`): start from existing document! */
            if (staged[i].had_existing) {
              merged = staged[i].before_doc.fields_map;
            } else {
              memset(&merged, 0, sizeof(merged));
              merged.kind = FEMU_VAL_MAP;
            }
            const femu_json_val_t *jfps = femu_json_object_get(jum, femu_slice_from_cstr("fieldPaths"));
            if (jfps != NULL) {
              if (jfps->kind != FEMU_JSON_ARRAY) {
                femu_btree_destroy(&final_tree);
                return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
              }
              for (size_t m = 0U; m < jfps->u.array_val.count; m++) {
                if (jfps->u.array_val.items[m].kind != FEMU_JSON_STRING) {
                  femu_btree_destroy(&final_tree);
                  return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
                }
                femu_slice_t fp = jfps->u.array_val.items[m].u.str_val;
                femu_slice_t segs[32];
                size_t scnt = split_field_path(fp, segs);
                if (scnt == 0U) {
                  femu_btree_destroy(&final_tree);
                  return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
                }
                for (size_t s = 0U; s < scnt; s++) {
                  if (femu_firestore_validate_field_name(segs[s], false) != FEMU_PATH_OK) {
                    femu_btree_destroy(&final_tree);
                    return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
                  }
                }
                const femu_value_t *nv = lookup_field_path(&in_fields, fp);
                if (!map_set_path(&merged, segs, scnt, nv, arena)) {
                  femu_btree_destroy(&final_tree);
                  return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
                }
              }
            }
          }

          bool tf_oom = false;
          if (!apply_field_transforms_json(jutr,
                                           commit_ts,
                                           &merged,
                                           arena,
                                           &staged[i].transform_results,
                                           &staged[i].transform_result_count,
                                           &tf_oom)) {
            femu_btree_destroy(&final_tree);
            return reply_svc_err(tf_oom ? FEMU_SVC_ERR_OOM : FEMU_SVC_ERR_INVALID_ARGUMENT,
                                 arena, out_status, out_reason, out_content_type, out_body);
          }
          if (!validate_fields_map_write(&merged)) {
            femu_btree_destroy(&final_tree);
            return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
          }

          staged[i].rule_method =
              ((pc.has_exists && pc.exists) || pc.has_update_time ||
               (!pc.has_exists && staged[i].had_existing))
                  ? FEMU_CEL_METHOD_UPDATE
                  : FEMU_CEL_METHOD_CREATE;
          staged[i].after_doc.name = staged[i].doc_name;
          staged[i].after_doc.fields_map = merged;
          staged[i].after_doc.create_time = staged[i].had_existing ? staged[i].before_doc.create_time : commit_ts;
          staged[i].after_doc.update_time = commit_ts;
          if (!save_stored_doc(&final_tree, &staged[i].after_doc, arena)) {
            femu_btree_destroy(&final_tree);
            return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
        } else {
          if (jtr->kind != FEMU_JSON_OBJECT || jum != NULL || jutr != NULL) {
            femu_btree_destroy(&final_tree);
            return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
          }
          const femu_json_val_t *jdn = femu_json_object_get(jtr, femu_slice_from_cstr("document"));
          const femu_json_val_t *jfts = femu_json_object_get(jtr, femu_slice_from_cstr("fieldTransforms"));
          if (jdn == NULL || jdn->kind != FEMU_JSON_STRING ||
              femu_firestore_parse_document_path(jdn->u.str_val, &staged[i].vw) != FEMU_PATH_OK ||
              !femu_slice_eq(staged[i].vw.project_id, proj) ||
              !femu_slice_eq(staged[i].vw.database_id, db)) {
            femu_btree_destroy(&final_tree);
            return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
          }
          staged[i].doc_name = jdn->u.str_val;
          if (!load_stored_doc(&final_tree, staged[i].doc_name, arena, &staged[i].had_existing, &staged[i].before_doc)) {
            femu_btree_destroy(&final_tree);
            return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          femu_svc_err_t perr = check_precond(&pc, staged[i].had_existing, staged[i].before_doc.update_time, false, false);
          if (perr != FEMU_SVC_OK) {
            femu_btree_destroy(&final_tree);
            return reply_svc_err(perr, arena, out_status, out_reason, out_content_type, out_body);
          }
          femu_value_t merged = staged[i].had_existing
                                    ? staged[i].before_doc.fields_map
                                    : (femu_value_t){.kind = FEMU_VAL_MAP};
          bool tf_oom = false;
          if (!apply_field_transforms_json(jfts,
                                           commit_ts,
                                           &merged,
                                           arena,
                                           &staged[i].transform_results,
                                           &staged[i].transform_result_count,
                                           &tf_oom)) {
            femu_btree_destroy(&final_tree);
            return reply_svc_err(tf_oom ? FEMU_SVC_ERR_OOM : FEMU_SVC_ERR_INVALID_ARGUMENT,
                                 arena, out_status, out_reason, out_content_type, out_body);
          }
          if (!validate_fields_map_write(&merged)) {
            femu_btree_destroy(&final_tree);
            return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
          }
          staged[i].rule_method =
              ((pc.has_exists && pc.exists) || pc.has_update_time ||
               (!pc.has_exists && staged[i].had_existing))
                  ? FEMU_CEL_METHOD_UPDATE
                  : FEMU_CEL_METHOD_CREATE;
          staged[i].after_doc.name = staged[i].doc_name;
          staged[i].after_doc.fields_map = merged;
          staged[i].after_doc.create_time = staged[i].had_existing ? staged[i].before_doc.create_time : commit_ts;
          staged[i].after_doc.update_time = commit_ts;
          if (!save_stored_doc(&final_tree, &staged[i].after_doc, arena)) {
            femu_btree_destroy(&final_tree);
            return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
        }
      }

      /* Evaluate Security Rules for every write (`get()` = pre-batch store, `getAfter()` = `&final_tree`) */
      if (!admin_bypass && svc->active_rules != NULL && wcnt > 0U) {
        svc_read_budget_t commit_budget;
        memset(&commit_budget, 0, sizeof(commit_budget));
        for (size_t i = 0U; i < wcnt; i++) {
          femu_svc_err_t rerr = check_firestore_rules_ex(
              svc,
              &staged[i].vw,
              staged[i].rule_method,
              &auth,
              false,
              now,
              staged[i].had_existing ? &staged[i].before_doc.fields_map : NULL,
              true,
              staged[i].is_delete ? NULL : &staged[i].after_doc.fields_map,
              false,
              0LL,
              false,
              0LL,
              &final_tree,
              FEMU_CEL_DOC_READS_SINGLE,
              &commit_budget,
              false,
              arena);
          if (rerr != FEMU_SVC_OK) {
            femu_btree_destroy(&final_tree);
            return reply_svc_err(rerr, arena, out_status, out_reason, out_content_type, out_body);
          }
        }
      }

      /* Format `CommitResponse` into `arena` BEFORE adopting `final_tree` so OOM leaves zero partial state! */
      char ctime[FEMU_RFC3339_MAX_BYTES];
      (void)femu_format_rfc3339(commit_ns, true, ctime, NULL);
      svc_buf_t rb;
      sbuf_init(&rb, arena, 256U);
      (void)sbuf_puts(&rb, "{\"writeResults\":[");
      for (size_t i = 0U; i < wcnt; i++) {
        if (i > 0U) (void)sbuf_put_byte(&rb, ',');
        if (staged[i].is_delete) {
          (void)sbuf_puts(&rb, "{}");
        } else {
          (void)sbuf_puts(&rb, "{\"updateTime\":\"");
          (void)sbuf_puts(&rb, ctime);
          (void)sbuf_put_byte(&rb, '"');
          if (staged[i].transform_result_count > 0U) {
            (void)sbuf_puts(&rb, ",\"transformResults\":[");
            for (size_t t = 0U; t < staged[i].transform_result_count; t++) {
              if (t > 0U) (void)sbuf_put_byte(&rb, ',');
              if (!write_value_json(&rb, &staged[i].transform_results[t])) {
                rb.oom = true;
              }
            }
            (void)sbuf_put_byte(&rb, ']');
          }
          (void)sbuf_put_byte(&rb, '}');
        }
      }
      (void)sbuf_puts(&rb, "],\"commitTime\":\"");
      (void)sbuf_puts(&rb, ctime);
      (void)sbuf_puts(&rb, "\"}");
      if (!sbuf_finish_arena(&rb, out_body)) {
        femu_btree_destroy(&final_tree);
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }

      /* Commit all staged writes atomically in O(1) */
      femu_btree_adopt_fork(svc->firestore_store, &final_tree);
      if (wcnt > 0U) {
        svc->last_commit_ns = commit_ns;
        svc->has_last_commit_ns = true;
      }

      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }

    /* 5d. Collection routes (`rp.segment_count >= 7`, odd segment count: `CreateDocument` & `ListDocuments`) */
    if (rp.custom_method.len == 0U && rp.segment_count >= 7U && ((rp.segment_count - 6U) % 2U) == 1U) {
      femu_slice_t parent_rel = femu_slice_from_cstr("");
      if (rp.segment_count > 7U) {
        svc_buf_t pr;
        sbuf_init(&pr, arena, 128U);
        for (size_t k = 6U; k + 1U < rp.segment_count; k++) {
          if (k > 6U) (void)sbuf_put_byte(&pr, '/');
          (void)sbuf_put(&pr, rp.segments[k].ptr, rp.segments[k].len);
        }
        if (!sbuf_finish_arena(&pr, &parent_rel)) {
          return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
      }
      femu_slice_t col_id = rp.segments[rp.segment_count - 1U];

      if (femu_slice_eq(req->method, femu_slice_from_cstr("POST"))) {
        /* `CreateDocument`: `?documentId={id}` or auto-generated ID */
        femu_slice_t doc_id = femu_slice_from_cstr("");
        if (!get_query_param(&qp, "documentId", &doc_id) || doc_id.len == 0U) {
          char auto_id[48];
          int an = snprintf(auto_id, sizeof(auto_id), "doc-%" PRIu64, svc->next_uid_seq++);
          doc_id = svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)auto_id, (size_t)an));
        }
        svc_buf_t dn;
        sbuf_init(&dn, arena, 256U);
        for (size_t k = 1U; k < rp.segment_count; k++) {
          (void)sbuf_put(&dn, rp.segments[k].ptr, rp.segments[k].len);
          (void)sbuf_put_byte(&dn, '/');
        }
        (void)sbuf_put(&dn, doc_id.ptr, doc_id.len);
        femu_slice_t doc_name;
        if (!sbuf_finish_arena(&dn, &doc_name)) {
          return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }

        femu_value_t fields;
        if (!parse_doc_fields_body(req->body, arena, &fields, NULL)) {
          return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
        }
        femu_fs_doc_t created;
        femu_svc_err_t cerr = femu_fs_create_doc(
            svc, doc_name, &fields, &auth, admin_bypass, now, arena, &created);
        if (cerr != FEMU_SVC_OK) {
          return reply_svc_err(cerr, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (!femu_fs_doc_to_json(&created, NULL, arena, out_body)) {
          return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        *out_status = 200U;
        *out_reason = "OK";
        *out_content_type = "application/json";
        return true;
      }

      if (femu_slice_eq(req->method, femu_slice_from_cstr("GET"))) {
        /* `ListDocuments` */
        femu_structured_query_t sq;
        memset(&sq, 0, sizeof(sq));
        sq.parent_doc = parent_rel;
        sq.collection_id = col_id;
        femu_slice_t ps_str;
        if (get_query_param(&qp, "pageSize", &ps_str)) {
          int64_t ps = 0LL;
          if (parse_i64_decimal_slice(ps_str, &ps) && ps > 0LL) {
            sq.has_limit = true;
            sq.limit = (uint32_t)ps;
          }
        }
        femu_fs_doc_t *docs = NULL;
        size_t dcnt = 0U;
        femu_svc_err_t qerr = femu_fs_run_query(
            svc, proj, db, &sq, &auth, admin_bypass, now, arena, &docs, &dcnt);
        if (qerr != FEMU_SVC_OK) {
          return reply_svc_err(qerr, arena, out_status, out_reason, out_content_type, out_body);
        }
        svc_buf_t rb;
        sbuf_init(&rb, arena, 256U);
        if (dcnt == 0U) {
          (void)sbuf_puts(&rb, "{}");
        } else {
          (void)sbuf_puts(&rb, "{\"documents\":[");
          for (size_t i = 0U; i < dcnt; i++) {
            if (i > 0U) (void)sbuf_put_byte(&rb, ',');
            femu_slice_t dj;
            if (!femu_fs_doc_to_json(&docs[i], NULL, arena, &dj)) {
              sbuf_free(&rb);
              return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
            }
            (void)sbuf_put(&rb, dj.ptr, dj.len);
          }
          (void)sbuf_puts(&rb, "]}");
        }
        if (!sbuf_finish_arena(&rb, out_body)) {
          return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        *out_status = 200U;
        *out_reason = "OK";
        *out_content_type = "application/json";
        return true;
      }
    }

    /* 5e. Single Document routes (`rp.segment_count >= 8`, even segment count: `GET`, `PATCH`, `PUT`, `DELETE`) */
    if (rp.custom_method.len == 0U && rp.segment_count >= 8U && ((rp.segment_count - 6U) % 2U) == 0U) {
      svc_buf_t dn;
      sbuf_init(&dn, arena, 256U);
      for (size_t k = 1U; k < rp.segment_count; k++) {
        if (k > 1U) (void)sbuf_put_byte(&dn, '/');
        (void)sbuf_put(&dn, rp.segments[k].ptr, rp.segments[k].len);
      }
      femu_slice_t doc_name;
      if (!sbuf_finish_arena(&dn, &doc_name)) {
        return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }

      if (femu_slice_eq(req->method, femu_slice_from_cstr("GET"))) {
        femu_fs_mask_t mask;
        femu_fs_precond_t pc_unused;
        if (!extract_query_masks_and_precond(&qp, "mask.fieldPaths", arena, &mask, &pc_unused)) {
          return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
        }
        femu_fs_doc_t doc;
        femu_svc_err_t gerr = femu_fs_get_doc(svc, doc_name, &auth, admin_bypass, now, arena, &doc);
        if (gerr != FEMU_SVC_OK) {
          return reply_svc_err(gerr, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (!femu_fs_doc_to_json(&doc, mask.count > 0U ? &mask : NULL, arena, out_body)) {
          return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        *out_status = 200U;
        *out_reason = "OK";
        *out_content_type = "application/json";
        return true;
      }

      if (femu_slice_eq(req->method, femu_slice_from_cstr("PATCH")) ||
          femu_slice_eq(req->method, femu_slice_from_cstr("PUT"))) {
        femu_fs_mask_t umask;
        femu_fs_precond_t pc;
        femu_value_t fields;
        if (!extract_query_masks_and_precond(&qp, "updateMask.fieldPaths", arena, &umask, &pc) ||
            !parse_doc_fields_body(req->body, arena, &fields, NULL)) {
          return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
        }
        femu_fs_doc_t updated;
        femu_svc_err_t uerr = femu_fs_update_doc(
            svc,
            doc_name,
            &fields,
            umask.count > 0U ? &umask : NULL,
            (pc.has_exists || pc.has_update_time) ? &pc : NULL,
            &auth,
            admin_bypass,
            now,
            arena,
            &updated);
        if (uerr != FEMU_SVC_OK) {
          return reply_svc_err(uerr, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (!femu_fs_doc_to_json(&updated, NULL, arena, out_body)) {
          return reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        *out_status = 200U;
        *out_reason = "OK";
        *out_content_type = "application/json";
        return true;
      }

      if (femu_slice_eq(req->method, femu_slice_from_cstr("DELETE"))) {
        femu_fs_mask_t unused_m;
        femu_fs_precond_t pc;
        if (!extract_query_masks_and_precond(&qp, "mask.fieldPaths", arena, &unused_m, &pc)) {
          return reply_svc_err(FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
        }
        femu_svc_err_t derr = femu_fs_delete_doc(
            svc,
            doc_name,
            (pc.has_exists || pc.has_update_time) ? &pc : NULL,
            &auth,
            admin_bypass,
            now,
            arena);
        if (derr != FEMU_SVC_OK) {
          return reply_svc_err(derr, arena, out_status, out_reason, out_content_type, out_body);
        }
        *out_status = 200U;
        *out_reason = "OK";
        *out_content_type = "application/json";
        *out_body = femu_slice_from_cstr("{}");
        return true;
      }
    }
  }

  return false;
}

/* --- `h2c` gRPC Unary Dispatcher (`google.firestore.v1.Firestore/<Method>`) --- */

static uint32_t svc_err_to_grpc_code(femu_svc_err_t err, const char **out_msg) {
  switch (err) {
    case FEMU_SVC_OK:                    *out_msg = ""; return FEMU_GRPC_OK;
    case FEMU_SVC_ERR_INVALID_ARGUMENT:  *out_msg = "Invalid argument"; return FEMU_GRPC_INVALID_ARGUMENT;
    case FEMU_SVC_ERR_NOT_FOUND:         *out_msg = "Document not found"; return FEMU_GRPC_NOT_FOUND;
    case FEMU_SVC_ERR_ALREADY_EXISTS:    *out_msg = "Document already exists"; return 6U; /* ALREADY_EXISTS */
    case FEMU_SVC_ERR_PERMISSION_DENIED: *out_msg = "Permission denied"; return 7U;      /* PERMISSION_DENIED */
    case FEMU_SVC_ERR_RESOURCE_EXHAUSTED:*out_msg = "Resource exhausted"; return FEMU_GRPC_RESOURCE_EXHAUSTED;
    case FEMU_SVC_ERR_FAILED_PRECONDITION:*out_msg = "Precondition failed"; return 9U;   /* FAILED_PRECONDITION */
    case FEMU_SVC_ERR_UNIMPLEMENTED:     *out_msg = "Unimplemented"; return FEMU_GRPC_UNIMPLEMENTED;
    case FEMU_SVC_ERR_UNAUTHENTICATED:   *out_msg = "Unauthenticated"; return 16U;       /* UNAUTHENTICATED */
    default:                             *out_msg = "Internal error"; return FEMU_GRPC_INTERNAL;
  }
}

static bool pb_parse_mask_msg(femu_slice_t pb, femu_arena_t *arena, femu_fs_mask_t *out_mask) {
  femu_slice_t fps[32];
  size_t cnt = 0U;
  uint32_t pos = 0U, lim = (uint32_t)pb.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      return false;
    }
    pos = next;
    if (fno == 1U && wt == 2U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      if (cnt < 32U) fps[cnt++] = femu_slice_from_bytes(pb.ptr + pf, (size_t)(pl - pf));
      pos = pl;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  if (cnt > 0U) {
    femu_slice_t *arr = (femu_slice_t *)femu_arena_alloc(arena, cnt * sizeof(femu_slice_t));
    if (arr == NULL) return false;
    memcpy(arr, fps, cnt * sizeof(femu_slice_t));
    out_mask->field_paths = arr;
    out_mask->count = cnt;
  }
  return true;
}

static bool pb_parse_precond_msg(femu_slice_t pb, femu_fs_precond_t *out_pc) {
  memset(out_pc, 0, sizeof(*out_pc));
  uint32_t pos = 0U, lim = (uint32_t)pb.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      return false;
    }
    pos = next;
    if (fno == 1U) {
      if (wt != 0U) return false;
      uint64_t v = 0ULL;
      uint32_t vn = 0U;
      if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &v, &vn) != 0U) {
        return false;
      }
      out_pc->has_exists = true;
      out_pc->exists = (v != 0ULL);
      out_pc->has_update_time = false;
      pos = vn;
    } else if (fno == 2U) {
      if (wt != 2U) return false;
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        return false;
      }
      /* Parse `google.protobuf.Timestamp` (`1: seconds`, `2: nanos`) */
      int64_t secs = 0LL;
      uint32_t nanos = 0U;
      uint32_t tp = pf;
      while (tp < pl) {
        uint32_t tf = 0U, tn = 0U;
        uint8_t tw = 0U;
        if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb.ptr, lim, tp, pl, &tf, &tw, &tn) != 0U) {
          return false;
        }
        tp = tn;
        if (tw == 0U && (tf == 1U || tf == 2U)) {
          uint64_t tv = 0ULL;
          uint32_t tvn = 0U;
          if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)pb.ptr, lim, tp, pl, &tv, &tvn) != 0U) {
            return false;
          }
          if (tf == 1U) secs = (int64_t)tv;
          else nanos = (uint32_t)tv;
          tp = tvn;
        } else {
          uint32_t tsn = 0U;
          if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb.ptr, lim, tw, tp, pl, &tsn) != 0U) {
            return false;
          }
          tp = tsn;
        }
      }
      out_pc->has_update_time = true;
      out_pc->has_exists = false;
      out_pc->update_time.seconds = secs;
      out_pc->update_time.nanos = nanos;
      pos = pl;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb.ptr, lim, wt, pos, lim, &sn) != 0U) {
        return false;
      }
      pos = sn;
    }
  }
  return true;
}

bool femu_services_dispatch_grpc_unary(femu_services_t *svc,
                                       femu_slice_t grpc_path,
                                       femu_slice_t auth_header,
                                       femu_slice_t pb_req,
                                       femu_i128_t now,
                                       femu_arena_t *arena,
                                       uint32_t *out_grpc_status,
                                       const char **out_grpc_msg,
                                       femu_slice_t *out_pb_resp) {
  static const char kPfx[] = "/google.firestore.v1.Firestore/";
  size_t pfx_len = sizeof(kPfx) - 1U;
  if (grpc_path.len <= pfx_len || memcmp(grpc_path.ptr, kPfx, pfx_len) != 0) {
    return false;
  }
  femu_slice_t rpc = femu_slice_from_bytes(grpc_path.ptr + pfx_len, grpc_path.len - pfx_len);

  femu_cel_auth_t auth;
  bool admin_bypass = false;
  if (!femu_auth_extract_bearer(svc, auth_header, now, arena, &auth, &admin_bypass)) {
    *out_grpc_status = 16U;
    *out_grpc_msg = "Unauthenticated";
    return true;
  }

  /* 1. `GetDocument` (`1: name`, `2: mask`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("GetDocument"))) {
    femu_slice_t doc_name = femu_slice_from_bytes(NULL, 0U);
    femu_fs_mask_t mask = {NULL, 0U};
    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed GetDocumentRequest";
        return true;
      }
      pos = next;
      if (fno == 1U && wt == 2U) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed name";
          return true;
        }
        doc_name = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        pos = pl;
      } else if (fno == 2U && wt == 2U) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U ||
            !pb_parse_mask_msg(femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf)), arena, &mask)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed mask";
          return true;
        }
        pos = pl;
      } else {
        uint32_t sn = 0U;
        if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        pos = sn;
      }
    }

    femu_fs_doc_t doc;
    femu_svc_err_t err = femu_fs_get_doc(svc, doc_name, &auth, admin_bypass, now, arena, &doc);
    if (err != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(err, out_grpc_msg);
      return true;
    }
    if (!femu_fs_doc_to_pb(&doc, mask.count > 0U ? &mask : NULL, arena, out_pb_resp)) {
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Failed to encode Document";
      return true;
    }
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* 2. `CreateDocument` (`1: parent`, `2: collection_id`, `3: document_id`, `4: document`, `5: mask`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("CreateDocument"))) {
    femu_slice_t parent = femu_slice_from_cstr("");
    femu_slice_t col_id = femu_slice_from_cstr("");
    femu_slice_t doc_id = femu_slice_from_cstr("");
    femu_slice_t doc_pb = femu_slice_from_cstr("");
    femu_fs_mask_t mask = {NULL, 0U};

    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed CreateDocumentRequest";
        return true;
      }
      pos = next;
      if (wt == 2U && fno >= 1U && fno <= 5U) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed length";
          return true;
        }
        femu_slice_t sl = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        if (fno == 1U) parent = sl;
        else if (fno == 2U) col_id = sl;
        else if (fno == 3U) doc_id = sl;
        else if (fno == 4U) doc_pb = sl;
        else if (!pb_parse_mask_msg(sl, arena, &mask)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed mask";
          return true;
        }
        pos = pl;
      } else {
        uint32_t sn = 0U;
        if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed payload";
          return true;
        }
        pos = sn;
      }
    }

    if (doc_id.len == 0U) {
      char auto_id[48];
      int an = snprintf(auto_id, sizeof(auto_id), "doc-%" PRIu64, svc->next_uid_seq++);
      doc_id = svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)auto_id, (size_t)an));
    }
    svc_buf_t dn;
    sbuf_init(&dn, arena, parent.len + col_id.len + doc_id.len + 4U);
    (void)sbuf_put(&dn, parent.ptr, parent.len);
    (void)sbuf_put_byte(&dn, '/');
    (void)sbuf_put(&dn, col_id.ptr, col_id.len);
    (void)sbuf_put_byte(&dn, '/');
    (void)sbuf_put(&dn, doc_id.ptr, doc_id.len);
    femu_slice_t doc_name;
    if (!sbuf_finish_arena(&dn, &doc_name)) {
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }

    femu_slice_t ignored_name;
    femu_value_t fields;
    if (!femu_fs_pb_to_doc_fields(doc_pb, arena, &ignored_name, &fields)) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "Malformed Document";
      return true;
    }
    femu_fs_doc_t created;
    femu_svc_err_t err = femu_fs_create_doc(
        svc, doc_name, &fields, &auth, admin_bypass, now, arena, &created);
    if (err != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(err, out_grpc_msg);
      return true;
    }
    if (!femu_fs_doc_to_pb(&created, mask.count > 0U ? &mask : NULL, arena, out_pb_resp)) {
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Failed to encode Document";
      return true;
    }
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* 3. `UpdateDocument` (`1: document`, `2: update_mask`, `3: mask`, `4: current_document`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("UpdateDocument"))) {
    femu_slice_t doc_pb = femu_slice_from_cstr("");
    femu_fs_mask_t umask = {NULL, 0U};
    bool has_umask = false;
    femu_fs_mask_t rmask = {NULL, 0U};
    femu_fs_precond_t pc = {0};

    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed UpdateDocumentRequest";
        return true;
      }
      pos = next;
      if (wt == 2U && fno >= 1U && fno <= 4U) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed length";
          return true;
        }
        femu_slice_t sl = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        if (fno == 1U) doc_pb = sl;
        else if (fno == 2U) {
          if (!pb_parse_mask_msg(sl, arena, &umask)) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed update_mask";
            return true;
          }
          has_umask = true;
        } else if (fno == 3U && !pb_parse_mask_msg(sl, arena, &rmask)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed mask";
          return true;
        } else if (fno == 4U && !pb_parse_precond_msg(sl, &pc)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed current_document";
          return true;
        }
        pos = pl;
      } else {
        uint32_t sn = 0U;
        if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed payload";
          return true;
        }
        pos = sn;
      }
    }

    femu_slice_t doc_name;
    femu_value_t fields;
    if (!femu_fs_pb_to_doc_fields(doc_pb, arena, &doc_name, &fields)) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "Malformed Document";
      return true;
    }
    femu_fs_doc_t updated;
    femu_svc_err_t err = femu_fs_update_doc(
        svc,
        doc_name,
        &fields,
        has_umask ? &umask : NULL,
        (pc.has_exists || pc.has_update_time) ? &pc : NULL,
        &auth,
        admin_bypass,
        now,
        arena,
        &updated);
    if (err != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(err, out_grpc_msg);
      return true;
    }
    if (!femu_fs_doc_to_pb(&updated, rmask.count > 0U ? &rmask : NULL, arena, out_pb_resp)) {
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Failed to encode Document";
      return true;
    }
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* 4. `DeleteDocument` (`1: name`, `2: current_document`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("DeleteDocument"))) {
    femu_slice_t doc_name = femu_slice_from_bytes(NULL, 0U);
    femu_fs_precond_t pc = {0};
    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed DeleteDocumentRequest";
        return true;
      }
      pos = next;
      if (fno == 1U && wt == 2U) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed name";
          return true;
        }
        doc_name = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        pos = pl;
      } else if (fno == 2U && wt == 2U) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U ||
            !pb_parse_precond_msg(femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf)), &pc)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed current_document";
          return true;
        }
        pos = pl;
      } else {
        uint32_t sn = 0U;
        if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed payload";
          return true;
        }
        pos = sn;
      }
    }

    femu_svc_err_t err = femu_fs_delete_doc(
        svc,
        doc_name,
        (pc.has_exists || pc.has_update_time) ? &pc : NULL,
        &auth,
        admin_bypass,
        now,
        arena);
    if (err != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(err, out_grpc_msg);
      return true;
    }
    *out_pb_resp = femu_slice_from_bytes(NULL, 0U);
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  *out_grpc_status = FEMU_GRPC_UNIMPLEMENTED;
  *out_grpc_msg = "Method not implemented";
  return true;
}
