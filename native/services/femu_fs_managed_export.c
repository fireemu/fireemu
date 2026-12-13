#include "femu_fs_managed_export_codec.h"
#include "femu_fs_managed_export.h"
#include "femu_crypto.h"

#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FEMU_FS_MANAGED_MAX_PARTITIONS 10000U

/* EntityProto v1 / LevelDB log / Managed export layout matching Rust `fireemu-core-export`. */

typedef struct {
  uint8_t *p;
  size_t len;
  size_t cap;
  bool oom;
} me_buf_t;

static void me_buf_free(me_buf_t *b) {
  free(b->p);
  b->p = NULL;
  b->len = 0U;
  b->cap = 0U;
}

static bool me_buf_reserve(me_buf_t *b, size_t add) {
  if (b->oom) return false;
  if (add > SIZE_MAX - b->len) { b->oom = true; return false; }
  size_t need = b->len + add;
  if (need <= b->cap) return true;
  size_t ncap = b->cap == 0U ? 256U : b->cap;
  while (ncap < need) {
    if (ncap > SIZE_MAX / 2U) { ncap = need; break; }
    ncap *= 2U;
  }
  uint8_t *np = (uint8_t *)realloc(b->p, ncap);
  if (np == NULL) { b->oom = true; return false; }
  b->p = np;
  b->cap = ncap;
  return true;
}

static void me_put_bytes(me_buf_t *b, const void *src, size_t n) {
  if (n == 0U || !me_buf_reserve(b, n)) return;
  memcpy(b->p + b->len, src, n);
  b->len += n;
}

static void me_put_u8(me_buf_t *b, uint8_t v) {
  if (!me_buf_reserve(b, 1U)) return;
  b->p[b->len++] = v;
}

static void me_put_varint(me_buf_t *b, uint64_t v) {
  uint8_t tmp[10];
  size_t n = 0U;
  do {
    uint8_t byte = (uint8_t)(v & 0x7fU);
    v >>= 7U;
    if (v != 0U) byte |= 0x80U;
    tmp[n++] = byte;
  } while (v != 0U);
  me_put_bytes(b, tmp, n);
}

static void me_put_tag(me_buf_t *b, uint32_t field, uint32_t wire) {
  me_put_varint(b, ((uint64_t)field << 3U) | (uint64_t)wire);
}

static void me_put_f64_le(me_buf_t *b, double d) {
  uint64_t bits = 0ULL;
  memcpy(&bits, &d, sizeof(bits));
  uint8_t out[8];
  for (unsigned i = 0U; i < 8U; i++) out[i] = (uint8_t)((bits >> (i * 8U)) & 0xffU);
  me_put_bytes(b, out, 8U);
}

static void me_put_delim(me_buf_t *b, uint32_t field, const void *data, size_t n) {
  me_put_tag(b, field, 2U);
  me_put_varint(b, (uint64_t)n);
  me_put_bytes(b, data, n);
}

static void me_put_str(me_buf_t *b, uint32_t field, const char *s) {
  me_put_delim(b, field, s, strlen(s));
}

static void me_put_slice(me_buf_t *b, uint32_t field, femu_slice_t s) {
  me_put_delim(b, field, s.ptr, s.len);
}

static void me_put_varint_field(me_buf_t *b, uint32_t field, uint64_t v) {
  me_put_tag(b, field, 0U);
  me_put_varint(b, v);
}

/* --- LevelDB log framing --- */

static void me_leveldb_push(me_buf_t *out, const uint8_t *payload, size_t len) {
  size_t off = 0U;
  bool first = true;
  for (;;) {
    size_t room = FEMU_LEVELDB_BLOCK_SIZE - (out->len % FEMU_LEVELDB_BLOCK_SIZE);
    if (room < FEMU_LEVELDB_HEADER_SIZE) {
      static const uint8_t zeros[FEMU_LEVELDB_HEADER_SIZE] = {0};
      me_put_bytes(out, zeros, room);
      room = FEMU_LEVELDB_BLOCK_SIZE;
    }
    size_t cap = room - FEMU_LEVELDB_HEADER_SIZE;
    size_t rem = len - off;
    size_t take = rem < cap ? rem : cap;
    bool last = (take == rem);
    uint8_t kind = first ? (last ? 1U : 2U) : (last ? 4U : 3U);
    uint32_t crc = femu_crc32c_update(0U, &kind, 1U);
    if (take > 0U) crc = femu_crc32c_update(crc, payload + off, take);
    uint32_t masked = femu_leveldb_mask_crc(crc);
    uint8_t hdr[7] = {
        (uint8_t)(masked & 0xffU),
        (uint8_t)((masked >> 8U) & 0xffU),
        (uint8_t)((masked >> 16U) & 0xffU),
        (uint8_t)((masked >> 24U) & 0xffU),
        (uint8_t)(take & 0xffU),
        (uint8_t)((take >> 8U) & 0xffU),
        kind,
    };
    me_put_bytes(out, hdr, 7U);
    me_put_bytes(out, payload + off, take);
    off += take;
    first = false;
    if (last || out->oom) break;
  }
}

typedef struct {
  femu_slice_t *items;
  size_t count;
  size_t cap;
} me_rec_list_t;

static femu_fs_import_err_t me_leveldb_read(femu_slice_t data, bool enforce_limit, size_t max_recs,
                                            femu_arena_t *arena, me_rec_list_t *out, const char **out_err) {
  memset(out, 0, sizeof(*out));
  size_t off = 0U;
  me_buf_t frag = {0};
  bool in_frag = false;
  while (off < data.len) {
    size_t block_rem = FEMU_LEVELDB_BLOCK_SIZE - (off % FEMU_LEVELDB_BLOCK_SIZE);
    if (block_rem < FEMU_LEVELDB_HEADER_SIZE) {
      size_t pad = block_rem < (data.len - off) ? block_rem : (data.len - off);
      for (size_t i = 0U; i < pad; i++) {
        if (data.ptr[off + i] != 0U) {
          me_buf_free(&frag);
          *out_err = "the log block padding is not zero";
          return FEMU_FS_IMP_MALFORMED;
        }
      }
      off += pad;
      continue;
    }
    if (data.len - off < FEMU_LEVELDB_HEADER_SIZE) {
      me_buf_free(&frag);
      *out_err = "the log record is truncated";
      return FEMU_FS_IMP_MALFORMED;
    }
    const uint8_t *h = data.ptr + off;
    uint32_t stored_crc = (uint32_t)h[0] | ((uint32_t)h[1] << 8U) | ((uint32_t)h[2] << 16U) | ((uint32_t)h[3] << 24U);
    uint16_t rlen = (uint16_t)h[4] | ((uint16_t)h[5] << 8U);
    uint8_t kind = h[6];
    if (stored_crc == 0U && rlen == 0U && kind == 0U) {
      size_t pad = block_rem < (data.len - off) ? block_rem : (data.len - off);
      for (size_t i = 0U; i < pad; i++) {
        if (data.ptr[off + i] != 0U) {
          me_buf_free(&frag);
          *out_err = "the log block padding is not zero";
          return FEMU_FS_IMP_MALFORMED;
        }
      }
      off += pad;
      continue;
    }
    if (kind < 1U || kind > 4U) {
      me_buf_free(&frag);
      *out_err = "the log record has an unknown type";
      return FEMU_FS_IMP_MALFORMED;
    }
    if ((size_t)rlen > block_rem - FEMU_LEVELDB_HEADER_SIZE || (size_t)rlen > data.len - off - FEMU_LEVELDB_HEADER_SIZE) {
      me_buf_free(&frag);
      *out_err = "the log record is truncated";
      return FEMU_FS_IMP_MALFORMED;
    }
    const uint8_t *payload = data.ptr + off + FEMU_LEVELDB_HEADER_SIZE;
    uint32_t crc = femu_crc32c_update(0U, &kind, 1U);
    if (rlen > 0U) crc = femu_crc32c_update(crc, payload, rlen);
    if (femu_leveldb_mask_crc(crc) != stored_crc) {
      me_buf_free(&frag);
      *out_err = "the log record does not match its checksum";
      return FEMU_FS_IMP_MALFORMED;
    }
    off += FEMU_LEVELDB_HEADER_SIZE + (size_t)rlen;

    femu_slice_t complete = femu_slice_from_bytes(NULL, 0U);
    bool emit = false;
    if (kind == 1U) {
      if (in_frag) { me_buf_free(&frag); *out_err = "the log record fragment is out of order"; return FEMU_FS_IMP_MALFORMED; }
      if (enforce_limit && out->count >= max_recs) {
        me_buf_free(&frag);
        *out_err = "the export holds more than the 1000000 documents one import reads";
        return FEMU_FS_IMP_LIMIT;
      }
      complete = femu_slice_from_bytes(payload, rlen);
      emit = true;
    } else if (kind == 2U) {
      if (in_frag) { me_buf_free(&frag); *out_err = "the log record fragment is out of order"; return FEMU_FS_IMP_MALFORMED; }
      if (enforce_limit && out->count >= max_recs) {
        me_buf_free(&frag);
        *out_err = "the export holds more than the 1000000 documents one import reads";
        return FEMU_FS_IMP_LIMIT;
      }
      frag.len = 0U;
      me_put_bytes(&frag, payload, rlen);
      if (frag.oom) { me_buf_free(&frag); return FEMU_FS_IMP_OOM; }
      in_frag = true;
    } else if (kind == 3U) {
      if (!in_frag) { me_buf_free(&frag); *out_err = "the log record fragment is out of order"; return FEMU_FS_IMP_MALFORMED; }
      me_put_bytes(&frag, payload, rlen);
      if (frag.oom) { me_buf_free(&frag); return FEMU_FS_IMP_OOM; }
    } else {
      if (!in_frag) { me_buf_free(&frag); *out_err = "the log record fragment is out of order"; return FEMU_FS_IMP_MALFORMED; }
      me_put_bytes(&frag, payload, rlen);
      if (frag.oom) { me_buf_free(&frag); return FEMU_FS_IMP_OOM; }
      uint8_t *dup = (uint8_t *)femu_arena_alloc(arena, frag.len > 0U ? frag.len : 1U);
      if (dup == NULL) { me_buf_free(&frag); return FEMU_FS_IMP_OOM; }
      if (frag.len > 0U) memcpy(dup, frag.p, frag.len);
      complete = femu_slice_from_bytes(dup, frag.len);
      frag.len = 0U;
      in_frag = false;
      emit = true;
    }
    if (emit) {
      if (enforce_limit && out->count >= max_recs) {
        me_buf_free(&frag);
        *out_err = "the export holds more than the 1000000 documents one import reads";
        return FEMU_FS_IMP_LIMIT;
      }
      if (out->count == out->cap) {
        size_t ncap = out->cap == 0U ? 16U : out->cap * 2U;
        femu_slice_t *ni = (femu_slice_t *)femu_arena_alloc(arena, ncap * sizeof(*ni));
        if (ni == NULL) { me_buf_free(&frag); return FEMU_FS_IMP_OOM; }
        if (out->count > 0U) memcpy(ni, out->items, out->count * sizeof(*ni));
        out->items = ni;
        out->cap = ncap;
      }
      out->items[out->count++] = complete;
    }
  }
  me_buf_free(&frag);
  if (in_frag) {
    *out_err = "the log record is truncated";
    return FEMU_FS_IMP_MALFORMED;
  }
  return FEMU_FS_IMP_OK;
}

/* --- Minimal Protobuf Reader --- */

typedef struct {
  const uint8_t *p;
  size_t len;
  size_t pos;
} pb_r_t;

static bool pb_varint(pb_r_t *r, uint64_t *out) {
  uint64_t v = 0ULL;
  unsigned shift = 0U;
  while (r->pos < r->len && shift < 64U) {
    uint8_t b = r->p[r->pos++];
    if (shift == 63U && b > 1U) return false;
    v |= (uint64_t)(b & 0x7fU) << shift;
    if ((b & 0x80U) == 0U) { *out = v; return true; }
    shift += 7U;
  }
  return false;
}

static bool pb_next(pb_r_t *r, uint32_t *field, uint32_t *wire, bool *out_err) {
  *out_err = false;
  if (r->pos >= r->len) return false;
  uint64_t tag = 0ULL;
  if (!pb_varint(r, &tag)) {
    *out_err = true;
    return false;
  }
  uint64_t f = tag >> 3U;
  uint64_t w = tag & 7U;
  if (f == 0ULL || f > 536870911ULL || w > 5ULL) {
    *out_err = true;
    return false;
  }
  *field = (uint32_t)f;
  *wire = (uint32_t)w;
  return true;
}

static bool pb_delim(pb_r_t *r, femu_slice_t *out) {
  uint64_t n = 0ULL;
  if (!pb_varint(r, &n) || n > (uint64_t)(r->len - r->pos)) return false;
  *out = femu_slice_from_bytes(r->p + r->pos, (size_t)n);
  r->pos += (size_t)n;
  return true;
}

static bool pb_f64(pb_r_t *r, double *out) {
  if (r->len - r->pos < 8U) return false;
  uint64_t bits = 0ULL;
  for (unsigned i = 0U; i < 8U; i++) bits |= (uint64_t)r->p[r->pos + i] << (i * 8U);
  r->pos += 8U;
  memcpy(out, &bits, sizeof(*out));
  return true;
}

static bool pb_skip(pb_r_t *r, uint32_t field, uint32_t wire, unsigned depth) {
  if (depth > 64U) return false;
  if (wire == 0U) { uint64_t v; return pb_varint(r, &v); }
  if (wire == 1U) { if (r->len - r->pos < 8U) return false; r->pos += 8U; return true; }
  if (wire == 2U) { femu_slice_t s; return pb_delim(r, &s); }
  if (wire == 5U) { if (r->len - r->pos < 4U) return false; r->pos += 4U; return true; }
  if (wire == 3U) {
    uint32_t f = 0U, w = 0U;
    bool perr = false;
    while (pb_next(r, &f, &w, &perr)) {
      if (w == 4U) return f == field;
      if (!pb_skip(r, f, w, depth + 1U)) return false;
    }
    return false;
  }
  return false;
}

/* --- EntityProto v1 Encoder --- */

static void me_write_path_elem(me_buf_t *b, femu_slice_t col, femu_slice_t id) {
  me_put_tag(b, 1U, 3U); /* Path.Element start group */
  me_put_slice(b, 2U, col);
  me_put_slice(b, 4U, id);
  me_put_tag(b, 1U, 4U); /* Path.Element end group */
}

static void me_write_entity_fields(me_buf_t *out, const femu_value_t *map_val, unsigned depth);

static void me_write_property(me_buf_t *out, femu_slice_t name, const femu_value_t *v, bool multiple, unsigned depth) {
  if (depth > 64U || out->oom) return;
  if (v->kind == FEMU_VAL_ARRAY) {
    if (v->u.array_val.count == 0U) {
      me_buf_t prop = {0};
      me_put_varint_field(&prop, 1U, 24U); /* MEANING_EMPTY_LIST */
      me_put_slice(&prop, 3U, name);
      me_put_varint_field(&prop, 4U, 0U);
      me_put_delim(&prop, 5U, NULL, 0U);
      if (prop.oom) out->oom = true;
      me_put_delim(out, 14U, prop.p, prop.len);
      me_buf_free(&prop);
      return;
    }
    for (size_t i = 0U; i < v->u.array_val.count; i++) {
      me_write_property(out, name, &v->u.array_val.items[i], true, depth + 1U);
    }
    return;
  }

  me_buf_t pv = {0};
  uint64_t meaning = 0ULL;
  uint32_t entity_field = 15U; /* raw_property by default */

  switch (v->kind) {
    case FEMU_VAL_NULL:
      break;
    case FEMU_VAL_BOOL:
      me_put_varint_field(&pv, 2U, v->u.bool_val ? 1ULL : 0ULL);
      break;
    case FEMU_VAL_INT64:
      me_put_varint_field(&pv, 1U, (uint64_t)v->u.int64_val);
      break;
    case FEMU_VAL_DOUBLE:
      me_put_tag(&pv, 4U, 1U);
      me_put_f64_le(&pv, v->u.double_val);
      break;
    case FEMU_VAL_STRING:
      me_put_slice(&pv, 3U, v->u.slice_val);
      break;
    case FEMU_VAL_BYTES:
      meaning = 14ULL; /* MEANING_BLOB */
      me_put_slice(&pv, 3U, v->u.slice_val);
      break;
    case FEMU_VAL_TIMESTAMP: {
      meaning = 7ULL; /* MEANING_GD_WHEN */
      int64_t micros = v->u.timestamp_val.seconds * 1000000LL + (int64_t)(v->u.timestamp_val.nanos / 1000U);
      me_put_varint_field(&pv, 1U, (uint64_t)micros);
      break;
    }
    case FEMU_VAL_GEOPOINT:
      meaning = 9ULL; /* MEANING_GEORSS_POINT */
      me_put_tag(&pv, 5U, 3U); /* PointValue start group */
      me_put_tag(&pv, 6U, 1U);
      me_put_f64_le(&pv, v->u.geopoint_val.latitude);
      me_put_tag(&pv, 7U, 1U);
      me_put_f64_le(&pv, v->u.geopoint_val.longitude);
      me_put_tag(&pv, 5U, 4U); /* PointValue end group */
      break;
    case FEMU_VAL_REFERENCE: {
      /* Parse `projects/{p}/databases/{d}/documents/{c}/{id}...` */
      femu_slice_t r = v->u.slice_val;
      static const char kP[] = "projects/";
      if (r.len > 9U && memcmp(r.ptr, kP, 9U) == 0) {
        const uint8_t *p1 = (const uint8_t *)memchr(r.ptr + 9U, '/', r.len - 9U);
        if (p1 != NULL && (size_t)(r.ptr + r.len - p1) > 11U && memcmp(p1, "/databases/", 11U) == 0) {
          femu_slice_t rproj = femu_slice_from_bytes(r.ptr + 9U, (size_t)(p1 - (r.ptr + 9U)));
          const uint8_t *dstart = p1 + 11U;
          const uint8_t *p2 = (const uint8_t *)memchr(dstart, '/', (size_t)(r.ptr + r.len - dstart));
          if (p2 != NULL && (size_t)(r.ptr + r.len - p2) > 11U && memcmp(p2, "/documents/", 11U) == 0) {
            femu_slice_t rdb = femu_slice_from_bytes(dstart, (size_t)(p2 - dstart));
            const uint8_t *cur = p2 + 11U;
            const uint8_t *end = r.ptr + r.len;
            me_put_tag(&pv, 12U, 3U); /* ReferenceValue start group */
            me_put_slice(&pv, 13U, rproj);
            while (cur < end) {
              const uint8_t *s1 = (const uint8_t *)memchr(cur, '/', (size_t)(end - cur));
              if (s1 == NULL) break;
              femu_slice_t cseg = femu_slice_from_bytes(cur, (size_t)(s1 - cur));
              const uint8_t *id_start = s1 + 1U;
              const uint8_t *s2 = (const uint8_t *)memchr(id_start, '/', (size_t)(end - id_start));
              femu_slice_t iseg = femu_slice_from_bytes(id_start, s2 != NULL ? (size_t)(s2 - id_start) : (size_t)(end - id_start));
              me_put_tag(&pv, 14U, 3U); /* PathElement start group */
              me_put_slice(&pv, 15U, cseg);
              me_put_slice(&pv, 17U, iseg);
              me_put_tag(&pv, 14U, 4U); /* PathElement end group */
              cur = s2 != NULL ? s2 + 1U : end;
            }
            if (!femu_slice_eq(rdb, femu_slice_from_cstr("(default)"))) {
              me_put_slice(&pv, 23U, rdb);
            }
            me_put_tag(&pv, 12U, 4U); /* ReferenceValue end group */
          }
        }
      }
      break;
    }
    case FEMU_VAL_MAP: {
      meaning = 19ULL; /* MEANING_ENTITY_PROTO */
      me_buf_t nested = {0};
      me_put_delim(&nested, 13U, NULL, 0U);
      me_put_delim(&nested, 16U, NULL, 0U);
      me_write_entity_fields(&nested, v, depth + 1U);
      if (nested.oom) out->oom = true;
      me_put_delim(&pv, 3U, nested.p, nested.len);
      me_buf_free(&nested);
      break;
    }
    case FEMU_VAL_VECTOR: {
      /* Managed export vector format (reference firestore.rs:733): nested EntityProto with repeated double `__vector__`. */
      meaning = 19ULL;
      me_buf_t nested = {0};
      me_put_delim(&nested, 13U, NULL, 0U);
      me_put_delim(&nested, 16U, NULL, 0U);
      for (size_t i = 0U; i < v->u.vector_val.count; i++) {
        femu_value_t dv;
        dv.kind = FEMU_VAL_DOUBLE;
        dv.u.double_val = v->u.vector_val.dims[i];
        me_write_property(&nested, femu_slice_from_cstr("__vector__"), &dv, true, depth + 1U);
      }
      if (nested.oom) out->oom = true;
      me_put_delim(&pv, 3U, nested.p, nested.len);
      me_buf_free(&nested);
      break;
    }
    case FEMU_VAL_ARRAY:
      break;
  }

  me_buf_t prop = {0};
  if (meaning != 0ULL) me_put_varint_field(&prop, 1U, meaning);
  me_put_slice(&prop, 3U, name);
  me_put_varint_field(&prop, 4U, multiple ? 1ULL : 0ULL);
  me_put_delim(&prop, 5U, pv.p, pv.len);
  if (pv.oom || prop.oom) out->oom = true;
  me_put_delim(out, entity_field, prop.p, prop.len);
  me_buf_free(&prop);
  me_buf_free(&pv);
}

static void me_write_entity_fields(me_buf_t *out, const femu_value_t *map_val, unsigned depth) {
  if (map_val == NULL || map_val->kind != FEMU_VAL_MAP) return;
  for (size_t i = 0U; i < map_val->u.map_val.count; i++) {
    me_write_property(out, map_val->u.map_val.entries[i].key, map_val->u.map_val.entries[i].value, false, depth);
  }
}

static bool me_encode_entity(const femu_fs_managed_doc_t *doc, femu_slice_t database, me_buf_t *out) {
  me_buf_t path = {0};
  me_buf_t group = {0};
  const uint8_t *cur = doc->rel_path.ptr;
  const uint8_t *end = doc->rel_path.ptr + doc->rel_path.len;
  bool first = true;
  while (cur < end) {
    const uint8_t *s1 = (const uint8_t *)memchr(cur, '/', (size_t)(end - cur));
    if (s1 == NULL) break;
    femu_slice_t col = femu_slice_from_bytes(cur, (size_t)(s1 - cur));
    const uint8_t *id_start = s1 + 1U;
    const uint8_t *s2 = (const uint8_t *)memchr(id_start, '/', (size_t)(end - id_start));
    femu_slice_t id = femu_slice_from_bytes(id_start, s2 != NULL ? (size_t)(s2 - id_start) : (size_t)(end - id_start));
    me_write_path_elem(&path, col, id);
    if (first) {
      me_write_path_elem(&group, col, id);
      first = false;
    }
    cur = s2 != NULL ? s2 + 1U : end;
  }
  me_buf_t key = {0};
  me_put_slice(&key, 13U, doc->project);
  me_put_delim(&key, 14U, path.p, path.len);
  if (!femu_slice_eq(database, femu_slice_from_cstr("(default)"))) {
    me_put_slice(&key, 23U, database);
  }
  me_put_delim(out, 13U, key.p, key.len);
  me_put_delim(out, 16U, group.p, group.len);
  me_write_entity_fields(out, &doc->fields_map, 0U);
  bool ok = !path.oom && !group.oom && !key.oom && !out->oom;
  me_buf_free(&path);
  me_buf_free(&group);
  me_buf_free(&key);
  return ok;
}

static femu_slice_t me_doc_last_collection(femu_slice_t rel_path) {
  const uint8_t *cur = rel_path.ptr;
  const uint8_t *end = rel_path.ptr + rel_path.len;
  femu_slice_t last = femu_slice_from_bytes(NULL, 0U);
  while (cur < end) {
    const uint8_t *s1 = (const uint8_t *)memchr(cur, '/', (size_t)(end - cur));
    if (s1 == NULL) break;
    last = femu_slice_from_bytes(cur, (size_t)(s1 - cur));
    const uint8_t *id_start = s1 + 1U;
    const uint8_t *s2 = (const uint8_t *)memchr(id_start, '/', (size_t)(end - id_start));
    cur = s2 != NULL ? s2 + 1U : end;
  }
  return last;
}

static femu_slice_t me_arena_dup_buf(femu_arena_t *arena, const me_buf_t *b) {
  uint8_t *dst = (uint8_t *)femu_arena_alloc(arena, b->len > 0U ? b->len : 1U);
  if (dst == NULL) return femu_slice_from_bytes(NULL, 0U);
  if (b->len > 0U) memcpy(dst, b->p, b->len);
  return femu_slice_from_bytes(dst, b->len);
}

static femu_slice_t me_arena_fmt(femu_arena_t *arena, const char *fmt, ...) {
  va_list ap, ap2;
  va_start(ap, fmt);
  va_copy(ap2, ap);
  int n = vsnprintf(NULL, 0U, fmt, ap);
  va_end(ap);
  if (n < 0) {
    va_end(ap2);
    return femu_slice_from_bytes(NULL, 0U);
  }
  uint8_t *dst = (uint8_t *)femu_arena_alloc(arena, (size_t)n + 1U);
  if (dst == NULL) {
    va_end(ap2);
    return femu_slice_from_bytes(NULL, 0U);
  }
  (void)vsnprintf((char *)dst, (size_t)n + 1U, fmt, ap2);
  va_end(ap2);
  return femu_slice_from_bytes(dst, (size_t)n);
}

/* Partition::Kind schema observer matching Rust `fireemu-core-export/src/managed.rs:114-235`. */
typedef struct me_schema_s me_schema_t;
typedef struct {
  femu_slice_t name;
  bool repeated;
  uint8_t codes[16];
  size_t code_count;
  me_schema_t *nested;
} me_prop_schema_t;

struct me_schema_s {
  me_prop_schema_t *props;
  size_t count;
  size_t cap;
};

static me_prop_schema_t *me_schema_prop(me_schema_t *s, femu_slice_t name, femu_arena_t *arena) {
  for (size_t i = 0U; i < s->count; i++) {
    if (femu_slice_eq(s->props[i].name, name)) return &s->props[i];
  }
  if (s->count == s->cap) {
    size_t ncap = s->cap == 0U ? 8U : s->cap * 2U;
    me_prop_schema_t *np = (me_prop_schema_t *)femu_arena_alloc(arena, ncap * sizeof(*np));
    if (np == NULL) return NULL;
    if (s->count > 0U) memcpy(np, s->props, s->count * sizeof(*np));
    s->props = np;
    s->cap = ncap;
  }
  me_prop_schema_t *p = &s->props[s->count++];
  memset(p, 0, sizeof(*p));
  p->name = name;
  return p;
}

static void me_prop_add_code(me_prop_schema_t *p, uint8_t code) {
  for (size_t i = 0U; i < p->code_count; i++) {
    if (p->codes[i] == code) return;
  }
  if (p->code_count < sizeof(p->codes)) p->codes[p->code_count++] = code;
}

static bool me_schema_observe_val(me_prop_schema_t *p, const femu_value_t *v, femu_arena_t *arena, unsigned depth);

static bool me_schema_observe_map(me_schema_t *s, const femu_value_t *map_val, femu_arena_t *arena, unsigned depth) {
  if (map_val == NULL || map_val->kind != FEMU_VAL_MAP || depth > 64U) return true;
  for (size_t i = 0U; i < map_val->u.map_val.count; i++) {
    me_prop_schema_t *p = me_schema_prop(s, map_val->u.map_val.entries[i].key, arena);
    if (p == NULL) return false;
    const femu_value_t *v = map_val->u.map_val.entries[i].value;
    if (v->kind == FEMU_VAL_ARRAY) {
      p->repeated = true;
      for (size_t j = 0U; j < v->u.array_val.count; j++) {
        if (!me_schema_observe_val(p, &v->u.array_val.items[j], arena, depth + 1U)) return false;
      }
    } else {
      if (!me_schema_observe_val(p, v, arena, depth + 1U)) return false;
    }
  }
  return true;
}

static bool me_schema_observe_val(me_prop_schema_t *p, const femu_value_t *v, femu_arena_t *arena, unsigned depth) {
  switch (v->kind) {
    case FEMU_VAL_DOUBLE: me_prop_add_code(p, 0U); return true;
    case FEMU_VAL_INT64: me_prop_add_code(p, 1U); return true;
    case FEMU_VAL_BOOL: me_prop_add_code(p, 2U); return true;
    case FEMU_VAL_STRING:
    case FEMU_VAL_NULL: me_prop_add_code(p, 3U); return true;
    case FEMU_VAL_TIMESTAMP: me_prop_add_code(p, 4U); return true;
    case FEMU_VAL_BYTES: me_prop_add_code(p, 14U); return true;
    case FEMU_VAL_GEOPOINT: me_prop_add_code(p, 17U); return true;
    case FEMU_VAL_REFERENCE: me_prop_add_code(p, 18U); return true;
    case FEMU_VAL_MAP:
      if (p->nested == NULL) {
        p->nested = (me_schema_t *)femu_arena_alloc(arena, sizeof(*p->nested));
        if (p->nested == NULL) return false;
        memset(p->nested, 0, sizeof(*p->nested));
      }
      return me_schema_observe_map(p->nested, v, arena, depth + 1U);
    case FEMU_VAL_VECTOR: {
      if (p->nested == NULL) {
        p->nested = (me_schema_t *)femu_arena_alloc(arena, sizeof(*p->nested));
        if (p->nested == NULL) return false;
        memset(p->nested, 0, sizeof(*p->nested));
      }
      me_prop_schema_t *vp = me_schema_prop(p->nested, femu_slice_from_cstr("__vector__"), arena);
      if (vp == NULL) return false;
      vp->repeated = true;
      if (v->u.vector_val.count > 0U) me_prop_add_code(vp, 0U);
      return true;
    }
    case FEMU_VAL_ARRAY:
      return true;
  }
  return true;
}

static void me_schema_write(const me_schema_t *s, me_buf_t *out, unsigned depth) {
  if (depth > 64U || out->oom) return;
  for (size_t i = 0U; i < s->count; i++) {
    const me_prop_schema_t *prop = &s->props[i];
    me_buf_t pb = {0}, tb = {0};
    if (prop->repeated) me_put_varint_field(&tb, 1U, 1ULL);
    if (prop->code_count > 0U) me_put_delim(&tb, 2U, prop->codes, prop->code_count);
    if (prop->nested != NULL) {
      me_buf_t nb = {0};
      me_schema_write(prop->nested, &nb, depth + 1U);
      if (nb.oom) tb.oom = true;
      me_put_delim(&tb, 3U, nb.p, nb.len);
      me_buf_free(&nb);
    }
    me_put_slice(&pb, 1U, prop->name);
    me_put_delim(&pb, 2U, tb.p, tb.len);
    me_put_slice(&pb, 3U, prop->name);
    if (tb.oom || pb.oom) out->oom = true;
    me_put_delim(out, 2U, pb.p, pb.len);
    me_buf_free(&tb);
    me_buf_free(&pb);
  }
}

bool femu_fs_managed_encode_export(femu_slice_t export_name,
                                   femu_slice_t database,
                                   const femu_slice_t *collection_ids,
                                   size_t col_count,
                                   const femu_slice_t *namespace_ids,
                                   size_t ns_count,
                                   uint64_t start_micros,
                                   uint64_t end_micros,
                                   const femu_fs_managed_doc_t *docs,
                                   size_t doc_count,
                                   femu_arena_t *arena,
                                   femu_fs_managed_file_t **out_files,
                                   size_t *out_file_count,
                                   uint64_t *out_doc_count,
                                   uint64_t *out_byte_count) {
  *out_files = NULL;
  *out_file_count = 0U;
  *out_doc_count = 0ULL;
  *out_byte_count = 0ULL;

  /* Deduplicate collection_ids / namespace_ids preserving first-seen order so export never emits duplicate partitions. */
  femu_slice_t *ucols = NULL;
  size_t ucol_count = 0U;
  if (col_count > 0U) {
    ucols = (femu_slice_t *)femu_arena_alloc(arena, col_count * sizeof(*ucols));
    if (ucols == NULL) return false;
    for (size_t i = 0U; i < col_count; i++) {
      bool dup = false;
      for (size_t j = 0U; j < ucol_count; j++) {
        if (femu_slice_eq(ucols[j], collection_ids[i])) { dup = true; break; }
      }
      if (!dup) ucols[ucol_count++] = collection_ids[i];
    }
  }
  femu_slice_t *unss = NULL;
  size_t uns_count = 0U;
  if (ns_count > 0U) {
    unss = (femu_slice_t *)femu_arena_alloc(arena, ns_count * sizeof(*unss));
    if (unss == NULL) return false;
    for (size_t i = 0U; i < ns_count; i++) {
      bool dup = false;
      for (size_t j = 0U; j < uns_count; j++) {
        if (femu_slice_eq(unss[j], namespace_ids[i])) { dup = true; break; }
      }
      if (!dup) unss[uns_count++] = namespace_ids[i];
    }
  }
  collection_ids = ucols;
  col_count = ucol_count;
  namespace_ids = unss;
  ns_count = uns_count;

  size_t part_count = ns_count > 0U ? ns_count : (col_count > 0U ? col_count : 1U);
  if (part_count > FEMU_FS_MANAGED_MAX_PARTITIONS) return false;
  size_t total_files = 1U + part_count * 2U;
  femu_fs_managed_file_t *files = (femu_fs_managed_file_t *)femu_arena_alloc(arena, total_files * sizeof(*files));
  if (files == NULL) return false;

  me_buf_t overall_log = {0};
  uint8_t prefix_byte = 0x33U;
  me_leveldb_push(&overall_log, &prefix_byte, 1U);

  uint64_t total_docs = 0ULL;
  uint64_t total_bytes = 0ULL;
  size_t fidx = 1U;

  for (size_t pi = 0U; pi < part_count; pi++) {
    femu_fs_part_kind_t pkind = FEMU_FS_PART_ALL_KINDS;
    femu_slice_t pval = femu_slice_from_bytes(NULL, 0U);
    if (ns_count > 0U) {
      if (namespace_ids[pi].len == 0U) {
        pkind = FEMU_FS_PART_ALL_KINDS;
      } else {
        pkind = FEMU_FS_PART_NAMESPACE;
        pval = namespace_ids[pi];
      }
    } else if (col_count > 0U) {
      pkind = FEMU_FS_PART_KIND;
      pval = collection_ids[pi];
    }

    femu_slice_t dir_s, meta_file_s, out_name_s, out_path_s;
    if (pkind == FEMU_FS_PART_ALL_KINDS) {
      dir_s = me_arena_fmt(arena, "all_namespaces/all_kinds");
      meta_file_s = me_arena_fmt(arena, "all_namespaces/all_kinds/all_namespaces_all_kinds.export_metadata");
    } else if (pkind == FEMU_FS_PART_KIND) {
      dir_s = me_arena_fmt(arena, "all_namespaces/kind_%.*s", (int)pval.len, (const char *)pval.ptr);
      meta_file_s = me_arena_fmt(arena, "%.*s/all_namespaces_kind_%.*s.export_metadata",
                                 (int)dir_s.len, (const char *)dir_s.ptr, (int)pval.len, (const char *)pval.ptr);
    } else {
      dir_s = me_arena_fmt(arena, "namespace_%.*s/all_kinds", (int)pval.len, (const char *)pval.ptr);
      meta_file_s = me_arena_fmt(arena, "%.*s/namespace_%.*s_all_kinds.export_metadata",
                                 (int)dir_s.len, (const char *)dir_s.ptr, (int)pval.len, (const char *)pval.ptr);
    }
    out_name_s = me_arena_fmt(arena, "output-%zu", pi);
    out_path_s = me_arena_fmt(arena, "%.*s/%.*s", (int)dir_s.len, (const char *)dir_s.ptr,
                              (int)out_name_s.len, (const char *)out_name_s.ptr);
    if (dir_s.ptr == NULL || meta_file_s.ptr == NULL || out_name_s.ptr == NULL || out_path_s.ptr == NULL) {
      me_buf_free(&overall_log);
      return false;
    }

    me_buf_t out_log = {0};
    me_schema_t observed_schema = {0};
    uint64_t p_docs = 0ULL;
    uint64_t p_bytes = 0ULL;
    for (size_t di = 0U; di < doc_count; di++) {
      bool match = false;
      if (pkind == FEMU_FS_PART_ALL_KINDS) {
        match = true;
      } else if (pkind == FEMU_FS_PART_KIND) {
        femu_slice_t cg = me_doc_last_collection(docs[di].rel_path);
        match = femu_slice_eq(cg, pval);
      }
      if (!match) continue;
      if (pkind == FEMU_FS_PART_KIND && !me_schema_observe_map(&observed_schema, &docs[di].fields_map, arena, 0U)) {
        me_buf_free(&out_log);
        me_buf_free(&overall_log);
        return false;
      }
      me_buf_t rec = {0};
      if (!me_encode_entity(&docs[di], database, &rec)) {
        me_buf_free(&rec);
        me_buf_free(&out_log);
        me_buf_free(&overall_log);
        return false;
      }
      p_bytes += (uint64_t)rec.len;
      p_docs++;
      me_leveldb_push(&out_log, rec.p, rec.len);
      me_buf_free(&rec);
    }

    /* Build partition metadata protobuf */
    me_buf_t pmeta = {0}, hdr = {0}, pbody = {0}, schema = {0};
    me_put_slice(&hdr, 1U, export_name);
    me_put_varint_field(&hdr, 2U, start_micros);
    me_put_varint_field(&hdr, 3U, end_micros);
    me_put_delim(&pmeta, 1U, hdr.p, hdr.len);
    const char *kname = pkind == FEMU_FS_PART_KIND ? NULL : "__all__";
    if (kname != NULL) {
      me_put_str(&pbody, 1U, kname);
      me_put_str(&schema, 1U, kname);
    } else {
      me_put_slice(&pbody, 1U, pval);
      me_put_slice(&schema, 1U, pval);
      me_schema_write(&observed_schema, &schema, 0U);
    }
    me_put_slice(&pbody, 2U, out_name_s);
    me_put_delim(&pbody, 3U, schema.p, schema.len);
    me_put_varint_field(&pbody, 5U, 0ULL);
    me_put_delim(&pmeta, 2U, pbody.p, pbody.len);
    bool pm_ok = !pmeta.oom && !hdr.oom && !pbody.oom && !schema.oom && !out_log.oom;
    me_buf_free(&hdr);
    me_buf_free(&pbody);
    me_buf_free(&schema);

    /* Overall entry record */
    me_buf_t orec = {0}, oentry = {0}, okey = {0};
    if (pkind == FEMU_FS_PART_ALL_KINDS) {
      me_put_varint_field(&okey, 1U, 2ULL);
      me_put_varint_field(&okey, 3U, 3ULL);
    } else if (pkind == FEMU_FS_PART_KIND) {
      me_put_varint_field(&okey, 1U, 1ULL);
      me_put_slice(&okey, 2U, pval);
      me_put_varint_field(&okey, 3U, 3ULL);
    } else {
      me_put_varint_field(&okey, 1U, 2ULL);
      me_put_varint_field(&okey, 3U, 2ULL);
      me_put_slice(&okey, 4U, pval);
    }
    me_put_delim(&oentry, 1U, okey.p, okey.len);
    me_put_slice(&oentry, 2U, meta_file_s);
    me_put_varint_field(&oentry, 3U, p_docs);
    me_put_varint_field(&oentry, 4U, p_bytes);
    me_put_delim(&orec, 1U, oentry.p, oentry.len);
    me_leveldb_push(&overall_log, orec.p, orec.len);
    bool ov_ok = pm_ok && !orec.oom && !oentry.oom && !okey.oom && !overall_log.oom;
    me_buf_free(&orec);
    me_buf_free(&oentry);
    me_buf_free(&okey);

    files[fidx].name = meta_file_s;
    files[fidx].bytes = me_arena_dup_buf(arena, &pmeta);
    fidx++;
    files[fidx].name = out_path_s;
    files[fidx].bytes = me_arena_dup_buf(arena, &out_log);
    fidx++;
    me_buf_free(&pmeta);
    me_buf_free(&out_log);
    if (!ov_ok || files[fidx - 2U].name.ptr == NULL || files[fidx - 2U].bytes.ptr == NULL ||
        files[fidx - 1U].name.ptr == NULL || files[fidx - 1U].bytes.ptr == NULL) {
      me_buf_free(&overall_log);
      return false;
    }
    total_docs += p_docs;
    total_bytes += p_bytes;
  }

  files[0].name = me_arena_fmt(arena, "%.*s.overall_export_metadata", (int)export_name.len,
                               (const char *)export_name.ptr);
  files[0].bytes = me_arena_dup_buf(arena, &overall_log);
  bool ok = !overall_log.oom && files[0].name.ptr != NULL && files[0].bytes.ptr != NULL;
  me_buf_free(&overall_log);
  if (!ok) return false;
  *out_files = files;
  *out_file_count = total_files;
  *out_doc_count = total_docs;
  *out_byte_count = total_bytes;
  return true;
}

/* --- Managed Export Readers (Overall, Partition Metadata, EntityProto Output) --- */

femu_fs_import_err_t femu_fs_managed_read_overall(femu_slice_t bytes,
                                                  femu_arena_t *arena,
                                                  femu_fs_overall_entry_t **out_entries,
                                                  size_t *out_count,
                                                  const char **out_err) {
  *out_entries = NULL;
  *out_count = 0U;
  me_rec_list_t recs;
  femu_fs_import_err_t err = me_leveldb_read(bytes, false, 0U, arena, &recs, out_err);
  if (err != FEMU_FS_IMP_OK) return err;
  if (recs.count == 0U) {
    *out_err = "the overall export metadata is empty";
    return FEMU_FS_IMP_MALFORMED;
  }
  if (recs.items[0].len != 1U || recs.items[0].ptr[0] != 0x33U) {
    *out_err = "the overall export metadata does not start with its prefix record";
    return FEMU_FS_IMP_MALFORMED;
  }
  femu_fs_overall_entry_t *entries = NULL;
  size_t count = 0U, cap = 0U;
  for (size_t ri = 1U; ri < recs.count; ri++) {
    pb_r_t r = {recs.items[ri].ptr, recs.items[ri].len, 0U};
    uint32_t f = 0U, w = 0U;
    bool perr = false;
    while (pb_next(&r, &f, &w, &perr)) {
      if (f != 1U || w != 2U) {
        if (!pb_skip(&r, f, w, 0U)) { *out_err = "malformed overall metadata"; return FEMU_FS_IMP_MALFORMED; }
        continue;
      }
      femu_slice_t eb;
      if (!pb_delim(&r, &eb)) { *out_err = "malformed overall metadata"; return FEMU_FS_IMP_MALFORMED; }
      pb_r_t er = {eb.ptr, eb.len, 0U};
      uint64_t kmode = 0ULL, nmode = 0ULL, docs = 0ULL, ebytes = 0ULL;
      femu_slice_t kind_s = {0}, ns_s = {0}, mf = {0};
      uint32_t ef = 0U, ew = 0U;
      bool eperr = false;
      while (pb_next(&er, &ef, &ew, &eperr)) {
        if (ef == 1U && ew == 2U) {
          femu_slice_t kb;
          if (!pb_delim(&er, &kb)) { *out_err = "malformed overall metadata"; return FEMU_FS_IMP_MALFORMED; }
          pb_r_t kr = {kb.ptr, kb.len, 0U};
          uint32_t kf = 0U, kw = 0U;
          bool kperr = false;
          while (pb_next(&kr, &kf, &kw, &kperr)) {
            if (kf == 1U && kw == 0U) { if (!pb_varint(&kr, &kmode)) return FEMU_FS_IMP_MALFORMED; }
            else if (kf == 2U && kw == 2U) { if (!pb_delim(&kr, &kind_s)) return FEMU_FS_IMP_MALFORMED; }
            else if (kf == 3U && kw == 0U) { if (!pb_varint(&kr, &nmode)) return FEMU_FS_IMP_MALFORMED; }
            else if (kf == 4U && kw == 2U) { if (!pb_delim(&kr, &ns_s)) return FEMU_FS_IMP_MALFORMED; }
            else if (!pb_skip(&kr, kf, kw, 1U)) return FEMU_FS_IMP_MALFORMED;
          }
          if (kperr) { *out_err = "malformed overall metadata"; return FEMU_FS_IMP_MALFORMED; }
        } else if (ef == 2U && ew == 2U) {
          if (!pb_delim(&er, &mf)) return FEMU_FS_IMP_MALFORMED;
        } else if (ef == 3U && ew == 0U) {
          if (!pb_varint(&er, &docs)) return FEMU_FS_IMP_MALFORMED;
        } else if (ef == 4U && ew == 0U) {
          if (!pb_varint(&er, &ebytes)) return FEMU_FS_IMP_MALFORMED;
        } else if (!pb_skip(&er, ef, ew, 1U)) {
          return FEMU_FS_IMP_MALFORMED;
        }
      }
      if (eperr) { *out_err = "malformed overall metadata"; return FEMU_FS_IMP_MALFORMED; }
      if (mf.len == 0U || mf.ptr[0] == '/') {
        *out_err = "the overall export metadata names an invalid path";
        return FEMU_FS_IMP_MALFORMED;
      }
      for (size_t i = 0U; i < mf.len; i++) {
        if (mf.ptr[i] == '.' && i + 1U < mf.len && mf.ptr[i + 1U] == '.' &&
            (i == 0U || mf.ptr[i - 1U] == '/') && (i + 2U == mf.len || mf.ptr[i + 2U] == '/')) {
          *out_err = "the overall export metadata names a parent path";
          return FEMU_FS_IMP_MALFORMED;
        }
      }
      for (size_t j = 0U; j < count; j++) {
        if (femu_slice_eq(entries[j].metadata_file, mf)) {
          *out_err = "the overall export metadata names a partition twice";
          return FEMU_FS_IMP_MALFORMED;
        }
      }
      if (count >= FEMU_FS_MANAGED_MAX_PARTITIONS) { *out_err = "too many partitions"; return FEMU_FS_IMP_MALFORMED; }
      if (count == cap) {
        size_t ncap = cap == 0U ? 8U : cap * 2U;
        if (ncap > FEMU_FS_MANAGED_MAX_PARTITIONS) ncap = FEMU_FS_MANAGED_MAX_PARTITIONS;
        femu_fs_overall_entry_t *ne = (femu_fs_overall_entry_t *)femu_arena_alloc(arena, ncap * sizeof(*ne));
        if (ne == NULL) return FEMU_FS_IMP_OOM;
        if (count > 0U) memcpy(ne, entries, count * sizeof(*ne));
        entries = ne;
        cap = ncap;
      }
      femu_fs_overall_entry_t e = {0};
      if (kmode == 1ULL && kind_s.len > 0U) {
        e.kind = FEMU_FS_PART_KIND;
        e.value = kind_s;
      } else if (nmode == 2ULL && ns_s.len > 0U) {
        e.kind = FEMU_FS_PART_NAMESPACE;
        e.value = ns_s;
      } else {
        e.kind = FEMU_FS_PART_ALL_KINDS;
      }
      e.metadata_file = mf;
      e.documents = docs;
      e.bytes = ebytes;
      entries[count++] = e;
    }
    if (perr) { *out_err = "malformed overall metadata"; return FEMU_FS_IMP_MALFORMED; }
  }
  *out_entries = entries;
  *out_count = count;
  return FEMU_FS_IMP_OK;
}

femu_fs_import_err_t femu_fs_managed_read_partition_outputs(femu_slice_t bytes,
                                                            femu_arena_t *arena,
                                                            femu_slice_t **out_files,
                                                            size_t *out_count,
                                                            const char **out_err) {
  *out_files = NULL;
  *out_count = 0U;
  femu_slice_t *files = NULL;
  size_t count = 0U, cap = 0U;
  pb_r_t r = {bytes.ptr, bytes.len, 0U};
  uint32_t f = 0U, w = 0U;
  bool perr = false;
  while (pb_next(&r, &f, &w, &perr)) {
    if (f != 2U || w != 2U) {
      if (!pb_skip(&r, f, w, 0U)) { *out_err = "malformed partition metadata"; return FEMU_FS_IMP_MALFORMED; }
      continue;
    }
    femu_slice_t ob;
    if (!pb_delim(&r, &ob)) { *out_err = "malformed partition metadata"; return FEMU_FS_IMP_MALFORMED; }
    pb_r_t or_ = {ob.ptr, ob.len, 0U};
    uint32_t of = 0U, ow = 0U;
    bool operr = false;
    while (pb_next(&or_, &of, &ow, &operr)) {
      if (of == 2U && ow == 2U) {
        femu_slice_t fname;
        if (!pb_delim(&or_, &fname)) { *out_err = "malformed partition metadata"; return FEMU_FS_IMP_MALFORMED; }
        if (!femu_fs_managed_output_name_local(fname.ptr, fname.len)) {
          *out_err = "partition metadata names an invalid output file";
          return FEMU_FS_IMP_MALFORMED;
        }
        if (count == cap) {
          size_t ncap = cap == 0U ? 8U : cap * 2U;
          femu_slice_t *nf = (femu_slice_t *)femu_arena_alloc(arena, ncap * sizeof(*nf));
          if (nf == NULL) return FEMU_FS_IMP_OOM;
          if (count > 0U) memcpy(nf, files, count * sizeof(*nf));
          files = nf;
          cap = ncap;
        }
        files[count++] = fname;
      } else if (!pb_skip(&or_, of, ow, 1U)) {
        *out_err = "malformed partition metadata";
        return FEMU_FS_IMP_MALFORMED;
      }
    }
    if (operr) { *out_err = "malformed partition metadata"; return FEMU_FS_IMP_MALFORMED; }
  }
  if (perr) { *out_err = "malformed partition metadata"; return FEMU_FS_IMP_MALFORMED; }
  if (count == 0U) { *out_err = "partition metadata names no output files"; return FEMU_FS_IMP_MALFORMED; }
  *out_files = files;
  *out_count = count;
  return FEMU_FS_IMP_OK;
}

/* --- EntityProto v1 Decoder --- */

static femu_fs_import_err_t me_decode_entity_map(femu_slice_t data, femu_arena_t *arena, femu_value_t *out_map,
                                                 femu_slice_t *out_proj, femu_slice_t *out_db,
                                                 femu_slice_t *out_rel_path, unsigned depth, const char **out_err);

typedef struct {
  femu_slice_t name;
  femu_value_t val;
  bool multiple;
} me_prop_item_t;

static int me_cmp_map_entry(const void *a, const void *b) {
  const femu_map_entry_t *ea = (const femu_map_entry_t *)a;
  const femu_map_entry_t *eb = (const femu_map_entry_t *)b;
  size_t m = ea->key.len < eb->key.len ? ea->key.len : eb->key.len;
  int r = m > 0U ? memcmp(ea->key.ptr, eb->key.ptr, m) : 0;
  if (r != 0) return r;
  return ea->key.len < eb->key.len ? -1 : (ea->key.len > eb->key.len ? 1 : 0);
}

static bool me_segment_valid(femu_slice_t s) {
  if (s.len == 0U) return false;
  for (size_t i = 0U; i < s.len; i++) {
    if (s.ptr[i] == (uint8_t)'/') return false;
  }
  return true;
}

static femu_fs_import_err_t me_decode_prop(femu_slice_t pdata, femu_arena_t *arena, me_prop_item_t *out,
                                           unsigned depth, const char **out_err) {
  memset(out, 0, sizeof(*out));
  out->val.kind = FEMU_VAL_NULL;
  pb_r_t r = {pdata.ptr, pdata.len, 0U};
  uint64_t meaning = 0ULL;
  femu_slice_t pv_bytes = {0};
  bool has_pv = false;
  uint32_t f = 0U, w = 0U;
  bool perr = false;
  while (pb_next(&r, &f, &w, &perr)) {
    if (f == 1U && w == 0U) { if (!pb_varint(&r, &meaning)) return FEMU_FS_IMP_MALFORMED; }
    else if (f == 3U && w == 2U) {
      if (!pb_delim(&r, &out->name)) return FEMU_FS_IMP_MALFORMED;
      if (out->name.len > 0U && !femu_utf8_validate(out->name.ptr, out->name.len)) {
        *out_err = "property name is not valid UTF-8";
        return FEMU_FS_IMP_MALFORMED;
      }
    }
    else if (f == 4U && w == 0U) { uint64_t m = 0; if (!pb_varint(&r, &m)) return FEMU_FS_IMP_MALFORMED; out->multiple = m != 0ULL; }
    else if (f == 5U && w == 2U) { if (!pb_delim(&r, &pv_bytes)) return FEMU_FS_IMP_MALFORMED; has_pv = true; }
    else if (!pb_skip(&r, f, w, depth + 1U)) return FEMU_FS_IMP_MALFORMED;
  }
  if (perr) return FEMU_FS_IMP_MALFORMED;
  if (meaning == 24ULL) { /* EMPTY_LIST */
    out->val.kind = FEMU_VAL_ARRAY;
    out->val.u.array_val.items = NULL;
    out->val.u.array_val.count = 0U;
    return FEMU_FS_IMP_OK;
  }
  if (!has_pv || pv_bytes.len == 0U) return FEMU_FS_IMP_OK;
  pb_r_t vr = {pv_bytes.ptr, pv_bytes.len, 0U};
  uint32_t vf = 0U, vw = 0U;
  bool vperr = false;
  while (pb_next(&vr, &vf, &vw, &vperr)) {
    if (vf == 1U && vw == 0U) {
      uint64_t iv = 0ULL;
      if (!pb_varint(&vr, &iv)) return FEMU_FS_IMP_MALFORMED;
      int64_t sv = (int64_t)iv;
      if (meaning == 7ULL) {
        out->val.kind = FEMU_VAL_TIMESTAMP;
        int64_t secs = sv / 1000000LL;
        int64_t rem = sv % 1000000LL;
        if (rem < 0) { secs--; rem += 1000000LL; }
        out->val.u.timestamp_val.seconds = secs;
        out->val.u.timestamp_val.nanos = (uint32_t)(rem * 1000LL);
      } else {
        out->val.kind = FEMU_VAL_INT64;
        out->val.u.int64_val = sv;
      }
    } else if (vf == 2U && vw == 0U) {
      uint64_t bv = 0ULL;
      if (!pb_varint(&vr, &bv)) return FEMU_FS_IMP_MALFORMED;
      out->val.kind = FEMU_VAL_BOOL;
      out->val.u.bool_val = bv != 0ULL;
    } else if (vf == 3U && vw == 2U) {
      femu_slice_t sb;
      if (!pb_delim(&vr, &sb)) return FEMU_FS_IMP_MALFORMED;
      if (meaning == 14ULL) {
        out->val.kind = FEMU_VAL_BYTES;
        out->val.u.slice_val = sb;
      } else if (meaning == 19ULL) {
        if (depth >= 60U) { *out_err = "nested entity too deep"; return FEMU_FS_IMP_MALFORMED; }
        femu_fs_import_err_t ne = me_decode_entity_map(sb, arena, &out->val, NULL, NULL, NULL, depth + 1U, out_err);
        if (ne != FEMU_FS_IMP_OK) return ne;
      } else {
        if (sb.len > 0U && !femu_utf8_validate(sb.ptr, sb.len)) {
          *out_err = "string value is not valid UTF-8";
          return FEMU_FS_IMP_MALFORMED;
        }
        out->val.kind = FEMU_VAL_STRING;
        out->val.u.slice_val = sb;
      }
    } else if (vf == 4U && vw == 1U) {
      double dv = 0.0;
      if (!pb_f64(&vr, &dv)) return FEMU_FS_IMP_MALFORMED;
      out->val.kind = FEMU_VAL_DOUBLE;
      out->val.u.double_val = dv;
    } else if (vf == 5U && vw == 3U) {
      double lat = 0.0, lng = 0.0;
      uint32_t pf = 0U, pw = 0U;
      bool gperr = false, closed = false;
      while (pb_next(&vr, &pf, &pw, &gperr)) {
        if (pw == 4U && pf == 5U) { closed = true; break; }
        if (pf == 6U && pw == 1U) { if (!pb_f64(&vr, &lat)) return FEMU_FS_IMP_MALFORMED; }
        else if (pf == 7U && pw == 1U) { if (!pb_f64(&vr, &lng)) return FEMU_FS_IMP_MALFORMED; }
        else if (!pb_skip(&vr, pf, pw, depth + 1U)) return FEMU_FS_IMP_MALFORMED;
      }
      if (gperr || !closed) return FEMU_FS_IMP_MALFORMED;
      if (!isfinite(lat) || lat < -90.0 || lat > 90.0 || !isfinite(lng) || lng < -180.0 || lng > 180.0) {
        *out_err = "geopoint coordinates out of range";
        return FEMU_FS_IMP_MALFORMED;
      }
      out->val.kind = FEMU_VAL_GEOPOINT;
      out->val.u.geopoint_val.latitude = lat;
      out->val.u.geopoint_val.longitude = lng;
    } else if (vf == 12U && vw == 3U) {
      femu_slice_t app = {0}, db = femu_slice_from_cstr("(default)");
      me_buf_t rpath = {0};
      uint32_t rf = 0U, rw = 0U;
      bool rperr = false, rclosed = false;
      while (pb_next(&vr, &rf, &rw, &rperr)) {
        if (rw == 4U && rf == 12U) { rclosed = true; break; }
        if (rf == 13U && rw == 2U) { if (!pb_delim(&vr, &app)) { me_buf_free(&rpath); return FEMU_FS_IMP_MALFORMED; } }
        else if ((rf == 20U || rf == 23U) && rw == 2U) {
          femu_slice_t dbs;
          if (!pb_delim(&vr, &dbs)) { me_buf_free(&rpath); return FEMU_FS_IMP_MALFORMED; }
          if (dbs.len > 0U) db = dbs;
        }
        else if (rf == 14U && rw == 3U) {
          femu_slice_t cseg = {0}, iseg = {0};
          uint32_t ef = 0U, ew = 0U;
          bool eperr = false, eclosed = false;
          while (pb_next(&vr, &ef, &ew, &eperr)) {
            if (ew == 4U && ef == 14U) { eclosed = true; break; }
            if (ef == 15U && ew == 2U) { if (!pb_delim(&vr, &cseg)) { me_buf_free(&rpath); return FEMU_FS_IMP_MALFORMED; } }
            else if (ef == 16U && ew == 0U) {
              uint64_t nid = 0ULL;
              if (!pb_varint(&vr, &nid)) { me_buf_free(&rpath); return FEMU_FS_IMP_MALFORMED; }
              iseg = me_arena_fmt(arena, "%lld", (long long)(int64_t)nid);
              if (iseg.ptr == NULL) { me_buf_free(&rpath); return FEMU_FS_IMP_OOM; }
            }
            else if (ef == 17U && ew == 2U) { if (!pb_delim(&vr, &iseg)) { me_buf_free(&rpath); return FEMU_FS_IMP_MALFORMED; } }
            else if (!pb_skip(&vr, ef, ew, depth + 2U)) { me_buf_free(&rpath); return FEMU_FS_IMP_MALFORMED; }
          }
          if (eperr || !eclosed || !me_segment_valid(cseg) || !me_segment_valid(iseg)) {
            me_buf_free(&rpath);
            return FEMU_FS_IMP_MALFORMED;
          }
          me_put_u8(&rpath, '/');
          me_put_bytes(&rpath, cseg.ptr, cseg.len);
          me_put_u8(&rpath, '/');
          me_put_bytes(&rpath, iseg.ptr, iseg.len);
        } else if (!pb_skip(&vr, rf, rw, depth + 1U)) {
          me_buf_free(&rpath);
          return FEMU_FS_IMP_MALFORMED;
        }
      }
      if (rperr || !rclosed || app.len == 0U || rpath.len == 0U) { me_buf_free(&rpath); return FEMU_FS_IMP_MALFORMED; }
      /* Strip dev~/s~/e~ prefix if present */
      if (app.len > 4U && memcmp(app.ptr, "dev~", 4U) == 0) app = femu_slice_from_bytes(app.ptr + 4U, app.len - 4U);
      else if (app.len > 2U && (memcmp(app.ptr, "s~", 2U) == 0 || memcmp(app.ptr, "e~", 2U) == 0)) {
        app = femu_slice_from_bytes(app.ptr + 2U, app.len - 2U);
      }
      if (app.len == 0U) { me_buf_free(&rpath); return FEMU_FS_IMP_MALFORMED; }
      me_buf_t full = {0};
      me_put_bytes(&full, "projects/", 9U);
      me_put_bytes(&full, app.ptr, app.len);
      me_put_bytes(&full, "/databases/", 11U);
      me_put_bytes(&full, db.ptr, db.len);
      me_put_bytes(&full, "/documents", 10U);
      me_put_bytes(&full, rpath.p, rpath.len);
      femu_slice_t dup = me_arena_dup_buf(arena, &full);
      bool rok = !rpath.oom && !full.oom && dup.ptr != NULL;
      me_buf_free(&rpath);
      me_buf_free(&full);
      if (!rok) return FEMU_FS_IMP_OOM;
      out->val.kind = FEMU_VAL_REFERENCE;
      out->val.u.slice_val = dup;
    } else if (!pb_skip(&vr, vf, vw, depth + 1U)) {
      return FEMU_FS_IMP_MALFORMED;
    }
  }
  if (vperr) return FEMU_FS_IMP_MALFORMED;
  return FEMU_FS_IMP_OK;
}

static femu_fs_import_err_t me_decode_entity_map(femu_slice_t data, femu_arena_t *arena, femu_value_t *out_map,
                                                 femu_slice_t *out_proj, femu_slice_t *out_db,
                                                 femu_slice_t *out_rel_path, unsigned depth, const char **out_err) {
  pb_r_t r = {data.ptr, data.len, 0U};
  me_prop_item_t *props = NULL;
  size_t pcount = 0U, pcap = 0U;
  femu_slice_t proj = {0}, db = femu_slice_from_cstr("(default)"), rel = {0};
  uint32_t f = 0U, w = 0U;
  bool perr = false;
  while (pb_next(&r, &f, &w, &perr)) {
    if (f == 13U && w == 2U && out_rel_path != NULL) {
      femu_slice_t kb;
      if (!pb_delim(&r, &kb)) return FEMU_FS_IMP_MALFORMED;
      pb_r_t kr = {kb.ptr, kb.len, 0U};
      uint32_t kf = 0U, kw = 0U;
      bool kperr = false;
      me_buf_t rp = {0};
      while (pb_next(&kr, &kf, &kw, &kperr)) {
        if (kf == 13U && kw == 2U) {
          if (!pb_delim(&kr, &proj)) { me_buf_free(&rp); return FEMU_FS_IMP_MALFORMED; }
        } else if (kf == 23U && kw == 2U) {
          if (!pb_delim(&kr, &db)) { me_buf_free(&rp); return FEMU_FS_IMP_MALFORMED; }
        } else if (kf == 14U && kw == 2U) {
          femu_slice_t pathb;
          if (!pb_delim(&kr, &pathb)) { me_buf_free(&rp); return FEMU_FS_IMP_MALFORMED; }
          pb_r_t pr = {pathb.ptr, pathb.len, 0U};
          uint32_t pf = 0U, pw = 0U;
          bool pperr = false;
          while (pb_next(&pr, &pf, &pw, &pperr)) {
            if (pf == 1U && pw == 3U) {
              femu_slice_t cseg = {0}, iseg = {0};
              uint32_t ef = 0U, ew = 0U;
              bool eperr = false, eclosed = false;
              while (pb_next(&pr, &ef, &ew, &eperr)) {
                if (ew == 4U && ef == 1U) { eclosed = true; break; }
                if (ef == 2U && ew == 2U) { if (!pb_delim(&pr, &cseg)) { me_buf_free(&rp); return FEMU_FS_IMP_MALFORMED; } }
                else if (ef == 3U && ew == 0U) {
                  uint64_t nid = 0ULL;
                  if (!pb_varint(&pr, &nid)) { me_buf_free(&rp); return FEMU_FS_IMP_MALFORMED; }
                  iseg = me_arena_fmt(arena, "%lld", (long long)(int64_t)nid);
                  if (iseg.ptr == NULL) { me_buf_free(&rp); return FEMU_FS_IMP_OOM; }
                }
                else if (ef == 4U && ew == 2U) { if (!pb_delim(&pr, &iseg)) { me_buf_free(&rp); return FEMU_FS_IMP_MALFORMED; } }
                else if (!pb_skip(&pr, ef, ew, depth + 2U)) { me_buf_free(&rp); return FEMU_FS_IMP_MALFORMED; }
              }
              if (eperr || !eclosed || !me_segment_valid(cseg) || !me_segment_valid(iseg)) {
                me_buf_free(&rp);
                *out_err = "The export names a document whose id is not a single path segment.";
                return FEMU_FS_IMP_MALFORMED;
              }
              if (rp.len > 0U) me_put_u8(&rp, '/');
              me_put_bytes(&rp, cseg.ptr, cseg.len);
              me_put_u8(&rp, '/');
              me_put_bytes(&rp, iseg.ptr, iseg.len);
            } else if (!pb_skip(&pr, pf, pw, depth + 1U)) {
              me_buf_free(&rp);
              return FEMU_FS_IMP_MALFORMED;
            }
          }
          if (pperr) { me_buf_free(&rp); return FEMU_FS_IMP_MALFORMED; }
        } else if (!pb_skip(&kr, kf, kw, depth + 1U)) {
          me_buf_free(&rp);
          return FEMU_FS_IMP_MALFORMED;
        }
      }
      if (kperr) { me_buf_free(&rp); return FEMU_FS_IMP_MALFORMED; }
      if (proj.len > 4U && memcmp(proj.ptr, "dev~", 4U) == 0) proj = femu_slice_from_bytes(proj.ptr + 4U, proj.len - 4U);
      else if (proj.len > 2U && (memcmp(proj.ptr, "s~", 2U) == 0 || memcmp(proj.ptr, "e~", 2U) == 0)) {
        proj = femu_slice_from_bytes(proj.ptr + 2U, proj.len - 2U);
      }
      rel = me_arena_dup_buf(arena, &rp);
      bool ok = !rp.oom && rel.ptr != NULL;
      me_buf_free(&rp);
      if (!ok) return FEMU_FS_IMP_OOM;
    } else if ((f == 14U || f == 15U) && w == 2U) {
      femu_slice_t pb;
      if (!pb_delim(&r, &pb)) return FEMU_FS_IMP_MALFORMED;
      me_prop_item_t item;
      femu_fs_import_err_t pe = me_decode_prop(pb, arena, &item, depth, out_err);
      if (pe != FEMU_FS_IMP_OK) return pe;
      if (pcount == pcap) {
        size_t ncap = pcap == 0U ? 16U : pcap * 2U;
        me_prop_item_t *np = (me_prop_item_t *)femu_arena_alloc(arena, ncap * sizeof(*np));
        if (np == NULL) return FEMU_FS_IMP_OOM;
        if (pcount > 0U) memcpy(np, props, pcount * sizeof(*np));
        props = np;
        pcap = ncap;
      }
      props[pcount++] = item;
    } else if (!pb_skip(&r, f, w, depth + 1U)) {
      return FEMU_FS_IMP_MALFORMED;
    }
  }
  if (perr) return FEMU_FS_IMP_MALFORMED;

  /* Group multiple=true properties into FEMU_VAL_ARRAY, and build sorted FEMU_VAL_MAP. */
  femu_map_entry_t *entries = pcount > 0U ? (femu_map_entry_t *)femu_arena_alloc(arena, pcount * sizeof(*entries)) : NULL;
  if (pcount > 0U && entries == NULL) return FEMU_FS_IMP_OOM;
  size_t ecount = 0U;
  for (size_t i = 0U; i < pcount; i++) {
    if (!props[i].multiple) {
      femu_value_t *vp = (femu_value_t *)femu_arena_alloc(arena, sizeof(*vp));
      if (vp == NULL) return FEMU_FS_IMP_OOM;
      *vp = props[i].val;
      bool replaced = false;
      for (size_t j = 0U; j < ecount; j++) {
        if (femu_slice_eq(entries[j].key, props[i].name)) {
          entries[j].value = vp;
          replaced = true;
          break;
        }
      }
      if (!replaced) {
        entries[ecount].key = props[i].name;
        entries[ecount].value = vp;
        ecount++;
      }
    } else {
      bool already = false;
      for (size_t j = 0U; j < ecount; j++) {
        if (femu_slice_eq(entries[j].key, props[i].name)) { already = true; break; }
      }
      if (already) continue;
      size_t acount = 0U;
      for (size_t j = i; j < pcount; j++) {
        if (props[j].multiple && femu_slice_eq(props[j].name, props[i].name)) acount++;
      }
      femu_value_t *arr = (femu_value_t *)femu_arena_alloc(arena, acount * sizeof(*arr));
      femu_value_t *vp = (femu_value_t *)femu_arena_alloc(arena, sizeof(*vp));
      if (arr == NULL || vp == NULL) return FEMU_FS_IMP_OOM;
      size_t k = 0U;
      for (size_t j = i; j < pcount; j++) {
        if (props[j].multiple && femu_slice_eq(props[j].name, props[i].name)) arr[k++] = props[j].val;
      }
      vp->kind = FEMU_VAL_ARRAY;
      vp->u.array_val.items = arr;
      vp->u.array_val.count = acount;
      entries[ecount].key = props[i].name;
      entries[ecount].value = vp;
      ecount++;
    }
  }
  if (ecount > 1U) qsort(entries, ecount, sizeof(*entries), me_cmp_map_entry);

  /* Recognize BOTH managed vector (`{"__vector__": [numbers]}`) and legacy sentinel (`{"__type__":"__vector__","value":[numbers]}`). */
  if (ecount == 1U && femu_slice_eq(entries[0].key, femu_slice_from_cstr("__vector__")) &&
      entries[0].value->kind == FEMU_VAL_ARRAY) {
    size_t dcnt = entries[0].value->u.array_val.count;
    bool all_num = true;
    for (size_t i = 0U; i < dcnt; i++) {
      femu_val_kind_t k = entries[0].value->u.array_val.items[i].kind;
      if (k != FEMU_VAL_DOUBLE && k != FEMU_VAL_INT64) { all_num = false; break; }
    }
    if (all_num) {
      double *dims = dcnt > 0U ? (double *)femu_arena_alloc(arena, dcnt * sizeof(*dims)) : NULL;
      if (dcnt > 0U && dims == NULL) return FEMU_FS_IMP_OOM;
      for (size_t i = 0U; i < dcnt; i++) {
        const femu_value_t *it = &entries[0].value->u.array_val.items[i];
        dims[i] = it->kind == FEMU_VAL_DOUBLE ? it->u.double_val : (double)it->u.int64_val;
      }
      out_map->kind = FEMU_VAL_VECTOR;
      out_map->u.vector_val.dims = dims;
      out_map->u.vector_val.count = dcnt;
      return FEMU_FS_IMP_OK;
    }
  }
  if (ecount == 2U && femu_slice_eq(entries[0].key, femu_slice_from_cstr("__type__")) &&
      entries[0].value->kind == FEMU_VAL_STRING &&
      femu_slice_eq(entries[0].value->u.slice_val, femu_slice_from_cstr("__vector__")) &&
      femu_slice_eq(entries[1].key, femu_slice_from_cstr("value")) &&
      entries[1].value->kind == FEMU_VAL_ARRAY) {
    size_t dcnt = entries[1].value->u.array_val.count;
    bool all_num = true;
    for (size_t i = 0U; i < dcnt; i++) {
      femu_val_kind_t k = entries[1].value->u.array_val.items[i].kind;
      if (k != FEMU_VAL_DOUBLE && k != FEMU_VAL_INT64) { all_num = false; break; }
    }
    if (all_num) {
      double *dims = dcnt > 0U ? (double *)femu_arena_alloc(arena, dcnt * sizeof(*dims)) : NULL;
      if (dcnt > 0U && dims == NULL) return FEMU_FS_IMP_OOM;
      for (size_t i = 0U; i < dcnt; i++) {
        const femu_value_t *it = &entries[1].value->u.array_val.items[i];
        dims[i] = it->kind == FEMU_VAL_DOUBLE ? it->u.double_val : (double)it->u.int64_val;
      }
      out_map->kind = FEMU_VAL_VECTOR;
      out_map->u.vector_val.dims = dims;
      out_map->u.vector_val.count = dcnt;
      return FEMU_FS_IMP_OK;
    }
  }

  out_map->kind = FEMU_VAL_MAP;
  out_map->u.map_val.entries = entries;
  out_map->u.map_val.count = ecount;
  if (out_proj != NULL) *out_proj = proj;
  if (out_db != NULL) *out_db = db;
  if (out_rel_path != NULL) *out_rel_path = rel;
  return FEMU_FS_IMP_OK;
}

femu_fs_import_err_t femu_fs_managed_read_output(femu_slice_t bytes,
                                                 size_t max_docs,
                                                 femu_arena_t *arena,
                                                 femu_fs_managed_doc_t **out_docs,
                                                 size_t *out_count,
                                                 uint64_t *out_entity_bytes,
                                                 const char **out_err) {
  *out_docs = NULL;
  *out_count = 0U;
  *out_entity_bytes = 0ULL;
  me_rec_list_t recs;
  femu_fs_import_err_t err = me_leveldb_read(bytes, true, max_docs, arena, &recs, out_err);
  if (err != FEMU_FS_IMP_OK) return err;
  if (recs.count == 0U) return FEMU_FS_IMP_OK;
  femu_fs_managed_doc_t *docs = (femu_fs_managed_doc_t *)femu_arena_alloc(arena, recs.count * sizeof(*docs));
  if (docs == NULL) return FEMU_FS_IMP_OOM;
  uint64_t total_bytes = 0ULL;
  for (size_t i = 0U; i < recs.count; i++) {
    memset(&docs[i], 0, sizeof(docs[i]));
    err = me_decode_entity_map(recs.items[i], arena, &docs[i].fields_map, &docs[i].project, &docs[i].database,
                               &docs[i].rel_path, 0U, out_err);
    if (err != FEMU_FS_IMP_OK) return err;
    if (docs[i].rel_path.len == 0U) {
      *out_err = "entity is missing its document path";
      return FEMU_FS_IMP_MALFORMED;
    }
    total_bytes += (uint64_t)recs.items[i].len;
  }
  *out_docs = docs;
  *out_count = recs.count;
  *out_entity_bytes = total_bytes;
  return FEMU_FS_IMP_OK;
}
