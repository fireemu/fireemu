#include "femu_order_key.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

#include "FemuPbWire.h"
#include "femu_simd_scan.h"

/* --- C-with-PAL verified big-endian byte writers --- */

void femu_write_be64(_array uint8_t *out, size_t cap, size_t off, uint64_t val)
  _requires(out._length == cap && cap >= 8 && off <= cap - 8)
  _ensures(_forall(size_t k, (k < off || (k >= off + 8 && k < cap)) ==> out[k] == _old(out[k])))
{
  (void)cap;
  out[off + 0U] = (uint8_t)(val >> 56U);
  out[off + 1U] = (uint8_t)(val >> 48U);
  out[off + 2U] = (uint8_t)(val >> 40U);
  out[off + 3U] = (uint8_t)(val >> 32U);
  out[off + 4U] = (uint8_t)(val >> 24U);
  out[off + 5U] = (uint8_t)(val >> 16U);
  out[off + 6U] = (uint8_t)(val >> 8U);
  out[off + 7U] = (uint8_t)(val);
}

void femu_write_be16(_array uint8_t *out, size_t cap, size_t off, uint16_t val)
  _requires(out._length == cap && cap >= 2 && off <= cap - 2)
  _ensures(_forall(size_t k, (k < off || (k >= off + 2 && k < cap)) ==> out[k] == _old(out[k])))
{
  (void)cap;
  out[off + 0U] = (uint8_t)(val >> 8U);
  out[off + 1U] = (uint8_t)(val);
}

#ifndef C2PULSE

/* Memcomparable kind tags matching `FemuOrderSpec.fst` (`spec_encode_value_cont`) */
enum {
  TAG_NULL      = 0x01U,
  TAG_BOOL_F    = 0x02U,
  TAG_BOOL_T    = 0x03U,
  TAG_NAN       = 0x04U,
  TAG_NUMBER    = 0x05U,
  TAG_TIMESTAMP = 0x06U,
  TAG_STRING    = 0x07U,
  TAG_BYTES     = 0x08U,
  TAG_REFERENCE = 0x09U,
  TAG_GEOPOINT  = 0x0AU,
  TAG_ARRAY     = 0x0BU,
  TAG_VECTOR    = 0x0CU,
  TAG_MAP       = 0x0DU
};

static inline uint64_t max_key_budget(void) {
  uint64_t smax = (uint64_t)SIZE_MAX;
  return smax < FEMU_ARENA_MAX_TOTAL_BYTES ? smax : FEMU_ARENA_MAX_TOTAL_BYTES;
}

static inline uint64_t f64_to_raw_u64(double d) {
  uint64_t bits = 0ULL;
  memcpy(&bits, &d, sizeof(bits));
  return bits;
}

static inline double raw_u64_to_f64(uint64_t bits) {
  double d = 0.0;
  memcpy(&d, &bits, sizeof(d));
  return d;
}

static inline bool raw_f64_is_nan(uint64_t bits) {
  uint64_t exp = (bits >> 52U) & 0x7FFULL;
  uint64_t mant = bits & 0x000FFFFFFFFFFFFFULL;
  return exp == 0x7FFULL && mant != 0ULL;
}

/* Order-preserving u64 for `cmp_doubles` where NaN < -Inf < finite < +Inf and -0.0 == +0.0 */
static inline uint64_t f64_order_or_nan_u64(double d) {
  uint64_t bits = f64_to_raw_u64(d);
  if (raw_f64_is_nan(bits)) {
    return 0ULL; /* Strictly smaller than -Inf (`~0xFFF0000000000000 == 0x000FFFFFFFFFFFFF`) */
  }
  return femu_f64_order_bits(bits);
}

static inline uint32_t clz64_nonzero(uint64_t x) {
#if defined(__GNUC__) || defined(__clang__)
  return (uint32_t)__builtin_clzll(x);
#else
  uint32_t n = 0U;
  for (int b = 63; b >= 0; b--) {
    if (((x >> (unsigned)b) & 1ULL) != 0ULL) {
      return n;
    }
    n++;
  }
  return 64U;
#endif
}

void femu_encode_f64_number_key(double d, uint8_t out10[10]) {
  uint64_t bits = f64_to_raw_u64(d);
  uint64_t hi = femu_f64_order_bits(bits);
  femu_write_be64(out10, 10U, 0U, hi);
  femu_write_be16(out10, 10U, 8U, 0U);
}

void femu_encode_i64_number_key(int64_t i, uint8_t out10[10]) {
  uint64_t ui = (uint64_t)i;
  if (ui == 0ULL) {
    femu_write_be64(out10, 10U, 0U, 0x8000000000000000ULL);
    femu_write_be16(out10, 10U, 8U, 0U);
    return;
  }
  if (i > 0) {
    uint64_t msb = 63ULL - (uint64_t)clz64_nonzero(ui);
    uint64_t exp = msb + 1023ULL;
    if (msb <= 52ULL) {
      uint64_t mant = (ui << (52ULL - msb)) & 0x000FFFFFFFFFFFFFULL;
      uint64_t bits = (exp << 52ULL) | mant;
      femu_write_be64(out10, 10U, 0U, bits ^ 0x8000000000000000ULL);
      femu_write_be16(out10, 10U, 8U, 0U);
    } else {
      uint64_t shift = msb - 52ULL;
      uint64_t mant = (ui >> shift) & 0x000FFFFFFFFFFFFFULL;
      uint64_t rem = ui & ((1ULL << shift) - 1ULL);
      uint64_t bits = (exp << 52ULL) | mant;
      femu_write_be64(out10, 10U, 0U, bits ^ 0x8000000000000000ULL);
      femu_write_be16(out10, 10U, 8U, (uint16_t)rem);
    }
    return;
  }

  /* Negative i in [-2^63 .. -1] */
  uint64_t mag = 0ULL - ui;
  uint64_t msb = 63ULL - (uint64_t)clz64_nonzero(mag);
  uint64_t exp = msb + 1023ULL;
  if (msb <= 52ULL) {
    uint64_t mant = (mag << (52ULL - msb)) & 0x000FFFFFFFFFFFFFULL;
    uint64_t bits = 0x8000000000000000ULL | (exp << 52ULL) | mant;
    femu_write_be64(out10, 10U, 0U, ~bits);
    femu_write_be16(out10, 10U, 8U, 0U);
  } else {
    uint64_t shift = msb - 52ULL;
    uint64_t mant = (mag >> shift) & 0x000FFFFFFFFFFFFFULL;
    uint64_t rem = mag & ((1ULL << shift) - 1ULL);
    if (rem == 0ULL) {
      uint64_t bits = 0x8000000000000000ULL | (exp << 52ULL) | mant;
      femu_write_be64(out10, 10U, 0U, ~bits);
      femu_write_be16(out10, 10U, 8U, 0U);
    } else {
      uint64_t exp_mant_ceil = ((exp << 52ULL) | mant) + 1ULL;
      uint64_t delta = (1ULL << shift) - rem;
      uint64_t bits = 0x8000000000000000ULL | exp_mant_ceil;
      femu_write_be64(out10, 10U, 0U, ~bits);
      femu_write_be16(out10, 10U, 8U, (uint16_t)delta);
    }
  }
}

femu_codec_err_t femu_firestore_validate_vector_write(const femu_value_t *val) {
  if (val == NULL || val->kind != FEMU_VAL_VECTOR) {
    return FEMU_CODEC_ERR_INVALID_VECTOR;
  }
  size_t count = val->u.vector_val.count;
  if (count == 0U || count > FEMU_MAX_VECTOR_DIMENSIONS || val->u.vector_val.dims == NULL) {
    return FEMU_CODEC_ERR_INVALID_VECTOR;
  }
  for (size_t i = 0U; i < count; i++) {
    if (raw_f64_is_nan(f64_to_raw_u64(val->u.vector_val.dims[i]))) {
      return FEMU_CODEC_ERR_INVALID_VECTOR;
    }
  }
  return FEMU_CODEC_OK;
}

/* --- Overflow-checked two-pass exact-size arena encoder --- */

static femu_codec_err_t measure_escaped_bytes_checked(femu_slice_t s, size_t *out_len) {
  if (s.len > 0U && s.ptr == NULL) {
    return FEMU_CODEC_ERR_INVALID_INPUT;
  }
  uint64_t budget = max_key_budget();
  if ((uint64_t)s.len > budget) {
    return FEMU_CODEC_ERR_KEY_TOO_LARGE;
  }
  size_t extra_zeros = 0U;
  size_t at = 0U;
  while (s.len - at >= 16U) {
    uint32_t hit = femu_simd_first_zero16(s.ptr + at);
    if (hit == 16U) {
      at += 16U;
    } else {
      extra_zeros += 1U;
      at += (size_t)hit + 1U;
    }
  }
  while (at < s.len) {
    if (s.ptr[at] == 0U) {
      extra_zeros += 1U;
    }
    at += 1U;
  }
  uint64_t sum1 = 0ULL, sum2 = 0ULL;
  if (!femu_checked_add_u64((uint64_t)s.len, (uint64_t)extra_zeros, budget, &sum1) ||
      !femu_checked_add_u64(sum1, 2ULL, budget, &sum2)) {
    return FEMU_CODEC_ERR_KEY_TOO_LARGE;
  }
  *out_len = (size_t)sum2;
  return FEMU_CODEC_OK;
}

static size_t emit_escaped_bytes(uint8_t *dst, size_t cap, femu_slice_t s) {
  uint8_t *out = dst;
  size_t at = 0U;
  while (s.len - at >= 16U) {
    uint32_t hit = femu_simd_first_zero16(s.ptr + at);
    if (hit == 16U) {
      memcpy(out, s.ptr + at, 16U);
      out += 16U;
      at += 16U;
    } else {
      if (hit > 0U) {
        memcpy(out, s.ptr + at, (size_t)hit);
        out += hit;
      }
      out[0U] = 0x00U;
      out[1U] = 0xFFU;
      out += 2U;
      at += (size_t)hit + 1U;
    }
  }
  while (at < s.len) {
    uint8_t b = s.ptr[at++];
    if (b == 0U) {
      out[0U] = 0x00U;
      out[1U] = 0xFFU;
      out += 2U;
    } else {
      *out++ = b;
    }
  }
  out[0U] = 0x00U;
  out[1U] = 0x00U;
  out += 2U;
  size_t written = (size_t)(out - dst);
  return written <= cap ? written : 0U;
}

static femu_codec_err_t measure_reference_segments_checked(femu_slice_t s, size_t *out_len) {
  if (s.len > 0U && s.ptr == NULL) {
    return FEMU_CODEC_ERR_INVALID_INPUT;
  }
  uint64_t budget = max_key_budget();
  if ((uint64_t)s.len > budget) {
    return FEMU_CODEC_ERR_KEY_TOO_LARGE;
  }
  size_t extra = 0U;
  size_t at = 0U;
  while (s.len - at >= 16U) {
    uint32_t hit = femu_simd_first_zero_or_slash16(s.ptr + at);
    if (hit == 16U) {
      at += 16U;
    } else {
      extra += 1U;
      at += (size_t)hit + 1U;
    }
  }
  while (at < s.len) {
    uint8_t b = s.ptr[at++];
    if (b == 0U || b == 0x2FU) {
      extra += 1U;
    }
  }
  uint64_t sum1 = 0ULL, sum2 = 0ULL;
  if (!femu_checked_add_u64((uint64_t)s.len, (uint64_t)extra, budget, &sum1) ||
      !femu_checked_add_u64(sum1, 4ULL, budget, &sum2)) {
    return FEMU_CODEC_ERR_KEY_TOO_LARGE;
  }
  *out_len = (size_t)sum2;
  return FEMU_CODEC_OK;
}

static size_t emit_reference_segments(uint8_t *dst, size_t cap, femu_slice_t s) {
  uint8_t *out = dst;
  size_t at = 0U;
  while (s.len - at >= 16U) {
    uint32_t hit = femu_simd_first_zero_or_slash16(s.ptr + at);
    if (hit == 16U) {
      memcpy(out, s.ptr + at, 16U);
      out += 16U;
      at += 16U;
    } else {
      if (hit > 0U) {
        memcpy(out, s.ptr + at, (size_t)hit);
        out += hit;
      }
      uint8_t sep = s.ptr[at + hit];
      out[0U] = 0x00U;
      out[1U] = sep == 0U ? 0xFFU : 0x01U;
      out += 2U;
      at += (size_t)hit + 1U;
    }
  }
  while (at < s.len) {
    uint8_t b = s.ptr[at++];
    if (b == 0U) {
      out[0U] = 0x00U;
      out[1U] = 0xFFU;
      out += 2U;
    } else if (b == 0x2FU) {
      out[0U] = 0x00U;
      out[1U] = 0x01U;
      out += 2U;
    } else {
      *out++ = b;
    }
  }
  out[0U] = 0x00U;
  out[1U] = 0x01U;
  out[2U] = 0x00U;
  out[3U] = 0x00U;
  out += 4U;
  size_t written = (size_t)(out - dst);
  return written <= cap ? written : 0U;
}

static femu_codec_err_t measure_value_key_checked(const femu_value_t *v,
                                                  uint32_t depth,
                                                  size_t *out_len) {
  if (v == NULL) {
    return FEMU_CODEC_ERR_INVALID_INPUT;
  }
  uint64_t budget = max_key_budget();
  switch (v->kind) {
    case FEMU_VAL_NULL:
    case FEMU_VAL_BOOL:
      *out_len = 1U;
      return FEMU_CODEC_OK;
    case FEMU_VAL_INT64:
      *out_len = 11U;
      return FEMU_CODEC_OK;
    case FEMU_VAL_DOUBLE:
      *out_len = raw_f64_is_nan(f64_to_raw_u64(v->u.double_val)) ? 1U : 11U;
      return FEMU_CODEC_OK;
    case FEMU_VAL_TIMESTAMP:
      *out_len = 13U;
      return FEMU_CODEC_OK;
    case FEMU_VAL_STRING:
    case FEMU_VAL_BYTES: {
      size_t body = 0U;
      femu_codec_err_t e = measure_escaped_bytes_checked(v->u.slice_val, &body);
      if (e != FEMU_CODEC_OK) return e;
      uint64_t tot = 0ULL;
      if (!femu_checked_add_u64(1ULL, (uint64_t)body, budget, &tot)) {
        return FEMU_CODEC_ERR_KEY_TOO_LARGE;
      }
      *out_len = (size_t)tot;
      return FEMU_CODEC_OK;
    }
    case FEMU_VAL_REFERENCE: {
      size_t body = 0U;
      femu_codec_err_t e = measure_reference_segments_checked(v->u.slice_val, &body);
      if (e != FEMU_CODEC_OK) return e;
      uint64_t tot = 0ULL;
      if (!femu_checked_add_u64(1ULL, (uint64_t)body, budget, &tot)) {
        return FEMU_CODEC_ERR_KEY_TOO_LARGE;
      }
      *out_len = (size_t)tot;
      return FEMU_CODEC_OK;
    }
    case FEMU_VAL_GEOPOINT:
      *out_len = 17U;
      return FEMU_CODEC_OK;
    case FEMU_VAL_ARRAY: {
      if (depth >= FEMU_MAX_NESTING_DEPTH) {
        return FEMU_CODEC_ERR_NESTING_DEPTH;
      }
      if (v->u.array_val.count > 0U && v->u.array_val.items == NULL) {
        return FEMU_CODEC_ERR_INVALID_INPUT;
      }
      uint64_t n = 2ULL; /* tag + 0x00 terminator */
      for (size_t i = 0U; i < v->u.array_val.count; i++) {
        size_t elem_len = 0U;
        femu_codec_err_t e =
            measure_value_key_checked(&v->u.array_val.items[i], depth + 1U, &elem_len);
        if (e != FEMU_CODEC_OK) return e;
        if (!femu_checked_add_u64(n, (uint64_t)elem_len, budget, &n)) {
          return FEMU_CODEC_ERR_KEY_TOO_LARGE;
        }
      }
      *out_len = (size_t)n;
      return FEMU_CODEC_OK;
    }
    case FEMU_VAL_VECTOR: {
      if (v->u.vector_val.count > 0U && v->u.vector_val.dims == NULL) {
        return FEMU_CODEC_ERR_INVALID_INPUT;
      }
      uint64_t vbytes = 0ULL;
      if (!femu_checked_vector_key_bytes((uint64_t)v->u.vector_val.count, budget, &vbytes)) {
        return FEMU_CODEC_ERR_KEY_TOO_LARGE;
      }
      *out_len = (size_t)vbytes;
      return FEMU_CODEC_OK;
    }
    case FEMU_VAL_MAP: {
      if (depth >= FEMU_MAX_NESTING_DEPTH) {
        return FEMU_CODEC_ERR_NESTING_DEPTH;
      }
      if (v->u.map_val.count > 0U && v->u.map_val.entries == NULL) {
        return FEMU_CODEC_ERR_INVALID_INPUT;
      }
      uint64_t n = 2ULL; /* tag + 0x00 terminator */
      for (size_t i = 0U; i < v->u.map_val.count; i++) {
        size_t klen = 0U, vlen = 0U;
        femu_codec_err_t ke = measure_escaped_bytes_checked(v->u.map_val.entries[i].key, &klen);
        if (ke != FEMU_CODEC_OK) return ke;
        femu_codec_err_t ve =
            measure_value_key_checked(v->u.map_val.entries[i].value, depth + 1U, &vlen);
        if (ve != FEMU_CODEC_OK) return ve;
        uint64_t entry_tot = 0ULL;
        if (!femu_checked_add_u64(1ULL, (uint64_t)klen, budget, &entry_tot) ||
            !femu_checked_add_u64(entry_tot, (uint64_t)vlen, budget, &entry_tot) ||
            !femu_checked_add_u64(n, entry_tot, budget, &n)) {
          return FEMU_CODEC_ERR_KEY_TOO_LARGE;
        }
      }
      *out_len = (size_t)n;
      return FEMU_CODEC_OK;
    }
  }
  return FEMU_CODEC_ERR_INVALID_INPUT;
}

static size_t emit_value_key(uint8_t *dst, size_t cap, const femu_value_t *v) {
  switch (v->kind) {
    case FEMU_VAL_NULL:
      if (cap < 1U) return 0U;
      dst[0U] = TAG_NULL;
      return 1U;
    case FEMU_VAL_BOOL:
      if (cap < 1U) return 0U;
      dst[0U] = v->u.bool_val ? TAG_BOOL_T : TAG_BOOL_F;
      return 1U;
    case FEMU_VAL_INT64:
      if (cap < 11U) return 0U;
      dst[0U] = TAG_NUMBER;
      femu_encode_i64_number_key(v->u.int64_val, dst + 1U);
      return 11U;
    case FEMU_VAL_DOUBLE: {
      uint64_t raw = f64_to_raw_u64(v->u.double_val);
      if (raw_f64_is_nan(raw)) {
        if (cap < 1U) return 0U;
        dst[0U] = TAG_NAN;
        return 1U;
      }
      if (cap < 11U) return 0U;
      dst[0U] = TAG_NUMBER;
      femu_encode_f64_number_key(v->u.double_val, dst + 1U);
      return 11U;
    }
    case FEMU_VAL_TIMESTAMP: {
      if (cap < 13U) return 0U;
      dst[0U] = TAG_TIMESTAMP;
      uint64_t sec_key = ((uint64_t)v->u.timestamp_val.seconds) ^ 0x8000000000000000ULL;
      femu_write_be64(dst, cap, 1U, sec_key);
      uint32_t ns = v->u.timestamp_val.nanos;
      dst[9U]  = (uint8_t)(ns >> 24U);
      dst[10U] = (uint8_t)(ns >> 16U);
      dst[11U] = (uint8_t)(ns >> 8U);
      dst[12U] = (uint8_t)(ns);
      return 13U;
    }
    case FEMU_VAL_STRING: {
      if (cap < 3U) return 0U;
      dst[0U] = TAG_STRING;
      size_t body = emit_escaped_bytes(dst + 1U, cap - 1U, v->u.slice_val);
      return body == 0U ? 0U : 1U + body;
    }
    case FEMU_VAL_BYTES: {
      if (cap < 3U) return 0U;
      dst[0U] = TAG_BYTES;
      size_t body = emit_escaped_bytes(dst + 1U, cap - 1U, v->u.slice_val);
      return body == 0U ? 0U : 1U + body;
    }
    case FEMU_VAL_REFERENCE: {
      if (cap < 5U) return 0U;
      dst[0U] = TAG_REFERENCE;
      size_t body = emit_reference_segments(dst + 1U, cap - 1U, v->u.slice_val);
      return body == 0U ? 0U : 1U + body;
    }
    case FEMU_VAL_GEOPOINT:
      if (cap < 17U) return 0U;
      dst[0U] = TAG_GEOPOINT;
      femu_write_be64(dst, cap, 1U, f64_order_or_nan_u64(v->u.geopoint_val.latitude));
      femu_write_be64(dst, cap, 9U, f64_order_or_nan_u64(v->u.geopoint_val.longitude));
      return 17U;
    case FEMU_VAL_ARRAY: {
      if (cap < 2U) return 0U;
      size_t off = 0U;
      dst[off++] = TAG_ARRAY;
      for (size_t i = 0U; i < v->u.array_val.count; i++) {
        size_t w = emit_value_key(dst + off, cap - off, &v->u.array_val.items[i]);
        if (w == 0U) return 0U;
        off += w;
      }
      if (off >= cap) return 0U;
      dst[off++] = 0x00U;
      return off;
    }
    case FEMU_VAL_VECTOR: {
      size_t need = 9U + v->u.vector_val.count * 8U;
      if (cap < need) return 0U;
      size_t off = 0U;
      dst[off++] = TAG_VECTOR;
      femu_write_be64(dst, cap, off, (uint64_t)v->u.vector_val.count);
      off += 8U;
      for (size_t i = 0U; i < v->u.vector_val.count; i++) {
        femu_write_be64(dst, cap, off, f64_order_or_nan_u64(v->u.vector_val.dims[i]));
        off += 8U;
      }
      return off;
    }
    case FEMU_VAL_MAP: {
      if (cap < 2U) return 0U;
      size_t off = 0U;
      dst[off++] = TAG_MAP;
      for (size_t i = 0U; i < v->u.map_val.count; i++) {
        if (cap - off < 3U) return 0U;
        dst[off++] = 0x01U; /* Entry presence marker so `{}` < `{"": ...}` */
        size_t kw = emit_escaped_bytes(dst + off, cap - off, v->u.map_val.entries[i].key);
        if (kw == 0U) return 0U;
        off += kw;
        size_t vw = emit_value_key(dst + off, cap - off, v->u.map_val.entries[i].value);
        if (vw == 0U) return 0U;
        off += vw;
      }
      if (off >= cap) return 0U;
      dst[off++] = 0x00U;
      return off;
    }
  }
  return 0U;
}

femu_codec_err_t femu_encode_order_key(const femu_value_t *val,
                                       femu_arena_t *arena,
                                       femu_slice_t *out_key) {
  if (val == NULL || arena == NULL || out_key == NULL) {
    return FEMU_CODEC_ERR_INVALID_INPUT;
  }
  size_t exact_len = 0U;
  femu_codec_err_t merr = measure_value_key_checked(val, 0U, &exact_len);
  if (merr != FEMU_CODEC_OK) {
    return merr;
  }
  uint8_t *buf = (uint8_t *)femu_arena_alloc_aligned(arena, exact_len, 1U);
  if (buf == NULL) {
    return FEMU_CODEC_ERR_OOM;
  }
  size_t written = emit_value_key(buf, exact_len, val);
  if (written != exact_len) {
    return FEMU_CODEC_ERR_INVALID_INPUT;
  }
  out_key->ptr = buf;
  out_key->len = written;
  return FEMU_CODEC_OK;
}

/* --- Zero-Copy Protobuf `google.firestore.v1.Value` Decoder --- */

static femu_codec_err_t map_wire_status(uint8_t st) {
  if (st == 1U) {
    return FEMU_CODEC_ERR_WIRE_EOF;
  }
  if (st == 2U) {
    return FEMU_CODEC_ERR_WIRE_OVERFLOW;
  }
  if (st == 3U) {
    return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
  }
  return FEMU_CODEC_ERR_ZERO_FIELD_NO;
}

static inline uint64_t read_le64(const uint8_t *p) {
  return ((uint64_t)p[0U]) |
         ((uint64_t)p[1U] << 8U) |
         ((uint64_t)p[2U] << 16U) |
         ((uint64_t)p[3U] << 24U) |
         ((uint64_t)p[4U] << 32U) |
         ((uint64_t)p[5U] << 40U) |
         ((uint64_t)p[6U] << 48U) |
         ((uint64_t)p[7U] << 56U);
}

static inline bool is_value_oneof_fno(uint32_t fno) {
  return fno == 1U || fno == 2U || fno == 3U || fno == 5U || fno == 6U ||
         fno == 8U || fno == 9U || fno == 10U || fno == 11U || fno == 17U ||
         fno == 18U || (fno >= 19U && fno <= 22U);
}

static femu_codec_err_t decode_value_range(uint8_t *base,
                                           uint32_t total_size,
                                           uint32_t first,
                                           uint32_t last,
                                           uint32_t depth,
                                           femu_arena_t *arena,
                                           femu_value_t *out_val);

static femu_codec_err_t merge_timestamp_submsg(uint8_t *base,
                                               uint32_t total_size,
                                               uint32_t first,
                                               uint32_t last,
                                               int64_t *io_seconds,
                                               int32_t *io_nanos) {
  uint32_t pos = first;
  while (pos < last) {
    uint32_t fno = 0U;
    uint8_t wt = 0U;
    uint32_t next = pos;
    uint8_t st = FemuPbWire_pb_read_tag(base, total_size, pos, last, &fno, &wt, &next);
    if (st != 0U) return map_wire_status(st);
    pos = next;
    if (fno == 1U && wt == 0U) {
      uint64_t v = 0ULL;
      st = FemuPbWire_pb_read_varint64(base, total_size, pos, last, &v, &next);
      if (st != 0U) return map_wire_status(st);
      *io_seconds = (int64_t)v;
      pos = next;
    } else if (fno == 2U && wt == 0U) {
      uint64_t v = 0ULL;
      st = FemuPbWire_pb_read_varint64(base, total_size, pos, last, &v, &next);
      if (st != 0U) return map_wire_status(st);
      *io_nanos = (int32_t)(uint32_t)v;
      pos = next;
    } else {
      st = FemuPbWire_pb_skip_payload(base, total_size, wt, pos, last, &next);
      if (st != 0U) return map_wire_status(st);
      pos = next;
    }
  }
  return FEMU_CODEC_OK;
}

static femu_codec_err_t decode_merged_timestamp(uint8_t *base,
                                                uint32_t total_size,
                                                uint32_t active_start,
                                                uint32_t msg_last,
                                                femu_timestamp_t *out_ts) {
  int64_t seconds = 0;
  int32_t nanos = 0;
  uint32_t pos = active_start;
  while (pos < msg_last) {
    uint32_t fno = 0U;
    uint8_t wt = 0U;
    uint32_t next = pos;
    (void)FemuPbWire_pb_read_tag(base, total_size, pos, msg_last, &fno, &wt, &next);
    pos = next;
    if (fno == 10U && wt == 2U) {
      uint32_t sf = 0U, sl = 0U;
      (void)FemuPbWire_pb_read_len_delim(base, total_size, pos, msg_last, &sf, &sl);
      femu_codec_err_t err =
          merge_timestamp_submsg(base, total_size, sf, sl, &seconds, &nanos);
      if (err != FEMU_CODEC_OK) return err;
      pos = sl;
    } else {
      (void)FemuPbWire_pb_skip_payload(base, total_size, wt, pos, msg_last, &next);
      pos = next;
    }
  }
  if (seconds < -62135596800LL || seconds > 253402300799LL || nanos < 0 || nanos >= 1000000000) {
    return FEMU_CODEC_ERR_INVALID_TIMESTAMP;
  }
  out_ts->seconds = seconds;
  out_ts->nanos = (uint32_t)nanos;
  return FEMU_CODEC_OK;
}

static femu_codec_err_t merge_geopoint_submsg(uint8_t *base,
                                              uint32_t total_size,
                                              uint32_t first,
                                              uint32_t last,
                                              double *io_lat,
                                              double *io_lng) {
  uint32_t pos = first;
  while (pos < last) {
    uint32_t fno = 0U;
    uint8_t wt = 0U;
    uint32_t next = pos;
    uint8_t st = FemuPbWire_pb_read_tag(base, total_size, pos, last, &fno, &wt, &next);
    if (st != 0U) return map_wire_status(st);
    pos = next;
    if ((fno == 1U || fno == 2U) && wt == 1U) {
      if (last - pos < 8U) return FEMU_CODEC_ERR_WIRE_EOF;
      double d = raw_u64_to_f64(read_le64(base + pos));
      if (fno == 1U) *io_lat = d;
      else *io_lng = d;
      pos += 8U;
    } else {
      st = FemuPbWire_pb_skip_payload(base, total_size, wt, pos, last, &next);
      if (st != 0U) return map_wire_status(st);
      pos = next;
    }
  }
  return FEMU_CODEC_OK;
}

static femu_codec_err_t decode_merged_geopoint(uint8_t *base,
                                               uint32_t total_size,
                                               uint32_t active_start,
                                               uint32_t msg_last,
                                               femu_geopoint_t *out_gp) {
  double lat = 0.0;
  double lng = 0.0;
  uint32_t pos = active_start;
  while (pos < msg_last) {
    uint32_t fno = 0U;
    uint8_t wt = 0U;
    uint32_t next = pos;
    (void)FemuPbWire_pb_read_tag(base, total_size, pos, msg_last, &fno, &wt, &next);
    pos = next;
    if (fno == 8U && wt == 2U) {
      uint32_t sf = 0U, sl = 0U;
      (void)FemuPbWire_pb_read_len_delim(base, total_size, pos, msg_last, &sf, &sl);
      femu_codec_err_t err =
          merge_geopoint_submsg(base, total_size, sf, sl, &lat, &lng);
      if (err != FEMU_CODEC_OK) return err;
      pos = sl;
    } else {
      (void)FemuPbWire_pb_skip_payload(base, total_size, wt, pos, msg_last, &next);
      pos = next;
    }
  }
  if (isnan(lat) || isnan(lng) || lat < -90.0 || lat > 90.0 || lng < -180.0 || lng > 180.0) {
    return FEMU_CODEC_ERR_INVALID_GEOPOINT;
  }
  out_gp->latitude = lat;
  out_gp->longitude = lng;
  return FEMU_CODEC_OK;
}

static femu_codec_err_t decode_merged_array(uint8_t *base,
                                            uint32_t total_size,
                                            uint32_t active_start,
                                            uint32_t msg_last,
                                            uint32_t depth,
                                            femu_arena_t *arena,
                                            femu_value_t *out_val) {
  if (depth >= FEMU_MAX_NESTING_DEPTH) {
    return FEMU_CODEC_ERR_NESTING_DEPTH;
  }
  /* Pass 1: count all tag 1 (`values`) elements across every merged `array_value` submessage */
  size_t count = 0U;
  uint32_t outer = active_start;
  while (outer < msg_last) {
    uint32_t ofno = 0U;
    uint8_t owt = 0U;
    uint32_t onext = outer;
    (void)FemuPbWire_pb_read_tag(base, total_size, outer, msg_last, &ofno, &owt, &onext);
    outer = onext;
    if (ofno == 9U && owt == 2U) {
      uint32_t af = 0U, al = 0U;
      (void)FemuPbWire_pb_read_len_delim(base, total_size, outer, msg_last, &af, &al);
      uint32_t pos = af;
      while (pos < al) {
        uint32_t fno = 0U;
        uint8_t wt = 0U;
        uint32_t next = pos;
        uint8_t st = FemuPbWire_pb_read_tag(base, total_size, pos, al, &fno, &wt, &next);
        if (st != 0U) return map_wire_status(st);
        pos = next;
        if (fno == 1U && wt == 2U) {
          uint32_t sf = 0U, sl = 0U;
          st = FemuPbWire_pb_read_len_delim(base, total_size, pos, al, &sf, &sl);
          if (st != 0U) return map_wire_status(st);
          count += 1U;
          pos = sl;
        } else {
          st = FemuPbWire_pb_skip_payload(base, total_size, wt, pos, al, &next);
          if (st != 0U) return map_wire_status(st);
          pos = next;
        }
      }
      outer = al;
    } else {
      (void)FemuPbWire_pb_skip_payload(base, total_size, owt, outer, msg_last, &onext);
      outer = onext;
    }
  }

  femu_value_t *items = NULL;
  if (count > 0U) {
    items = (femu_value_t *)femu_arena_calloc(arena, count, sizeof(femu_value_t));
    if (items == NULL) return FEMU_CODEC_ERR_OOM;
  }

  size_t idx = 0U;
  outer = active_start;
  while (outer < msg_last) {
    uint32_t ofno = 0U;
    uint8_t owt = 0U;
    uint32_t onext = outer;
    (void)FemuPbWire_pb_read_tag(base, total_size, outer, msg_last, &ofno, &owt, &onext);
    outer = onext;
    if (ofno == 9U && owt == 2U) {
      uint32_t af = 0U, al = 0U;
      (void)FemuPbWire_pb_read_len_delim(base, total_size, outer, msg_last, &af, &al);
      uint32_t pos = af;
      while (pos < al) {
        uint32_t fno = 0U;
        uint8_t wt = 0U;
        uint32_t next = pos;
        (void)FemuPbWire_pb_read_tag(base, total_size, pos, al, &fno, &wt, &next);
        pos = next;
        if (fno == 1U && wt == 2U) {
          uint32_t sf = 0U, sl = 0U;
          (void)FemuPbWire_pb_read_len_delim(base, total_size, pos, al, &sf, &sl);
          femu_codec_err_t err =
              decode_value_range(base, total_size, sf, sl, depth + 1U, arena, &items[idx++]);
          if (err != FEMU_CODEC_OK) return err;
          pos = sl;
        } else {
          (void)FemuPbWire_pb_skip_payload(base, total_size, wt, pos, al, &next);
          pos = next;
        }
      }
      outer = al;
    } else {
      (void)FemuPbWire_pb_skip_payload(base, total_size, owt, outer, msg_last, &onext);
      outer = onext;
    }
  }

  out_val->kind = FEMU_VAL_ARRAY;
  out_val->u.array_val.items = items;
  out_val->u.array_val.count = count;
  return FEMU_CODEC_OK;
}

typedef struct {
  femu_slice_t key;
  uint32_t val_first;
  uint32_t val_last;
  size_t seq_order;
} raw_map_span_t;

static int cmp_raw_map_spans(const void *pa, const void *pb) {
  const raw_map_span_t *a = (const raw_map_span_t *)pa;
  const raw_map_span_t *b = (const raw_map_span_t *)pb;
  int c = femu_slice_cmp(a->key, b->key);
  if (c != 0) {
    return c;
  }
  return a->seq_order < b->seq_order ? -1 : (a->seq_order > b->seq_order ? 1 : 0);
}

/*
 * Strictly NON-RECURSIVE O(len) check whether a `Value` wire slice `[first, last)`
 * decodes to `StringValue("__vector__")`. Never recurses into nested maps or arrays,
 * preventing any stack-exhaustion bypass of `FEMU_MAX_NESTING_DEPTH`.
 */
static femu_codec_err_t check_scalar_is_vector_type_tag(uint8_t *base,
                                                        uint32_t total_size,
                                                        uint32_t first,
                                                        uint32_t last,
                                                        bool *out_is_vector_tag) {
  *out_is_vector_tag = false;
  bool seen = false;
  uint32_t chosen_fno = 0U;
  uint32_t sf = 0U, sl = 0U;

  uint32_t pos = first;
  while (pos < last) {
    uint32_t fno = 0U;
    uint8_t wt = 0U;
    uint32_t next = pos;
    uint8_t st = FemuPbWire_pb_read_tag(base, total_size, pos, last, &fno, &wt, &next);
    if (st != 0U) return map_wire_status(st);
    pos = next;
    if (fno >= 19U && fno <= 22U) {
      return FEMU_CODEC_ERR_UNSUPPORTED_VALUE_TYPE;
    }
    if (fno == 17U) {
      if (wt != 2U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
      st = FemuPbWire_pb_read_len_delim(base, total_size, pos, last, &sf, &sl);
      if (st != 0U) return map_wire_status(st);
      seen = true;
      chosen_fno = 17U;
      pos = sl;
    } else {
      if (is_value_oneof_fno(fno)) {
        if ((fno == 1U || fno == 2U || fno == 11U) && wt != 0U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
        if (fno == 3U && wt != 1U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
        if ((fno == 5U || fno == 6U || fno == 8U || fno == 9U || fno == 10U || fno == 18U) && wt != 2U) {
          return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
        }
        seen = true;
        chosen_fno = fno;
      }
      st = FemuPbWire_pb_skip_payload(base, total_size, wt, pos, last, &next);
      if (st != 0U) return map_wire_status(st);
      pos = next;
    }
  }

  if (!seen) {
    return FEMU_CODEC_ERR_MISSING_VALUE_TYPE;
  }
  if (chosen_fno == 17U) {
    size_t len = (size_t)(sl - sf);
    if (!femu_utf8_validate(base + sf, len)) {
      return FEMU_CODEC_ERR_INVALID_UTF8;
    }
    static const char kVecLit[10] = {'_', '_', 'v', 'e', 'c', 't', 'o', 'r', '_', '_'};
    if (len == 10U && memcmp(base + sf, kVecLit, 10U) == 0) {
      *out_is_vector_tag = true;
    }
  }
  return FEMU_CODEC_OK;
}

/*
 * Strictly NON-RECURSIVE O(len) decoder for a single Vector element `Value` message.
 * Accepts only `DoubleValue` (tag 3) or `IntegerValue` (tag 2, widened to `double`);
 * rejects any nested `MapValue`/`ArrayValue` or non-numeric scalar immediately in O(1) stack.
 */
static femu_codec_err_t decode_scalar_vector_element(uint8_t *base,
                                                     uint32_t total_size,
                                                     uint32_t first,
                                                     uint32_t last,
                                                     double *out_dim) {
  bool seen = false;
  uint32_t chosen_fno = 0U;
  uint64_t chosen_u64 = 0ULL;

  uint32_t pos = first;
  while (pos < last) {
    uint32_t fno = 0U;
    uint8_t wt = 0U;
    uint32_t next = pos;
    uint8_t st = FemuPbWire_pb_read_tag(base, total_size, pos, last, &fno, &wt, &next);
    if (st != 0U) return map_wire_status(st);
    pos = next;
    if (fno >= 19U && fno <= 22U) {
      return FEMU_CODEC_ERR_UNSUPPORTED_VALUE_TYPE;
    }
    if (fno == 2U) {
      if (wt != 0U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
      st = FemuPbWire_pb_read_varint64(base, total_size, pos, last, &chosen_u64, &next);
      if (st != 0U) return map_wire_status(st);
      seen = true;
      chosen_fno = 2U;
      pos = next;
    } else if (fno == 3U) {
      if (wt != 1U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
      if (last - pos < 8U) return FEMU_CODEC_ERR_WIRE_EOF;
      chosen_u64 = read_le64(base + pos);
      seen = true;
      chosen_fno = 3U;
      pos += 8U;
    } else {
      if (is_value_oneof_fno(fno)) {
        if ((fno == 1U || fno == 11U) && wt != 0U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
        if ((fno == 5U || fno == 6U || fno == 8U || fno == 9U || fno == 10U || fno == 17U || fno == 18U) && wt != 2U) {
          return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
        }
        seen = true;
        chosen_fno = fno;
      }
      st = FemuPbWire_pb_skip_payload(base, total_size, wt, pos, last, &next);
      if (st != 0U) return map_wire_status(st);
      pos = next;
    }
  }

  if (!seen) {
    return FEMU_CODEC_ERR_MISSING_VALUE_TYPE;
  }
  if (chosen_fno == 3U) {
    *out_dim = raw_u64_to_f64(chosen_u64);
    return FEMU_CODEC_OK;
  }
  if (chosen_fno == 2U) {
    *out_dim = (double)(int64_t)chosen_u64;
    return FEMU_CODEC_OK;
  }
  return FEMU_CODEC_ERR_INVALID_VECTOR;
}

/* Non-recursive Vector `ArrayValue` decoder supporting merged `array_value` submessages */
static femu_codec_err_t decode_vector_array_value(uint8_t *base,
                                                  uint32_t total_size,
                                                  uint32_t val_msg_first,
                                                  uint32_t val_msg_last,
                                                  femu_arena_t *arena,
                                                  femu_value_t *out_val,
                                                  bool *out_was_array_value) {
  *out_was_array_value = false;
  bool seen = false;
  uint32_t chosen_fno = 0U;
  uint32_t first_active_pos = val_msg_first;

  uint32_t pos = val_msg_first;
  while (pos < val_msg_last) {
    uint32_t tag_pos = pos;
    uint32_t fno = 0U;
    uint8_t wt = 0U;
    uint32_t next = pos;
    uint8_t st = FemuPbWire_pb_read_tag(base, total_size, pos, val_msg_last, &fno, &wt, &next);
    if (st != 0U) return map_wire_status(st);
    pos = next;
    if (fno >= 19U && fno <= 22U) {
      return FEMU_CODEC_ERR_UNSUPPORTED_VALUE_TYPE;
    }
    if (is_value_oneof_fno(fno)) {
      if ((fno == 1U || fno == 2U || fno == 11U) && wt != 0U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
      if (fno == 3U && wt != 1U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
      if ((fno == 5U || fno == 6U || fno == 8U || fno == 9U || fno == 10U || fno == 17U || fno == 18U) && wt != 2U) {
        return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
      }
      if (!seen || chosen_fno != fno) {
        first_active_pos = tag_pos;
      }
      seen = true;
      chosen_fno = fno;
    }
    st = FemuPbWire_pb_skip_payload(base, total_size, wt, pos, val_msg_last, &next);
    if (st != 0U) return map_wire_status(st);
    pos = next;
  }

  if (!seen) {
    return FEMU_CODEC_ERR_MISSING_VALUE_TYPE;
  }
  if (chosen_fno != 9U) {
    return FEMU_CODEC_OK;
  }
  *out_was_array_value = true;

  /* Count dimensions across all merged `array_value` submessages in `[first_active_pos, val_msg_last)` */
  size_t count = 0U;
  uint32_t outer = first_active_pos;
  while (outer < val_msg_last) {
    uint32_t ofno = 0U;
    uint8_t owt = 0U;
    uint32_t onext = outer;
    (void)FemuPbWire_pb_read_tag(base, total_size, outer, val_msg_last, &ofno, &owt, &onext);
    outer = onext;
    if (ofno == 9U && owt == 2U) {
      uint32_t af = 0U, al = 0U;
      (void)FemuPbWire_pb_read_len_delim(base, total_size, outer, val_msg_last, &af, &al);
      uint32_t ipos = af;
      while (ipos < al) {
        uint32_t fno = 0U;
        uint8_t wt = 0U;
        uint32_t inext = ipos;
        uint8_t st = FemuPbWire_pb_read_tag(base, total_size, ipos, al, &fno, &wt, &inext);
        if (st != 0U) return map_wire_status(st);
        ipos = inext;
        if (fno == 1U && wt == 2U) {
          uint32_t sf = 0U, sl = 0U;
          st = FemuPbWire_pb_read_len_delim(base, total_size, ipos, al, &sf, &sl);
          if (st != 0U) return map_wire_status(st);
          count += 1U;
          ipos = sl;
        } else {
          st = FemuPbWire_pb_skip_payload(base, total_size, wt, ipos, al, &inext);
          if (st != 0U) return map_wire_status(st);
          ipos = inext;
        }
      }
      outer = al;
    } else {
      (void)FemuPbWire_pb_skip_payload(base, total_size, owt, outer, val_msg_last, &onext);
      outer = onext;
    }
  }

  double *dims = NULL;
  if (count > 0U) {
    dims = (double *)femu_arena_calloc(arena, count, sizeof(double));
    if (dims == NULL) return FEMU_CODEC_ERR_OOM;
  }

  size_t idx = 0U;
  outer = first_active_pos;
  while (outer < val_msg_last) {
    uint32_t ofno = 0U;
    uint8_t owt = 0U;
    uint32_t onext = outer;
    (void)FemuPbWire_pb_read_tag(base, total_size, outer, val_msg_last, &ofno, &owt, &onext);
    outer = onext;
    if (ofno == 9U && owt == 2U) {
      uint32_t af = 0U, al = 0U;
      (void)FemuPbWire_pb_read_len_delim(base, total_size, outer, val_msg_last, &af, &al);
      uint32_t ipos = af;
      while (ipos < al) {
        uint32_t fno = 0U;
        uint8_t wt = 0U;
        uint32_t inext = ipos;
        (void)FemuPbWire_pb_read_tag(base, total_size, ipos, al, &fno, &wt, &inext);
        ipos = inext;
        if (fno == 1U && wt == 2U) {
          uint32_t sf = 0U, sl = 0U;
          (void)FemuPbWire_pb_read_len_delim(base, total_size, ipos, al, &sf, &sl);
          femu_codec_err_t err = decode_scalar_vector_element(base, total_size, sf, sl, &dims[idx++]);
          if (err != FEMU_CODEC_OK) return err;
          ipos = sl;
        } else {
          (void)FemuPbWire_pb_skip_payload(base, total_size, wt, ipos, al, &inext);
          ipos = inext;
        }
      }
      outer = al;
    } else {
      (void)FemuPbWire_pb_skip_payload(base, total_size, owt, outer, val_msg_last, &onext);
      outer = onext;
    }
  }

  out_val->kind = FEMU_VAL_VECTOR;
  out_val->u.vector_val.dims = dims;
  out_val->u.vector_val.count = count;
  return FEMU_CODEC_OK;
}

static femu_codec_err_t decode_merged_map_or_vector(uint8_t *base,
                                                    uint32_t total_size,
                                                    uint32_t active_start,
                                                    uint32_t msg_last,
                                                    uint32_t depth,
                                                    femu_arena_t *arena,
                                                    femu_value_t *out_val) {
  /* Pass 1: count all map entries across every merged `map_value` (tag 6) submessage */
  size_t raw_count = 0U;
  uint32_t outer = active_start;
  while (outer < msg_last) {
    uint32_t ofno = 0U;
    uint8_t owt = 0U;
    uint32_t onext = outer;
    (void)FemuPbWire_pb_read_tag(base, total_size, outer, msg_last, &ofno, &owt, &onext);
    outer = onext;
    if (ofno == 6U && owt == 2U) {
      uint32_t mf = 0U, ml = 0U;
      (void)FemuPbWire_pb_read_len_delim(base, total_size, outer, msg_last, &mf, &ml);
      uint32_t pos = mf;
      while (pos < ml) {
        uint32_t fno = 0U;
        uint8_t wt = 0U;
        uint32_t next = pos;
        uint8_t st = FemuPbWire_pb_read_tag(base, total_size, pos, ml, &fno, &wt, &next);
        if (st != 0U) return map_wire_status(st);
        pos = next;
        if (fno == 1U && wt == 2U) {
          uint32_t sf = 0U, sl = 0U;
          st = FemuPbWire_pb_read_len_delim(base, total_size, pos, ml, &sf, &sl);
          if (st != 0U) return map_wire_status(st);
          raw_count += 1U;
          pos = sl;
        } else {
          st = FemuPbWire_pb_skip_payload(base, total_size, wt, pos, ml, &next);
          if (st != 0U) return map_wire_status(st);
          pos = next;
        }
      }
      outer = ml;
    } else {
      (void)FemuPbWire_pb_skip_payload(base, total_size, owt, outer, msg_last, &onext);
      outer = onext;
    }
  }

  if (raw_count == 0U) {
    if (depth >= FEMU_MAX_NESTING_DEPTH) {
      return FEMU_CODEC_ERR_NESTING_DEPTH;
    }
    out_val->kind = FEMU_VAL_MAP;
    out_val->u.map_val.entries = NULL;
    out_val->u.map_val.count = 0U;
    return FEMU_CODEC_OK;
  }

  raw_map_span_t *spans =
      (raw_map_span_t *)femu_arena_calloc(arena, raw_count, sizeof(raw_map_span_t));
  if (spans == NULL) return FEMU_CODEC_ERR_OOM;

  size_t idx = 0U;
  outer = active_start;
  while (outer < msg_last) {
    uint32_t ofno = 0U;
    uint8_t owt = 0U;
    uint32_t onext = outer;
    (void)FemuPbWire_pb_read_tag(base, total_size, outer, msg_last, &ofno, &owt, &onext);
    outer = onext;
    if (ofno == 6U && owt == 2U) {
      uint32_t mf = 0U, ml = 0U;
      (void)FemuPbWire_pb_read_len_delim(base, total_size, outer, msg_last, &mf, &ml);
      uint32_t pos = mf;
      while (pos < ml) {
        uint32_t fno = 0U;
        uint8_t wt = 0U;
        uint32_t next = pos;
        (void)FemuPbWire_pb_read_tag(base, total_size, pos, ml, &fno, &wt, &next);
        pos = next;
        if (fno == 1U && wt == 2U) {
          uint32_t ef = 0U, el = 0U;
          (void)FemuPbWire_pb_read_len_delim(base, total_size, pos, ml, &ef, &el);
          femu_slice_t key_slice = femu_slice_from_bytes((const uint8_t *)"", 0U);
          uint32_t vf = 0U, vl = 0U;
          bool has_val = false;
          uint32_t epos = ef;
          while (epos < el) {
            uint32_t efno = 0U;
            uint8_t ewt = 0U;
            uint32_t enext = epos;
            uint8_t est = FemuPbWire_pb_read_tag(base, total_size, epos, el, &efno, &ewt, &enext);
            if (est != 0U) return map_wire_status(est);
            epos = enext;
            if (efno == 1U && ewt == 2U) {
              uint32_t kf = 0U, kl = 0U;
              est = FemuPbWire_pb_read_len_delim(base, total_size, epos, el, &kf, &kl);
              if (est != 0U) return map_wire_status(est);
              if (!femu_utf8_validate(base + kf, (size_t)(kl - kf))) {
                return FEMU_CODEC_ERR_INVALID_UTF8;
              }
              key_slice = femu_slice_from_bytes(base + kf, (size_t)(kl - kf));
              epos = kl;
            } else if (efno == 2U && ewt == 2U) {
              uint32_t svf = 0U, svl = 0U;
              est = FemuPbWire_pb_read_len_delim(base, total_size, epos, el, &svf, &svl);
              if (est != 0U) return map_wire_status(est);
              vf = svf;
              vl = svl;
              has_val = true;
              epos = svl;
            } else {
              est = FemuPbWire_pb_skip_payload(base, total_size, ewt, epos, el, &enext);
              if (est != 0U) return map_wire_status(est);
              epos = enext;
            }
          }
          if (!has_val) {
            return FEMU_CODEC_ERR_MISSING_VALUE_TYPE;
          }
          spans[idx].key = key_slice;
          spans[idx].val_first = vf;
          spans[idx].val_last = vl;
          spans[idx].seq_order = idx;
          idx++;
          pos = el;
        } else {
          (void)FemuPbWire_pb_skip_payload(base, total_size, wt, pos, ml, &next);
          pos = next;
        }
      }
      outer = ml;
    } else {
      (void)FemuPbWire_pb_skip_payload(base, total_size, owt, outer, msg_last, &onext);
      outer = onext;
    }
  }

  /* Sort by key ascending and collapse duplicate keys (last occurrence wins) */
  if (raw_count <= 16U) {
    for (size_t i = 1U; i < raw_count; i++) {
      raw_map_span_t cur = spans[i];
      size_t j = i;
      while (j > 0U && cmp_raw_map_spans(&spans[j - 1U], &cur) > 0) {
        spans[j] = spans[j - 1U];
        j--;
      }
      spans[j] = cur;
    }
  } else {
    qsort(spans, raw_count, sizeof(raw_map_span_t), cmp_raw_map_spans);
  }

  size_t unique_count = 0U;
  for (size_t i = 0U; i < raw_count; i++) {
    if (i + 1U < raw_count && femu_slice_eq(spans[i].key, spans[i + 1U].key)) {
      continue;
    }
    spans[unique_count++] = spans[i];
  }

  /* Non-recursive Vector wire sentinel check (`{"__type__": "__vector__", "value": ArrayValue}`)
     executed in O(1) call-stack space before `depth >= FEMU_MAX_NESTING_DEPTH`. */
  if (unique_count == 2U &&
      femu_slice_eq(spans[0U].key, femu_slice_from_cstr("__type__")) &&
      femu_slice_eq(spans[1U].key, femu_slice_from_cstr("value"))) {
    bool is_vec_tag = false;
    femu_codec_err_t terr = check_scalar_is_vector_type_tag(
        base, total_size, spans[0U].val_first, spans[0U].val_last, &is_vec_tag);
    if (terr != FEMU_CODEC_OK) return terr;
    if (is_vec_tag) {
      bool was_array = false;
      femu_codec_err_t verr = decode_vector_array_value(
          base, total_size, spans[1U].val_first, spans[1U].val_last, arena, out_val, &was_array);
      if (verr != FEMU_CODEC_OK) return verr;
      if (was_array) {
        return FEMU_CODEC_OK;
      }
    }
  }

  if (depth >= FEMU_MAX_NESTING_DEPTH) {
    return FEMU_CODEC_ERR_NESTING_DEPTH;
  }

  femu_map_entry_t *entries =
      (femu_map_entry_t *)femu_arena_calloc(arena, unique_count, sizeof(femu_map_entry_t));
  femu_value_t *vals =
      (femu_value_t *)femu_arena_calloc(arena, unique_count, sizeof(femu_value_t));
  if (entries == NULL || vals == NULL) {
    return FEMU_CODEC_ERR_OOM;
  }

  for (size_t i = 0U; i < unique_count; i++) {
    if (femu_is_dunder_reserved(spans[i].key.ptr, spans[i].key.len)) {
      return FEMU_CODEC_ERR_RESERVED_FIELD_NAME;
    }
    femu_codec_err_t err = decode_value_range(
        base, total_size, spans[i].val_first, spans[i].val_last, depth + 1U, arena, &vals[i]);
    if (err != FEMU_CODEC_OK) {
      return err;
    }
    entries[i].key = spans[i].key;
    entries[i].value = &vals[i];
  }

  out_val->kind = FEMU_VAL_MAP;
  out_val->u.map_val.entries = entries;
  out_val->u.map_val.count = unique_count;
  return FEMU_CODEC_OK;
}

static femu_codec_err_t decode_value_range(uint8_t *base,
                                           uint32_t total_size,
                                           uint32_t first,
                                           uint32_t last,
                                           uint32_t depth,
                                           femu_arena_t *arena,
                                           femu_value_t *out_val) {
  bool seen = false;
  uint32_t chosen_fno = 0U;
  uint64_t chosen_u64 = 0ULL;
  uint32_t chosen_sf = 0U, chosen_sl = 0U;
  uint32_t first_active_pos = first;

  uint32_t pos = first;
  while (pos < last) {
    uint32_t tag_pos = pos;
    uint32_t fno = 0U;
    uint8_t wt = 0U;
    uint32_t next = pos;
    uint8_t st = FemuPbWire_pb_read_tag(base, total_size, pos, last, &fno, &wt, &next);
    if (st != 0U) {
      return map_wire_status(st);
    }
    pos = next;

    switch (fno) {
      case 1U:  /* boolean_value (varint) */
      case 2U:  /* integer_value (varint) */
      case 11U: /* null_value (varint) */
        if (wt != 0U) {
          return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
        }
        st = FemuPbWire_pb_read_varint64(base, total_size, pos, last, &chosen_u64, &next);
        if (st != 0U) {
          return map_wire_status(st);
        }
        if (!seen || chosen_fno != fno) {
          first_active_pos = tag_pos;
        }
        seen = true;
        chosen_fno = fno;
        pos = next;
        break;

      case 3U: /* double_value (fixed64) */
        if (wt != 1U) {
          return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
        }
        if (last - pos < 8U) {
          return FEMU_CODEC_ERR_WIRE_EOF;
        }
        chosen_u64 = read_le64(base + pos);
        if (!seen || chosen_fno != fno) {
          first_active_pos = tag_pos;
        }
        seen = true;
        chosen_fno = fno;
        pos += 8U;
        break;

      case 5U:  /* reference_value */
      case 6U:  /* map_value */
      case 8U:  /* geo_point_value */
      case 9U:  /* array_value */
      case 10U: /* timestamp_value */
      case 17U: /* string_value */
      case 18U: /* bytes_value */
        if (wt != 2U) {
          return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
        }
        st = FemuPbWire_pb_read_len_delim(base, total_size, pos, last, &chosen_sf, &chosen_sl);
        if (st != 0U) {
          return map_wire_status(st);
        }
        if (!seen || chosen_fno != fno) {
          first_active_pos = tag_pos;
        }
        seen = true;
        chosen_fno = fno;
        pos = chosen_sl;
        break;

      case 19U:
      case 20U:
      case 21U:
      case 22U:
        return FEMU_CODEC_ERR_UNSUPPORTED_VALUE_TYPE;

      default:
        st = FemuPbWire_pb_skip_payload(base, total_size, wt, pos, last, &next);
        if (st != 0U) {
          return map_wire_status(st);
        }
        pos = next;
        break;
    }
  }

  if (!seen) {
    return FEMU_CODEC_ERR_MISSING_VALUE_TYPE;
  }

  switch (chosen_fno) {
    case 11U:
      out_val->kind = FEMU_VAL_NULL;
      return FEMU_CODEC_OK;
    case 1U:
      out_val->kind = FEMU_VAL_BOOL;
      out_val->u.bool_val = chosen_u64 != 0ULL;
      return FEMU_CODEC_OK;
    case 2U:
      out_val->kind = FEMU_VAL_INT64;
      out_val->u.int64_val = (int64_t)chosen_u64;
      return FEMU_CODEC_OK;
    case 3U:
      out_val->kind = FEMU_VAL_DOUBLE;
      out_val->u.double_val = raw_u64_to_f64(chosen_u64);
      return FEMU_CODEC_OK;
    case 17U:
      if (!femu_utf8_validate(base + chosen_sf, (size_t)(chosen_sl - chosen_sf))) {
        return FEMU_CODEC_ERR_INVALID_UTF8;
      }
      out_val->kind = FEMU_VAL_STRING;
      out_val->u.slice_val = femu_slice_from_bytes(base + chosen_sf, (size_t)(chosen_sl - chosen_sf));
      return FEMU_CODEC_OK;
    case 18U:
      out_val->kind = FEMU_VAL_BYTES;
      out_val->u.slice_val = femu_slice_from_bytes(base + chosen_sf, (size_t)(chosen_sl - chosen_sf));
      return FEMU_CODEC_OK;
    case 5U:
      if (!femu_utf8_validate(base + chosen_sf, (size_t)(chosen_sl - chosen_sf))) {
        return FEMU_CODEC_ERR_INVALID_UTF8;
      }
      out_val->kind = FEMU_VAL_REFERENCE;
      out_val->u.slice_val = femu_slice_from_bytes(base + chosen_sf, (size_t)(chosen_sl - chosen_sf));
      return FEMU_CODEC_OK;
    case 10U:
      out_val->kind = FEMU_VAL_TIMESTAMP;
      return decode_merged_timestamp(base, total_size, first_active_pos, last, &out_val->u.timestamp_val);
    case 8U:
      out_val->kind = FEMU_VAL_GEOPOINT;
      return decode_merged_geopoint(base, total_size, first_active_pos, last, &out_val->u.geopoint_val);
    case 9U:
      return decode_merged_array(base, total_size, first_active_pos, last, depth, arena, out_val);
    case 6U:
      return decode_merged_map_or_vector(base, total_size, first_active_pos, last, depth, arena, out_val);
    default:
      return FEMU_CODEC_ERR_MISSING_VALUE_TYPE;
  }
}

femu_codec_err_t femu_pb_decode_firestore_value(femu_slice_t wire_bytes,
                                                femu_arena_t *arena,
                                                femu_value_t *out_val) {
  if (arena == NULL || out_val == NULL) {
    return FEMU_CODEC_ERR_INVALID_INPUT;
  }
  if (wire_bytes.len > (size_t)UINT32_MAX) {
    return FEMU_CODEC_ERR_WIRE_OVERFLOW;
  }
  if (wire_bytes.len == 0U) {
    return FEMU_CODEC_ERR_MISSING_VALUE_TYPE;
  }
  if (wire_bytes.ptr == NULL) {
    return FEMU_CODEC_ERR_WIRE_EOF;
  }
  return decode_value_range(
      (uint8_t *)(uintptr_t)wire_bytes.ptr, (uint32_t)wire_bytes.len, 0U, (uint32_t)wire_bytes.len, 0U, arena, out_val);
}

#endif /* !C2PULSE */
