#include "femu_order_key.h"
#include "femu_map_key_policy.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

#include "femu_pb_groups.h"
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

static femu_codec_err_t map_wire_status(uint8_t st)
  _ensures(return == (st == 1 ? FEMU_CODEC_ERR_WIRE_EOF : (st == 2 ? FEMU_CODEC_ERR_WIRE_OVERFLOW :
                      (st == 3 ? FEMU_CODEC_ERR_BAD_WIRE_TYPE : FEMU_CODEC_ERR_ZERO_FIELD_NO))))
{
  if (st == 1U) return FEMU_CODEC_ERR_WIRE_EOF;
  if (st == 2U) return FEMU_CODEC_ERR_WIRE_OVERFLOW;
  if (st == 3U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
  return FEMU_CODEC_ERR_ZERO_FIELD_NO;
}

static inline bool raw_f64_is_nan(uint64_t bits)
  _ensures(return == (((bits >> 52) & 2047) == 2047 && (bits & 4503599627370495ULL) != 0))
{
  uint64_t exp = (bits >> 52U) & 0x7FFULL;
  uint64_t mant = bits & 0x000FFFFFFFFFFFFFULL;
  return exp == 0x7FFULL && mant != 0ULL;
}

static inline size_t stuff_byte(_array uint8_t *dst, size_t at, uint8_t b)
  _requires(at <= dst._length && dst._length - at >= 2)
  _ensures(return == at + (b == 0 ? 2 : 1))
  _ensures(dst[at] == b && (b == 0 ==> dst[at + 1] == 255))
  _ensures(_forall(size_t j, (j < at || (j >= return && j < dst._length)) ==> dst[j] == _old(dst[j])))
{
  dst[at] = b;
  if (b != 0U) return at + 1U;
  dst[at + 1U] = 255U;
  return at + 2U;
}

#ifndef C2PULSE
#include "femu_pb_raw_value.h"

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
  uint64_t cap = FEMU_ARENA_MAX_TOTAL_BYTES;
  uint64_t smax_safe = (uint64_t)(SIZE_MAX - 16U);
  if (smax_safe < cap) {
    cap = smax_safe;
  }
  uint64_t pmax = (uint64_t)PTRDIFF_MAX;
  if (pmax < cap) {
    cap = pmax;
  }
  return cap;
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
    if (!femu_simd_any_zero16(s.ptr + at)) {
      at += 16U;
    } else {
      uint32_t hit = femu_simd_first_zero16(s.ptr + at);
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
  size_t written = 0U;
  size_t at = 0U;
  while (s.len - at >= 16U) {
    if (!femu_simd_any_zero16(s.ptr + at)) {
      memcpy(dst + written, s.ptr + at, 16U);
      written += 16U;
      at += 16U;
    } else {
      uint32_t hit = femu_simd_first_zero16(s.ptr + at);
      if (hit > 0U) {
        memcpy(dst + written, s.ptr + at, (size_t)hit);
        written += (size_t)hit;
      }
      dst[written] = 0x00U;
      dst[written + 1U] = 0xFFU;
      written += 2U;
      at += (size_t)hit + 1U;
    }
  }
  while (at < s.len) {
    uint8_t b = s.ptr[at++];
    written = stuff_byte(dst, written, b);
  }
  dst[written] = 0x00U;
  dst[written + 1U] = 0x00U;
  written += 2U;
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
    if (!femu_simd_any_zero_or_slash16(s.ptr + at)) {
      at += 16U;
    } else {
      uint32_t hit = femu_simd_first_zero_or_slash16(s.ptr + at);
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
  size_t written = 0U;
  size_t at = 0U;
  while (s.len - at >= 16U) {
    if (!femu_simd_any_zero_or_slash16(s.ptr + at)) {
      memcpy(dst + written, s.ptr + at, 16U);
      written += 16U;
      at += 16U;
    } else {
      uint32_t hit = femu_simd_first_zero_or_slash16(s.ptr + at);
      if (hit > 0U) {
        memcpy(dst + written, s.ptr + at, (size_t)hit);
        written += (size_t)hit;
      }
      uint8_t sep = s.ptr[at + hit];
      dst[written] = 0x00U;
      dst[written + 1U] = sep == 0U ? 0xFFU : 0x01U;
      written += 2U;
      at += (size_t)hit + 1U;
    }
  }
  while (at < s.len) {
    uint8_t b = s.ptr[at++];
    if (b == 0U) {
      dst[written] = 0x00U;
      dst[written + 1U] = 0xFFU;
      written += 2U;
    } else if (b == 0x2FU) {
      dst[written] = 0x00U;
      dst[written + 1U] = 0x01U;
      written += 2U;
    } else {
      dst[written++] = b;
    }
  }
  dst[written] = 0x00U;
  dst[written + 1U] = 0x01U;
  dst[written + 2U] = 0x00U;
  dst[written + 3U] = 0x00U;
  written += 4U;
  return written <= cap ? written : 0U;
}

static femu_codec_err_t measure_value_key_checked(const femu_value_t *v,
                                                  uint32_t depth, uint32_t limit, uint32_t *nodes,
                                                  size_t *out_len) {
  if (v == NULL) {
    return FEMU_CODEC_ERR_INVALID_INPUT;
  }
  if (*nodes == 0U) return FEMU_CODEC_ERR_KEY_TOO_LARGE;
  --*nodes;
  uint64_t budget = max_key_budget();
  if (budget > FEMU_VALUE_KEY_MAX_BYTES) budget = FEMU_VALUE_KEY_MAX_BYTES;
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
      if (depth >= limit) {
        return FEMU_CODEC_ERR_NESTING_DEPTH;
      }
      if (v->u.array_val.count > 0U && v->u.array_val.items == NULL) {
        return FEMU_CODEC_ERR_INVALID_INPUT;
      }
      uint64_t n = 2ULL; /* tag + 0x00 terminator */
      for (size_t i = 0U; i < v->u.array_val.count; i++) {
        size_t elem_len = 0U;
        femu_codec_err_t e =
            measure_value_key_checked(&v->u.array_val.items[i], depth + 1U, limit, nodes, &elem_len);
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
      if (depth >= limit) {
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
            measure_value_key_checked(v->u.map_val.entries[i].value, depth + 1U, limit, nodes, &vlen);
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

static femu_codec_err_t encode_order_key(uint32_t limit, const femu_value_t *val,
                                       femu_arena_t *arena,
                                       femu_slice_t *out_key) {
  if (val == NULL || arena == NULL || out_key == NULL) {
    return FEMU_CODEC_ERR_INVALID_INPUT;
  }
  size_t exact_len = 0U;
  uint32_t nodes = FEMU_VALUE_KEY_MAX_NODES;
  femu_codec_err_t merr = measure_value_key_checked(val, 0U, limit, &nodes, &exact_len);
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

femu_codec_err_t femu_encode_order_key(const femu_value_t *val, femu_arena_t *arena, femu_slice_t *out_key) {
  return encode_order_key(FEMU_MAX_NESTING_DEPTH, val, arena, out_key);
}

femu_codec_err_t femu_pipeline_order_key(const femu_value_t *val, femu_arena_t *arena, femu_slice_t *out_key) {
  return encode_order_key(FEMU_PIPELINE_KEY_DEPTH, val, arena, out_key);
}

/* =========================================================================
 * Two-Stage Proto3 `google.firestore.v1.Value` Decoder
 *
 * Stage 1 (`pb_merge_raw_value`):
 *   - Single-pass Proto3 wire syntax validation + standard Protobuf merging
 *     on every encountered field (even if later overwritten by another `oneof`
 *     variant or duplicate `MapEntry`).
 *   - Validates UTF-8 on every string field (`5, 17, 19, 22`, `MapEntry.key`)
 *     and wire structure on every embedded message (`6, 8, 9, 10, 20, 21`).
 *   - Merges repeated singular message fields, including `MapEntry.value`!
 *
 * Stage 2 (`convert_raw_value`):
 *   - Applies Firestore domain rules (Timestamp/GeoPoint bounds, Vector
 *     `{"__type__": "__vector__", "value": ArrayValue}` sentinel without
 *     depth increment, `FEMU_MAX_NESTING_DEPTH = 20`, reserved field names,
 *     and Pipeline `19..22` rejection) solely to the final merged tree.
 * ========================================================================= */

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

static femu_codec_err_t pb_merge_raw_value(uint8_t *base,
                                           uint32_t total_size,
                                           uint32_t first,
                                           uint32_t last,
                                           uint32_t wire_depth,
                                           femu_arena_t *arena,
                                           pb_raw_value_t *rv);

/* Validate wire syntax and UTF-8 of `google.firestore.v1.Function` (tag 20) or
   `google.firestore.v1.Pipeline.Stage` (`1: string name`, `2: repeated Value args`,
   `3: map<string, Value> options`), matching `prost` even when later overwritten. */
static femu_codec_err_t pb_validate_function_or_stage_wire(uint8_t *base,
                                                           uint32_t total_size,
                                                           uint32_t first,
                                                           uint32_t last,
                                                           uint32_t wire_depth,
                                                           femu_arena_t *arena) {
  if (wire_depth > FEMU_MAX_WIRE_RECURSION) {
    return FEMU_CODEC_ERR_NESTING_DEPTH;
  }
  uint32_t pos = first;
  while (pos < last) {
    uint32_t fno = 0U;
    uint8_t wt = 0U;
    uint32_t next = pos;
    uint8_t st = femu_pb_tag_depth(base, total_size, pos, last,
                                   FEMU_MAX_WIRE_RECURSION - wire_depth, &fno, &wt, &next);
    if (st != 0U) return map_wire_status(st);
    pos = next;
    if (fno == 1U) { /* string name */
      if (wt != 2U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
      uint32_t sf = 0U, sl = 0U;
      st = FemuPbWire_pb_read_len_delim(base, total_size, pos, last, &sf, &sl);
      if (st != 0U) return map_wire_status(st);
      if (!femu_utf8_validate(base + sf, (size_t)(sl - sf))) return FEMU_CODEC_ERR_INVALID_UTF8;
      pos = sl;
    } else if (fno == 2U) { /* repeated Value args */
      if (wt != 2U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
      uint32_t sf = 0U, sl = 0U;
      st = FemuPbWire_pb_read_len_delim(base, total_size, pos, last, &sf, &sl);
      if (st != 0U) return map_wire_status(st);
      pb_raw_value_t tmp;
      memset(&tmp, 0, sizeof(tmp));
      femu_codec_err_t err =
          pb_merge_raw_value(base, total_size, sf, sl, wire_depth + 1U, arena, &tmp);
      if (err != FEMU_CODEC_OK) return err;
      pos = sl;
    } else if (fno == 3U) { /* map<string, Value> options */
      if (wt != 2U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
      if (wire_depth + 1U > FEMU_MAX_WIRE_RECURSION) return FEMU_CODEC_ERR_NESTING_DEPTH;
      uint32_t ef = 0U, el = 0U;
      st = FemuPbWire_pb_read_len_delim(base, total_size, pos, last, &ef, &el);
      if (st != 0U) return map_wire_status(st);
      uint32_t epos = ef;
      while (epos < el) {
        uint32_t efno = 0U;
        uint8_t ewt = 0U;
        uint32_t enext = epos;
        uint8_t est = femu_pb_tag_depth(base, total_size, epos, el,
                                        FEMU_MAX_WIRE_RECURSION - (wire_depth + 1U),
                                        &efno, &ewt, &enext);
        if (est != 0U) return map_wire_status(est);
        epos = enext;
        if (efno == 1U) {
          if (ewt != 2U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
          uint32_t kf = 0U, kl = 0U;
          est = FemuPbWire_pb_read_len_delim(base, total_size, epos, el, &kf, &kl);
          if (est != 0U) return map_wire_status(est);
          if (!femu_utf8_validate(base + kf, (size_t)(kl - kf))) return FEMU_CODEC_ERR_INVALID_UTF8;
          epos = kl;
        } else if (efno == 2U) {
          if (ewt != 2U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
          uint32_t vf = 0U, vl = 0U;
          est = FemuPbWire_pb_read_len_delim(base, total_size, epos, el, &vf, &vl);
          if (est != 0U) return map_wire_status(est);
          pb_raw_value_t tmp;
          memset(&tmp, 0, sizeof(tmp));
          femu_codec_err_t verr =
              pb_merge_raw_value(base, total_size, vf, vl, wire_depth + 2U, arena, &tmp);
          if (verr != FEMU_CODEC_OK) return verr;
          epos = vl;
        } else {
          est = femu_pb_skip(base, total_size, ewt, epos, el, &enext);
          if (est != 0U) return map_wire_status(est);
          epos = enext;
        }
      }
      pos = el;
    } else {
      st = femu_pb_skip(base, total_size, wt, pos, last, &next);
      if (st != 0U) return map_wire_status(st);
      pos = next;
    }
  }
  return FEMU_CODEC_OK;
}

/* Validate wire syntax and UTF-8 of `google.firestore.v1.Pipeline` (`1: repeated Stage stages`). */
static femu_codec_err_t pb_validate_pipeline_wire(uint8_t *base,
                                                  uint32_t total_size,
                                                  uint32_t first,
                                                  uint32_t last,
                                                  uint32_t wire_depth,
                                                  femu_arena_t *arena) {
  if (wire_depth > FEMU_MAX_WIRE_RECURSION) {
    return FEMU_CODEC_ERR_NESTING_DEPTH;
  }
  uint32_t pos = first;
  while (pos < last) {
    uint32_t fno = 0U;
    uint8_t wt = 0U;
    uint32_t next = pos;
    uint8_t st = femu_pb_tag_depth(base, total_size, pos, last,
                                   FEMU_MAX_WIRE_RECURSION - wire_depth, &fno, &wt, &next);
    if (st != 0U) return map_wire_status(st);
    pos = next;
    if (fno == 1U) {
      if (wt != 2U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
      uint32_t sf = 0U, sl = 0U;
      st = FemuPbWire_pb_read_len_delim(base, total_size, pos, last, &sf, &sl);
      if (st != 0U) return map_wire_status(st);
      femu_codec_err_t err =
          pb_validate_function_or_stage_wire(base, total_size, sf, sl, wire_depth + 1U, arena);
      if (err != FEMU_CODEC_OK) return err;
      pos = sl;
    } else {
      st = femu_pb_skip(base, total_size, wt, pos, last, &next);
      if (st != 0U) return map_wire_status(st);
      pos = next;
    }
  }
  return FEMU_CODEC_OK;
}

static femu_codec_err_t pb_merge_timestamp_wire(uint8_t *base,
                                                uint32_t total_size,
                                                uint32_t first,
                                                uint32_t last,
                                                uint32_t wire_depth,
                                                pb_raw_value_t *rv) {
  if (rv->active_fno != 10U) {
    rv->active_fno = 10U;
    rv->u.ts.seconds = 0;
    rv->u.ts.nanos = 0;
  }
  uint32_t pos = first;
  while (pos < last) {
    uint32_t fno = 0U;
    uint8_t wt = 0U;
    uint32_t next = pos;
    uint8_t st = femu_pb_tag_depth(base, total_size, pos, last,
                                   FEMU_MAX_WIRE_RECURSION - wire_depth, &fno, &wt, &next);
    if (st != 0U) return map_wire_status(st);
    pos = next;
    if (fno == 1U) {
      if (wt != 0U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
      uint64_t v = 0ULL;
      st = FemuPbWire_pb_read_varint64(base, total_size, pos, last, &v, &next);
      if (st != 0U) return map_wire_status(st);
      rv->u.ts.seconds = (int64_t)v;
      pos = next;
    } else if (fno == 2U) {
      if (wt != 0U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
      uint64_t v = 0ULL;
      st = FemuPbWire_pb_read_varint64(base, total_size, pos, last, &v, &next);
      if (st != 0U) return map_wire_status(st);
      rv->u.ts.nanos = (int32_t)(uint32_t)v;
      pos = next;
    } else {
      st = femu_pb_skip(base, total_size, wt, pos, last, &next);
      if (st != 0U) return map_wire_status(st);
      pos = next;
    }
  }
  return FEMU_CODEC_OK;
}

static femu_codec_err_t pb_merge_geopoint_wire(uint8_t *base,
                                               uint32_t total_size,
                                               uint32_t first,
                                               uint32_t last,
                                               uint32_t wire_depth,
                                               pb_raw_value_t *rv) {
  if (rv->active_fno != 8U) {
    rv->active_fno = 8U;
    rv->u.gp.lat = 0.0;
    rv->u.gp.lng = 0.0;
  }
  uint32_t pos = first;
  while (pos < last) {
    uint32_t fno = 0U;
    uint8_t wt = 0U;
    uint32_t next = pos;
    uint8_t st = femu_pb_tag_depth(base, total_size, pos, last,
                                   FEMU_MAX_WIRE_RECURSION - wire_depth, &fno, &wt, &next);
    if (st != 0U) return map_wire_status(st);
    pos = next;
    if (fno == 1U || fno == 2U) {
      if (wt != 1U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
      if (last - pos < 8U) return FEMU_CODEC_ERR_WIRE_EOF;
      double d = raw_u64_to_f64(read_le64(base + pos));
      if (fno == 1U) rv->u.gp.lat = d;
      else rv->u.gp.lng = d;
      pos += 8U;
    } else {
      st = femu_pb_skip(base, total_size, wt, pos, last, &next);
      if (st != 0U) return map_wire_status(st);
      pos = next;
    }
  }
  return FEMU_CODEC_OK;
}

static femu_codec_err_t pb_merge_array_wire(uint8_t *base,
                                            uint32_t total_size,
                                            uint32_t first,
                                            uint32_t last,
                                            uint32_t wire_depth,
                                            femu_arena_t *arena,
                                            pb_raw_value_t *rv) {
  if (wire_depth > FEMU_MAX_WIRE_RECURSION) {
    return FEMU_CODEC_ERR_NESTING_DEPTH;
  }
  if (rv->active_fno != 9U) {
    rv->active_fno = 9U;
    rv->u.arr.head = NULL;
    rv->u.arr.tail = NULL;
    rv->u.arr.count = 0U;
  }
  uint32_t pos = first;
  while (pos < last) {
    uint32_t fno = 0U;
    uint8_t wt = 0U;
    uint32_t next = pos;
    uint8_t st = femu_pb_tag_depth(base, total_size, pos, last,
                                   FEMU_MAX_WIRE_RECURSION - wire_depth, &fno, &wt, &next);
    if (st != 0U) return map_wire_status(st);
    pos = next;
    if (fno == 1U) {
      if (wt != 2U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
      uint32_t sf = 0U, sl = 0U;
      st = FemuPbWire_pb_read_len_delim(base, total_size, pos, last, &sf, &sl);
      if (st != 0U) return map_wire_status(st);
      pb_raw_value_t *elem = (pb_raw_value_t *)femu_arena_calloc(arena, 1U, sizeof(pb_raw_value_t));
      pb_raw_array_node_t *node =
          (pb_raw_array_node_t *)femu_arena_calloc(arena, 1U, sizeof(pb_raw_array_node_t));
      if (elem == NULL || node == NULL) return FEMU_CODEC_ERR_OOM;
      elem->retain_pipeline_messages = rv->retain_pipeline_messages;
      femu_codec_err_t err =
          pb_merge_raw_value(base, total_size, sf, sl, wire_depth + 1U, arena, elem);
      if (err != FEMU_CODEC_OK) return err;
      node->elem = elem;
      if (rv->u.arr.tail == NULL) {
        rv->u.arr.head = node;
        rv->u.arr.tail = node;
      } else {
        rv->u.arr.tail->next = node;
        rv->u.arr.tail = node;
      }
      rv->u.arr.count += 1U;
      pos = sl;
    } else {
      st = femu_pb_skip(base, total_size, wt, pos, last, &next);
      if (st != 0U) return map_wire_status(st);
      pos = next;
    }
  }
  return FEMU_CODEC_OK;
}

static femu_codec_err_t pb_merge_map_wire(uint8_t *base,
                                          uint32_t total_size,
                                          uint32_t first,
                                          uint32_t last,
                                          uint32_t wire_depth,
                                          femu_arena_t *arena,
                                          pb_raw_value_t *rv) {
  if (wire_depth > FEMU_MAX_WIRE_RECURSION) {
    return FEMU_CODEC_ERR_NESTING_DEPTH;
  }
  if (rv->active_fno != 6U) {
    rv->active_fno = 6U;
    rv->u.map.head = NULL;
    rv->u.map.tail = NULL;
    rv->u.map.count = 0U;
  }
  uint32_t pos = first;
  while (pos < last) {
    uint32_t fno = 0U;
    uint8_t wt = 0U;
    uint32_t next = pos;
    uint8_t st = femu_pb_tag_depth(base, total_size, pos, last,
                                   FEMU_MAX_WIRE_RECURSION - wire_depth, &fno, &wt, &next);
    if (st != 0U) return map_wire_status(st);
    pos = next;
    if (fno == 1U) {
      if (wt != 2U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
      if (wire_depth + 1U > FEMU_MAX_WIRE_RECURSION) return FEMU_CODEC_ERR_NESTING_DEPTH;
      uint32_t ef = 0U, el = 0U;
      st = FemuPbWire_pb_read_len_delim(base, total_size, pos, last, &ef, &el);
      if (st != 0U) return map_wire_status(st);

      femu_slice_t key_slice = femu_slice_from_bytes((const uint8_t *)"", 0U);
      pb_raw_value_t *entry_val = NULL;
      uint32_t epos = ef;
      while (epos < el) {
        uint32_t efno = 0U;
        uint8_t ewt = 0U;
        uint32_t enext = epos;
        uint8_t est = femu_pb_tag_depth(base, total_size, epos, el,
                                        FEMU_MAX_WIRE_RECURSION - (wire_depth + 1U),
                                        &efno, &ewt, &enext);
        if (est != 0U) return map_wire_status(est);
        epos = enext;
        if (efno == 1U) {
          if (ewt != 2U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
          uint32_t kf = 0U, kl = 0U;
          est = FemuPbWire_pb_read_len_delim(base, total_size, epos, el, &kf, &kl);
          if (est != 0U) return map_wire_status(est);
          if (!femu_utf8_validate(base + kf, (size_t)(kl - kf))) {
            return FEMU_CODEC_ERR_INVALID_UTF8;
          }
          key_slice = femu_slice_from_bytes(base + kf, (size_t)(kl - kf));
          epos = kl;
        } else if (efno == 2U) {
          if (ewt != 2U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
          uint32_t vf = 0U, vl = 0U;
          est = FemuPbWire_pb_read_len_delim(base, total_size, epos, el, &vf, &vl);
          if (est != 0U) return map_wire_status(est);
          if (entry_val == NULL) {
            entry_val = (pb_raw_value_t *)femu_arena_calloc(arena, 1U, sizeof(pb_raw_value_t));
            if (entry_val == NULL) return FEMU_CODEC_ERR_OOM;
            entry_val->retain_pipeline_messages = rv->retain_pipeline_messages;
          }
          /* Repeated `value = 2` inside the SAME `MapEntry` merges into `entry_val`! */
          femu_codec_err_t verr =
              pb_merge_raw_value(base, total_size, vf, vl, wire_depth + 2U, arena, entry_val);
          if (verr != FEMU_CODEC_OK) return verr;
          epos = vl;
        } else {
          est = femu_pb_skip(base, total_size, ewt, epos, el, &enext);
          if (est != 0U) return map_wire_status(est);
          epos = enext;
        }
      }

      pb_raw_map_node_t *mnode =
          (pb_raw_map_node_t *)femu_arena_calloc(arena, 1U, sizeof(pb_raw_map_node_t));
      if (mnode == NULL) return FEMU_CODEC_ERR_OOM;
      mnode->key = key_slice;
      mnode->val = entry_val;
      mnode->seq_order = rv->u.map.count;
      if (rv->u.map.tail == NULL) {
        rv->u.map.head = mnode;
        rv->u.map.tail = mnode;
      } else {
        rv->u.map.tail->next = mnode;
        rv->u.map.tail = mnode;
      }
      rv->u.map.count += 1U;
      pos = el;
    } else {
      st = femu_pb_skip(base, total_size, wt, pos, last, &next);
      if (st != 0U) return map_wire_status(st);
      pos = next;
    }
  }
  return FEMU_CODEC_OK;
}

static femu_codec_err_t pb_merge_raw_value(uint8_t *base,
                                           uint32_t total_size,
                                           uint32_t first,
                                           uint32_t last,
                                           uint32_t wire_depth,
                                           femu_arena_t *arena,
                                           pb_raw_value_t *rv) {
  if (wire_depth > FEMU_MAX_WIRE_RECURSION) {
    return FEMU_CODEC_ERR_NESTING_DEPTH;
  }
  uint32_t pos = first;
  while (pos < last) {
    uint32_t fno = 0U;
    uint8_t wt = 0U;
    uint32_t next = pos;
    uint8_t st = femu_pb_tag_depth(base, total_size, pos, last,
                                   FEMU_MAX_WIRE_RECURSION - wire_depth, &fno, &wt, &next);
    if (st != 0U) return map_wire_status(st);
    pos = next;

    switch (fno) {
      case 1U:  /* boolean_value */
      case 2U:  /* integer_value */
      case 11U: /* null_value */ {
        if (wt != 0U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
        uint64_t v = 0ULL;
        st = FemuPbWire_pb_read_varint64(base, total_size, pos, last, &v, &next);
        if (st != 0U) return map_wire_status(st);
        rv->active_fno = fno;
        rv->u.u64_val = v;
        pos = next;
        break;
      }

      case 3U: /* double_value */ {
        if (wt != 1U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
        if (last - pos < 8U) return FEMU_CODEC_ERR_WIRE_EOF;
        rv->active_fno = 3U;
        rv->u.u64_val = read_le64(base + pos);
        pos += 8U;
        break;
      }

      case 5U:  /* reference_value (UTF-8 string) */
      case 17U: /* string_value (UTF-8 string) */
      case 19U: /* field_reference_value (UTF-8 string, Pipeline) */
      case 22U: /* variable_reference_value (UTF-8 string, Pipeline) */ {
        if (wt != 2U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
        uint32_t sf = 0U, sl = 0U;
        st = FemuPbWire_pb_read_len_delim(base, total_size, pos, last, &sf, &sl);
        if (st != 0U) return map_wire_status(st);
        if (!femu_utf8_validate(base + sf, (size_t)(sl - sf))) {
          return FEMU_CODEC_ERR_INVALID_UTF8;
        }
        rv->active_fno = fno;
        rv->u.slice_val = femu_slice_from_bytes(base + sf, (size_t)(sl - sf));
        pos = sl;
        break;
      }

      case 18U: /* bytes_value */ {
        if (wt != 2U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
        uint32_t sf = 0U, sl = 0U;
        st = FemuPbWire_pb_read_len_delim(base, total_size, pos, last, &sf, &sl);
        if (st != 0U) return map_wire_status(st);
        rv->active_fno = 18U;
        rv->u.slice_val = femu_slice_from_bytes(base + sf, (size_t)(sl - sf));
        pos = sl;
        break;
      }

      case 10U: /* timestamp_value */ {
        if (wt != 2U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
        if (wire_depth + 1U > FEMU_MAX_WIRE_RECURSION) return FEMU_CODEC_ERR_NESTING_DEPTH;
        uint32_t sf = 0U, sl = 0U;
        st = FemuPbWire_pb_read_len_delim(base, total_size, pos, last, &sf, &sl);
        if (st != 0U) return map_wire_status(st);
        femu_codec_err_t err = pb_merge_timestamp_wire(base, total_size, sf, sl, wire_depth + 1U, rv);
        if (err != FEMU_CODEC_OK) return err;
        pos = sl;
        break;
      }

      case 8U: /* geo_point_value */ {
        if (wt != 2U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
        if (wire_depth + 1U > FEMU_MAX_WIRE_RECURSION) return FEMU_CODEC_ERR_NESTING_DEPTH;
        uint32_t sf = 0U, sl = 0U;
        st = FemuPbWire_pb_read_len_delim(base, total_size, pos, last, &sf, &sl);
        if (st != 0U) return map_wire_status(st);
        femu_codec_err_t err = pb_merge_geopoint_wire(base, total_size, sf, sl, wire_depth + 1U, rv);
        if (err != FEMU_CODEC_OK) return err;
        pos = sl;
        break;
      }

      case 9U: /* array_value */ {
        if (wt != 2U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
        uint32_t sf = 0U, sl = 0U;
        st = FemuPbWire_pb_read_len_delim(base, total_size, pos, last, &sf, &sl);
        if (st != 0U) return map_wire_status(st);
        femu_codec_err_t err =
            pb_merge_array_wire(base, total_size, sf, sl, wire_depth + 1U, arena, rv);
        if (err != FEMU_CODEC_OK) return err;
        pos = sl;
        break;
      }

      case 6U: /* map_value */ {
        if (wt != 2U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
        uint32_t sf = 0U, sl = 0U;
        st = FemuPbWire_pb_read_len_delim(base, total_size, pos, last, &sf, &sl);
        if (st != 0U) return map_wire_status(st);
        femu_codec_err_t err =
            pb_merge_map_wire(base, total_size, sf, sl, wire_depth + 1U, arena, rv);
        if (err != FEMU_CODEC_OK) return err;
        pos = sl;
        break;
      }

      /* Note: In `google.firestore.v1.Value` (`fireemu-proto-firestore`), tags 19..22 are
         defined members of `oneof value_type` (`field_reference_value = 19`,
         `function_value = 20`, `pipeline_value = 21`, `variable_reference_value = 22`).
         They participate in `oneof` last-wins replacement on the wire, and yield
         `FEMU_CODEC_ERR_UNSUPPORTED_VALUE_TYPE` only if still active after wire merging.
         Truly unknown field numbers (e.g. `>= 23`) hit `default:` and are skipped without
         disturbing `rv->active_fno`. */
      case 20U: /* function_value */
      case 21U: { /* pipeline_value */
        if (wt != 2U) return FEMU_CODEC_ERR_BAD_WIRE_TYPE;
        uint32_t sf = 0U, sl = 0U;
        st = FemuPbWire_pb_read_len_delim(base, total_size, pos, last, &sf, &sl);
        if (st != 0U) return map_wire_status(st);
        femu_codec_err_t err = fno == 20U
            ? pb_validate_function_or_stage_wire(base, total_size, sf, sl, wire_depth + 1U, arena)
            : pb_validate_pipeline_wire(base, total_size, sf, sl, wire_depth + 1U, arena);
        if (err != FEMU_CODEC_OK) return err;
        /* Only the wire round-trip needs these payloads. Preserve occurrence order
         * for message merging and discard previous parts on a oneof switch. */
        if (rv->retain_pipeline_messages) {
          pb_message_part_t *part = femu_arena_alloc(arena, sizeof(*part));
          if (!part) return FEMU_CODEC_ERR_OOM;
          part->payload = femu_slice_from_bytes(base + sf, sl - sf);
          part->next = NULL;
          if (rv->active_fno == fno) rv->u.message.tail->next = part;
          else rv->u.message.head = part;
          rv->u.message.tail = part;
        }
        rv->active_fno = fno;
        pos = sl;
        break;
      }

      default:
        st = femu_pb_skip(base, total_size, wt, pos, last, &next);
        if (st != 0U) return map_wire_status(st);
        pos = next;
        break;
    }
  }
  return FEMU_CODEC_OK;
}

typedef struct {
  femu_slice_t key;
  pb_raw_value_t *val;
  size_t seq_order;
} raw_map_item_t;

static int cmp_raw_map_items(const void *pa, const void *pb) {
  const raw_map_item_t *a = (const raw_map_item_t *)pa;
  const raw_map_item_t *b = (const raw_map_item_t *)pb;
  int c = femu_slice_cmp(a->key, b->key);
  if (c != 0) return c;
  return a->seq_order < b->seq_order ? -1 : (a->seq_order > b->seq_order ? 1 : 0);
}

static femu_codec_err_t convert_raw_value(const pb_raw_value_t *rv,
                                          uint32_t depth,
                                          femu_arena_t *arena,
                                          femu_value_t *out_val, femu_map_key_error_t *key_error) {
  if (rv == NULL || rv->active_fno == 0U) {
    return FEMU_CODEC_ERR_MISSING_VALUE_TYPE;
  }

  switch (rv->active_fno) {
    case 11U:
      out_val->kind = FEMU_VAL_NULL;
      return FEMU_CODEC_OK;
    case 1U:
      out_val->kind = FEMU_VAL_BOOL;
      out_val->u.bool_val = rv->u.u64_val != 0ULL;
      return FEMU_CODEC_OK;
    case 2U:
      out_val->kind = FEMU_VAL_INT64;
      out_val->u.int64_val = (int64_t)rv->u.u64_val;
      return FEMU_CODEC_OK;
    case 3U:
      out_val->kind = FEMU_VAL_DOUBLE;
      out_val->u.double_val = raw_u64_to_f64(rv->u.u64_val);
      return FEMU_CODEC_OK;
    case 17U:
      out_val->kind = FEMU_VAL_STRING;
      out_val->u.slice_val = rv->u.slice_val;
      return FEMU_CODEC_OK;
    case 18U:
      out_val->kind = FEMU_VAL_BYTES;
      out_val->u.slice_val = rv->u.slice_val;
      return FEMU_CODEC_OK;
    case 5U:
      out_val->kind = FEMU_VAL_REFERENCE;
      out_val->u.slice_val = rv->u.slice_val;
      return FEMU_CODEC_OK;
    case 10U: {
      int64_t sec = rv->u.ts.seconds;
      int32_t ns = rv->u.ts.nanos;
      if (sec < -62135596800LL || sec > 253402300799LL || ns < 0 || ns >= 1000000000) {
        return FEMU_CODEC_ERR_INVALID_TIMESTAMP;
      }
      out_val->kind = FEMU_VAL_TIMESTAMP;
      out_val->u.timestamp_val.seconds = sec;
      out_val->u.timestamp_val.nanos = (uint32_t)ns;
      return FEMU_CODEC_OK;
    }
    case 8U: {
      double lat = rv->u.gp.lat;
      double lng = rv->u.gp.lng;
      if (isnan(lat) || isnan(lng) || lat < -90.0 || lat > 90.0 || lng < -180.0 || lng > 180.0) {
        return FEMU_CODEC_ERR_INVALID_GEOPOINT;
      }
      out_val->kind = FEMU_VAL_GEOPOINT;
      out_val->u.geopoint_val.latitude = lat;
      out_val->u.geopoint_val.longitude = lng;
      return FEMU_CODEC_OK;
    }
    case 9U: {
      if (depth >= FEMU_MAX_NESTING_DEPTH) {
        return FEMU_CODEC_ERR_NESTING_DEPTH;
      }
      size_t count = rv->u.arr.count;
      femu_value_t *items = NULL;
      if (count > 0U) {
        items = (femu_value_t *)femu_arena_calloc(arena, count, sizeof(femu_value_t));
        if (items == NULL) return FEMU_CODEC_ERR_OOM;
      }
      size_t i = 0U;
      for (pb_raw_array_node_t *n = rv->u.arr.head; n != NULL; n = n->next) {
        femu_codec_err_t err = convert_raw_value(n->elem, depth + 1U, arena, &items[i++], key_error);
        if (err != FEMU_CODEC_OK) return err;
      }
      out_val->kind = FEMU_VAL_ARRAY;
      out_val->u.array_val.items = items;
      out_val->u.array_val.count = count;
      return FEMU_CODEC_OK;
    }
    case 6U: {
      size_t raw_count = rv->u.map.count;
      if (raw_count == 0U) {
        if (depth >= FEMU_MAX_NESTING_DEPTH) {
          return FEMU_CODEC_ERR_NESTING_DEPTH;
        }
        out_val->kind = FEMU_VAL_MAP;
        out_val->u.map_val.entries = NULL;
        out_val->u.map_val.count = 0U;
        return FEMU_CODEC_OK;
      }

      raw_map_item_t *items =
          (raw_map_item_t *)femu_arena_calloc(arena, raw_count, sizeof(raw_map_item_t));
      if (items == NULL) return FEMU_CODEC_ERR_OOM;
      size_t idx = 0U;
      for (pb_raw_map_node_t *n = rv->u.map.head; n != NULL; n = n->next) {
        items[idx].key = n->key;
        items[idx].val = n->val;
        items[idx].seq_order = n->seq_order;
        idx++;
      }

      if (raw_count <= 16U) {
        for (size_t i = 1U; i < raw_count; i++) {
          raw_map_item_t cur = items[i];
          size_t j = i;
          while (j > 0U && cmp_raw_map_items(&items[j - 1U], &cur) > 0) {
            items[j] = items[j - 1U];
            j--;
          }
          items[j] = cur;
        }
      } else {
        qsort(items, raw_count, sizeof(raw_map_item_t), cmp_raw_map_items);
      }

      size_t unique_count = 0U;
      for (size_t i = 0U; i < raw_count; i++) {
        if (i + 1U < raw_count && femu_slice_eq(items[i].key, items[i + 1U].key)) {
          continue;
        }
        items[unique_count++] = items[i];
      }

      /* Check Vector wire sentinel (`{"__type__": "__vector__", "value": ArrayValue}`)
         BEFORE enforcing `depth >= FEMU_MAX_NESTING_DEPTH` (`decode.rs:270-300`). */
      if (unique_count == 2U &&
          femu_slice_eq(items[0U].key, femu_slice_from_cstr("__type__")) &&
          femu_slice_eq(items[1U].key, femu_slice_from_cstr("value")) &&
          items[0U].val != NULL && items[0U].val->active_fno == 17U &&
          femu_slice_eq(items[0U].val->u.slice_val, femu_slice_from_cstr("__vector__")) &&
          items[1U].val != NULL && items[1U].val->active_fno == 9U) {
        size_t dim_count = items[1U].val->u.arr.count;
        double *dims = NULL;
        if (dim_count > 0U) {
          dims = (double *)femu_arena_calloc(arena, dim_count, sizeof(double));
          if (dims == NULL) return FEMU_CODEC_ERR_OOM;
        }
        size_t di = 0U;
        for (pb_raw_array_node_t *an = items[1U].val->u.arr.head; an != NULL; an = an->next) {
          if (an->elem == NULL || an->elem->active_fno == 0U) {
            return FEMU_CODEC_ERR_MISSING_VALUE_TYPE;
          }
          if (an->elem->active_fno == 3U) {
            dims[di++] = raw_u64_to_f64(an->elem->u.u64_val);
          } else if (an->elem->active_fno == 2U) {
            dims[di++] = (double)(int64_t)an->elem->u.u64_val;
          } else {
            return FEMU_CODEC_ERR_INVALID_VECTOR;
          }
        }
        out_val->kind = FEMU_VAL_VECTOR;
        out_val->u.vector_val.dims = dims;
        out_val->u.vector_val.count = dim_count;
        return FEMU_CODEC_OK;
      }

      if (depth >= FEMU_MAX_NESTING_DEPTH) {
        return FEMU_CODEC_ERR_NESTING_DEPTH;
      }

      femu_map_entry_t *entries =
          (femu_map_entry_t *)femu_arena_calloc(arena, unique_count, sizeof(femu_map_entry_t));
      femu_value_t *vals =
          (femu_value_t *)femu_arena_calloc(arena, unique_count, sizeof(femu_value_t));
      if (entries == NULL || vals == NULL) return FEMU_CODEC_ERR_OOM;

      for (size_t i = 0U; i < unique_count; i++) {
        uint32_t reason = femu_fs_map_key_classify(items[i].key, items[i].val && items[i].val->active_fno == 2U);
        if (reason != 0U) {
          if (key_error) *key_error = (femu_map_key_error_t){reason, items[i].key};
          return reason == 3U ? FEMU_CODEC_ERR_INVALID_FIELD_NAME : FEMU_CODEC_ERR_RESERVED_FIELD_NAME;
        }
        femu_codec_err_t err = convert_raw_value(items[i].val, depth + 1U, arena, &vals[i], key_error);
        if (err != FEMU_CODEC_OK) return err;
        entries[i].key = items[i].key;
        entries[i].value = &vals[i];
      }

      out_val->kind = FEMU_VAL_MAP;
      out_val->u.map_val.entries = entries;
      out_val->u.map_val.count = unique_count;
      return FEMU_CODEC_OK;
    }
    case 19U:
    case 20U:
    case 21U:
    case 22U:
      return FEMU_CODEC_ERR_UNSUPPORTED_VALUE_TYPE;
    default:
      return FEMU_CODEC_ERR_MISSING_VALUE_TYPE;
  }
}

femu_codec_err_t femu_pb_decode_raw_value(femu_slice_t wire, femu_arena_t *arena, bool retain_pipeline_messages, pb_raw_value_t *root) {
  if (!arena || !root) return FEMU_CODEC_ERR_INVALID_INPUT;
  if (wire.len > UINT32_MAX) return FEMU_CODEC_ERR_WIRE_OVERFLOW;
  memset(root, 0, sizeof(*root));
  root->retain_pipeline_messages = retain_pipeline_messages;
  if (wire.len == 0U) return FEMU_CODEC_OK;
  if (!wire.ptr) return FEMU_CODEC_ERR_WIRE_EOF;
  return pb_merge_raw_value((uint8_t *)(uintptr_t)wire.ptr, (uint32_t)wire.len, 0U,
                            (uint32_t)wire.len, 0U, arena, root);
}

femu_codec_err_t femu_pb_decode_firestore_value_ex(femu_slice_t wire_bytes,
                                                femu_arena_t *arena,
                                                femu_value_t *out_val, femu_map_key_error_t *key_error) {
  if (key_error) *key_error = (femu_map_key_error_t){0};
  if (arena == NULL || out_val == NULL) {
    return FEMU_CODEC_ERR_INVALID_INPUT;
  }
  pb_raw_value_t root;
  femu_codec_err_t werr = femu_pb_decode_raw_value(wire_bytes, arena, false, &root);
  if (werr != FEMU_CODEC_OK) {
    return werr;
  }
  return convert_raw_value(&root, 0U, arena, out_val, key_error);
}

femu_codec_err_t femu_pb_decode_firestore_value(femu_slice_t wire_bytes, femu_arena_t *arena, femu_value_t *out_val) {
  return femu_pb_decode_firestore_value_ex(wire_bytes, arena, out_val, NULL);
}

#endif /* !C2PULSE */
