#ifndef FEMU_ORDER_KEY_H
#define FEMU_ORDER_KEY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_arena.h"
#include "femu_slice.h"
#include "pal.h"

#ifndef FEMU_MAX_NESTING_DEPTH
#define FEMU_MAX_NESTING_DEPTH       20U
#endif
#ifndef FEMU_MAX_VECTOR_DIMENSIONS
#define FEMU_MAX_VECTOR_DIMENSIONS   2048U
#endif

typedef enum {
  FEMU_VAL_NULL = 0,
  FEMU_VAL_BOOL,
  FEMU_VAL_INT64,
  FEMU_VAL_DOUBLE,
  FEMU_VAL_TIMESTAMP,
  FEMU_VAL_STRING,
  FEMU_VAL_BYTES,
  FEMU_VAL_REFERENCE,
  FEMU_VAL_GEOPOINT,
  FEMU_VAL_ARRAY,
  FEMU_VAL_VECTOR,
  FEMU_VAL_MAP
} femu_val_kind_t;

typedef struct {
  int64_t seconds;
  uint32_t nanos;
} femu_timestamp_t;

typedef struct {
  double latitude;
  double longitude;
} femu_geopoint_t;

typedef struct femu_value femu_value_t;

typedef struct {
  femu_slice_t key;
  const femu_value_t *value;
} femu_map_entry_t;

struct femu_value {
  femu_val_kind_t kind;
  union {
    bool bool_val;
    int64_t int64_val;
    double double_val;
    femu_timestamp_t timestamp_val;
    femu_slice_t slice_val; /* String, Bytes, Reference (zero-copy view) */
    femu_geopoint_t geopoint_val;
    struct {
      const femu_value_t *items;
      size_t count;
    } array_val;
    struct {
      const double *dims;
      size_t count;
    } vector_val;
    struct {
      const femu_map_entry_t *entries; /* Sorted by UTF-8 key ascending */
      size_t count;
    } map_val;
  } u;
};

typedef enum {
  FEMU_CODEC_OK = 0,
  FEMU_CODEC_ERR_OOM,
  FEMU_CODEC_ERR_WIRE_EOF,
  FEMU_CODEC_ERR_WIRE_OVERFLOW,
  FEMU_CODEC_ERR_BAD_WIRE_TYPE,
  FEMU_CODEC_ERR_ZERO_FIELD_NO,
  FEMU_CODEC_ERR_MISSING_VALUE_TYPE,
  FEMU_CODEC_ERR_UNSUPPORTED_VALUE_TYPE,
  FEMU_CODEC_ERR_INVALID_UTF8,
  FEMU_CODEC_ERR_NESTING_DEPTH,
  FEMU_CODEC_ERR_RESERVED_FIELD_NAME,
  FEMU_CODEC_ERR_INVALID_VECTOR,
  FEMU_CODEC_ERR_INVALID_TIMESTAMP,
  FEMU_CODEC_ERR_INVALID_GEOPOINT
} femu_codec_err_t;

/* --- C-with-PAL & Z3-verified canonical number & byte-writing kernels --- */

static inline uint64_t femu_f64_order_bits(uint64_t raw_bits)
  _ensures((raw_bits & 9223372036854775807ULL) == 0ULL ==> return == 9223372036854775808ULL)
{
  uint64_t mag = raw_bits & 9223372036854775807ULL;
  if (mag == 0ULL) {
    /* Both -0.0 and +0.0 normalize to +0.0 -> 0x8000000000000000ULL */
    return 9223372036854775808ULL;
  }
  if ((raw_bits >> 63U) != 0ULL) {
    return ~raw_bits;
  }
  return raw_bits ^ 9223372036854775808ULL;
}

static inline uint64_t femu_escaped_bytes_bound(uint64_t src_len)
  _requires(src_len <= 2147483648ULL)
  _ensures(return == src_len * 2ULL + 2ULL && return >= 2ULL)
{
  return src_len * 2ULL + 2ULL;
}

/* Encode 80-bit (10-byte) memcomparable Firestore Number keys (proved in `verify_number_order_equiv.smt2`) */
void femu_encode_f64_number_key(double d, uint8_t out10[10]);
void femu_encode_i64_number_key(int64_t i, uint8_t out10[10]);

/* Encode any Firestore `Value` into an arena-allocated memcomparable byte slice (`memcmp` == `canonical_cmp`) */
femu_codec_err_t femu_encode_order_key(const femu_value_t *val,
                                       femu_arena_t *arena,
                                       femu_slice_t *out_key);

/* Compare two memcomparable keys (`-1`, `0`, `+1`) */
static inline int femu_compare_order_keys(femu_slice_t ka, femu_slice_t kb) {
  return femu_slice_cmp(ka, kb);
}

/* Direct zero-copy decode of Protobuf `google.firestore.v1.Value` using Pulse-extracted `FemuPbWire` */
femu_codec_err_t femu_pb_decode_firestore_value(femu_slice_t wire_bytes,
                                                femu_arena_t *arena,
                                                femu_value_t *out_val);

#endif
