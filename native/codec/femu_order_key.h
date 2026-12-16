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
#ifndef FEMU_MAX_WIRE_RECURSION
#define FEMU_MAX_WIRE_RECURSION      100U /* Matches `prost` RECURSION_LIMIT (embedded submessages) */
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
  FEMU_CODEC_ERR_KEY_TOO_LARGE,
  FEMU_CODEC_ERR_INVALID_INPUT,
  FEMU_CODEC_ERR_WIRE_EOF,
  FEMU_CODEC_ERR_WIRE_OVERFLOW,
  FEMU_CODEC_ERR_BAD_WIRE_TYPE,
  FEMU_CODEC_ERR_ZERO_FIELD_NO,
  FEMU_CODEC_ERR_MISSING_VALUE_TYPE,
  FEMU_CODEC_ERR_UNSUPPORTED_VALUE_TYPE,
  FEMU_CODEC_ERR_INVALID_UTF8,
  FEMU_CODEC_ERR_NESTING_DEPTH,
  FEMU_CODEC_ERR_RESERVED_FIELD_NAME,
  FEMU_CODEC_ERR_INVALID_FIELD_NAME,
  FEMU_CODEC_ERR_INVALID_VECTOR,
  FEMU_CODEC_ERR_INVALID_TIMESTAMP,
  FEMU_CODEC_ERR_INVALID_GEOPOINT
} femu_codec_err_t;

/* --- C-with-PAL & Z3-verified canonical number, checked-size, & byte-writing kernels --- */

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

static inline bool femu_checked_add_u64(uint64_t a, uint64_t b, uint64_t max_val, _out uint64_t *out)
  _ensures(return == (a <= max_val && b <= max_val - a))
  _ensures(return ==> (*out == a + b && *out <= max_val))
{
  if (a > max_val || b > max_val - a) {
    *out = 0ULL;
    return false;
  }
  *out = a + b;
  return true;
}

static inline bool femu_checked_vector_key_bytes(uint64_t dim_count, uint64_t max_val, _out uint64_t *out)
  _ensures(return ==> (*out == 9ULL + dim_count * 8ULL && *out <= max_val))
{
  if (max_val < 9ULL || dim_count > (max_val - 9ULL) / 8ULL) {
    *out = 0ULL;
    return false;
  }
  *out = 9ULL + dim_count * 8ULL;
  return true;
}

/* Encode 80-bit (10-byte) memcomparable Firestore Number keys (proved in `verify_number_order_equiv.smt2`) */
void femu_encode_f64_number_key(double d, uint8_t out10[10]);
void femu_encode_i64_number_key(int64_t i, uint8_t out10[10]);

/* Each stage can wrap a value in 750 more levels. Measurement bounds emission too, and both recurse once per level. */
enum { FEMU_PIPELINE_KEY_DEPTH = 4096 };
/* Values that pipeline stages derive can share subtrees, so a short request can describe an exponential number of
 * nodes. A stored document has at most 1 MiB; a key over these bounds is refused before it is built. */
enum { FEMU_VALUE_KEY_MAX_BYTES = 64 << 20, FEMU_VALUE_KEY_MAX_NODES = 1 << 23 };
femu_codec_err_t femu_pipeline_order_key(const femu_value_t *val, femu_arena_t *arena, femu_slice_t *out_key);

/* Encode any Firestore `Value` (up to `FEMU_MAX_NESTING_DEPTH`) into an arena-allocated memcomparable key */
femu_codec_err_t femu_encode_order_key(const femu_value_t *val,
                                       femu_arena_t *arena,
                                       femu_slice_t *out_key);

/* Compare two memcomparable keys (`-1`, `0`, `+1`) */
static inline int femu_compare_order_keys(femu_slice_t ka, femu_slice_t kb) {
  return femu_slice_cmp(ka, kb);
}

/* Validate Firestore write-side Vector constraints (`1 <= dims <= 2048` and no `NaN` elements) */
femu_codec_err_t femu_firestore_validate_vector_write(const femu_value_t *val);

/* Direct zero-copy decode of Proto3 `google.firestore.v1.Value` using Pulse-extracted `FemuPbWire`.
 * Wire contract:
 *   - Supports Proto3 wire types `0` (varint), `1` (64-bit), `2` (length-delimited), and `5` (32-bit).
 *   - Intentionally rejects deprecated Protobuf2 `group` wire types (`3` and `4`, even on unknown
 *     fields) and field number `0`; wire-type mismatches on known `Value` fields fail with
 *     `FEMU_CODEC_ERR_BAD_WIRE_TYPE` (matching `prost`'s per-field wire-type checks).
 *   - Accepts wire buffers up to `UINT32_MAX` bytes at the codec boundary; gRPC/REST frame size
 *     caps (e.g. 4 MiB / 10 MiB, strictly below Protobuf's 2 GiB convention) are enforced at the
 *     transport layer.
 *   - Enforces two independent depth caps: wire embedded-message recursion up to
 *     `FEMU_MAX_WIRE_RECURSION` (`100`, matching `prost`'s `RECURSION_LIMIT` across every nested
 *     Protobuf submessage including `ArrayValue`, `MapValue`, and `MapEntry`) during wire parsing,
 *     and Firestore's `FEMU_MAX_NESTING_DEPTH` (`20`, with Vector sentinels adding `0`) on the
 *     final merged `Value`.
 *   - Validates wire syntax and RFC 3629 UTF-8 on every encountered field (even if later overwritten
 *     by another `oneof` member or duplicate `MapEntry`), merges repeated singular message fields
 *     (including `MapEntry.value`), and enforces Firestore domain constraints (rejecting C0/DEL/C1
 *     control characters on all deduplicated `MapValue` keys, rejecting reserved `__.*__` names up
 *     to `1,500` bytes, and deferring empty or `> 1,500`-byte key checks to write vs. query context,
 *     matching `FieldPath::from_segments` + `decode.rs`) on the final merged value. */
typedef struct {
  uint32_t reason;
  femu_slice_t key;
} femu_map_key_error_t;

femu_codec_err_t femu_pb_decode_firestore_value_ex(femu_slice_t wire_bytes, femu_arena_t *arena,
                                                   femu_value_t *out_val, femu_map_key_error_t *key_error);
femu_codec_err_t femu_pb_decode_firestore_value(femu_slice_t wire_bytes,
                                                femu_arena_t *arena,
                                                femu_value_t *out_val);

#endif
