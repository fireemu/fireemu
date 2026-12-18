#ifndef FEMU_JSON_H
#define FEMU_JSON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_arena.h"
#include "femu_slice.h"
#include "pal.h"

/* Unconditional recursion-depth ceiling on JSON nesting (depth 0..512 accepted; <= 514 frames incl. check) */
#define FEMU_JSON_HARD_MAX_DEPTH 512U

#ifndef FEMU_JSON_DEFAULT_MAX_DEPTH
#define FEMU_JSON_DEFAULT_MAX_DEPTH 64U /* Matches `fireemu_core_types::json::MAX_DEPTH` */
#endif

typedef enum {
  FEMU_JSON_NULL = 0,
  FEMU_JSON_BOOL,
  FEMU_JSON_INT64,
  FEMU_JSON_DOUBLE,
  FEMU_JSON_STRING,
  FEMU_JSON_ARRAY,
  FEMU_JSON_OBJECT,
  FEMU_JSON_UINT64
} femu_json_kind_t;

typedef enum {
  FEMU_JSON_OK = 0,
  FEMU_JSON_ERR_OOM,
  FEMU_JSON_ERR_INVALID_INPUT,
  FEMU_JSON_ERR_EOF,
  FEMU_JSON_ERR_SYNTAX,
  FEMU_JSON_ERR_TRAILING_BYTES,
  FEMU_JSON_ERR_INVALID_UTF8,
  FEMU_JSON_ERR_BAD_ESCAPE,
  FEMU_JSON_ERR_LONE_SURROGATE,
  FEMU_JSON_ERR_CONTROL_CHAR,
  FEMU_JSON_ERR_LEADING_ZERO,
  FEMU_JSON_ERR_NUMBER_RANGE,
  FEMU_JSON_ERR_MAX_DEPTH
} femu_json_err_t;

typedef struct femu_json_val femu_json_val_t;

typedef struct {
  femu_slice_t key;
  const femu_json_val_t *value;
} femu_json_member_t;

struct femu_json_val {
  femu_json_kind_t kind;
  union {
    bool bool_val;
    int64_t int64_val;
    uint64_t uint64_val;
    double double_val;
    femu_slice_t str_val; /* Zero-copy slice into input when unescaped; arena slice when escaped */
    struct {
      const femu_json_val_t *items;
      size_t count;
    } array_val;
    struct {
      const femu_json_member_t *members; /* Sorted by UTF-8 key ascending (last-wins on duplicates) */
      size_t count;
    } object_val;
  } u;
};

typedef struct {
  uint32_t max_depth;          /* 0 uses `FEMU_JSON_DEFAULT_MAX_DEPTH` (64); > `FEMU_JSON_HARD_MAX_DEPTH` returns `FEMU_JSON_ERR_INVALID_INPUT` */
  bool allow_nonfinite_float;  /* false = reject `1e400 -> Inf` (RFC 8259 / serde_json); true = match `json.rs` */
} femu_json_parse_opts_t;

/* --- C-with-PAL verified JSON whitespace & scalar UTF-8 length kernels --- */

#define FEMU_JSON_IS_WS(b) ((b) == 32 || (b) == 9 || (b) == 10 || (b) == 13)

static inline bool femu_json_is_ws(uint8_t b)
  _ensures(return == FEMU_JSON_IS_WS(b))
{
  return b == 32U || b == 9U || b == 10U || b == 13U;
}

static inline uint32_t femu_json_utf8_scalar_len(uint32_t cp)
  _requires(cp <= 1114111U && (cp < 55296U || cp >= 57344U))
  _ensures(return >= 1U && return <= 4U)
{
  if (cp <= 127U) {
    return 1U;
  }
  if (cp <= 2047U) {
    return 2U;
  }
  if (cp <= 65535U) {
    return 3U;
  }
  return 4U;
}

/* Append one decimal digit without crossing the selected integer range. */
static inline bool femu_json_decimal_append(uint64_t accumulated, uint64_t limit, uint8_t digit, _out uint64_t *next)
  _requires(digit <= 9U && digit <= limit)
  _ensures(return == ((_specint)accumulated * 10 + (_specint)digit <= (_specint)limit))
  _ensures((_specint)*next == (return ? (_specint)accumulated * 10 + (_specint)digit : (_specint)accumulated))
{
  if (accumulated > (limit - (uint64_t)digit) / 10ULL) {
    *next = accumulated;
    return false;
  }
  *next = accumulated * 10ULL + (uint64_t)digit;
  return true;
}

size_t femu_json_skip_ws(_array const uint8_t *buf, size_t len, size_t start)
  _requires(buf._length == len && start <= len)
  _ensures(_forall(size_t j, (start <= j && j < return) ==> FEMU_JSON_IS_WS(buf[j])))
  _ensures(return >= start && return <= len)
  _ensures(return < len ==> !FEMU_JSON_IS_WS(buf[return]));

/* --- Public Zero-Copy SIMD Tape JSON Parser, Object Lookup & Canonical Serializer ---
 * Note: Arena allocations performed before an error return remain owned by `arena` until
 * `femu_arena_restore` / `femu_arena_reset_state` / `femu_arena_destroy`. */

femu_json_err_t femu_json_parse_ex(femu_slice_t input,
                                   femu_arena_t *arena,
                                   femu_json_parse_opts_t opts,
                                   femu_json_val_t *out_root,
                                   size_t *out_err_offset);

static inline femu_json_err_t femu_json_parse(femu_slice_t input,
                                              femu_arena_t *arena,
                                              femu_json_val_t *out_root) {
  femu_json_parse_opts_t opts = {FEMU_JSON_DEFAULT_MAX_DEPTH, false};
  return femu_json_parse_ex(input, arena, opts, out_root, NULL);
}

/* Preserve bare positive integers above INT64_MAX through UINT64_MAX, with the caller's depth limit. */
femu_json_err_t femu_json_parse_unsigned(femu_slice_t input, femu_arena_t *arena, femu_json_parse_opts_t opts,
                                         femu_json_val_t *out_root);

/* Keep bare -0 as negative binary64 zero and preserve non-negative integers through UINT64_MAX with the caller's options. */
femu_json_err_t femu_json_parse_preserve_number_kinds_ex(femu_slice_t input, femu_arena_t *arena,
                                                       femu_json_parse_opts_t opts, femu_json_val_t *out_root);

/* Preserve number kinds with the default grammar and depth limit. */
femu_json_err_t femu_json_parse_preserve_number_kinds(femu_slice_t input, femu_arena_t *arena, femu_json_val_t *out_root);

/* Backing node for parsed JSON object members (`val` MUST be first so `femu_json_parsed_member_source_cmp`
 * recovers the node from `femu_json_member_t.value`). */
typedef struct femu_json_obj_node {
  femu_json_val_t val;
  struct femu_json_obj_node *next;
  femu_slice_t key;
  size_t seq_order;
  bool repeated;
} femu_json_obj_node_t;

/* Sort and deduplicate (last-wins, preserving first `seq_order`) a linked list of object member nodes. */
femu_json_err_t femu_json_finalize_object(femu_json_obj_node_t *head,
                                          size_t raw_count,
                                          femu_arena_t *arena,
                                          femu_json_val_t *out_val);

/* Compare copies of members from the same parsed object by the first occurrence of each key.
 * Only parser-owned values have the backing nodes required by this comparator. Never sort the lookup table itself. */
int femu_json_parsed_member_source_cmp(const void *lhs, const void *rhs);

/* O(log K) binary-search lookup on a parsed `FEMU_JSON_OBJECT` */
const femu_json_val_t *femu_json_object_get(const femu_json_val_t *obj, femu_slice_t key);

/* Value equality as `serde_json::Value: PartialEq` decides it: integers and floats never equal each other, floats
 * compare by value (`0.0 == -0.0`, NaN is unequal to itself), strings compare after unescaping, objects compare as
 * maps (members are kept sorted, the last duplicate winning), arrays compare in order.
 * Two spellings this parser keeps differently from serde_json are not told apart: `-0` (an integer 0 here, a float
 * `-0.0` there) and integers in [2^63, 2^64) parsed without the unsigned opt-in. Recursion is bounded by the parse depth. */
bool femu_json_value_eq(const femu_json_val_t *a, const femu_json_val_t *b);

/* Serialize a `femu_json_val_t` into compact canonical RFC 8259 UTF-8 JSON inside `arena` */
femu_json_err_t femu_json_write(const femu_json_val_t *val,
                                femu_arena_t *arena,
                                femu_slice_t *out_json);

/* The same for one string. */
femu_json_err_t femu_json_write_string(femu_slice_t text, femu_arena_t *arena, femu_slice_t *out_json);

/* Longest text `femu_json_format_f64` writes, NUL included (`-0.000012345678901234568` is 24 bytes). */
#define FEMU_JSON_F64_MAX_BYTES 40U

/* A finite double as serde_json 1.0.157 writes it (`zmij::Buffer::format_finite`): the shortest
 * digits that read back as the same double, the one nearest it when several do; plain notation
 * for 1e-5 <= |v| < 1e16 with at least one fraction digit (`1.0`, `0.00001`,
 * `1000000000000000.0`), otherwise scientific with a signed exponent (`1e+16`, `1.5e-7`).
 * `-0.0` keeps its sign. Returns the length written to `out` (NUL-terminated), or 0 for NaN, an
 * infinity, or a failed C-locale conversion. */
size_t femu_json_format_f64(double v, char out[FEMU_JSON_F64_MAX_BYTES]);

/* `snprintf(dst, cap, "%.*e", prec, dv)` with a decimal point in every locale, so that femu_parse_f64 can read the text
 * back. -1 when the C locale could not be selected. */
int femu_json_snprintf_e(char *dst, size_t cap, int prec, double dv);

#endif
