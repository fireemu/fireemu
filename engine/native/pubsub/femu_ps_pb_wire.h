#ifndef FEMU_PS_PB_WIRE_H
#define FEMU_PS_PB_WIRE_H

/* A table-driven protobuf codec for `google.pubsub.v1` that answers exactly as the reference's prost-generated types
 * do (prost 0.13): the same inputs are accepted and refused, a refusal carries prost's `DecodeError` text, and a
 * message encodes to the bytes prost writes.
 *
 * The codec is a thin layer: varints are read by the verified `FemuPbWire` kernel, UTF-8 by `femu_utf8_validate`, and
 * the key split, length checks and varint writer are C-with-PAL kernels (scripts/verify-pal.sh). The schema lives in
 * generated tables (generated/femu_ps_pb_schema.{c,h}, from the reference's pubsub.proto), so no field number or type
 * is written by hand.
 *
 * prost behaviours kept on purpose:
 *  - unknown fields are skipped (groups included, with the recursion budget); wire types 6 and 7 are refused;
 *  - a known field with the wrong wire type is refused, except a map field, whose wire type prost never checks;
 *  - nested readers are bounded by the whole input, and a nested message that reads past its own length is refused
 *    afterwards ("delimited length exceeded");
 *  - the recursion budget is 100 (a nested message, a map entry and an unknown field each need a non-zero budget);
 *  - a scalar repeated on the wire keeps the last value, a message field merges, a oneof keeps the last member;
 *  - strings must be UTF-8. NUL and control characters are valid protobuf strings and are accepted here; the
 *    validators of the layers above (names, labels, attributes) refuse them.
 *
 * Differences from prost, both deliberate:
 *  - map entries are kept sorted by key (prost's `HashMap` iterates in a random order), so the encoding of a map with
 *    two or more entries is one of the orders prost can produce, chosen deterministically;
 *  - decoding allocates from a caller-supplied arena; when the arena's bound is hit the decode stops with
 *    FEMU_PS_PB_ERR_RESOURCE instead of growing without limit. Inputs of 4 GiB or more are refused the same way.
 *
 * Decoded strings and bytes point into the input buffer, which must outlive the message. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_arena.h"
#include "femu_ps_error.h"
#include "femu_slice.h"
#include "pal.h"

typedef enum {
  FEMU_PS_PB_KIND_INT32 = 0,
  FEMU_PS_PB_KIND_INT64,
  FEMU_PS_PB_KIND_BOOL,
  FEMU_PS_PB_KIND_ENUM,
  FEMU_PS_PB_KIND_DOUBLE,
  FEMU_PS_PB_KIND_STRING,
  FEMU_PS_PB_KIND_BYTES,
  FEMU_PS_PB_KIND_MESSAGE
} femu_ps_pb_kind_t;

typedef enum {
  FEMU_PS_PB_CARD_SINGULAR = 0, /* proto3 scalar without presence: the default is not encoded */
  FEMU_PS_PB_CARD_OPTIONAL,     /* message field or proto3 `optional`: encoded whenever set */
  FEMU_PS_PB_CARD_REPEATED,
  FEMU_PS_PB_CARD_MAP,          /* map<string, kind> */
  FEMU_PS_PB_CARD_ONEOF         /* member of the oneof group `oneof` */
} femu_ps_pb_card_t;

typedef struct femu_ps_pb_desc femu_ps_pb_desc_t;

typedef struct {
  uint32_t number;
  uint8_t kind;  /* femu_ps_pb_kind_t; for a map, the kind of the value */
  uint8_t card;  /* femu_ps_pb_card_t */
  uint8_t oneof; /* 1-based oneof group within the message, 0 when the field is not in a oneof */
  uint8_t packed; /* repeated numbers: 1 when prost writes the field packed (it reads both forms either way) */
  const char *rust_name; /* the name prost reports in a decode error (the oneof name for a oneof member) */
  const char *name;      /* proto field name (the form field masks use) */
  const char *json_name; /* lowerCamelCase JSON name */
  const femu_ps_pb_desc_t *sub; /* message kinds: the nested message */
} femu_ps_pb_field_t;

struct femu_ps_pb_desc {
  const char *full_name; /* e.g. "google.pubsub.v1.Topic" */
  const char *rust_name; /* e.g. "Topic" */
  const femu_ps_pb_field_t *fields;
  const uint16_t *encode_order; /* field indexes in the order prost encodes them */
  uint16_t field_count;
};

typedef struct femu_ps_pb_msg femu_ps_pb_msg_t;

typedef union {
  int64_t i64;        /* int32, int64, enum (sign-extended), bool (0 or 1), double (IEEE-754 bits) */
  femu_slice_t bytes; /* string, bytes */
  femu_ps_pb_msg_t *msg;
} femu_ps_pb_value_t;

typedef struct {
  femu_slice_t key;
  femu_ps_pb_value_t value;
  uint32_t seq; /* insertion order, so the last of two equal keys wins */
  uint32_t key_slack;   /* spare Rust string capacity at decode */
  uint32_t value_slack; /* spare Rust string capacity at decode */
} femu_ps_pb_entry_t;

typedef struct {
  uint32_t count; /* repeated and map fields */
  uint32_t cap; /* list storage capacity, or Rust capacity for a decoded scalar string/bytes slot */
  bool set;      /* optional and oneof fields: present */
  bool oneof_conflict; /* Another member of this oneof was also present on the wire. */
  bool unsorted; /* map fields: entries were appended since the last normalization */
  union {
    femu_ps_pb_value_t one;
    femu_ps_pb_value_t *items;
    femu_ps_pb_entry_t *entries;
  } u;
} femu_ps_pb_slot_t;

struct femu_ps_pb_msg {
  const femu_ps_pb_desc_t *desc;
  femu_ps_pb_slot_t *slots; /* desc->field_count slots, indexed like desc->fields */
};

typedef enum {
  FEMU_PS_PB_OK = 0,
  FEMU_PS_PB_ERR_DECODE,  /* prost refuses the input; `femu_ps_pb_error_format` gives its text */
  FEMU_PS_PB_ERR_RESOURCE /* the arena bound was hit, an allocation failed, or the input is 4 GiB or larger */
} femu_ps_pb_status_t;

/* The recursion budget of prost's `DecodeContext`. */
#define FEMU_PS_PB_RECURSION_LIMIT 100U
#define FEMU_PS_PB_MAX_ERROR_STACK 104U

typedef struct {
  femu_ps_pb_status_t status;
  char description[64]; /* prost's `DecodeError` description */
  /* (message, field) pairs, innermost first, which is also the order prost prints them in. */
  struct {
    const char *message;
    const char *field;
  } stack[FEMU_PS_PB_MAX_ERROR_STACK];
  uint32_t stack_len;
} femu_ps_pb_error_t;

/* --- C-with-PAL kernels --- */

/* 128 to the power `n`, for `n` up to 10: the values a varint of `n` bytes can hold stop below it. */
#define FEMU_PS_PB_P128(n) (n == 1 ? 128 : n == 2 ? 16384 : n == 3 ? 2097152 : n == 4 ? 268435456 : \
  n == 5 ? 34359738368 : n == 6 ? 4398046511104 : n == 7 ? 562949953421312 : n == 8 ? 72057594037927936 : \
  n == 9 ? 9223372036854775808 : 1180591620717411303424)

/* Splits a field key as prost's `decode_key` does. Returns 0 and sets `*tag` (1..2^29-1) and `*wire` (0..5); 1 when
 * the key exceeds 32 bits; 2 when the wire type is 6 or 7; 3 when the field number is 0. */
uint8_t femu_ps_pb_key_split(uint64_t key, _out uint32_t *tag, _out uint8_t *wire)
  _ensures(return <= 3)
  _ensures(return == 1 ==> key > 4294967295ULL)
  _ensures(key > 4294967295ULL ==> return == 1)
  _ensures(return == 0 ==> (*tag >= 1 && *tag <= 536870911 && *wire <= 5))
  _ensures((return == 2) == (key <= 4294967295ULL && key % 8 > 5))
  _ensures((return == 3) == (key <= 4294967295ULL && key % 8 <= 5 && key / 8 == 0))
  _ensures(return == 0 ==> (*tag == key / 8 && *wire == key % 8));
/* Bytes of the varint encoding of `value` (1..10). */
uint32_t femu_ps_pb_varint_len(uint64_t value)
  _ensures(return >= 1 && return <= 10)
  _ensures((_specint)value < FEMU_PS_PB_P128(return) && (return == 1 || (_specint)value >= FEMU_PS_PB_P128(return - 1)));
/* Writes the varint encoding of `value` into `out` (10 bytes of room) and returns its length. */
uint32_t femu_ps_pb_varint_put(uint64_t value, _array uint8_t *out)
  _requires(out._length == 10)
  _ensures(out._length == 10)
  _ensures(return >= 1 && return <= 10);
/* Whether `len` bytes are available at `pos` of a `size`-byte input (`pos <= size`). */
bool femu_ps_pb_len_fits(uint64_t len, uint32_t pos, uint32_t size)
  _requires(pos <= size)
  _ensures(return == (len <= (uint64_t)(size - pos)));
/* The int32 a varint decodes to (prost: `value as i32`), sign-extended. */
int64_t femu_ps_pb_int32_from_varint(uint64_t value)
  _ensures(return >= -2147483648LL && return <= 2147483647LL)
  _ensures((_specint)return == ((_specint)value % 4294967296 >= 2147483648 ? (_specint)value % 4294967296 - 4294967296
                                                                              : (_specint)value % 4294967296));

/* --- Decoding --- */

/* Decodes `data` as `desc`. Returns the message (allocated from `arena`), or NULL with `err` filled. Map fields of the
 * result are normalized (sorted by key, the last of equal keys kept). */
femu_ps_pb_msg_t *femu_ps_pb_decode(femu_arena_t *arena, const femu_ps_pb_desc_t *desc, const uint8_t *data,
                                    size_t len, femu_ps_pb_error_t *err);
/* Appends prost's `DecodeError` display, e.g. "failed to decode Protobuf message: Topic.name: invalid string value:
 * data is not UTF-8 encoded" (for a nested field the innermost pair comes first). For FEMU_PS_PB_ERR_RESOURCE it appends a fixed text of this implementation. */
void femu_ps_pb_error_format(const femu_ps_pb_error_t *err, femu_ps_buf_t *out);

/* --- Encoding --- */

/* Sorts and de-duplicates every map of the tree (idempotent). */
void femu_ps_pb_normalize(femu_ps_pb_msg_t *msg);
/* prost's `encoded_len`. The message must be normalized. */
uint64_t femu_ps_pb_encoded_len(const femu_ps_pb_msg_t *msg);
/* Appends prost's encoding of `msg` to `out` (normalizing maps first). Returns false when `out` failed to grow. */
bool femu_ps_pb_encode(femu_ps_pb_msg_t *msg, femu_ps_buf_t *out);
/* Whether the message equals its type's default (prost `PartialEq` against `Default`). */
bool femu_ps_pb_is_default(const femu_ps_pb_msg_t *msg);

/* --- Reading. `field` is an index from femu_ps_pb_schema.h; a mismatched kind or index yields the zero value. --- */

/* Optional and oneof fields: whether the field is set. */
bool femu_ps_pb_has(const femu_ps_pb_msg_t *msg, uint32_t field);
int64_t femu_ps_pb_i64(const femu_ps_pb_msg_t *msg, uint32_t field);
bool femu_ps_pb_bool(const femu_ps_pb_msg_t *msg, uint32_t field);
/* String or bytes; the empty slice when unset. */
/* Spare decoder capacity of a singular string or byte field. */
uint32_t femu_ps_pb_scalar_slack(const femu_ps_pb_msg_t *msg, uint32_t field);
femu_slice_t femu_ps_pb_str(const femu_ps_pb_msg_t *msg, uint32_t field);
/* NULL when the message field is unset. */
femu_ps_pb_msg_t *femu_ps_pb_sub(const femu_ps_pb_msg_t *msg, uint32_t field);
/* Elements of a repeated field or entries of a map. */
uint32_t femu_ps_pb_count(const femu_ps_pb_msg_t *msg, uint32_t field);
int64_t femu_ps_pb_item_i64(const femu_ps_pb_msg_t *msg, uint32_t field, uint32_t index);
femu_slice_t femu_ps_pb_item_str(const femu_ps_pb_msg_t *msg, uint32_t field, uint32_t index);
femu_ps_pb_msg_t *femu_ps_pb_item_sub(const femu_ps_pb_msg_t *msg, uint32_t field, uint32_t index);
/* Map entry `index` (in key order once normalized); NULL when out of range. */
const femu_ps_pb_entry_t *femu_ps_pb_entry(const femu_ps_pb_msg_t *msg, uint32_t field, uint32_t index);
/* The entry for `key` (the last one put), or NULL. */
const femu_ps_pb_entry_t *femu_ps_pb_map_get(const femu_ps_pb_msg_t *msg, uint32_t field, femu_slice_t key);

/* --- Building. Slices are borrowed, not copied. Each returns false / NULL on a kind mismatch or allocation failure. */

femu_ps_pb_msg_t *femu_ps_pb_new(femu_arena_t *arena, const femu_ps_pb_desc_t *desc);
/* Sets a scalar (singular, optional or oneof member). A oneof member clears the other members of its group. */
bool femu_ps_pb_set_i64(femu_ps_pb_msg_t *msg, uint32_t field, int64_t value);
bool femu_ps_pb_set_str(femu_ps_pb_msg_t *msg, uint32_t field, femu_slice_t value);
/* The nested message of an optional or oneof field, created (and the field set) when absent. */
femu_ps_pb_msg_t *femu_ps_pb_mut_sub(femu_arena_t *arena, femu_ps_pb_msg_t *msg, uint32_t field);
/* Unsets an optional or oneof field, empties a repeated or map field, zeroes a singular field. */
void femu_ps_pb_clear(femu_ps_pb_msg_t *msg, uint32_t field);
bool femu_ps_pb_add_i64(femu_arena_t *arena, femu_ps_pb_msg_t *msg, uint32_t field, int64_t value);
bool femu_ps_pb_add_str(femu_arena_t *arena, femu_ps_pb_msg_t *msg, uint32_t field, femu_slice_t value);
femu_ps_pb_msg_t *femu_ps_pb_add_sub(femu_arena_t *arena, femu_ps_pb_msg_t *msg, uint32_t field);
bool femu_ps_pb_map_put_str(femu_arena_t *arena, femu_ps_pb_msg_t *msg, uint32_t field, femu_slice_t key,
                            femu_slice_t value);
/* Adds (or replaces) the entry for `key` of a map<string, message> and returns its fresh, empty value. */
femu_ps_pb_msg_t *femu_ps_pb_map_put_sub(femu_arena_t *arena, femu_ps_pb_msg_t *msg, uint32_t field,
                                         femu_slice_t key);

/* The descriptor whose `full_name` is `name`, or NULL (generated/femu_ps_pb_schema.c). */
const femu_ps_pb_desc_t *femu_ps_pb_desc_by_name(femu_slice_t name);

#endif
