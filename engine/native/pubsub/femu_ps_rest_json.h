#ifndef FEMU_PS_REST_JSON_H
#define FEMU_PS_REST_JSON_H

/* The JSON side of the Pub/Sub REST surface (reference `fireemu-adapter-pubsub/src/rest_json.rs` and the value
 * helpers of `rest.rs`): a small value tree the handlers build, the two layouts it is written in, and the text forms
 * of bytes, durations and timestamps.
 *
 * - The emulator profile writes `serde_json::to_vec` of a `serde_json::Value` whose maps are `BTreeMap`s: compact,
 *   every object's keys in byte order.
 * - The strict profile writes serde's pretty layout (two-space indent, a trailing newline) with each message's fields
 *   in protobuf tag order (`Schema::fields`), then any other key in byte order; map keys stay in byte order.
 *
 * Strings are written as serde_json escapes them: `"` and `\`, the short escapes `\b \f \n \r \t`, `\u00xx` for the
 * other control characters below 0x20, everything else as is. Values are allocated from the caller's arena. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_arena.h"
#include "femu_ps_error.h"
#include "femu_slice.h"
#include "femu_serde_json.h"

typedef enum {
  FEMU_PS_JV_NULL = 0,
  FEMU_PS_JV_BOOL,
  FEMU_PS_JV_INT,
  FEMU_PS_JV_STR,
  FEMU_PS_JV_ARR,
  FEMU_PS_JV_OBJ
} femu_ps_jv_kind_t;

typedef struct femu_ps_jv {
  femu_ps_jv_kind_t kind;
  bool b;
  int64_t i;
  femu_slice_t s;
  femu_slice_t key;         /* the member's key when the value sits in an object */
  struct femu_ps_jv *first; /* children in insertion order */
  struct femu_ps_jv *last;
  struct femu_ps_jv *next;
  size_t count;
  femu_arena_t *arena;
} femu_ps_jv_t;

/* Builders (NULL when the arena is exhausted). Strings are borrowed: they must outlive the write. */
femu_ps_jv_t *femu_ps_jv_obj(femu_arena_t *arena);
femu_ps_jv_t *femu_ps_jv_arr(femu_arena_t *arena);
femu_ps_jv_t *femu_ps_jv_str(femu_arena_t *arena, femu_slice_t s);
femu_ps_jv_t *femu_ps_jv_cstr(femu_arena_t *arena, const char *s);
femu_ps_jv_t *femu_ps_jv_int(femu_arena_t *arena, int64_t i);
femu_ps_jv_t *femu_ps_jv_bool(femu_arena_t *arena, bool b);
/* A copy of `s` in the arena (for text formatted into a stack buffer). */
femu_slice_t femu_ps_jv_copy(femu_arena_t *arena, femu_slice_t s);

/* `object[key] = value`: replaces the member with that key, or appends it. False when `obj`/`value` is NULL. */
bool femu_ps_jv_put(femu_ps_jv_t *obj, const char *key, femu_ps_jv_t *value);
bool femu_ps_jv_put_slice(femu_ps_jv_t *obj, femu_slice_t key, femu_ps_jv_t *value);
/* Appends to an array. */
bool femu_ps_jv_push(femu_ps_jv_t *arr, femu_ps_jv_t *value);
/* The member `key` (NULL when absent). */
femu_ps_jv_t *femu_ps_jv_get(const femu_ps_jv_t *obj, const char *key);
/* `object[key]` as an object, made empty when absent or not an object (serde's `IndexMut` on `Value`). */
femu_ps_jv_t *femu_ps_jv_obj_at(femu_arena_t *arena, femu_ps_jv_t *obj, const char *key);

/* The message layouts of the strict profile (`rest_json.rs` `Schema`). */
typedef enum {
  FEMU_PS_SCHEMA_MAP = 0,
  FEMU_PS_SCHEMA_POLICY,
  FEMU_PS_SCHEMA_POLICY_BINDING,
  FEMU_PS_SCHEMA_TOPIC,
  FEMU_PS_SCHEMA_SUBSCRIPTION,
  FEMU_PS_SCHEMA_SNAPSHOT,
  FEMU_PS_SCHEMA_TOPICS,
  FEMU_PS_SCHEMA_SUBSCRIPTIONS,
  FEMU_PS_SCHEMA_SNAPSHOTS,
  FEMU_PS_SCHEMA_PUBLISH,
  FEMU_PS_SCHEMA_PULL,
  FEMU_PS_SCHEMA_RECEIVED_MESSAGE,
  FEMU_PS_SCHEMA_MESSAGE,
  FEMU_PS_SCHEMA_PUSH_CONFIG,
  FEMU_PS_SCHEMA_EXPIRATION_POLICY,
  FEMU_PS_SCHEMA_DEAD_LETTER_POLICY,
  FEMU_PS_SCHEMA_RETRY_POLICY,
  FEMU_PS_SCHEMA_ERROR_ENVELOPE,
  FEMU_PS_SCHEMA_ERROR,
  FEMU_PS_SCHEMA_ERROR_DETAIL,
  FEMU_PS_SCHEMA_FIELD_VIOLATION
} femu_ps_schema_t;

/* `rest_json::encode`: compact with sorted keys (`strict` false), or pretty in schema order with a trailing newline.
 * Appends to `out`; false when it failed to grow. */
bool femu_ps_jv_write(const femu_ps_jv_t *value, bool strict, femu_ps_schema_t schema, femu_ps_buf_t *out);

/* --- Text forms --- */

/* `BASE64.encode` (standard alphabet, padded). Appends to `out`. */
void femu_ps_base64_std(const uint8_t *bytes, size_t len, femu_ps_buf_t *out);
/* `BASE64.decode` (base64 0.22 `STANDARD`: canonical padding required, no trailing bits). On success the bytes are
 * in the arena; on failure `out_err` holds the crate's `DecodeError` text (e.g. "Invalid symbol 33, offset 0.").
 * False with an empty `out_err` when the arena is exhausted. */
bool femu_ps_base64_std_decode(femu_arena_t *arena, femu_slice_t text, femu_slice_t *out, femu_ps_buf_t *out_err);

/* `duration_json` (rest.rs): seconds with 0, 3, 6 or 9 fraction digits and `s`. Writes a terminated string to `out`
 * and returns its length. */
/* serde_json 1.0's `from_slice::<Value>` verdict on `text`: true when it parses; otherwise false with serde_json's
 * error display appended to `out` ("EOF while parsing an object at line 1 column 4"), the same wording and the same
 * byte position (its de.rs `deserialize_any`, `SeqAccess`, `MapAccess`, `parse_number` and read.rs `parse_str`).
 * Nesting deeper than FEMU_PS_SERDE_MAX_DEPTH arrays and objects is "recursion limit exceeded". Never allocates more
 * than the message. */
#define FEMU_PS_SERDE_MAX_DEPTH FEMU_SERDE_MAX_DEPTH
bool femu_ps_serde_json_check(femu_slice_t text, femu_ps_buf_t *out);

#define FEMU_PS_DURATION_TEXT_MAX 40U
size_t femu_ps_duration_text(int64_t seconds, int32_t nanos, char out[FEMU_PS_DURATION_TEXT_MAX]);
/* `timestamp_json` (rest.rs): RFC 3339 UTC with 0, 3, 6 or 9 fraction digits and `Z`. */
#define FEMU_PS_TIMESTAMP_TEXT_MAX 48U
size_t femu_ps_timestamp_text(int64_t nanos, char out[FEMU_PS_TIMESTAMP_TEXT_MAX]);

#endif
