#ifndef FEMU_JSON_ESF_H
#define FEMU_JSON_ESF_H

#include "femu_json.h"

#define FEMU_JSON_ESF_CARET_CONTEXT 20U
#define FEMU_JSON_ESF_MAX_DEPTH 100U
#define FEMU_JSON_ESF_MAX_ECHO 1024U

/* Pure helper: context quote start matching `position.saturating_sub(20).max(context_start)`. */
static inline size_t femu_json_esf_caret_begin(size_t position, size_t context_start)
  _ensures(return >= context_start)
{
  size_t sub = position > FEMU_JSON_ESF_CARET_CONTEXT ? position - FEMU_JSON_ESF_CARET_CONTEXT : 0U;
  return sub > context_start ? sub : context_start;
}

/* Pure helper: ASCII hex nibble (`0..15`), or `16` when not a hex digit. */
static inline uint8_t femu_json_esf_hex_nibble(uint8_t byte)
  _ensures(return <= 16U)
  _ensures((byte >= 48 && byte <= 57) ==> return == byte - 48)
  _ensures((byte >= 97 && byte <= 102) ==> return == byte - 87)
  _ensures((byte >= 65 && byte <= 70) ==> return == byte - 55)
  _ensures(!((byte >= 48 && byte <= 57) || (byte >= 97 && byte <= 102) || (byte >= 65 && byte <= 70)) ==> return == 16)
{
  if (byte >= '0' && byte <= '9') return (uint8_t)(byte - '0');
  if (byte >= 'a' && byte <= 'f') return (uint8_t)(byte - 'a' + 10U);
  if (byte >= 'A' && byte <= 'F') return (uint8_t)(byte - 'A' + 10U);
  return 16U;
}

typedef enum {
  FEMU_JSON_ESF_OK = 0,
  FEMU_JSON_ESF_ERR_SYNTAX,
  FEMU_JSON_ESF_ERR_OOM
} femu_json_esf_status_t;

typedef enum {
  FEMU_JSON_ESF_DEPTH,
  FEMU_JSON_ESF_HEX,
  FEMU_JSON_ESF_ESCAPE,
  FEMU_JSON_ESF_MISSING_LOW,
  FEMU_JSON_ESF_LOW_SURROGATE,
  FEMU_JSON_ESF_CODE_POINT,
  FEMU_JSON_ESF_QUOTE,
  FEMU_JSON_ESF_UTF8,
  FEMU_JSON_ESF_NUMBER,
  FEMU_JSON_ESF_RANGE,
  FEMU_JSON_ESF_OCTAL,
  FEMU_JSON_ESF_KEY_OR_END,
  FEMU_JSON_ESF_KEY,
  FEMU_JSON_ESF_COLON,
  FEMU_JSON_ESF_OBJECT_SEPARATOR,
  FEMU_JSON_ESF_ARRAY_VALUE,
  FEMU_JSON_ESF_VALUE,
  FEMU_JSON_ESF_ARRAY_SEPARATOR,
  FEMU_JSON_ESF_TOKEN,
  FEMU_JSON_ESF_TRAILING,
} femu_json_esf_kind_t;

typedef struct {
  femu_json_esf_kind_t kind;
  bool has_position;
  size_t position;
  size_t context_start;
  bool eof_prefix;
  /* Bare keys borrow the input, decoded keys borrow the arena. Keep both alive through rendering. */
  femu_slice_t depth_key;
} femu_json_esf_error_t;

/* On syntax failure, err (if supplied) describes the first refusal. Values borrow body and arena. */
femu_json_esf_status_t femu_json_esf_parse(femu_slice_t body, bool official, femu_arena_t *arena,
                                          femu_json_val_t *value, femu_json_esf_error_t *err);

/* Optional preorder observer before object deduplication. Only object children have a meaningful key.
 * Discard the event stream on failure. Containers are reported as '{' or '[', scalars as 'v'. */
typedef void (*femu_json_esf_visit_t)(void *ctx, size_t depth, femu_slice_t key, char type);
femu_json_esf_status_t femu_json_esf_visit(femu_slice_t body, bool official, femu_arena_t *arena,
                                          femu_json_val_t *value, femu_json_esf_error_t *err,
                                          femu_json_esf_visit_t visit, void *ctx);
femu_json_esf_status_t femu_json_esf_visit_ex(femu_slice_t body, bool official, bool preserve_negative_zero, femu_arena_t *arena,
                                          femu_json_val_t *value, femu_json_esf_error_t *err,
                                          femu_json_esf_visit_t visit, void *ctx);

/* Render a syntax error against the original body. The resulting bytes belong to arena. */
bool femu_json_esf_render(const femu_json_esf_error_t *err, femu_slice_t body,
                          femu_arena_t *arena, femu_slice_t *message);

/* Storage reports EOF after an opening brace or a validated ASCII word. Echo the entire word. */
bool femu_json_esf_render_storage_eof(femu_slice_t word, femu_arena_t *arena, femu_slice_t *message);

#endif
