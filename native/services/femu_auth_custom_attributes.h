#ifndef FEMU_AUTH_CUSTOM_ATTRIBUTES_H
#define FEMU_AUTH_CUSTOM_ATTRIBUTES_H

#include "femu_json.h"
#include <stdio.h>
#include <string.h>

/* The lenient reader has consumed the unexpected byte when it reports the column. */
static inline size_t femu_auth_attributes_column(size_t at, size_t line_start)
  _requires(line_start <= at)
  _requires(at < 1024)
  _ensures(return == at - line_start + 2)
  _ensures(return <= 1025)
{
  return at - line_start + 2U;
}

#ifndef C2PULSE
typedef enum {
  FEMU_ATTRIBUTES_OBJECT,
  FEMU_ATTRIBUTES_NONOBJECT,
  FEMU_ATTRIBUTES_MALFORMED,
  FEMU_ATTRIBUTES_COLON,
  FEMU_ATTRIBUTES_OOM
} femu_auth_attributes_kind_t;

typedef struct {
  femu_auth_attributes_kind_t kind;
  size_t line;
  size_t column;
  femu_slice_t key;
} femu_auth_attributes_diag_t;

static inline bool auth_ascii_space(uint8_t c) {
  return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r';
}

static inline bool auth_ascii_name_start(uint8_t c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$';
}

/* Only the recorded missing-colon form permits a bounded ASCII name in the diagnostic. */
static inline femu_auth_attributes_diag_t femu_auth_attributes_malformed(femu_slice_t a) {
  const femu_auth_attributes_diag_t generic = {.kind = FEMU_ATTRIBUTES_MALFORMED};
  size_t at = 0U;
  if (a.len > 1024U) return generic;
  while (at < a.len && auth_ascii_space(a.ptr[at])) at++;
  if (at >= a.len || a.ptr[at] != '{') return generic;
  at++;
  while (at < a.len && auth_ascii_space(a.ptr[at])) at++;
  size_t key_start = at;
  if (at >= a.len || !auth_ascii_name_start(a.ptr[at])) return generic;
  at++;
  while (at < a.len && (auth_ascii_name_start(a.ptr[at]) || (a.ptr[at] >= '0' && a.ptr[at] <= '9'))) at++;
  size_t key_end = at;
  if (key_end - key_start > 64U || at >= a.len || !auth_ascii_space(a.ptr[at])) return generic;
  while (at < a.len && auth_ascii_space(a.ptr[at])) at++;
  if (at >= a.len || !auth_ascii_name_start(a.ptr[at])) return generic;
  /* Gson's lenient reader has consumed the first byte of the unexpected value when it reports the delimiter. */
  size_t line = 1U, line_start = 0U;
  for (size_t i = 0U; i <= at; i++) {
    if (a.ptr[i] != '\n') continue;
    line++;
    line_start = i + 1U;
  }
  return (femu_auth_attributes_diag_t){FEMU_ATTRIBUTES_COLON, line, femu_auth_attributes_column(at, line_start),
                                       femu_slice_from_bytes(a.ptr + key_start, key_end - key_start)};
}

/* Values and the diagnostic key may borrow text. The caller owns both text and arena. */
static inline femu_auth_attributes_diag_t femu_auth_parse_custom_attributes(femu_slice_t text,
                                                                           femu_arena_t *arena,
                                                                           femu_json_val_t *claims) {
  const femu_json_parse_opts_t input = {FEMU_JSON_DEFAULT_MAX_DEPTH, true};
  femu_json_err_t parsed = femu_json_parse_ex(text, arena, input, claims, NULL);
  if (parsed == FEMU_JSON_ERR_OOM) return (femu_auth_attributes_diag_t){.kind = FEMU_ATTRIBUTES_OOM};
  if (parsed == FEMU_JSON_OK && claims->kind == FEMU_JSON_OBJECT)
    return (femu_auth_attributes_diag_t){.kind = FEMU_ATTRIBUTES_OBJECT};
  /* The diagnostic parse follows serde_json, including unsigned integers and -0. */
  const femu_json_parse_opts_t diagnostic = {127U, false};
  femu_json_err_t detail = femu_json_parse_preserve_number_kinds_ex(text, arena, diagnostic, claims);
  if (detail == FEMU_JSON_ERR_OOM) return (femu_auth_attributes_diag_t){.kind = FEMU_ATTRIBUTES_OOM};
  if (detail == FEMU_JSON_OK) return (femu_auth_attributes_diag_t){.kind = FEMU_ATTRIBUTES_NONOBJECT};
  return femu_auth_attributes_malformed(text);
}

/* Render a rejection from the parser. NULL signals allocation or serialization failure. */
static inline const char *femu_auth_render_custom_attributes(femu_auth_attributes_diag_t diag,
                                                            const femu_json_val_t *claims, femu_arena_t *arena) {
  if (diag.kind == FEMU_ATTRIBUTES_MALFORMED) return "INVALID_CLAIMS : customAttributes must be a JSON object";
  if (diag.kind == FEMU_ATTRIBUTES_NONOBJECT) {
    static const char kNotObject[] = "INVALID_CLAIMS : Not a JSON Object: ";
    femu_slice_t shown;
    if (femu_json_write(claims, arena, &shown) != FEMU_JSON_OK) return NULL;
    if (shown.len > SIZE_MAX - sizeof(kNotObject)) return NULL;
    char *message = (char *)femu_arena_alloc(arena, sizeof(kNotObject) + shown.len);
    if (message == NULL) return NULL;
    memcpy(message, kNotObject, sizeof(kNotObject) - 1U);
    memcpy(message + sizeof(kNotObject) - 1U, shown.ptr, shown.len);
    message[sizeof(kNotObject) - 1U + shown.len] = '\0';
    return message;
  }
  if (diag.kind != FEMU_ATTRIBUTES_COLON) return NULL;
  char *message = (char *)femu_arena_alloc(arena, 320U);
  if (message == NULL) return NULL;
  snprintf(message, 320U,
           "INVALID_CLAIMS : com.google.gson.stream.MalformedJsonException: Expected ':' at line %zu column %zu path $.%.*s\n"
           "See https://github.com/google/gson/blob/main/Troubleshooting.md#malformed-json",
           diag.line, diag.column, (int)diag.key.len, (const char *)diag.key.ptr);
  return message;
}

#endif
#endif
