#ifndef FEMU_AUTH_CUSTOM_ATTRIBUTES_H
#define FEMU_AUTH_CUSTOM_ATTRIBUTES_H

#include "femu_gson_reader.h"
#include "femu_json.h"
#include <stdio.h>
#include <string.h>

/* The management API's `customAttributes` text. Production reads it with Gson, answers Gson's own words for a refusal,
 * and stores an accepted text as it was sent (recorded 2026-12-15, -16 and -17: 80 texts, all as Gson 2.11.0). */

typedef enum { FEMU_ATTRIBUTES_OBJECT, FEMU_ATTRIBUTES_REFUSED, FEMU_ATTRIBUTES_OOM } femu_auth_attributes_kind_t;

typedef struct {
  femu_auth_attributes_kind_t kind;
  const char *message; /* REFUSED: the whole error message */
} femu_auth_attributes_result_t;

static inline const char *auth_gson_message(const femu_gson_result_t *read, femu_arena_t *arena) {
  static const char generic[] = "INVALID_CLAIMS : customAttributes must be a JSON object";
  if (read->kind == FEMU_GSON_REFUSED) return generic;
  size_t cap = 320U + read->json.len + read->quoted.len + read->path.len;
  char *message = femu_arena_alloc(arena, cap);
  if (message == NULL) return NULL;
  int len;
  if (read->kind == FEMU_GSON_VALUE) {
    len = snprintf(message, cap, "INVALID_CLAIMS : Not a JSON Object: %.*s", (int)read->json.len, (const char *)read->json.ptr);
  } else {
    bool eof = read->kind == FEMU_GSON_EOF;
    len = snprintf(message, cap, "INVALID_CLAIMS : %s: %s",
                   eof ? "java.io.EOFException" : "com.google.gson.stream.MalformedJsonException", read->reason);
    /* The quoted text and the path may hold a NUL, so they are copied by their length and judged with the rest. */
    if (read->quoted.len != 0U) memcpy(message + len, read->quoted.ptr, read->quoted.len);
    len += (int)read->quoted.len;
    len += snprintf(message + len, cap - (size_t)len, " at line %zu column %zu path ", read->line, read->column);
    memcpy(message + len, read->path.ptr, read->path.len);
    len += (int)read->path.len;
    len += snprintf(message + len, cap - (size_t)len, "%s",
                    eof ? "" : "\nSee https://github.com/google/gson/blob/main/Troubleshooting.md#malformed-json");
  }
  return femu_gson_printable((const uint8_t *)message, (size_t)len) ? message : generic;
}

/* `claims` may borrow from `text` and `arena`. */
static inline femu_auth_attributes_result_t femu_auth_read_attributes(femu_slice_t text, femu_arena_t *arena,
                                                                      femu_json_val_t *claims) {
  const femu_auth_attributes_result_t object = {FEMU_ATTRIBUTES_OBJECT, NULL}, oom = {FEMU_ATTRIBUTES_OOM, NULL};
  const femu_json_parse_opts_t opts = {FEMU_JSON_DEFAULT_MAX_DEPTH, true};
  femu_json_err_t parsed = femu_json_parse_ex(text, arena, opts, claims, NULL);
  if (parsed == FEMU_JSON_ERR_OOM) return oom;
  if (parsed == FEMU_JSON_OK && claims->kind == FEMU_JSON_OBJECT) return object;
  femu_gson_result_t read = femu_gson_read(text, arena);
  if (read.kind == FEMU_GSON_OOM) return oom;
  if (read.kind == FEMU_GSON_VALUE && read.json.ptr[0] == '{') {
    parsed = femu_json_parse_ex(read.json, arena, opts, claims, NULL);
    if (parsed == FEMU_JSON_ERR_OOM) return oom;
    if (parsed == FEMU_JSON_OK) return object;
    read.kind = FEMU_GSON_REFUSED; /* nested deeper than this parser goes */
  }
  const char *message = auth_gson_message(&read, arena);
  return message != NULL ? (femu_auth_attributes_result_t){FEMU_ATTRIBUTES_REFUSED, message} : oom;
}
#endif
