#include "femu_auth_custom_attributes.h"

#include <stdlib.h>

void own_auth(const uint8_t *data, size_t len) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 65536U)) exit(1);
  femu_json_val_t value;
  femu_slice_t source = femu_slice_from_bytes(data, len);
  femu_auth_attributes_diag_t diag = auth_management_attributes(&source, &arena, &value);
  if (diag.kind == FEMU_ATTRIBUTES_OOM) exit(1);
  putchar('{');
  if (diag.kind == FEMU_ATTRIBUTES_OBJECT || diag.kind == FEMU_ATTRIBUTES_NONOBJECT) {
    femu_slice_t json;
    if (diag.key.len != 0U) json = diag.key; /* A number outside the range of a double. */
    else if (femu_json_write(&value, &arena, &json) != FEMU_JSON_OK) exit(1);
    printf("\"value\":");
    fwrite(json.ptr, 1U, json.len, stdout);
    if (diag.kind == FEMU_ATTRIBUTES_NONOBJECT) putchar(',');
  }
  if (diag.kind != FEMU_ATTRIBUTES_OBJECT) {
    if (diag.kind == FEMU_ATTRIBUTES_COLON) {
      femu_json_val_t key = {.kind = FEMU_JSON_STRING, .u.str_val = diag.key};
      femu_slice_t encoded;
      if (femu_json_write(&key, &arena, &encoded) != FEMU_JSON_OK || encoded.len < 2U) exit(1);
      printf("\"error\":\"colon\",\"line\":%zu,\"column\":%zu,\"path\":\"$.", diag.line, diag.column);
      fwrite(encoded.ptr + 1U, 1U, encoded.len - 2U, stdout);
      printf("\",");
    } else {
      printf("\"error\":\"%s\",", diag.kind == FEMU_ATTRIBUTES_NONOBJECT ? "nonobject" : "malformed");
    }
    const char *shown = femu_auth_render_custom_attributes(diag, &value, &arena);
    if (!shown || strncmp(shown, "INVALID_CLAIMS : ", 17U) != 0) exit(1);
    femu_json_val_t message = {.kind = FEMU_JSON_STRING, .u.str_val = femu_slice_from_cstr(shown + 17U)};
    femu_slice_t text;
    if (femu_json_write(&message, &arena, &text) != FEMU_JSON_OK) exit(1);
    printf("\"message\":");
    fwrite(text.ptr, 1U, text.len, stdout);
  }
  puts("}");
  femu_arena_destroy(&arena);
}
