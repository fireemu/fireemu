#include "femu_auth_custom_attributes.h"
#include "femu_json_attributes.h"

#include <stdlib.h>

static void print_json(const femu_json_val_t *value, femu_arena_t *arena) {
  femu_slice_t json;
  if (femu_json_write_attributes(value, arena, &json) != FEMU_JSON_OK) exit(1);
  fwrite(json.ptr, 1U, json.len, stdout);
}

void own_auth(const uint8_t *data, size_t len) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 65536U)) exit(1);
  femu_json_val_t value;
  femu_auth_attributes_result_t read = femu_auth_read_attributes(femu_slice_from_bytes(data, len), &arena, &value);
  if (read.kind == FEMU_ATTRIBUTES_OOM) exit(1);
  if (read.kind == FEMU_ATTRIBUTES_OBJECT) {
    printf("{\"value\":");
    print_json(&value, &arena);
  } else {
    if (strncmp(read.message, "INVALID_CLAIMS : ", 17U) != 0) exit(1);
    femu_json_val_t message = {.kind = FEMU_JSON_STRING, .u.str_val = femu_slice_from_cstr(read.message + 17U)};
    printf("{\"message\":");
    print_json(&message, &arena);
  }
  puts("}");
  femu_arena_destroy(&arena);
}
