#include <assert.h>
#include "femu_fn_remote_config.h"

void proof_fn_remote_config(int64_t number, size_t total, size_t head, size_t tail, uint8_t a, uint8_t b, uint8_t c, size_t len) {
  assert(femu_fn_remote_safe(number) == ((uint64_t)number < (1ULL << 53)));
  assert(femu_fn_remote_length(total, head, tail) == (head <= SIZE_MAX - tail && total == head + tail));

  __CPROVER_assume(len <= 3);
  uint8_t bytes[] = {a, b, c};
  femu_json_val_t value = {.kind = FEMU_JSON_STRING, .u.str_val = {bytes, len}};
  assert(femu_fn_remote_project(&value, "p/", "x") == (len == 3 && a == 'p' && b == '/' && c == 'x'));
  assert(femu_fn_remote_text(&value) == (len > 0));
  assert(femu_fn_remote_optional(&value));
}
