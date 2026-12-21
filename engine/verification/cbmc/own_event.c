/* Exercise ordered container construction with allocation failure. The fixed input has no scalar tokens. */
#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include "../../native/json/femu_json.c"
#include "../../native/functions/femu_eventarc_ordered.inc"

void *femu_arena_alloc_aligned(femu_arena_t *arena, size_t size, size_t align) {
  return malloc(size);
}

void *femu_arena_calloc(femu_arena_t *arena, size_t count, size_t size) {
  return calloc(count, size);
}



int main(void) {
  const uint8_t input[] = "[{},[]]";
  size_t len = 7;
  femu_json_val_t value;
  femu_arena_t arena;
  femu_ea_ordered_diag_t diag = femu_ea_ordered_parse(femu_slice_from_bytes(input, len), &arena, &value);
  if (diag.kind == EA_OOM) return 0;
  {
    assert(diag.kind == EA_OK);
    assert(value.kind == FEMU_JSON_ARRAY && value.u.array_val.count == 2);
    assert(value.u.array_val.items[0].kind == FEMU_JSON_OBJECT);
    assert(value.u.array_val.items[1].kind == FEMU_JSON_ARRAY);
  }
  {
    diag = femu_ea_ordered_parse(femu_slice_from_bytes(input, 6), &arena, &value);
    if (diag.kind == EA_OOM) return 0;
    assert(diag.kind == EA_ARRAY_END);
    char text[FEMU_SERDE_MESSAGE_SIZE];
    femu_ea_ordered_render(&diag, text);
    assert(text[17] == ']');
  }
}


void proof_eventarc_leaf(void) {
  uint8_t digit = 7;
  const uint8_t input[] = {(uint8_t)('0' + digit)};
  femu_json_val_t value;
  femu_arena_t arena;
  femu_ea_ordered_diag_t diag = femu_ea_ordered_parse(femu_slice_from_bytes(input, 1), &arena, &value);
  assert(diag.kind == EA_OK);
  assert(value.kind == FEMU_JSON_INT64 && value.u.int64_val == digit);
}
