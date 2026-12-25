#include "test_check.h"
#include "femu_json_attributes.h"

static void check_number(femu_arena_t *arena, double value, const char *ordinary, const char *attributes) {
  const femu_json_val_t number = {.kind = FEMU_JSON_DOUBLE, .u.double_val = value};
  femu_slice_t json;
  CHECK(femu_json_write(&number, arena, &json) == FEMU_JSON_OK);
  CHECK(femu_slice_eq(json, femu_slice_from_cstr(ordinary)));
  CHECK(femu_json_write_attributes(&number, arena, &json) == FEMU_JSON_OK);
  CHECK(femu_slice_eq(json, femu_slice_from_cstr(attributes)));
}

int main(void) {
  CHECK(femu_attributes_tie_candidate(true, -1, '2'));
  CHECK(!femu_attributes_tie_candidate(true, 0, '2'));
  CHECK(!femu_attributes_tie_candidate(false, -1, '2'));
  CHECK(!femu_attributes_tie_candidate(true, -1, '8'));

  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));
  check_number(&arena, 1.00000762939453125, "1.0000076293945312", "1.0000076293945313");
  check_number(&arena, -1.00000762939453125, "-1.0000076293945312", "-1.0000076293945313");
  check_number(&arena, 1.00002288818359375, "1.0000228881835938", "1.0000228881835938");
  check_number(&arena, 562949953421312.25, "562949953421312.2", "562949953421312.3");
  check_number(&arena, 0.000061511993408203125, "0.00006151199340820312", "6.151199340820313e-5");
  check_number(&arena, 1.0000000000000002, "1.0000000000000002", "1.0000000000000002");
  check_number(&arena, 1.2, "1.2", "1.2");
  check_number(&arena, 12.0, "12.0", "12.0");
  check_number(&arena, 1.2e20, "1.2e+20", "1.2e20");
  check_number(&arena, 5e-324, "5e-324", "5e-324");
  femu_arena_destroy(&arena);
  return 0;
}
