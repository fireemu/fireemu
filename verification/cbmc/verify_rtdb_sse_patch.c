/* A bounded comparison of nested patch target values and the normalized relative path offset. */
#include <assert.h>
#include <string.h>
#undef memcpy
#undef memmove
#undef memset

#include "../../native/rtdb/femu_rtdb_number.c"
#include "../../native/rtdb/femu_rtdb_path.c"
#include "../../native/rtdb/femu_rtdb_sse_value.h"

uint8_t nondet_uint8_t(void);
uint16_t nondet_uint16_t(void);
bool nondet_bool(void);

void proof_rtdb_sse_patch_values(void) {
  uint8_t a = nondet_uint8_t(), b = nondet_uint8_t();
  uint8_t ka = nondet_uint8_t(), kb = nondet_uint8_t();
  __CPROVER_assume(a <= 2U && b <= 2U && ka <= 1U && kb <= 1U);
  bool a_double = nondet_bool(), b_double = nondet_bool();
  bool a_text = nondet_bool(), b_text = nondet_bool();
  femu_rtdb_json_t left = {.kind = a_text ? FEMU_RTDB_JSON_STRING : FEMU_RTDB_JSON_NUMBER,
                           .number = {.is_double = a_double, .i = a, .d = (double)a}, .text = &a, .text_len = 1U};
  femu_rtdb_json_t right = {.kind = b_text ? FEMU_RTDB_JSON_STRING : FEMU_RTDB_JSON_NUMBER,
                            .number = {.is_double = b_double, .i = b, .d = (double)b}, .text = &b, .text_len = 1U};
  bool leaf_equal = a_text == b_text && a == b;
  assert(femu_rtdb_sse_value_equal(&left, &right) == leaf_equal);

  const femu_rtdb_json_t null = {.kind = FEMU_RTDB_JSON_NULL};
  const femu_rtdb_json_t *l_items[] = {&left, &null};
  const femu_rtdb_json_t *r_items[] = {&right, &null};
  femu_rtdb_json_t l_arr = {.kind = FEMU_RTDB_JSON_ARRAY, .count = 2U, .items = l_items};
  femu_rtdb_json_t r_arr = {.kind = FEMU_RTDB_JSON_ARRAY, .count = nondet_bool() ? 2U : 1U, .items = r_items};
  const femu_rtdb_member_t l_members[] = {{&ka, 1U, &l_arr}};
  const femu_rtdb_member_t r_members[] = {{&kb, 1U, &r_arr}};
  femu_rtdb_json_t l_obj = {.kind = FEMU_RTDB_JSON_OBJECT, .count = 1U, .members = l_members};
  femu_rtdb_json_t r_obj = {.kind = FEMU_RTDB_JSON_OBJECT, .count = nondet_bool() ? 1U : 0U, .members = r_members};
  bool expected = ka == kb && leaf_equal && r_arr.count == 2U && r_obj.count == 1U;
  assert(femu_rtdb_sse_value_equal(&l_obj, &r_obj) == expected);
  assert(femu_rtdb_sse_value_equal(&r_obj, &l_obj) == expected);
#ifdef FEMU_SSE_PATCH_CBMC_REACH
  if (expected && !a_text && a_double != b_double) assert(0);
#endif
}

void proof_rtdb_sse_patch_offset(void) {
  uint16_t prefix = nondet_uint16_t(), total = nondet_uint16_t();
  __CPROVER_assume(prefix < total);
  uint32_t offset = femu_rtdb_path_suffix_offset(prefix);
  assert(offset <= total);
  if (prefix == 0U) assert(offset == 0U);
  else assert(offset - prefix == 1U);
}
