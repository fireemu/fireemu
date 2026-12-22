#include <assert.h>
#include "femu_storage_list_cursor.h"

bool nondet_bool(void);
uint8_t nondet_byte(void);

void proof_storage_list_cursor(bool parsed, uint64_t value, size_t first, size_t candidate, bool exact, bool prefix) {
  uint64_t limit = femu_storage_page_limit(parsed, value);
  assert(limit <= 1000U);
  assert(limit == (parsed && value <= 1000U ? value : 1000U));
  size_t next = femu_storage_empty_cursor(first, candidate, exact, prefix);
  if (!exact || prefix) assert(next == first);
  else assert(next == candidate);

  const uint8_t a = nondet_byte(), b = nondet_byte(), c = nondet_byte(), token = nondet_byte();
  __CPROVER_assume(a < b && b < c);
  const femu_slice_t names[] = {{&a, 1U}, {&b, 1U}, {&c, 1U}};
  const bool folded[] = {nondet_bool(), nondet_bool(), nondet_bool()};
  size_t start = femu_storage_empty_start(names, folded, 3U, femu_slice_from_bytes(&token, 1U));
  size_t expected = !folded[0] ? 0U : !folded[1] ? 1U : !folded[2] ? 2U : 3U;
  const femu_slice_t empty = femu_slice_from_bytes(NULL, 0U);
  assert(femu_storage_empty_start(NULL, NULL, 0U, empty) == 0U);
  assert(femu_storage_empty_start(names, folded, 1U, empty) == (folded[0] ? 1U : 0U));
  assert(femu_storage_empty_start(names, folded, 3U, empty) == expected);
  if (token == b && !folded[1]) expected = 1U;
  if (token == c && !folded[2]) expected = 2U;
  assert(start == expected);

  const femu_slice_t keys[] = {{&a, 1U}, {&b, 1U}, {&a, 1U}};
  assert(femu_storage_list_last(keys, 3U, femu_slice_from_bytes(&token, 1U)) ==
         (token == a ? 2U : token == b ? 1U : 3U));
  assert(femu_storage_list_last(keys, 2U, femu_slice_from_bytes(&a, 1U)) == 0U);
  assert(femu_storage_list_last(NULL, 0U, empty) == 0U);
}
