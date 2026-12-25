#include <assert.h>
#include "femu_fn_await_scope.h"

bool nondet_bool(void);
size_t nondet_size(void);
uint8_t nondet_u8(void);

void proof_functions_named_wait(void) {
  const size_t used = nondet_size(), capacity = nondet_size(), length = nondet_size(), width = nondet_size();
  assert(femu_fn_await_project_fits(used, capacity, length, width) == (capacity > used && width >= length));
  femu_await_project_t rows[2];
  uint8_t a = nondet_u8(), b = nondet_u8(), query = nondet_u8();
  const bool named = nondet_bool();
  uint8_t old_a = a, old_b = b;
  size_t count = 0U;
  assert(femu_fn_await_append(rows, 2U, &count, femu_slice_from_bytes(&a, 1U)));
  if (!named) assert(femu_fn_await_append(rows, 2U, &count, femu_slice_from_bytes(&b, 1U)));
  assert(count == (named ? 1U : 2U));
  a = nondet_u8();
  b = nondet_u8();
  assert(!femu_fn_await_append(rows, count, &count, femu_slice_from_bytes(&a, 1U)));
  assert(!femu_fn_await_append(rows, 2U, &count, femu_slice_from_bytes(NULL, FEMU_SESSION_ID_MAX + 1U)));
  assert(count == (named ? 1U : 2U));
  bool owns = femu_fn_await_has_project(rows, count, named, femu_slice_from_bytes(&query, 1U));
  assert(owns == (named ? query == old_a : query != old_a && query != old_b));
  assert(femu_fn_await_has_project(NULL, 0U, false, femu_slice_from_bytes(&query, 1U)));
}
