#include <assert.h>
#include <stdatomic.h>

/* Unrelated key publication uses Clang atomic builtins. */
#undef atomic_init
#undef atomic_load_explicit
#define atomic_init(object, value) (*(object) = (value))
#define atomic_load_explicit(object, order) (*(object))

#include "../../native/services/femu_appcheck.c"

size_t nondet_size_t(void);
uint8_t nondet_uint8_t(void);

void proof_appcheck_firestore_operation(void) {
  uint8_t method_bytes[7];
  for (size_t i = 0; i < sizeof(method_bytes); i++) method_bytes[i] = nondet_uint8_t();
  uint8_t custom_bytes[2] = {nondet_uint8_t(), nondet_uint8_t()};
  const size_t length = nondet_size_t();
  const size_t custom_length = nondet_size_t();
  __CPROVER_assume(length <= sizeof(method_bytes));
  __CPROVER_assume(custom_length <= sizeof(custom_bytes));
  const femu_slice_t method = {method_bytes, length};
  const femu_slice_t custom = {custom_bytes, custom_length};
  const femu_slice_t actual = ac_firestore_rest_operation(method, custom);
  if (custom_length != 0U) {
    assert(actual.ptr == custom_bytes && actual.len == custom_length);
    return;
  }
  const char *expected = "request";
  if (length == 3U && memcmp(method_bytes, "GET", 3U) == 0) expected = "get";
  if (length == 4U && memcmp(method_bytes, "POST", 4U) == 0) expected = "create";
  if (length == 5U && memcmp(method_bytes, "PATCH", 5U) == 0) expected = "patch";
  if (length == 6U && memcmp(method_bytes, "DELETE", 6U) == 0) expected = "delete";
  assert(actual.len == strlen(expected) && memcmp(actual.ptr, expected, actual.len) == 0);
}
