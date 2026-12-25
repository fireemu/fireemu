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
  const size_t length = nondet_size_t();
  const size_t custom_length = nondet_size_t();
  __CPROVER_assume(length <= sizeof(method_bytes));
  /* Code 0 is the custom method itself; the others index the names the admission records. */
  const uint32_t operation = femu_appcheck_rest_operation(method_bytes, length, custom_length != 0U);
  assert(operation < sizeof(kAcRestOperations) / sizeof(kAcRestOperations[0]));
  assert((operation == 0U) == (custom_length != 0U));
  if (operation == 0U) return;
  const femu_slice_t actual = femu_slice_from_cstr(kAcRestOperations[operation]);
  const char *expected = "request";
  if (length == 3U && memcmp(method_bytes, "GET", 3U) == 0) expected = "get";
  if (length == 4U && memcmp(method_bytes, "POST", 4U) == 0) expected = "create";
  if (length == 5U && memcmp(method_bytes, "PATCH", 5U) == 0) expected = "patch";
  if (length == 6U && memcmp(method_bytes, "DELETE", 6U) == 0) expected = "delete";
  assert(actual.len == strlen(expected) && memcmp(actual.ptr, expected, actual.len) == 0);
}
