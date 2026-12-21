#include <assert.h>
#include "../../native/services/femu_auth.c"

unsigned nondet_uint(void);

/* Symbolic one-byte IDs cover every equality pattern for up to five factors. */
void proof_auth_import_factor_ids(void) {
  uint8_t values[5];
  femu_slice_t ids[5];
  for (size_t i = 0U; i < 5U; i++) {
    values[i] = (uint8_t)nondet_uint();
    ids[i] = femu_slice_from_bytes(&values[i], 1U);
  }
  unsigned count = nondet_uint();
  __CPROVER_assume(count <= 5U);
  bool expected = false;
  for (size_t i = 0U; i < count; i++) {
    for (size_t j = 0U; j < i; j++) expected = expected || values[i] == values[j];
  }
  assert(auth_import_duplicate_factor_ids(ids, count) == expected);
}
