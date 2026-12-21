#include <assert.h>

#include "femu_storage.c"

unsigned nondet_uint(void);
_Bool nondet_bool(void);

/* Start with up to four decoded pairs. A plain generation and a different spelling must not match.
 * The selector must identify the last matching value even when both valid and invalid values occur. */
void proof_storage_copy_generation(void) {
  femu_slice_t keys[4], values[4];
  unsigned count = nondet_uint();
  __CPROVER_assume(count <= 4U);
  const femu_slice_t *expected = NULL;
  for (unsigned i = 0U; i < count; ++i) {
    bool match = nondet_bool();
    const char *name = match ? "sourceGeneration" : (nondet_bool() ? "generation" : "sourceGeneratioN");
    keys[i] = femu_slice_from_cstr(name);
    values[i] = femu_slice_from_cstr(nondet_bool() ? "123" : "-1");
    if (match) expected = &values[i];
  }
  femu_st_query_t query = {.names = keys, .values = values, .count = count};
  const femu_slice_t *selected = se_copy_source_value(&query);
  assert(selected == expected);
  if (selected != NULL) {
    uint64_t generation = 0U;
    bool valid = femu_storage_plus_decimal(selected->ptr, 0U, selected->len, UINT64_MAX, &generation);
    assert(valid == (selected->len == 3U));
    if (valid) assert(generation == 123U);
  }
}
