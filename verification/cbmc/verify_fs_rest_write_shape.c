#include <assert.h>

#include "../../native/services/femu_fs_rest_write_shape.h"

bool nondet_bool(void);

void proof_fs_rest_write_shape(void) {
  const bool json_null = nondet_bool();
  const bool null_value = nondet_bool();
  assert(femu_fs_value_member_present(json_null, null_value) == (json_null ? null_value : true));
  const bool members[] = {nondet_bool(), nondet_bool(), nondet_bool(),
                          nondet_bool(), nondet_bool(), nondet_bool()};
  uint32_t expected = 0U;
  for (size_t i = 0U; i < sizeof(members) / sizeof(members[0]); ++i) {
    if (members[i]) ++expected;
  }
  const uint32_t count = femu_fs_rest_oneof_count(members[0], members[1], members[2],
                                                 members[3], members[4], members[5]);
  assert(count == expected);
  assert((count == 0U) == (expected == 0U));
  assert((count == 1U) == (expected == 1U));
  assert((count > 1U) == (expected > 1U));
}
