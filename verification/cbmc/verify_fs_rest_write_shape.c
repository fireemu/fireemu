#include <assert.h>

#include "../../native/services/femu_fs_rest_write_shape.h"

bool nondet_bool(void);

void proof_fs_rest_write_shape(void) {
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
