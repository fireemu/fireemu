#include "femu_hub_policy.h"

static FEMU_TEST_NOINLINE void test_hub_policy(void) {
  for (unsigned mask = 0; mask < 8; ++mask) {
    bool first = (mask & 1U) != 0, second = (mask & 2U) != 0, third = (mask & 4U) != 0;
    CHECK(femu_hub_trusted_directory(first, second, third) == (mask == 1 || mask == 5 || mask == 7));
    CHECK(femu_hub_acl_entry_allowed(false, first, second, third) == (first || mask == 6));
    CHECK(!femu_hub_acl_entry_allowed(true, first, second, third));
    CHECK(femu_hub_best_effort(first, second, third) == (mask == 0));
    CHECK(femu_hub_requires_token(first, second, third) == (mask == 1 || mask == 3 || mask >= 5));
  }
}
