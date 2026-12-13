#include "../tools/femu_config_show_filter.h"

static void test_config_lint_policy(void) {
  for (unsigned bits = 0; bits < 16; ++bits) {
    assert(femu_config_lint_refuse(bits & 1, bits & 2, bits & 4, bits & 8) ==
           ((bits & 3) == 3 || (bits & 12) == 12));
  }
}
