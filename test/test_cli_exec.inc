#include "../tools/femu_cli_exec.h"

static void test_cli_exec(void) {
  for (unsigned mask = 0; mask < 8; ++mask)
    assert(femu_exec_refuse(mask & 1, mask & 2, mask & 4) == (mask == 1));
  for (unsigned sig = 0; sig < 128; ++sig)
    assert(femu_exec_status(37, sig) == (sig ? 128 + sig : 37));
}
