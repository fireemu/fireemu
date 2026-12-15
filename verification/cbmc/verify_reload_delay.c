#include <assert.h>
#include "../../tools/femu_cli_reload.h"

uint32_t nondet_delay(void);

void proof_reload_delay(void) {
  uint32_t previous = nondet_delay();
  assert(femu_reload_warn(previous != 0U, previous == 1U) == (previous > 1U));
  __CPROVER_assume(previous <= 8000U);
  assert(femu_reload_delay(previous, false) == 750U);
  if (previous >= 750U) {
    uint32_t doubled = previous + previous;
    assert(femu_reload_delay(previous, true) == (doubled > 8000U ? 8000U : doubled));
  }
}
