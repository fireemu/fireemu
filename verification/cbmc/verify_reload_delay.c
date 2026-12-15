#include <assert.h>
#include "../../tools/femu_cli_reload.h"

uint32_t nondet_delay(void);
bool nondet_flag(void);

void proof_reload_delay(void) {
  uint32_t previous = nondet_delay();
  bool failed = nondet_flag(), same = nondet_flag();
  assert(femu_reload_warn(failed, same) == (failed && !same));
  bool time = nondet_flag(), length = nondet_flag(), digest = nondet_flag();
  assert(femu_reload_stable(time, length, digest) == (time && length && digest));
  __CPROVER_assume(previous <= 8000U);
  assert(femu_reload_delay(previous, false) == 750U);
  if (previous >= 750U) {
    uint32_t doubled = previous + previous;
    assert(femu_reload_delay(previous, true) == (doubled > 8000U ? 8000U : doubled));
  }
}
