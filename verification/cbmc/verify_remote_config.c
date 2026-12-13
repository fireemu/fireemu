#include <assert.h>
#include "femu_remote_config.h"

extern uint64_t nondet_u64(void);

void proof_remote_config_slot(void) {
  uint64_t number = nondet_u64();
  __CPROVER_assume(number > 0);
  assert(femu_rc_slot(number) < FEMU_RC_LIMIT);
  if (number <= FEMU_RC_LIMIT) assert(femu_rc_slot(number) == number - 1);
}
