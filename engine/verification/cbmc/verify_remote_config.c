#include <assert.h>
#include "femu_remote_config.h"

extern uint64_t nondet_u64(void);

void proof_remote_config_slot(void) {
  uint64_t value = nondet_u64(), next;
  uint8_t digit = (uint8_t)(nondet_u64() & 15U);
  bool ok = femu_rc_hex_append(value, digit, &next);
  assert(ok == (value <= (UINT64_MAX - digit) / 16U));
  if (ok) {
    assert(next / 16U == value);
    assert(next % 16U == digit);
  } else assert(next == value);

  uint64_t number = nondet_u64();
  __CPROVER_assume(number > 0);
  assert(femu_rc_slot(number) < FEMU_RC_LIMIT);
  if (number <= FEMU_RC_LIMIT) assert(femu_rc_slot(number) == number - 1);
}
