#include <assert.h>
#include "femu_ps_schedule.h"

void proof_ps_schedule(bool strict, uint8_t generation) {
  uint8_t result = femu_ps_schedule_resources(strict, generation);
  assert((result == FEMU_PS_SCHEDULE_EMULATOR) == !strict);
  assert((result == FEMU_PS_SCHEDULE_REGIONAL) == (strict && generation == 1U));
  assert((result == FEMU_PS_SCHEDULE_NONE) == (strict && generation != 1U));
}

#ifdef FEMU_SCHEDULE_TEST
int main(void) {
  for (unsigned i = 0U; i <= UINT8_MAX; ++i) {
    proof_ps_schedule(false, (uint8_t)i);
    proof_ps_schedule(true, (uint8_t)i);
  }
  return 0;
}
#endif
