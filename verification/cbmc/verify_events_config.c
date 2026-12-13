#include <assert.h>
#include <stdint.h>

#include "femu_events_config.h"

uint64_t nondet_u64(void);

void proof_events_config(void) {
  uint64_t raw = nondet_u64();
  uint32_t clamped = femu_events_max_attempts_clamp(raw);
  assert(clamped >= 1U);
  if (raw == 0ULL) {
    assert(clamped == 1U);
  } else if (raw <= UINT32_MAX) {
    assert((uint64_t)clamped == raw);
  } else {
    assert(clamped == UINT32_MAX);
  }
}
