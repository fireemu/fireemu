#include <assert.h>
#define FEMU_LOG_KERNELS_ONLY
#include "../../native/services/femu_logging_emulator.c"

uint64_t nondet_u64(void);
uint32_t nondet_u32(void);

void proof_logging(void) {
  uint64_t end = nondet_u64(), cap = nondet_u64();
  uint64_t first = log_first(end, cap);
  assert(first <= end && end - first == (end < cap ? end : cap));
  uint32_t c = nondet_u32();
  assert(log_control(c) == LOG_CONTROL(c));
}
