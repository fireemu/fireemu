#include <assert.h>
#include <string.h>
/* Use CBMC's standard library model for the clock's 128-bit bit cast. */
#undef memcpy
#define __builtin_memcpy memcpy
#include "femu_clock.c"
#undef __builtin_memcpy
#include "femu_fn_clock.h"

int64_t nondet_i64(void);
uint64_t nondet_u64(void);
uint32_t nondet_u32(void);

void proof_functions_schedule_precision(void) {
  int64_t ms = nondet_i64();
  assert(femu_fn_clock_outbox_ms(ms) == (ms < 0 ? 0 : (uint64_t)ms));

  /* Sample a full sub-millisecond interval on either side of the epoch. */
  uint32_t fraction = nondet_u32();
  __CPROVER_assume(fraction < 1000000U);
  int64_t base = nondet_i64() < 0 ? -1000000 : 1770000000123000000LL;
  femu_i128_t instant = femu_i128_from_i64(base + fraction);
  assert(rt_i128_to_epoch_ms(instant) == (base < 0 ? -1LL : 1770000000123LL));
  femu_fn_schedule_time_t manual = femu_fn_clock_manual(instant);
  assert(manual.manual);
  assert(femu_i128_eq(manual.at, instant));
  assert(manual.now_ms == (base < 0 ? 0ULL : 1770000000123ULL));

  uint64_t now_ms = nondet_u64();
  int64_t due_ms = nondet_i64() < 0 ? -60000LL : 1770000000000LL;
  femu_fn_schedule_time_t scheduled = femu_fn_clock_due(due_ms, now_ms);
  assert(!scheduled.manual);
  assert(femu_i128_to_native(scheduled.at) == (__int128)due_ms * 1000000);
  assert(scheduled.now_ms == now_ms);
}
