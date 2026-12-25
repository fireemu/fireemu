#include <assert.h>
#include "pal.h"

#define C2PULSE
#include "femu_functions_runtime.c"

bool nondet_bool(void);
uint32_t nondet_u32(void);
int64_t nondet_i64(void);

void proof_functions_schedule_order(void) {
  const uint32_t cap = nondet_u32();
  const uint32_t retained = nondet_u32();
  const bool pending = nondet_bool();
  __CPROVER_assume(cap > 0U);
  const uint32_t chunk = femu_fn_schedule_chunk(cap, retained, pending);
  if (retained < cap) {
    assert(chunk > 0U && chunk + retained == cap);
  } else {
    assert(chunk == (pending ? 0U : 1U));
  }

  /* Retirement can swap the last head into any position. Jobs need not be in registry order. */
  femu_fn_schedule_head_t heads[3];
  const uint32_t count = nondet_u32();
  __CPROVER_assume(count > 0U && count <= 3U);
  for (uint32_t i = 0U; i < count; i++) {
    heads[i] = (femu_fn_schedule_head_t){nondet_i64(), nondet_u32(), nondet_u32()};
    for (uint32_t j = 0U; j < i; j++) {
      __CPROVER_assume(heads[j].job != heads[i].job);
    }
  }
  const uint32_t pick = femu_fn_schedule_pick(heads, count);
  assert(pick <= count);
  for (uint32_t i = 0U; i < count; i++) {
    bool oldest = true;
    for (uint32_t j = 0U; j < count; j++) {
      if (heads[j].at_ms < heads[i].at_ms ||
          (heads[j].at_ms == heads[i].at_ms && heads[j].job < heads[i].job)) oldest = false;
    }
    if (oldest) assert(pick == (heads[i].remaining ? i : count));
  }
}
