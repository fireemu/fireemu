/* Fixed-period RTDB keepalive admission and cadence. */
#include <assert.h>

#include "../../native/io/femu_stream_keepalive.h"

uint64_t nondet_uint64_t(void);
uint32_t nondet_uint32_t(void);

void proof_product_keepalive(void) {
  uint64_t mark = nondet_uint64_t(), now = nondet_uint64_t();
  const uint32_t period = 30000U;
  __CPROVER_assume(now >= mark ? now - mark <= 4ULL * period : mark - now <= period);
  uint64_t due = femu_stream_keepalive_due(mark, now, period);
  if (now < mark) {
    assert(due == 0ULL);
  } else {
    assert(due <= 4ULL);
    assert(due * period <= now - mark);
    assert(now - mark - due * period < period);
    uint64_t cadence = femu_stream_keepalive_mark(mark, now, period);
    assert(cadence >= mark && cadence <= now);
    assert(cadence == mark + due * period);
  }

  uint32_t pending = nondet_uint32_t();
  uint64_t waiting = nondet_uint64_t();
  const uint32_t capacity = 1024U;
  __CPROVER_assume(pending <= capacity && waiting <= capacity + 1ULL);
  uint32_t accepted = femu_stream_keepalive_admit(pending, capacity, waiting);
  assert(accepted <= waiting && pending + accepted <= capacity);
  if (accepted != waiting) assert(pending + accepted == capacity);
#ifdef FEMU_KEEPALIVE_CBMC_REACH
  if (now >= mark && now - mark == period && pending == capacity - 1U && waiting == 2ULL) {
    assert(0);
  }
#endif
}
