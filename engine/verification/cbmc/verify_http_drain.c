#include <assert.h>
#include <stdint.h>
#include "../../native/io/femu_http_drain_policy.h"

uint64_t nondet_uint64_t(void);

void proof_http_drain_take(void) {
  uint64_t remaining = nondet_uint64_t();
  uint64_t available = nondet_uint64_t();
  uint64_t take = femu_http_drain_take(remaining, available);
  assert(take <= remaining && take <= available);
  assert(take == remaining || take == available);
  assert(remaining - take <= remaining);
  assert(available - take <= available);
}
