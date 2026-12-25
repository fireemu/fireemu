#include <assert.h>
#include "../../native/pubsub/femu_ps_schedule_id.h"

void proof_ps_schedule_id(uint64_t suffix) {
  __CPROVER_assume(suffix < 10000000000000000ULL);
  uint64_t next = femu_ps_schedule_next(suffix);
  assert(next == (suffix + 6364136223846793003ULL) % 10000000000000000ULL);
  assert(next < 10000000000000000ULL && next != suffix);
}
